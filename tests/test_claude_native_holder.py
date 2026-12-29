"""Offline Claude native fixture protocol and dispatch controls."""

from contextlib import ExitStack
from dataclasses import replace
from datetime import datetime
import errno
import importlib.util
import itertools
import json
import os
import select
import signal
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, call, patch

from oc_claude.native_dispatch import OfflineAuthorization, pipe_identity
from oc_claude.native_text import HolderRefused, MODEL, native_user_frame, verify_init, verify_turn
from tests.fixtures.seccomp_profile import guard_real_accounts

setUpModule = guard_real_accounts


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


import socket
import subprocess
import sys

from oc_claude import t2c_correlator
from oc_claude import t2c_holder
from oc_claude import t2c_launch
from oc_claude import t2c_namespace
from oc_claude import t2c_pin
from oc_claude import t2c_protocol
from oc_claude import t2c_profiles


_C2_HOLDER_SID = "8672988d-e53f-41e8-bc86-696048ae5478"
_C2_ALIAS_SID = "3d27398f-65fc-4af1-a0ca-bba0278db71d"
_C2_USER_UUID = "71e1ba9f-062c-428f-8e1f-918d903296ca"
_C2_SYS_UUID = "b2b15fe6-672a-4dd3-bb52-c668ab8d77c8"
_C2_OPAQUE_WORK = "oc-work-sonnet"
_C2_OPAQUE_OPUS = "oc-work-opus"
_C2_OPAQUE_PERSONAL = "oc-personal-sonnet"
_C2_REAL_SONNET = "claude-sonnet-4-6"
_C2_REAL_OPUS = "claude-opus-4-6"


def _c2_holder_config(*, tools_enabled=True, exit_after_normal_result=False, **extra):
    return t2c_holder.HolderConfig(
        holder_session_id=_C2_HOLDER_SID,
        session_alias=_C2_ALIAS_SID,
        initial_opaque_model=_C2_OPAQUE_WORK,
        initial_real_model=_C2_REAL_SONNET,
        allowed_opaque_models={_C2_OPAQUE_WORK: _C2_REAL_SONNET, _C2_OPAQUE_OPUS: _C2_REAL_OPUS},
        projected_models=[{"value": _C2_OPAQUE_WORK, "displayName": "Claude Sonnet 4.6 - work"}],
        pinned_claude_version="2.1.257",
        derived_cwd="/sandbox/work",
        tools_enabled=tools_enabled,
        exit_after_normal_result=exit_after_normal_result,
        foreign_model_labels={_C2_OPAQUE_PERSONAL: "personal"},
        **extra,
    )


def _c2_init_req(req_id="init_1", *, with_mcp=True):
    req = {
        "subtype": "initialize",
        "hooks": {
            "PreToolUse": [{"hookCallbackIds": ["hook_0"]}],
            "PostToolUse": [{"hookCallbackIds": ["hook_1"]}],
        },
        "appendSystemPrompt": "OpenCode rules",
        "systemPromptSnapshot": False,
        "skills": [],
    }
    if with_mcp:
        req["sdkMcpServers"] = ["opencode"]
        req["sdkMcpServerManifests"] = {
            "opencode": {
                "initializeResult": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "opencode", "version": "1.0.0"},
                },
                "toolsListResult": {
                    "tools": [{
                        "name": "read",
                        "description": "Read a file",
                        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
                    }],
                },
            }
        }
    return t2c_protocol.encode_t2c_line({"type": "control_request", "request_id": req_id, "request": req})


def _c2_init_resp(req_id="init_1"):
    return t2c_protocol.encode_t2c_line({
        "type": "control_response",
        "response": {
            "subtype": "success",
            "request_id": req_id,
            "response": {
                "commands": ["secret"],
                "agents": [],
                "account": {"email": "u@example.invalid", "apiProvider": "firstParty", "subscriptionType": "Claude Max"},
                "claude_code_version": "2.1.257",
                "remote_control_available": False,
                "remote_control_auto_enable": False,
                "ide_rc_auto_enable_gate": False,
                "current_permission_mode": "default",
            },
        },
    })


def _c2_user_line(text="hello", *, priority=None):
    payload = {
        "type": "user",
        "uuid": _C2_USER_UUID,
        "parent_tool_use_id": None,
        "client_composed": True,
        "message": {"role": "user", "content": [{"type": "text", "text": text}]},
    }
    if priority is not None:
        payload["priority"] = priority
    return t2c_protocol.encode_t2c_line(payload)


def _c2_handshake_primary(holder, child_lines, sandbox_lines):
    holder.process_sandbox_line(_c2_init_req(), write_child=child_lines.append, write_sandbox=sandbox_lines.append)
    holder.process_child_line(_c2_init_resp(), write_child=child_lines.append, write_sandbox=sandbox_lines.append)
    holder.process_child_line(
        t2c_protocol.encode_t2c_line({
            "type": "control_request", "request_id": "m1",
            "request": {"subtype": "mcp_message", "server_name": "opencode",
                        "message": {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}},
        }),
        write_child=child_lines.append, write_sandbox=sandbox_lines.append,
    )
    holder.process_sandbox_line(
        t2c_protocol.encode_t2c_line({
            "type": "control_response", "response": {"subtype": "success", "request_id": "m1", "response": {
                "mcp_response": {"jsonrpc": "2.0", "id": 1, "result": {
                    "protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                    "serverInfo": {"name": "opencode", "version": "1.0.0"},
                }},
            }},
        }),
        write_child=child_lines.append, write_sandbox=sandbox_lines.append,
    )
    holder.process_child_line(
        t2c_protocol.encode_t2c_line({
            "type": "control_request", "request_id": "m2",
            "request": {"subtype": "mcp_message", "server_name": "opencode",
                        "message": {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}},
        }),
        write_child=child_lines.append, write_sandbox=sandbox_lines.append,
    )
    holder.process_sandbox_line(
        t2c_protocol.encode_t2c_line({
            "type": "control_response", "response": {"subtype": "success", "request_id": "m2", "response": {
                "mcp_response": {"jsonrpc": "2.0", "id": 2, "result": {
                    "tools": [{"name": "read", "description": "Read a file", "inputSchema": {"type": "object"}}],
                }},
            }},
        }),
        write_child=child_lines.append, write_sandbox=sandbox_lines.append,
    )
    holder.process_child_line(
        t2c_protocol.encode_t2c_line({
            "type": "system", "subtype": "init", "uuid": _C2_SYS_UUID, "session_id": _C2_HOLDER_SID,
            "cwd": "/host/real", "tools": ["mcp__opencode__read"],
            "mcp_servers": [{"name": "opencode", "status": "connected", "source": "sdk"}],
            "model": holder.active_real_model, "permissionMode": "default",
            "slash_commands": [], "plugins": [], "skills": [], "apiKeySource": "none", "claude_code_version": "2.1.257",
        }),
        write_child=child_lines.append, write_sandbox=sandbox_lines.append,
    )


class TestClaudeT2cPin(unittest.TestCase):
    def test_compute_tree_digest_and_verify_pin_success_and_all_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "tree"
            root.mkdir(mode=0o755)
            bin_dir = root / "bin"
            bin_dir.mkdir(mode=0o755)
            exe = bin_dir / "claude"
            exe.write_text("#!/bin/sh\necho ok\n", encoding="ascii")
            exe.chmod(0o755)
            (root / "data.txt").write_text("abc", encoding="ascii")
            (root / "data.txt").chmod(0o644)
            os.symlink("data.txt", root / "link.txt")

            digest = t2c_pin.compute_tree_digest(root)
            pin = t2c_pin.ClaudeBinaryPin(
                sdk_version="0.3.301", claude_version="2.1.257",
                tree_sha256=digest, entrypoint_relpath="bin/claude",
                feature_flag_state={"verbatim": True},
            )
            verified = t2c_pin.verify_pinned_installation(
                root, pin, observed_sdk_version="0.3.301", observed_claude_version="2.1.257",
                observed_feature_flags={"verbatim": True},
            )
            self.assertEqual(verified, exe.resolve())

            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_pin.verify_pinned_installation(root, pin, observed_sdk_version="0.3.999")
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_pin.verify_pinned_installation(root, pin, observed_claude_version="9.9.9")
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_pin.verify_pinned_installation(root, pin, observed_feature_flags={"verbatim": False})
            # Security P2-3: feature_flag_state=None expects empty/absent flags and refuses non-empty observed flags
            empty_flags_pin = t2c_pin.ClaudeBinaryPin("0.3.301", "2.1.257", digest, "bin/claude")
            self.assertEqual(t2c_pin.verify_pinned_installation(root, empty_flags_pin), exe.resolve())
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_pin.verify_pinned_installation(root, empty_flags_pin, observed_feature_flags={"unexpected": True})

            exe.write_text("#!/bin/sh\necho tampered\n", encoding="ascii")
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_pin.verify_pinned_installation(root, pin)
            exe.write_text("#!/bin/sh\necho ok\n", encoding="ascii")

            no_exec_pin = t2c_pin.ClaudeBinaryPin("0.3.301", "2.1.257", digest, "data.txt")
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_pin.verify_pinned_installation(root, no_exec_pin)
            missing_pin = t2c_pin.ClaudeBinaryPin("0.3.301", "2.1.257", digest, "bin/missing")
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_pin.verify_pinned_installation(root, missing_pin)

            for bad_pin_args in (
                ("bad", "2.1.257", digest, "bin/claude"),
                ("0.3.301", "bad", digest, "bin/claude"),
                ("0.3.301", "2.1.257", "short", "bin/claude"),
                ("0.3.301", "2.1.257", digest, "/abs"),
                ("0.3.301", "2.1.257", digest, "../escape"),
            ):
                with self.assertRaises(t2c_launch.T2cRefusal):
                    t2c_pin.ClaudeBinaryPin(*bad_pin_args)

            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_pin.compute_tree_digest(Path("relative"))
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_pin.compute_tree_digest(Path(tmp) / "does-not-exist")
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_pin.compute_tree_digest(root, expected_uid=os.getuid() + 1)

            (root / "data.txt").chmod(0o666)
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_pin.compute_tree_digest(root)
            (root / "data.txt").chmod(0o644)

            with patch.object(t2c_pin, "_MAX_FILE_BYTES", 1):
                with self.assertRaises(t2c_launch.T2cRefusal):
                    t2c_pin.compute_tree_digest(root)
            with patch.object(t2c_pin, "_MAX_TREE_FILES", 1):
                with self.assertRaises(t2c_launch.T2cRefusal):
                    t2c_pin.compute_tree_digest(root)

            os.symlink("/etc/passwd", root / "abs_link")
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_pin.compute_tree_digest(root)
            (root / "abs_link").unlink()

            os.symlink("../outside", root / "esc_link")
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_pin.compute_tree_digest(root)
            (root / "esc_link").unlink()

            # Security P2-3: host-basename symlink escape-and-reenter (../../<root.name>/bin/claude) MUST be refused!
            os.symlink(f"../../{root.name}/bin/claude", bin_dir / "reenter_link")
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx_re:
                t2c_pin.compute_tree_digest(root)
            self.assertEqual(ctx_re.exception.code, "escaping_pin_symlink")
            (bin_dir / "reenter_link").unlink()
            # Valid relative symlink with ./ segment inside tree passes
            os.symlink("./../data.txt", bin_dir / "ok_rel_link")
            self.assertEqual(len(t2c_pin.compute_tree_digest(root)), 64)
            (bin_dir / "ok_rel_link").unlink()
            # Resolve-escape branch (when lexical passes but mocked resolve escapes)
            os.symlink("data.txt", root / "mock_esc")
            fd_mock = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with patch.object(Path, "resolve", return_value=Path("/etc/passwd")):
                    with self.assertRaises(t2c_launch.T2cRefusal):
                        t2c_pin._validate_symlink_target(fd_mock, "mock_esc", root=root, rel_parent="")
            finally:
                os.close(fd_mock)
            (root / "mock_esc").unlink()

            # Security P2-3: non-UTF-8 & newline filenames refused with T2cRefusal, plus read-loop size cap & OSError wrapping
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_pin._check_safe_name("bad\nname")
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_pin._check_safe_name("bad\udc80name")
            with patch.object(t2c_pin.os, "open", side_effect=OSError("race")):
                with self.assertRaises(t2c_launch.T2cRefusal):
                    t2c_pin._hash_regular_file(0, "x", expected_uid=os.getuid(), tree_bytes=[0])
                with self.assertRaises(t2c_launch.T2cRefusal):
                    t2c_pin._walk_subdir(0, "d", "d", root=root, expected_uid=os.getuid(), records=[], tree_bytes=[0])
            with patch.object(t2c_pin.os, "read", return_value=b"x" * 10), patch.object(t2c_pin, "_MAX_FILE_BYTES", 5):
                fd_big = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    with self.assertRaises(t2c_launch.T2cRefusal) as ctx_big:
                        t2c_pin._hash_regular_file(fd_big, "data.txt", expected_uid=os.getuid(), tree_bytes=[0])
                    self.assertEqual(ctx_big.exception.code, "pin_file_too_large")
                finally:
                    os.close(fd_big)
            with patch.object(t2c_pin.os, "read", side_effect=[b"x" * 10, b""]), patch.object(t2c_pin, "_MAX_TREE_BYTES", 5):
                fd_tb = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    with self.assertRaises(t2c_launch.T2cRefusal) as ctx_tb:
                        t2c_pin._hash_regular_file(fd_tb, "data.txt", expected_uid=os.getuid(), tree_bytes=[0])
                    self.assertEqual(ctx_tb.exception.code, "pin_tree_bytes_too_large")
                finally:
                    os.close(fd_tb)

            # 1 GiB per-file and 1 GiB whole-tree sparse-file boundary checks
            self.assertEqual(t2c_pin._MAX_FILE_BYTES, 1024 * 1024 * 1024)
            self.assertEqual(t2c_pin._MAX_TREE_BYTES, 1024 * 1024 * 1024)
            sparse_over = Path(tmp) / "sparse_over"
            sparse_over.mkdir(mode=0o755)
            over_f = sparse_over / "claude"
            with open(over_f, "wb") as fh:
                os.ftruncate(fh.fileno(), t2c_pin._MAX_FILE_BYTES + 1)
            over_f.chmod(0o755)
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx_over:
                t2c_pin.compute_tree_digest(sparse_over)
            self.assertEqual(ctx_over.exception.code, "pin_file_too_large")
            self.assertIn(str(t2c_pin._MAX_FILE_BYTES), ctx_over.exception.field)
            over_f.unlink()

            sparse_tree = Path(tmp) / "sparse_tree"
            sparse_tree.mkdir(mode=0o755)
            for idx in range(2):
                sf = sparse_tree / f"part{idx}.bin"
                with open(sf, "wb") as fh:
                    os.ftruncate(fh.fileno(), 600 * 1024 * 1024)
                sf.chmod(0o644)
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx_tree_over:
                t2c_pin.compute_tree_digest(sparse_tree)
            self.assertEqual(ctx_tree_over.exception.code, "pin_tree_bytes_too_large")
            self.assertIn(str(t2c_pin._MAX_TREE_BYTES), ctx_tree_over.exception.field)
            for idx in range(2):
                (sparse_tree / f"part{idx}.bin").unlink()

            os.mkfifo(root / "pipe_entry")
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_pin.compute_tree_digest(root)
            (root / "pipe_entry").unlink()

            with patch.object(t2c_pin.stat, "S_ISREG", side_effect=[False, True]):
                with self.assertRaises(t2c_launch.T2cRefusal):
                    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        t2c_pin._hash_regular_file(fd, "data.txt", expected_uid=os.getuid(), tree_bytes=[0])
                    finally:
                        os.close(fd)


class TestClaudeT2cNamespace(unittest.TestCase):
    def test_prepare_namespace_refresh_lock_and_post_run_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            rt = base / "rt"
            cfg = base / "cfg"
            tree = base / "tree"
            rt.mkdir(mode=0o700)
            cfg.mkdir(mode=0o700)
            tree.mkdir(mode=0o755)
            exe = tree / "claude"
            exe.write_text("#!/bin/sh\necho ok\n", encoding="ascii")
            exe.chmod(0o755)
            tree_sha = t2c_pin.compute_tree_digest(tree)
            with patch.object(t2c_namespace, "_verify_early_bwrap_binary", return_value=None):
                plan = t2c_namespace.prepare_t2c_namespace(
                    rt,
                    pinned_tree_root=tree,
                    pinned_tree_sha256=tree_sha,
                    entrypoint_relpath="claude",
                    claude_config_dir=cfg,
                    derived_workspace_path="/sandbox/work",
                    holder_argv=("/run/oc-claude-bin/claude", "--no-session-persistence"),
                    holder_env={"LANG": "C.UTF-8", "ENABLE_TOOL_SEARCH": "false"},
                    passwd_home="/home/holder-fake",
                    seccomp_fd=7,
                )
            self.assertIn("--property=KillMode=control-group", plan.argv)
            sep_idx = plan.argv.index("--")
            systemd_args = plan.argv[:sep_idx]
            self.assertIn("--property=NoNewPrivileges=yes", systemd_args)
            self.assertIn("--property=LimitCORE=0", systemd_args)
            self.assertIn("resource.setrlimit(resource.RLIMIT_CORE, (0, 0))", t2c_namespace._PRE_EXEC_TRAMPOLINE)
            self.assertIn("--unshare-all", plan.argv)
            self.assertIn("/etc/claude-code", plan.argv)
            self.assertIn("--seccomp", plan.argv)
            self.assertIn(str(plan.scratch_dir / "tmp"), plan.argv)
            self.assertIn(tree_sha, plan.argv)
            self.assertIn("rootless_same_uid", plan.post_execve_dumpable_note)
            ms = json.loads((plan.managed_settings_dir / "managed-settings.json").read_text(encoding="ascii"))
            self.assertEqual(ms["crossSessionInbound"], "refuse")
            self.assertEqual(ms["forceLoginMethod"], "claudeai")
            self.assertEqual(ms["sandbox"], {"bwrapPath": "/usr/bin/bwrap"})

            # Verify pre-exec trampoline matches compute_tree_digest and refuses tampered tree or unpinned target (I2 TOCTOU)
            tramp_ok = subprocess.run(
                [sys.executable, "-IBS", "-c", t2c_namespace._PRE_EXEC_TRAMPOLINE, str(tree), tree_sha, "claude", str(exe)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(tramp_ok.returncode, 0)
            self.assertEqual(tramp_ok.stdout.strip(), "ok")
            tramp_bad = subprocess.run(
                [sys.executable, "-IBS", "-c", t2c_namespace._PRE_EXEC_TRAMPOLINE, str(tree), "0" * 64, "claude", str(exe)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(tramp_bad.returncode, 126)
            # General P2-3 / Security P1-4: trampoline refuses executable outside pinned tree even with matching digest
            tramp_esc = subprocess.run(
                [sys.executable, "-IBS", "-c", t2c_namespace._PRE_EXEC_TRAMPOLINE, str(tree), tree_sha, "claude", "/bin/sh"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(tramp_esc.returncode, 126)

            # Item 6: stop_t2c_unit & make_unit_stopper (clean stop, SIGKILL fallback, unconfirmed, timeout, invalid unit)
            unit_ok = t2c_namespace.reserve_t2c_unit()
            rt_user_base = Path(tmp) / "rt-user"
            rt_user_base.mkdir(mode=0o700)
            (rt_user_base / str(os.getuid())).mkdir(mode=0o700)
            calls: list[list[str]] = []

            def _fake_systemctl_clean(argv, **_kw):
                calls.append(list(argv))
                if "show" in argv:
                    return subprocess.CompletedProcess(argv, 0, stdout=b"inactive\n", stderr=b"")
                return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")

            t2c_namespace.make_unit_stopper(unit_ok, run_fn=_fake_systemctl_clean, runtime_base=rt_user_base)()
            self.assertEqual(len(calls), 2)

            show_states = iter([b"active\n", b"failed\n"])

            def _fake_systemctl_sigkill(argv, **_kw):
                if "show" in argv:
                    return subprocess.CompletedProcess(argv, 0, stdout=next(show_states), stderr=b"")
                return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")

            t2c_namespace.stop_t2c_unit(unit_ok, run_fn=_fake_systemctl_sigkill, runtime_base=rt_user_base)

            def _fake_systemctl_stuck(argv, **_kw):
                if "show" in argv:
                    return subprocess.CompletedProcess(argv, 0, stdout=b"active\n", stderr=b"")
                return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")

            with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
                t2c_namespace.stop_t2c_unit(unit_ok, run_fn=_fake_systemctl_stuck, runtime_base=rt_user_base)
            self.assertEqual(ctx.exception.code, "unit_stop_unconfirmed")

            # Security P1-2 / General P2-1: rc != 0 with empty stdout MUST fail closed as unit_stop_unconfirmed!
            def _fake_systemctl_bus_err(argv, **_kw):
                if "show" in argv:
                    return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"Failed to connect to bus\n")
                return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"Failed to connect to bus\n")

            with self.assertRaises(t2c_launch.T2cRefusal) as ctx_bus:
                t2c_namespace.stop_t2c_unit(unit_ok, run_fn=_fake_systemctl_bus_err, runtime_base=rt_user_base)
            self.assertEqual(ctx_bus.exception.code, "unit_stop_unconfirmed")

            # Poll while state == "deactivating" after SIGKILL: succeeds when transitioning to inactive, refuses if stuck
            deact_ok = iter([b"active\n", b"deactivating\n", b"inactive\n"])
            sleeps: list[float] = []
            t2c_namespace.stop_t2c_unit(
                unit_ok,
                run_fn=lambda argv, **_kw: subprocess.CompletedProcess(argv, 0, stdout=(next(deact_ok) if "show" in argv else b""), stderr=b""),
                poll_attempts=3, poll_interval_s=0.05, sleep_fn=sleeps.append, runtime_base=rt_user_base,
            )
            self.assertEqual(sleeps, [0.05])
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx_deact:
                t2c_namespace.stop_t2c_unit(
                    unit_ok,
                    run_fn=lambda argv, **_kw: subprocess.CompletedProcess(argv, 0, stdout=(b"deactivating\n" if "show" in argv else b""), stderr=b""),
                    poll_attempts=2, poll_interval_s=0.01, sleep_fn=lambda _s: None, runtime_base=rt_user_base,
                )
            self.assertEqual(ctx_deact.exception.code, "unit_stop_unconfirmed")

            # Security P2-2: prepare_t2c_namespace refuses derived_workspace_path overlapping system/scratch mounts or invalid segments
            with patch.object(t2c_namespace, "_verify_early_bwrap_binary", return_value=None):
                for bad_ws in ("/usr", "/tmp", "/proc", "/dev", "/bin", "/lib", "/lib64", "/sandbox/../etc", "relative", "/sandbox//a"):
                    with self.subTest(bad_ws=bad_ws), self.assertRaises(t2c_launch.T2cRefusal):
                        t2c_namespace.prepare_t2c_namespace(
                            rt,
                            pinned_tree_root=tree, pinned_tree_sha256=tree_sha, entrypoint_relpath="claude",
                            claude_config_dir=cfg, derived_workspace_path=bad_ws,
                            holder_argv=("/run/oc-claude-bin/claude",), holder_env={}, passwd_home="/home/holder",
                        )

            def _fake_systemctl_timeout(argv, **_kw):
                raise subprocess.TimeoutExpired(argv, 5.0)

            with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
                t2c_namespace.stop_t2c_unit(unit_ok, run_fn=_fake_systemctl_timeout, runtime_base=rt_user_base)
            self.assertEqual(ctx.exception.code, "unit_stop_unconfirmed")
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_namespace.stop_t2c_unit("bad.service", run_fn=_fake_systemctl_clean)
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_namespace.make_unit_stopper("bad.service")

            with t2c_namespace.shared_config_refresh_lock(cfg) as lock_path:
                self.assertEqual(lock_path, cfg / "refresh.lock")
            with patch.object(t2c_namespace.stat, "S_ISREG", return_value=False):
                with self.assertRaises(t2c_launch.T2cRefusal):
                    with t2c_namespace.shared_config_refresh_lock(cfg):
                        pass
            # Security P2-2: symlinked refresh.lock raises T2cRefusal, not raw OSError
            (cfg / "refresh.lock").unlink()
            os.symlink("/etc/passwd", cfg / "refresh.lock")
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx_rl:
                with t2c_namespace.shared_config_refresh_lock(cfg):
                    pass
            self.assertEqual(ctx_rl.exception.code, "untrusted_refresh_lock")
            (cfg / "refresh.lock").unlink()
            # verify_trusted_bwrap_binary positive + hop-by-hop ancestor + leaf + container early-check tests
            from types import SimpleNamespace
            import stat
            fake_bw_root = base / "fake_bw_root"
            (fake_bw_root / "usr" / "bin").mkdir(parents=True, mode=0o755)
            fake_bw_exe = fake_bw_root / "usr" / "bin" / "bwrap"
            fake_bw_exe.write_text("#!/bin/sh\n", encoding="ascii")
            fake_bw_exe.chmod(0o755)
            os.symlink("usr/bin", fake_bw_root / "bin")
            real_fstat_bw = os.fstat
            fake_bw_leaf_st = fake_bw_exe.stat()
            fake_bw_leaf_key = (fake_bw_leaf_st.st_dev, fake_bw_leaf_st.st_ino)
            def _fake_bw_fstat(*, dir_uid: int = 0, leaf_st=None):
                def _fn(fd: int):
                    st = real_fstat_bw(fd)
                    if (st.st_dev, st.st_ino) == fake_bw_leaf_key:
                        if leaf_st is not None:
                            return leaf_st
                        return SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=dir_uid)
                    return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=dir_uid)
                return _fn
            if os.path.exists(t2c_launch.HOST_BWRAP_PATH):
                t2c_namespace.verify_trusted_bwrap_binary()
            with patch.object(t2c_namespace.os, "fstat", side_effect=_fake_bw_fstat(dir_uid=0)):
                t2c_namespace.verify_trusted_bwrap_binary(root_dir=fake_bw_root)
            for bad_bwrap in (123, "/", "relative/bwrap", "/usr/bin/../bin/bwrap", "/usr/bin/bwrap\n", "/usr/bin/no_such_bwrap_xyz"):
                with self.assertRaises(t2c_launch.T2cRefusal) as ctx_bw:
                    t2c_namespace.verify_trusted_bwrap_binary(bad_bwrap)
                self.assertEqual(ctx_bw.exception.code, "untrusted_bwrap_binary")
            # Symlinked ancestor directory (/bin -> usr/bin) MUST be refused
            with patch.object(t2c_namespace.os, "fstat", side_effect=_fake_bw_fstat(dir_uid=0)):
                with self.assertRaises(t2c_launch.T2cRefusal) as ctx_sym_anc:
                    t2c_namespace.verify_trusted_bwrap_binary("/bin/bwrap", root_dir=fake_bw_root)
                self.assertEqual(ctx_sym_anc.exception.code, "untrusted_bwrap_binary")
            bwrap_link = base / "bwrap_link"
            os.symlink("/usr/bin/bwrap", bwrap_link)
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_namespace.verify_trusted_bwrap_binary(str(bwrap_link))
            bwrap_link.unlink()
            # Ancestor failures (non-root, group/world-writable, root open OSError)
            for bad_anc in (
                SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=1000),
                SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=65534),
                SimpleNamespace(st_mode=stat.S_IFDIR | 0o775, st_uid=0),
                SimpleNamespace(st_mode=stat.S_IFDIR | 0o757, st_uid=0),
            ):
                with patch.object(t2c_namespace.os, "fstat", return_value=bad_anc):
                    with self.assertRaises(t2c_launch.T2cRefusal) as ctx_anc:
                        t2c_namespace.verify_trusted_bwrap_binary(root_dir=fake_bw_root)
                    self.assertEqual(ctx_anc.exception.code, "untrusted_bwrap_binary")
            with patch.object(t2c_namespace.os, "open", side_effect=OSError("root open fail")):
                with self.assertRaises(t2c_launch.T2cRefusal):
                    t2c_namespace.verify_trusted_bwrap_binary(root_dir=fake_bw_root)
            # Leaf failures (after clean root-owned ancestor dirs including /)
            for fake_leaf in (
                SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0),
                SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=1000),
                SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=65534),
                SimpleNamespace(st_mode=stat.S_IFREG | 0o775, st_uid=0),
                SimpleNamespace(st_mode=stat.S_IFREG | 0o757, st_uid=0),
                SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0),
            ):
                with patch.object(t2c_namespace.os, "fstat", side_effect=_fake_bw_fstat(dir_uid=0, leaf_st=fake_leaf)):
                    with self.assertRaises(t2c_launch.T2cRefusal) as ctx_bw_st:
                        t2c_namespace.verify_trusted_bwrap_binary(root_dir=fake_bw_root)
                    self.assertEqual(ctx_bw_st.exception.code, "untrusted_bwrap_binary")
            # UID 65534 accepted ONLY when allow_nobody_uid=True (early container check)
            with patch.object(t2c_namespace.os, "fstat", side_effect=_fake_bw_fstat(dir_uid=65534)):
                t2c_namespace.verify_trusted_bwrap_binary(root_dir=fake_bw_root, allow_nobody_uid=True)
            # Container detection & early check routing (both container and direct-host branches)
            self.assertTrue(t2c_namespace._is_in_host_container(base))
            self.assertFalse(t2c_namespace._is_in_host_container(base / "no_such_run_host"))
            seen_early: list[tuple[str, str, bool]] = []
            for in_ct in (True, False):
                with (
                    patch.object(t2c_namespace, "_is_in_host_container", return_value=in_ct),
                    patch.object(
                        t2c_namespace, "verify_trusted_bwrap_binary",
                        side_effect=lambda p, *, root_dir="/", allow_nobody_uid=False: seen_early.append((p, str(root_dir), allow_nobody_uid)),
                    ),
                ):
                    t2c_namespace._verify_early_bwrap_binary()
            self.assertEqual(seen_early, [("/usr/bin/bwrap", "/run/host", True), ("/usr/bin/bwrap", "/", False)])
            rt_bw = base / "rt_bw"
            rt_bw.mkdir(mode=0o700)
            with (
                patch.object(t2c_namespace, "_RUN_HOST_ROOT", fake_bw_root),
                patch.object(
                    t2c_namespace.os, "fstat",
                    side_effect=_fake_bw_fstat(dir_uid=0, leaf_st=SimpleNamespace(st_mode=stat.S_IFREG | 0o777, st_uid=0)),
                ),
            ):
                with self.assertRaises(t2c_launch.T2cRefusal) as ctx_ns_bw:
                    t2c_namespace.prepare_t2c_namespace(
                        rt_bw,
                        claude_config_dir=cfg,
                        pinned_tree_root=tree,
                        pinned_tree_sha256=tree_sha,
                        entrypoint_relpath="claude",
                        holder_argv=("/run/oc-claude-bin/claude", "--verbose"),
                        holder_env={"PATH": "/run/oc-claude-bin"},
                        derived_workspace_path="/sandbox",
                        passwd_home="/home/holder-fake",
                    )
                self.assertEqual(ctx_ns_bw.exception.code, "untrusted_bwrap_binary")
            # P2-1: prepare_t2c_namespace also runs early caller-side /usr/bin/python3 custody check
            with (
                patch.object(t2c_namespace, "_verify_early_bwrap_binary", return_value=None),
                patch.object(
                    t2c_namespace, "_verify_early_python_binary",
                    side_effect=t2c_launch.T2cRefusal("untrusted_python_binary", direction="host", message_type="namespace", field="python3"),
                ),
            ):
                with self.assertRaises(t2c_launch.T2cRefusal) as ctx_ns_py:
                    t2c_namespace.prepare_t2c_namespace(
                        rt_bw,
                        claude_config_dir=cfg,
                        pinned_tree_root=tree,
                        pinned_tree_sha256=tree_sha,
                        entrypoint_relpath="claude",
                        holder_argv=("/run/oc-claude-bin/claude", "--verbose"),
                        holder_env={"PATH": "/run/oc-claude-bin"},
                        derived_workspace_path="/sandbox",
                        passwd_home="/home/holder-fake",
                    )
                self.assertEqual(ctx_ns_py.exception.code, "untrusted_python_binary")

            # Clean post-run scan accepts .credentials.json, .claude.json, and backups/.claude.json.backup.<digits>
            # without EVER opening .credentials.json
            import builtins
            (cfg / ".credentials.json").write_text('{"never":"open"}', encoding="ascii")
            (cfg / ".credentials.json").chmod(0o600)
            (cfg / ".claude.json").write_text("{}", encoding="ascii")
            (cfg / ".claude.json").chmod(0o600)
            bk_dir = cfg / "backups"
            bk_dir.mkdir(mode=0o700)
            bk_dir.chmod(0o700)
            bk_file = bk_dir / ".claude.json.backup.1798217622520"
            bk_file.write_text("{}", encoding="ascii")
            bk_file.chmod(0o600)
            real_os_open = os.open
            real_builtins_open = builtins.open

            def _guard_os_open(path, *a, **kw):
                if ".credentials.json" in os.fsdecode(path):
                    raise AssertionError(f"must never os.open .credentials.json: {path}")
                return real_os_open(path, *a, **kw)

            def _guard_open(file, *a, **kw):
                if isinstance(file, (str, bytes, os.PathLike)) and ".credentials.json" in os.fsdecode(file):
                    raise AssertionError(f"must never open .credentials.json: {file}")
                return real_builtins_open(file, *a, **kw)

            with (
                patch.object(t2c_namespace.os, "open", side_effect=_guard_os_open),
                patch.object(builtins, "open", side_effect=_guard_open),
            ):
                clean_scan = t2c_namespace.scan_post_run_state(
                    workspace_dir=plan.workspace_dir, scratch_dir=plan.scratch_dir, config_dir=cfg,
                )
            self.assertEqual(clean_scan, t2c_namespace.PostRunScan(anomalies=(), config_notes=()))

            # Negative config & backups checks: bad backup name, symlink/hardlink/bad mode, bad backups dir mode/symlink, bad config_dir, bad allowed file
            bad_bk_name = bk_dir / "evil.json"
            bad_bk_name.write_text("{}", encoding="ascii")
            bad_bk_name.chmod(0o600)
            bad_bk_mode = bk_dir / ".claude.json.backup.999"
            bad_bk_mode.write_text("{}", encoding="ascii")
            bad_bk_mode.chmod(0o644)
            bad_bk_lnk = bk_dir / ".claude.json.backup.111"
            os.symlink("/etc/passwd", bad_bk_lnk)
            bad_bk_hl = bk_dir / ".claude.json.backup.222"
            os.link(bk_file, bad_bk_hl)
            bk_anoms = t2c_namespace.scan_post_run_state(
                workspace_dir=plan.workspace_dir, scratch_dir=plan.scratch_dir, config_dir=cfg,
            ).anomalies
            self.assertIn("unexpected_config_backup_entry:evil.json", bk_anoms)
            self.assertIn("unexpected_config_backup_entry:.claude.json.backup.999", bk_anoms)
            self.assertIn("unexpected_config_backup_entry:.claude.json.backup.111", bk_anoms)
            self.assertIn("unexpected_config_backup_entry:.claude.json.backup.222", bk_anoms)
            self.assertIn("unexpected_config_backup_entry:.claude.json.backup.1798217622520", bk_anoms)
            with patch.object(t2c_namespace, "_MAX_SCAN_ENTRIES", 0):
                self.assertIn(
                    "scan_entry_cap_exceeded:config/backups",
                    t2c_namespace.scan_post_run_state(
                        workspace_dir=plan.workspace_dir, scratch_dir=plan.scratch_dir, config_dir=cfg,
                    ).anomalies,
                )
            for p_rm in (bad_bk_name, bad_bk_mode, bad_bk_lnk, bad_bk_hl, bk_file):
                p_rm.unlink()
            bk_dir.chmod(0o755)
            self.assertIn(
                "unexpected_config_backups",
                t2c_namespace.scan_post_run_state(
                    workspace_dir=plan.workspace_dir, scratch_dir=plan.scratch_dir, config_dir=cfg,
                ).anomalies,
            )
            bk_dir.rmdir()
            os.symlink("/tmp", cfg / "backups")
            self.assertIn(
                "unexpected_config_backups",
                t2c_namespace.scan_post_run_state(
                    workspace_dir=plan.workspace_dir, scratch_dir=plan.scratch_dir, config_dir=cfg,
                ).anomalies,
            )
            (cfg / "backups").unlink()
            (cfg / ".claude.json").unlink()
            os.symlink("/etc/passwd", cfg / ".claude.json")
            os.symlink("/etc/passwd", cfg / "bad_cfg_link")
            cfg_anoms = t2c_namespace.scan_post_run_state(
                workspace_dir=plan.workspace_dir, scratch_dir=plan.scratch_dir, config_dir=cfg,
            )
            self.assertIn("unexpected_config_entry:.claude.json", cfg_anoms.anomalies)
            self.assertIn("unexpected_config_entry:bad_cfg_link", cfg_anoms.anomalies)
            (cfg / ".claude.json").unlink()
            (cfg / "bad_cfg_link").unlink()
            (cfg / ".credentials.json").unlink()
            cfg_link = base / "cfg_link"
            os.symlink(cfg, cfg_link)
            self.assertIn(
                "untrusted_config_dir",
                t2c_namespace.scan_post_run_state(
                    workspace_dir=plan.workspace_dir, scratch_dir=plan.scratch_dir, config_dir=cfg_link,
                ).anomalies,
            )
            cfg_link.unlink()
            (plan.workspace_dir / "leaked").write_text("x", encoding="ascii")
            (plan.scratch_dir / "tmp" / "scratch.txt").write_text("ok", encoding="ascii")
            nested_sub = plan.scratch_dir / "tmp" / "cc-socks-1000"
            nested_sub.mkdir(mode=0o700)
            os.symlink("/etc/passwd", nested_sub / "bad.lnk")
            os.mkfifo(nested_sub / "bad.fifo")
            (cfg / "refresh.lock").write_text("", encoding="ascii")
            (cfg / "refresh.lock").chmod(0o600)
            (cfg / "unexpected.json").write_text("{}", encoding="ascii")
            sock_path = plan.scratch_dir / "runtime" / "peer.sock"
            nested_sock_path = nested_sub / "inbox.sock"
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.bind(str(sock_path))
                sock2.bind(str(nested_sock_path))
                scan_res = t2c_namespace.scan_post_run_state(
                    workspace_dir=plan.workspace_dir, scratch_dir=plan.scratch_dir, config_dir=cfg,
                )
            finally:
                sock.close()
                sock2.close()
                sock_path.unlink()
                nested_sock_path.unlink()
                (nested_sub / "bad.lnk").unlink()
                (nested_sub / "bad.fifo").unlink()
            self.assertEqual(
                scan_res.anomalies,
                (
                    "unexpected_socket:runtime/peer.sock",
                    "unexpected_socket:tmp/cc-socks-1000/inbox.sock",
                    "unexpected_special:tmp/cc-socks-1000/bad.fifo",
                    "unexpected_symlink:tmp/cc-socks-1000/bad.lnk",
                    "workspace_dir_non_empty",
                ),
            )
            self.assertEqual(scan_res.config_notes, ("config_entry:unexpected.json",))
            with patch.object(t2c_namespace, "_MAX_SCAN_DEPTH", 0):
                self.assertIn(
                    "scan_depth_exceeded:tmp/cc-socks-1000",
                    t2c_namespace.scan_post_run_state(
                        workspace_dir=plan.workspace_dir, scratch_dir=plan.scratch_dir, config_dir=cfg,
                    ).anomalies,
                )
            with patch.object(t2c_namespace, "_MAX_SCAN_ENTRIES", 0):
                self.assertIn(
                    "scan_entry_cap_exceeded:tmp",
                    t2c_namespace.scan_post_run_state(
                        workspace_dir=plan.workspace_dir, scratch_dir=plan.scratch_dir, config_dir=cfg,
                    ).anomalies,
                )
            (plan.scratch_dir / "home").rmdir()
            self.assertIn(
                "missing_scratch_leaf:home",
                t2c_namespace.scan_post_run_state(
                    workspace_dir=plan.workspace_dir, scratch_dir=plan.scratch_dir, config_dir=cfg,
                ).anomalies,
            )

            bad_mode = base / "bad_mode"
            bad_mode.mkdir(mode=0o755)
            tree_link = base / "tree_link"
            os.symlink(tree, tree_link)
            tree_ww = base / "tree_ww"
            tree_ww.mkdir(mode=0o777)
            tree_ww.chmod(0o777)
            for kwargs in (
                {"runtime_root": Path("rel"), "pinned_tree_root": tree, "claude_config_dir": cfg},
                {"runtime_root": base / "missing", "pinned_tree_root": tree, "claude_config_dir": cfg},
                {"runtime_root": bad_mode, "pinned_tree_root": tree, "claude_config_dir": cfg},
                {"runtime_root": rt, "pinned_tree_root": Path("rel_tree"), "claude_config_dir": cfg},
                {"runtime_root": rt, "pinned_tree_root": base / "no_tree", "claude_config_dir": cfg},
                {"runtime_root": rt, "pinned_tree_root": tree_link, "claude_config_dir": cfg},
                {"runtime_root": rt, "pinned_tree_root": tree_ww, "claude_config_dir": cfg},
                {"runtime_root": rt, "pinned_tree_root": tree, "pinned_tree_sha256": "bad", "claude_config_dir": cfg},
                {"runtime_root": rt, "pinned_tree_root": tree, "entrypoint_relpath": "../bad", "claude_config_dir": cfg},
                {"runtime_root": rt, "pinned_tree_root": tree, "entrypoint_relpath": "/abs", "claude_config_dir": cfg},
                {"runtime_root": rt, "pinned_tree_root": tree, "claude_config_dir": cfg, "runtime_max_sec": 0},
                {"runtime_root": rt, "pinned_tree_root": tree, "claude_config_dir": cfg, "holder_argv": ()},
                {"runtime_root": rt, "pinned_tree_root": tree, "claude_config_dir": cfg, "holder_argv": ("/usr/bin/sh", "-c", "id")},
                {"runtime_root": rt, "pinned_tree_root": tree, "claude_config_dir": cfg, "holder_argv": ("/run/oc-claude-bin/../sh",)},
                {"runtime_root": rt, "pinned_tree_root": tree, "claude_config_dir": cfg, "holder_argv": ("/run/oc-claude-bin/claude", "a\x00b")},
                {"runtime_root": rt, "pinned_tree_root": tree, "claude_config_dir": cfg, "passwd_home": "relative"},
                {"runtime_root": rt, "pinned_tree_root": tree, "claude_config_dir": cfg, "passwd_home": "/home/x:0:0:root"},
                {"runtime_root": rt, "pinned_tree_root": tree, "claude_config_dir": cfg, "passwd_home": "/etc"},
                {"runtime_root": rt, "pinned_tree_root": tree, "claude_config_dir": cfg, "passwd_home": "/run/oc-claude-cfg"},
                {"runtime_root": rt, "pinned_tree_root": tree, "claude_config_dir": cfg, "passwd_home": "/run/oc-claude-bin"},
                {"runtime_root": rt, "pinned_tree_root": tree, "claude_config_dir": cfg, "seccomp_fd": 1},
                {"runtime_root": rt, "pinned_tree_root": tree, "claude_config_dir": cfg, "holder_env": {"BAD\x00": "1"}},
                {"runtime_root": rt, "pinned_tree_root": tree, "claude_config_dir": cfg, "holder_env": {"A=B": "1"}},
                {"runtime_root": rt, "pinned_tree_root": tree, "claude_config_dir": cfg, "holder_env": {"ANTHROPIC_API_KEY": "x"}},
                {"runtime_root": rt, "pinned_tree_root": tree, "claude_config_dir": cfg, "holder_env": {"https_proxy": "http://127.0.0.1:8080"}},
                {"runtime_root": rt, "pinned_tree_root": tree, "claude_config_dir": cfg, "holder_env": {"CLAUDE_CODE_USE_BEDROCK": "1"}},
                {"runtime_root": rt, "pinned_tree_root": tree, "claude_config_dir": cfg, "holder_env": {"NODE_EXTRA_CA_CERTS": "/tmp/ca.pem"}},
                {"runtime_root": rt, "pinned_tree_root": tree, "claude_config_dir": cfg, "holder_env": {"SSL_CERT_FILE": "/tmp/ca.pem"}},
                {"runtime_root": rt, "pinned_tree_root": tree, "claude_config_dir": cfg, "holder_env": {"CLAUDE_CODE_SIMPLE": "1"}},
                {"runtime_root": rt, "pinned_tree_root": tree, "claude_config_dir": cfg, "holder_env": {"LD_PRELOAD": "/a.so"}},
                {"runtime_root": rt, "pinned_tree_root": tree, "claude_config_dir": cfg, "unit": "bad.service"},
            ):
                merged = {
                    "pinned_tree_sha256": tree_sha,
                    "entrypoint_relpath": "claude",
                    "derived_workspace_path": "/sandbox/work",
                    "holder_argv": ("/run/oc-claude-bin/claude",),
                    "holder_env": {"LANG": "C.UTF-8"},
                    "passwd_home": "/home/holder-fake",
                    **kwargs,
                }
                with patch.object(t2c_namespace, "_verify_early_bwrap_binary", return_value=None):
                    with self.assertRaises(t2c_launch.T2cRefusal):
                        t2c_namespace.prepare_t2c_namespace(**merged)

    def test_trusted_system_file_ca_bundle_and_python3_custody(self):
        """Hop-by-hop chroot-confined CA bundle & host /usr/bin/python3 custody checks (all branches)."""
        import stat as stat_mod
        from types import SimpleNamespace

        # 1. Real host CA bundle and /usr/bin/python3 pass UID-0-only check without stat mocking
        host_ca = t2c_namespace.resolve_trusted_public_ca_bundle(root_dir="/", allow_nobody_uid=False)
        self.assertTrue(host_ca.startswith("/"))
        host_py = t2c_namespace.verify_trusted_python_binary(root_dir="/", allow_nobody_uid=False)
        self.assertTrue(host_py.startswith("/usr/bin/python"))

        # 2. Path validation (including POSIX '//' rejection) and _open_trusted_root_fd error branches
        for bad_target in (123, "/", "//etc/ssl/certs/ca-certificates.crt", "rel/ca.crt", "/etc/ssl/../ssl/ca.crt", "/etc/ssl/ca\n.crt"):
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx_t:
                t2c_namespace._walk_trusted_system_file(
                    bad_target, refusal_code="untrusted_public_ca_bundle", refusal_field="public_ca_bundle",
                )
            self.assertEqual(ctx_t.exception.code, "untrusted_public_ca_bundle")
        for bad_root in (123, "//run/host", "rel/root", "/run/../run", "/run/host\n"):
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx_r:
                t2c_namespace._open_trusted_root_fd(
                    bad_root, allowed_uids=(0,), refusal_code="untrusted_public_ca_bundle", refusal_field="public_ca_bundle",
                )
            self.assertEqual(ctx_r.exception.code, "untrusted_public_ca_bundle")
        with patch.object(t2c_namespace.os, "open", side_effect=OSError("root open")):
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_namespace._open_trusted_root_fd(
                    "/", allowed_uids=(0,), refusal_code="untrusted_public_ca_bundle", refusal_field="public_ca_bundle",
                )
        good_dir = SimpleNamespace(st_mode=stat_mod.S_IFDIR | 0o755, st_uid=0)
        bad_dir = SimpleNamespace(st_mode=stat_mod.S_IFDIR | 0o775, st_uid=0)
        with patch.object(t2c_namespace.os, "fstat", side_effect=[bad_dir]):
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_namespace._open_trusted_root_fd(
                    "/", allowed_uids=(0,), refusal_code="untrusted_public_ca_bundle", refusal_field="public_ca_bundle",
                )
        with patch.object(t2c_namespace.os, "fstat", side_effect=[good_dir, bad_dir]):
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_namespace._open_trusted_root_fd(
                    "/etc", allowed_uids=(0,), refusal_code="untrusted_public_ca_bundle", refusal_field="public_ca_bundle",
                )
        with self.assertRaises(t2c_launch.T2cRefusal):
            t2c_namespace._open_trusted_root_fd(
                "/no-such-root-dir-xyz", allowed_uids=(0,), refusal_code="untrusted_public_ca_bundle", refusal_field="public_ca_bundle",
            )

        # 3. Synthetic root trees exercising symlinks, confinement, loops, fallbacks, and error paths
        with tempfile.TemporaryDirectory(prefix="oc-ca-cust-") as td:
            base = Path(td)
            fed_root = base / "fedora-host"
            deb_root = base / "debian-host"
            for r in (fed_root, deb_root):
                r.mkdir(mode=0o755)
            # Fedora layout: /etc/ssl/certs/ca-certificates.crt -> /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem
            pem_dir = fed_root / "etc" / "pki" / "ca-trust" / "extracted" / "pem"
            pem_dir.mkdir(parents=True, mode=0o755)
            pem_file = pem_dir / "tls-ca-bundle.pem"
            pem_file.write_text("PEM\n", encoding="ascii")
            pem_file.chmod(0o444)
            (fed_root / "etc" / "ssl" / "certs").mkdir(parents=True, mode=0o755)
            os.symlink("/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", fed_root / "etc" / "ssl" / "certs" / "ca-certificates.crt")
            # Relative symlink with '.' and '..' (including '..' past root staying confined!)
            os.symlink("./../../../../etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", fed_root / "etc" / "ssl" / "certs" / "rel-ca.crt")
            # Symlink to '/' (trailing slash) and to '.' (exhausts pending without hitting a leaf)
            os.symlink("/", fed_root / "etc" / "ssl" / "certs" / "to-root.crt")
            os.symlink(".", fed_root / "etc" / "ssl" / "certs" / "to-dot.crt")
            # Symlink with trailing slash pointing to a regular file (P3-2a)
            os.symlink("/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem/", fed_root / "etc" / "ssl" / "certs" / "trailing-slash.crt")
            # Intermediate symlink with trailing slash (valid when pending segments remain)
            os.symlink("/etc/pki/ca-trust/extracted/pem/", fed_root / "etc" / "ssl" / "certs" / "pem-dir-link")
            # Symlink loop
            os.symlink("/etc/ssl/certs/loop-a.crt", fed_root / "etc" / "ssl" / "certs" / "loop-a.crt")
            # Symlink with control char in target
            os.symlink("/etc/ssl/certs/bad\nname", fed_root / "etc" / "ssl" / "certs" / "ctrl-link.crt")
            # Relative python3 symlink + real target + non-exec target + directory leaf
            (fed_root / "usr" / "bin").mkdir(parents=True, mode=0o755)
            py_real = fed_root / "usr" / "bin" / "python3.15"
            py_real.write_text("#!/bin/sh\n", encoding="ascii")
            py_real.chmod(0o755)
            os.symlink("python3.15", fed_root / "usr" / "bin" / "python3")
            py_noexec = fed_root / "usr" / "bin" / "python-noexec"
            py_noexec.write_text("#!/bin/sh\n", encoding="ascii")
            py_noexec.chmod(0o644)
            (fed_root / "usr" / "bin" / "dir-leaf").mkdir(mode=0o755)

            # Debian layout: only /etc/pki/tls/certs/ca-bundle.crt fallback OR /etc/ssl/certs/ca-certificates.crt regular file
            (deb_root / "etc" / "pki" / "tls" / "certs").mkdir(parents=True, mode=0o755)
            deb_fb = deb_root / "etc" / "pki" / "tls" / "certs" / "ca-bundle.crt"
            deb_fb.write_text("PEM-FB\n", encoding="ascii")
            deb_fb.chmod(0o444)

            ancestor_inos: set[tuple[int, int]] = set()
            cur = base.resolve()
            for anc in (cur, *cur.parents):
                ast = os.stat(anc)
                ancestor_inos.add((ast.st_dev, ast.st_ino))

            real_fstat = os.fstat
            real_lstat = os.lstat

            def _overlay_stat(st, *, uid_map=0, bad_inos=frozenset(), override_map=None):
                key = (st.st_dev, st.st_ino)
                if override_map and key in override_map:
                    return override_map[key]
                if key in bad_inos:
                    return st
                if key in ancestor_inos:
                    return SimpleNamespace(st_mode=stat_mod.S_IFDIR | 0o755, st_uid=uid_map)
                return SimpleNamespace(st_mode=st.st_mode, st_uid=uid_map)

            def _make_patches(*, uid_map=0, bad_inos=frozenset(), override_map=None):
                def _fstat(fd):
                    return _overlay_stat(real_fstat(fd), uid_map=uid_map, bad_inos=bad_inos, override_map=override_map)

                def _lstat(p, *, dir_fd=None):
                    st = real_lstat(p) if dir_fd is None else real_lstat(p, dir_fd=dir_fd)
                    return _overlay_stat(st, uid_map=uid_map, bad_inos=bad_inos, override_map=override_map)

                return (
                    patch.object(t2c_namespace.os, "fstat", side_effect=_fstat),
                    patch.object(t2c_namespace.os, "lstat", side_effect=_lstat),
                )

            p1, p2 = _make_patches(uid_map=0)
            with p1, p2:
                # Fedora absolute symlink resolves strictly inside fed_root
                self.assertEqual(
                    t2c_namespace.resolve_trusted_public_ca_bundle(root_dir=fed_root, allow_nobody_uid=False),
                    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
                )
                # Relative symlink with '.' and '..' past root stays confined
                self.assertEqual(
                    t2c_namespace.resolve_trusted_public_ca_bundle(
                        ("/etc/ssl/certs/rel-ca.crt",), root_dir=fed_root, allow_nobody_uid=False,
                    ),
                    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
                )
                # Candidate #1 missing falls back to candidate #2 cleanly
                self.assertEqual(
                    t2c_namespace.resolve_trusted_public_ca_bundle(root_dir=deb_root, allow_nobody_uid=False),
                    "/etc/pki/tls/certs/ca-bundle.crt",
                )
                # All candidates missing raises missing_public_ca_bundle
                with self.assertRaises(t2c_launch.T2cRefusal) as ctx_miss:
                    t2c_namespace.resolve_trusted_public_ca_bundle(
                        ("/etc/ssl/certs/missing-1.crt", "/etc/pki/tls/certs/missing-2.crt"),
                        root_dir=fed_root, allow_nobody_uid=False,
                    )
                self.assertEqual(ctx_miss.exception.code, "missing_public_ca_bundle")
                # Symlink to '/', trailing-slash leaf symlink, symlink loop, control-char symlink, dir leaf, disallowed symlink
                for bad_p in (
                    "/etc/ssl/certs/to-root.crt",
                    "/etc/ssl/certs/to-dot.crt",
                    "/etc/ssl/certs/trailing-slash.crt",
                    "/etc/ssl/certs/loop-a.crt",
                    "/etc/ssl/certs/ctrl-link.crt",
                    "/usr/bin/dir-leaf",
                ):
                    with self.assertRaises(t2c_launch.T2cRefusal):
                        t2c_namespace._walk_trusted_system_file(
                            bad_p, root_dir=str(fed_root), refusal_code="untrusted_public_ca_bundle", refusal_field="public_ca_bundle",
                        )
                self.assertEqual(
                    t2c_namespace.resolve_trusted_public_ca_bundle(
                        ("/etc/ssl/certs/pem-dir-link/tls-ca-bundle.pem",), root_dir=fed_root, allow_nobody_uid=False,
                    ),
                    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
                )
                with self.assertRaises(t2c_launch.T2cRefusal):
                    t2c_namespace._walk_trusted_system_file(
                        "/usr/bin/python3", root_dir=str(fed_root), allow_symlinks=False,
                        refusal_code="untrusted_host_binary", refusal_field="bwrap",
                    )
                # python3 symlink resolves cleanly; missing and non-exec refuse
                self.assertEqual(
                    t2c_namespace.verify_trusted_python_binary("/usr/bin/python3", root_dir=fed_root, allow_nobody_uid=False),
                    "/usr/bin/python3.15",
                )
                for bad_py in ("/usr/bin/no-such-python", "/usr/bin/python-noexec"):
                    with self.assertRaises(t2c_launch.T2cRefusal) as ctx_py:
                        t2c_namespace.verify_trusted_python_binary(bad_py, root_dir=fed_root, allow_nobody_uid=False)
                    self.assertEqual(ctx_py.exception.code, "untrusted_python_binary")

            # Untrusted symlink owner (uid 1000) is refused
            sym_st = os.lstat(fed_root / "etc" / "ssl" / "certs" / "ca-certificates.crt")
            p1, p2 = _make_patches(uid_map=0, bad_inos={(sym_st.st_dev, sym_st.st_ino)})
            with p1, p2:
                with self.assertRaises(t2c_launch.T2cRefusal) as ctx_sym_uid:
                    t2c_namespace.resolve_trusted_public_ca_bundle(root_dir=fed_root, allow_nobody_uid=False)
                self.assertEqual(ctx_sym_uid.exception.code, "untrusted_public_ca_bundle")

            # Overflowuid 65534 accepted ONLY when allow_nobody_uid=True (early container check), REFUSED on host
            p1, p2 = _make_patches(uid_map=65534)
            with p1, p2:
                self.assertEqual(
                    t2c_namespace.resolve_trusted_public_ca_bundle(root_dir=fed_root, allow_nobody_uid=True),
                    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
                )
                with self.assertRaises(t2c_launch.T2cRefusal):
                    t2c_namespace.resolve_trusted_public_ca_bundle(root_dir=fed_root, allow_nobody_uid=False)

            # Non-ENOENT OSError in readlink / lstat / intermediate open / leaf open
            p1, p2 = _make_patches(uid_map=0)
            with p1, p2:
                with patch.object(t2c_namespace.os, "readlink", side_effect=OSError("readlink boom")):
                    with self.assertRaises(t2c_launch.T2cRefusal):
                        t2c_namespace.resolve_trusted_public_ca_bundle(root_dir=fed_root, allow_nobody_uid=False)
                with patch.object(t2c_namespace.os, "lstat", side_effect=PermissionError("lstat denied")):
                    with self.assertRaises(t2c_launch.T2cRefusal):
                        t2c_namespace.resolve_trusted_public_ca_bundle(root_dir=fed_root, allow_nobody_uid=False)
                real_open = os.open

                def _fail_on_seg(path, flags, *args, **kwargs):
                    if path == "etc":
                        raise PermissionError("dir denied")
                    return real_open(path, flags, *args, **kwargs)

                with patch.object(t2c_namespace.os, "open", side_effect=_fail_on_seg):
                    with self.assertRaises(t2c_launch.T2cRefusal):
                        t2c_namespace.resolve_trusted_public_ca_bundle(root_dir=fed_root, allow_nobody_uid=False)

                def _enoent_on_etc(path, flags, *args, **kwargs):
                    if path == "etc":
                        raise FileNotFoundError("vanished")
                    return real_open(path, flags, *args, **kwargs)

                with patch.object(t2c_namespace.os, "open", side_effect=_enoent_on_etc):
                    with self.assertRaises(t2c_launch.T2cRefusal) as ctx_van:
                        t2c_namespace.resolve_trusted_public_ca_bundle(root_dir=fed_root, allow_nobody_uid=False)
                    self.assertEqual(ctx_van.exception.code, "missing_public_ca_bundle")

                def _fail_leaf_open(path, flags, *args, **kwargs):
                    if path == "tls-ca-bundle.pem":
                        raise PermissionError("leaf denied")
                    return real_open(path, flags, *args, **kwargs)

                with patch.object(t2c_namespace.os, "open", side_effect=_fail_leaf_open):
                    with self.assertRaises(t2c_launch.T2cRefusal):
                        t2c_namespace.resolve_trusted_public_ca_bundle(root_dir=fed_root, allow_nobody_uid=False)

                def _enoent_leaf_open(path, flags, *args, **kwargs):
                    if path == "tls-ca-bundle.pem":
                        raise FileNotFoundError("leaf vanished")
                    return real_open(path, flags, *args, **kwargs)

                with patch.object(t2c_namespace.os, "open", side_effect=_enoent_leaf_open):
                    with self.assertRaises(t2c_launch.T2cRefusal) as ctx_lv:
                        t2c_namespace.resolve_trusted_public_ca_bundle(root_dir=fed_root, allow_nobody_uid=False)
                    self.assertEqual(ctx_lv.exception.code, "missing_public_ca_bundle")

            # Host-independent test of BOTH container and host branches of _verify_early_public_ca_bundle & _verify_early_python_binary
            seen_ca_calls: list[tuple[str, bool]] = []
            with patch.object(
                t2c_namespace, "resolve_trusted_public_ca_bundle",
                side_effect=lambda _paths, *, root_dir, allow_nobody_uid: (
                    seen_ca_calls.append((str(root_dir), allow_nobody_uid)) or "/etc/ssl/certs/ca-certificates.crt"
                ),
            ):
                t2c_namespace._verify_early_public_ca_bundle(run_host_root=fed_root)
                t2c_namespace._verify_early_public_ca_bundle(run_host_root=base / "no-run-host")
            self.assertEqual(seen_ca_calls, [(str(fed_root), True), ("/", False)])

            seen_py_calls: list[tuple[str, str, bool]] = []
            with patch.object(
                t2c_namespace, "verify_trusted_python_binary",
                side_effect=lambda p, *, root_dir, allow_nobody_uid: (
                    seen_py_calls.append((p, str(root_dir), allow_nobody_uid)) or "/usr/bin/python3.15"
                ),
            ):
                t2c_namespace._verify_early_python_binary(run_host_root=fed_root)
                t2c_namespace._verify_early_python_binary(run_host_root=base / "no-run-host")
            self.assertEqual(seen_py_calls, [("/usr/bin/python3", str(fed_root), True), ("/usr/bin/python3", "/", False)])

            # P2-2: _bwrap_readonly_root_mounts custody checks (/lib, /lib64, /etc/ld.so.cache)
            # Clean Fedora symlinks + valid ld.so.cache
            os.symlink("usr/lib", fed_root / "lib")
            os.symlink("/usr/lib64", fed_root / "lib64")
            (fed_root / "etc" / "ld.so.cache").write_bytes(b"ldcache")
            (fed_root / "etc" / "ld.so.cache").chmod(0o644)
            # Clean Debian dirs + missing ld.so.cache
            (deb_root / "lib").mkdir(mode=0o755)
            p1, p2 = _make_patches(uid_map=0)
            with p1, p2:
                fed_ro = t2c_namespace._bwrap_readonly_root_mounts(sys_root=fed_root, include_ld_cache=True)
                self.assertIn("--symlink", fed_ro)
                self.assertIn("/lib", fed_ro)
                self.assertIn("/lib64", fed_ro)
                self.assertIn("/etc/ld.so.cache", fed_ro)
                deb_ro = t2c_namespace._bwrap_readonly_root_mounts(sys_root=deb_root, include_ld_cache=True)
                self.assertIn("--ro-bind", deb_ro)
                self.assertIn("/lib", deb_ro)
                self.assertNotIn("/lib64", deb_ro)
                self.assertNotIn("/etc/ld.so.cache", deb_ro)
                # Untrusted symlink target on /lib refuses
                (fed_root / "lib").unlink()
                os.symlink("/tmp/evil-lib", fed_root / "lib")
                with self.assertRaises(t2c_launch.T2cRefusal) as ctx_lsym:
                    t2c_namespace._bwrap_readonly_root_mounts(sys_root=fed_root)
                self.assertEqual(ctx_lsym.exception.code, "untrusted_system_mount")
                (fed_root / "lib").unlink()
                # Non-dir/non-symlink regular file at /lib refuses
                (fed_root / "lib").write_text("x", encoding="ascii")
                with self.assertRaises(t2c_launch.T2cRefusal):
                    t2c_namespace._bwrap_readonly_root_mounts(sys_root=fed_root)
                (fed_root / "lib").unlink()
                os.symlink("usr/lib", fed_root / "lib")
                # Group-writable /lib dir refuses
                (deb_root / "lib").chmod(0o775)
                with self.assertRaises(t2c_launch.T2cRefusal):
                    t2c_namespace._bwrap_readonly_root_mounts(sys_root=deb_root)
                (deb_root / "lib").chmod(0o755)
                # OSError on lstat/readlink/open in _inspect_system_lib_entry refuses
                with patch.object(t2c_namespace.os, "lstat", side_effect=PermissionError("lstat")):
                    with self.assertRaises(t2c_launch.T2cRefusal):
                        t2c_namespace._bwrap_readonly_root_mounts(sys_root=fed_root)
                with patch.object(t2c_namespace.os, "readlink", side_effect=OSError("readlink")):
                    with self.assertRaises(t2c_launch.T2cRefusal):
                        t2c_namespace._bwrap_readonly_root_mounts(sys_root=fed_root)
                real_open_ro = os.open

                def _fail_lib_open(path, flags, *a, **kw):
                    if path == "lib":
                        raise PermissionError("lib open")
                    return real_open_ro(path, flags, *a, **kw)

                with patch.object(t2c_namespace.os, "open", side_effect=_fail_lib_open):
                    with self.assertRaises(t2c_launch.T2cRefusal):
                        t2c_namespace._bwrap_readonly_root_mounts(sys_root=deb_root)
                # Symlink /etc/ld.so.cache refuses fail-closed
                (fed_root / "etc" / "ld.so.cache").unlink()
                os.symlink("/etc/passwd", fed_root / "etc" / "ld.so.cache")
                with self.assertRaises(t2c_launch.T2cRefusal) as ctx_ldc:
                    t2c_namespace._bwrap_readonly_root_mounts(sys_root=fed_root, include_ld_cache=True)
                self.assertEqual(ctx_ldc.exception.code, "untrusted_ld_so_cache")


class TestClaudeT2cHolder(unittest.TestCase):
    def _second_line_holder(self):
        effects = Mock()
        holder = t2c_holder.ClaudeT2cHolder(
            _c2_holder_config(on_route_retired=effects.retire),
            on_turn_claim=effects.claim, on_mid_dispatch_recheck=effects.recheck, on_turn_settle=effects.settle,
        )
        self.addCleanup(self._assert_second_line_no_charge_or_hold, holder, effects)
        return holder

    def _assert_second_line_no_charge_or_hold(self, holder, effects):
        self.assertEqual(effects.mock_calls, [])
        self.assertEqual(holder._outcome.turns_settled, 0)
        self.assertFalse(holder._outcome.route_retired)
        self.assertIsNone(holder._outcome.closing_result)
        self.assertFalse(holder.has_call_usage)

    def test_second_line_tool_classifier_ignores_non_tool_frame(self):
        """Second line: _record_current_step_view refuses this earlier."""
        known = {"toolu_fixture_root"}
        frame = {"type": "result", "subtype": "success"}
        self.assertEqual(t2c_holder._classify_frame_tool_uses(frame, known), (False, False))
        self.assertEqual(known, {"toolu_fixture_root"})
        self.assertEqual(frame, {"type": "result", "subtype": "success"})

    def test_second_line_child_stream_start_cannot_reset_root_step(self):
        """Second line: is_current_root_stream refuses this earlier."""
        holder = self._second_line_holder()
        holder._last_step_usage = (12, 3)
        holder._completed_tool_message = "msg_root"
        holder._step_assistant_complete = True
        holder._reset_for_stream_start({
            "type": "stream_event", "parent_tool_use_id": "toolu_fixture_root", "event": {"type": "message_start"},
        })
        self.assertTrue(holder._turn_disqualified_tool_wait_eof)
        self.assertFalse(holder._step_assistant_complete)
        self.assertEqual(holder._last_step_usage, (12, 3))
        self.assertEqual(holder._completed_tool_message, "msg_root")

    def test_second_line_assistant_error_drops_tool_wait_evidence(self):
        """Second line: is_current_root_assistant refuses this earlier."""
        holder = self._second_line_holder()
        holder._last_step_usage = (12, 3)
        holder._step_assistant_complete = True
        holder._record_assistant_usage({
            "type": "assistant", "error": "api_error",
            "message": {"id": "msg_error", "usage": {"input_tokens": 40, "output_tokens": 9}},
        })
        self.assertFalse(holder._step_assistant_complete)
        self.assertTrue(holder._tool_result_handed_to_child)
        self.assertEqual(holder._last_step_usage, (12, 3))
        self.assertNotIn("msg_error", holder._seen_assistant_msg_ids)

    def test_second_line_nameless_assistant_cannot_add_a_replay_id(self):
        """Second line: is_current_root_assistant refuses this earlier."""
        holder = self._second_line_holder()
        holder._seen_assistant_msg_ids.add("msg_prior")
        holder._record_assistant_usage({
            "type": "assistant", "message": {"usage": {"input_tokens": 12, "output_tokens": 3}},
        })
        self.assertEqual(holder._seen_assistant_msg_ids, {"msg_prior"})
        self.assertIsNone(holder._current_step_msg_id)
        self.assertEqual(holder._last_step_usage, (12, 3))
        self.assertFalse(holder._step_assistant_complete)

    def test_second_line_bad_stream_projection_preserves_answer_usage(self):
        """Second line: validate_stream_or_result_frame refuses this earlier."""
        holder = self._second_line_holder()
        holder._answer_message_id = "msg_root"
        holder._answer_usage = {"input_tokens": 12, "output_tokens": 3}
        source = {"type": "stream_event", "event": {"type": "message_start", "message": {"id": "msg_bad"}}}
        holder._record_answer_usage(source, {"type": "stream_event", "event": None})
        self.assertEqual(holder._answer_message_id, "msg_root")
        self.assertEqual(holder._answer_usage, {"input_tokens": 12, "output_tokens": 3})

    def test_second_line_child_step_cannot_replace_root_usage(self):
        """Second line: _record_current_step_view refuses this earlier."""
        holder = self._second_line_holder()
        holder._last_step_usage = (12, 3)
        holder._step_assistant_complete = True
        holder._observe_post_init_step_frame({
            "type": "assistant", "parent_tool_use_id": "toolu_fixture_root",
            "message": {"id": "msg_child", "usage": {"input_tokens": 40, "output_tokens": 9}},
        })
        self.assertTrue(holder._turn_disqualified_tool_wait_eof)
        self.assertFalse(holder._step_assistant_complete)
        self.assertEqual(holder._last_step_usage, (12, 3))
        self.assertNotIn("msg_child", holder._seen_assistant_msg_ids)

    def test_second_line_non_step_frame_leaves_root_usage_and_tool_window_unchanged(self):
        """Second line: _record_current_step_view refuses this earlier."""
        holder = self._second_line_holder()
        holder._last_step_usage = (12, 3)
        holder._tool_step_window = True
        holder._observe_post_init_step_frame({"type": "result", "usage": {"input_tokens": 40, "output_tokens": 9}})
        self.assertEqual(holder._last_step_usage, (12, 3))
        self.assertTrue(holder._tool_step_window)
        self.assertFalse(holder._turn_disqualified_tool_wait_eof)

    def test_second_ordinary_user_message_refuses_without_forwarding(self):
        holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config())
        child, sandbox = [], []
        _c2_handshake_primary(holder, child, sandbox)
        holder.process_sandbox_line(_c2_user_line(), write_child=child.append, write_sandbox=sandbox.append)
        before = len(child)
        queued = _c2_user_line("unforwarded follow-up")
        with self.assertRaises(t2c_launch.T2cRefusal) as refused:
            holder.process_sandbox_line(queued, write_child=child.append, write_sandbox=sandbox.append)
        self.assertEqual(refused.exception.code, "user_while_turn_active")
        self.assertEqual(len(child), before)
        killed = Mock()
        outcome = holder.handle_refusal(refused.exception, kill_child=killed, write_sandbox=sandbox.append)
        killed.assert_called_once_with()
        self.assertEqual(outcome.exit_reason, "refused")
        self.assertIn("user_while_turn_active", json.loads(sandbox[-1])["message"])

    def test_wrong_session_cannot_supply_assistant_usage_or_a_retry(self):
        holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config())
        child, sandbox = [], []
        _c2_handshake_primary(holder, child, sandbox)
        holder.process_sandbox_line(_c2_user_line(), write_child=child.append, write_sandbox=sandbox.append)
        before = len(sandbox)
        for frame in (
            {"type": "assistant", "message": {"id": "msg_foreign", "usage": {"input_tokens": 12, "output_tokens": 3}}},
            {"type": "system", "subtype": "api_retry", "error_status": 429},
        ):
            payload = line({**frame, "session_id": _C2_ALIAS_SID})
            with self.subTest(frame_type=frame["type"]):
                with self.assertRaises(t2c_launch.T2cRefusal) as refused:
                    holder.process_child_line(payload, write_child=child.append, write_sandbox=sandbox.append)
                self.assertEqual(refused.exception.code, "session_id_mismatch")
        self.assertFalse(holder.has_call_usage)
        self.assertEqual(len(sandbox), before)

    def test_unknown_native_event_is_dropped_without_forwarding(self):
        holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config())
        child, sandbox = [], []
        _c2_handshake_primary(holder, child, sandbox)
        before = len(sandbox)
        payload = line({"type": "fixture_notice", "session_id": _C2_HOLDER_SID, "detail": "private fixture detail"})
        self.assertTrue(holder.process_child_line(payload, write_child=child.append, write_sandbox=sandbox.append))
        self.assertEqual(holder._outcome.dropped_info_types[-1], "fixture_notice")
        self.assertEqual(len(sandbox), before)

    def test_error_result_is_not_an_output_cap(self):
        holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config(exit_after_normal_result=True))
        child, sandbox = [], []
        _c2_handshake_primary(holder, child, sandbox)
        holder.process_sandbox_line(_c2_user_line(), write_child=child.append, write_sandbox=sandbox.append)
        result = line({
            "type": "result", "session_id": _C2_HOLDER_SID, "subtype": "error_during_execution",
            "is_error": True, "stop_reason": "max_tokens", "error": "overloaded_error",
            "api_error_status": 529,
        })
        self.assertFalse(holder.process_child_line(result, write_child=child.append, write_sandbox=sandbox.append))
        output = json.loads(sandbox[-1])
        self.assertEqual(holder._outcome.exit_reason, "e0_normal_result_exit")
        self.assertTrue(output["is_error"])
        self.assertIsNone(output["stop_reason"])
        self.assertEqual(output["result"], t2c_holder._ERR_MSG_OVERLOADED)

    def test_result_only_turn_delivers_native_usage(self):
        holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config(exit_after_normal_result=True))
        child, sandbox = [], []
        _c2_handshake_primary(holder, child, sandbox)
        holder.process_sandbox_line(_c2_user_line(), write_child=child.append, write_sandbox=sandbox.append)
        result = line({
            "type": "result", "session_id": _C2_HOLDER_SID, "subtype": "success",
            "is_error": False, "stop_reason": "end_turn", "num_turns": 1, "result": "fixture answer",
            "usage": {"input_tokens": 12, "output_tokens": 3},
        })
        self.assertFalse(holder.process_child_line(result, write_child=child.append, write_sandbox=sandbox.append))
        output = json.loads(sandbox[-1])
        self.assertEqual(output["result"], "fixture answer")
        self.assertEqual(output["num_turns"], 1)
        self.assertEqual((output["usage"]["input_tokens"], output["usage"]["output_tokens"]), (12, 3))

    def test_child_can_cancel_mcp_initialization_without_withdrawing_a_tool(self):
        holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config())
        child, sandbox = [], []
        holder.process_sandbox_line(_c2_init_req(), write_child=child.append, write_sandbox=sandbox.append)
        holder.process_child_line(_c2_init_resp(), write_child=child.append, write_sandbox=sandbox.append)
        request_id = "fixture-mcp-initialize"
        request = line({
            "type": "control_request", "request_id": request_id,
            "request": {"subtype": "mcp_message", "server_name": "opencode",
                        "message": {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}},
        })
        holder.process_child_line(request, write_child=child.append, write_sandbox=sandbox.append)
        cancellation = {"type": "control_cancel_request", "request_id": request_id}
        self.assertTrue(holder.process_child_line(line(cancellation), write_child=child.append, write_sandbox=sandbox.append))
        self.assertEqual(json.loads(sandbox[-1]), cancellation)
        self.assertFalse(holder.has_call_usage)

    def test_stalled_child_input_stops_with_a_retry_message(self):
        holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config(write_stall_s=1.0), clock=lambda: 2.0)
        io = t2c_holder._LoopIO(-1, -1, -1, -1, -1, started_at=0.0, last_tick_at=0.0)
        io.enqueue_child(b"unsent fixture request", 0.0)
        select_fn = Mock()
        holder._run_io_loop(io, select_fn=select_fn, poll_timeout_s=0.05)
        select_fn.assert_not_called()
        self.assertEqual(holder._outcome.exit_reason, "child_write_stall")
        self.assertEqual(bytes(io.to_child), b"unsent fixture request")
        self.assertIn(t2c_holder.WRITE_STALL_MESSAGE, json.loads(io.to_sandbox)["message"])

    def test_provider_revocation_while_idle_sends_no_turn_result(self):
        holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config())
        io = t2c_holder._LoopIO(-1, -1, -1, -1, -1, started_at=0.0, last_tick_at=0.0)
        select_fn = Mock()
        holder._run_io_loop(io, select_fn=select_fn, poll_timeout_s=0.05, stop_requested=lambda: True)
        select_fn.assert_not_called()
        self.assertEqual(holder._outcome.exit_reason, "provider_revoked")
        self.assertFalse(io.to_sandbox)
        self.assertIsNone(holder._outcome.closing_result)

    def test_subprocess_select_error_propagates_in_immediate_result_mode(self):
        holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config())
        select_fn = Mock(side_effect=OSError("fixture select failure"))
        with ExitStack() as stack:
            streams = [stack.enter_context(tempfile.TemporaryFile()) for _ in range(5)]
            proc = Mock(stdin=streams[0], stdout=streams[1], stderr=streams[2])
            proc.poll.return_value = 0
            sandbox_input, sandbox_output = streams[3].fileno(), streams[4].fileno()
            with self.assertRaisesRegex(OSError, "fixture select failure"):
                holder.run_subprocess_session(
                    proc, sandbox_rfd=sandbox_input, sandbox_wfd=sandbox_output, select_fn=select_fn,
                )
            self.assertTrue(all(stream.closed for stream in streams[:3]))
            self.assertEqual(streams[4].read(), b"")
        proc.wait.assert_called_once()
        self.assertFalse(holder._outcome.route_retired)

    def test_subprocess_select_error_retires_route_and_defers_fixed_message(self):
        for callback in (None, Mock()):
            with self.subTest(has_callback=callback is not None):
                holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config(defer_closing_result=True, on_route_retired=callback))
                select_fn = Mock(side_effect=OSError("private fixture select failure"))
                with ExitStack() as stack:
                    streams = [stack.enter_context(tempfile.TemporaryFile()) for _ in range(5)]
                    proc = Mock(stdin=streams[0], stdout=streams[1], stderr=streams[2])
                    proc.poll.return_value = 0
                    outcome = holder.run_subprocess_session(
                        proc, sandbox_rfd=streams[3].fileno(), sandbox_wfd=streams[4].fileno(), select_fn=select_fn,
                    )
                    self.assertEqual(streams[4].read(), b"")
                if callback is not None:
                    callback.assert_called_once_with("holder_program_error")
                self.assertTrue(outcome.route_retired)
                self.assertEqual(json.loads(outcome.closing_result)["result"], t2c_holder.HOLDER_PROGRAM_ERROR_MESSAGE)

    def test_tool_wait_eof_does_not_settle_incomplete_native_usage(self):
        from oc_claude import t2c_egress_bridge

        def snapshot(revoke):
            return t2c_egress_bridge.EgressActivitySnapshot(0, 0, 0, 0, 0, 0, workers_drained=revoke)

        for arrives_during_stop in (False, True):
            with self.subTest(arrives_during_stop=arrives_during_stop):
                settled = Mock()
                holder = t2c_holder.ClaudeT2cHolder(
                    _c2_holder_config(defer_closing_result=True), on_turn_settle=settled,
                    query_egress_snapshot=snapshot,
                )
                child, sandbox = [], []
                _c2_handshake_primary(holder, child, sandbox)
                holder.process_sandbox_line(_c2_user_line(), write_child=child.append, write_sandbox=sandbox.append)
                self._stage_open_tool_with_unfinished_usage(holder, child, sandbox, arrives_during_stop)

                with ExitStack() as stack:
                    streams = [stack.enter_context(tempfile.TemporaryFile()) for _ in range(5)]
                    proc = Mock(stdin=streams[0], stdout=streams[1], stderr=streams[2])
                    proc.poll.return_value = 0
                    if arrives_during_stop:
                        streams[1].write(line({
                            "type": "stream_event", "session_id": _C2_HOLDER_SID, "event": {
                                "type": "message_start", "message": {
                                    "id": "msg_late_tool_followup", "role": "assistant", "model": _C2_REAL_SONNET,
                                    "usage": {"input_tokens": 13, "output_tokens": 0},
                                },
                            },
                        }))
                        streams[1].seek(0)
                    sandbox_input = streams[3].fileno()
                    outcome = holder.run_subprocess_session(
                        proc, sandbox_rfd=sandbox_input, sandbox_wfd=streams[4].fileno(),
                        select_fn=lambda *_args: ([sandbox_input], [], []),
                        kill_fn=lambda: snapshot(True),
                    )
                self.assertEqual(outcome.exit_reason, "sandbox_closed")
                self.assertTrue(outcome.child_stop_confirmed)
                self.assertTrue(holder.snapshot_call_usage().incomplete)
                if arrives_during_stop:
                    settled.assert_called_once_with({}, False)
                    self.assertIn("recover-hold", json.loads(outcome.closing_result)["result"])
                else:
                    settled.assert_called_once_with({"_failed_attempts_accounted": True}, True)

    def _stage_open_tool_with_unfinished_usage(self, holder, child, sandbox, arrives_during_stop):
        if not arrives_during_stop:
            holder.process_child_line(line({
                "type": "assistant", "session_id": _C2_HOLDER_SID, "message": {
                    "id": "msg_unfinished_before_tool", "role": "assistant", "model": _C2_REAL_SONNET,
                    "usage": {"input_tokens": 11, "output_tokens": 1}, "stop_reason": None,
                },
            }), write_child=child.append, write_sandbox=sandbox.append)
        holder.process_child_line(line({
            "type": "assistant", "session_id": _C2_HOLDER_SID, "message": {
                "id": "msg_before_waiting_tool", "role": "assistant", "model": _C2_REAL_SONNET,
                "usage": {"input_tokens": 20, "output_tokens": 10}, "stop_reason": "tool_use",
                "content": [{"type": "tool_use", "id": "toolu_fixture_wait", "name": "mcp__opencode__read", "input": {}}],
            },
        }), write_child=child.append, write_sandbox=sandbox.append)
        holder.process_child_line(line({
            "type": "control_request", "request_id": "waiting-tool",
            "request": {"subtype": "mcp_message", "server_name": "opencode",
                        "message": {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "read"}}},
        }), write_child=child.append, write_sandbox=sandbox.append)
        self.assertTrue(holder._step_assistant_complete)
        self.assertEqual(json.loads(sandbox[-1])["request_id"], "waiting-tool")

    def test_confirmed_wire_close_settles_without_a_callback(self):
        from oc_claude import t2c_egress_bridge

        def snapshot(revoke):
            return t2c_egress_bridge.EgressActivitySnapshot(
                0, 0, 0, 0, 0, 0, workers_drained=revoke, message_connections=0,
            )

        config = replace(
            _c2_holder_config(defer_closing_result=True),
            pinned_claude_version=t2c_launch.CLAUDE_WIRE_COUNT_VERSION,
        )
        holder = t2c_holder.ClaudeT2cHolder(config, query_egress_snapshot=snapshot)
        # This fixture starts after the already verified initialization handshake.
        holder._init_done = True
        holder._correlator.mark_init_predicate_passed(tools=frozenset(), manifest_tools=None)
        child, sandbox = [], []
        holder.process_sandbox_line(_c2_user_line(), write_child=child.append, write_sandbox=sandbox.append)
        self.assertTrue(holder._turn_claim_open)
        with ExitStack() as stack:
            streams = [stack.enter_context(tempfile.TemporaryFile()) for _ in range(5)]
            proc = Mock(stdin=streams[0], stdout=streams[1], stderr=streams[2])
            proc.poll.return_value = 0
            sandbox_input = streams[3].fileno()
            outcome = holder.run_subprocess_session(
                proc, sandbox_rfd=sandbox_input, sandbox_wfd=streams[4].fileno(),
                select_fn=lambda *_args: ([sandbox_input], [], []), kill_fn=lambda: snapshot(True),
            )
        self.assertEqual(outcome.exit_reason, "sandbox_closed")
        self.assertTrue(outcome.child_stop_confirmed)
        self.assertFalse(holder._turn_claim_open)
        self.assertIsNone(outcome.closing_result)
        self.assertTrue(holder.snapshot_call_usage().wire_counted)

    def test_stderr_credentials_are_checked_before_the_holder_can_continue(self):
        holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config())
        with self.assertRaises(t2c_launch.T2cRefusal) as refused:
            holder._ingest_stderr_chunk(b"synthetic " + b"sk-ant-oat01-" + b"A" * 40)
        self.assertEqual(refused.exception.code, "credential_shape_leaked")

    def test_stderr_reader_refuses_a_credential_shape_from_the_child_pipe(self):
        holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config())
        read_fd, write_fd = os.pipe()
        with os.fdopen(read_fd, "rb", buffering=0) as reader, os.fdopen(write_fd, "wb", buffering=0) as writer:
            writer.write(b"synthetic " + b"sk-ant-oat01-" + b"A" * 40)
            io = t2c_holder._LoopIO(-1, -1, -1, -1, reader.fileno(), started_at=0.0, last_tick_at=0.0)
            with self.assertRaises(t2c_launch.T2cRefusal) as refused:
                holder._service_reads(io, [io.c_err_fd])
        self.assertEqual(refused.exception.code, "credential_shape_leaked")

    def test_holder_refuses_an_unlisted_mcp_tool_before_forwarding(self):
        holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config())
        child, sandbox = [], []
        _c2_handshake_primary(holder, child, sandbox)
        holder.process_sandbox_line(_c2_user_line(), write_child=child.append, write_sandbox=sandbox.append)
        before = len(sandbox)
        request = t2c_protocol.encode_t2c_line({
            "type": "control_request", "request_id": "fixture-call",
            "request": {
                "subtype": "mcp_message", "server_name": "opencode",
                "message": {
                    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "unlisted_fixture_tool", "arguments": {}},
                },
            },
        })
        with self.assertRaises(t2c_launch.T2cRefusal) as refused:
            holder.process_child_line(request, write_child=child.append, write_sandbox=sandbox.append)
        self.assertEqual(refused.exception.code, "unregistered_mcp_tool_call")
        self.assertEqual(len(sandbox), before)

    def test_result_frame_with_wrong_holder_session_is_refused_before_output(self):
        holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config())
        child, sandbox = [], []
        _c2_handshake_primary(holder, child, sandbox)
        self.assertTrue(holder.process_sandbox_line(
            _c2_user_line("start"), write_child=child.append, write_sandbox=sandbox.append,
        ))
        before = len(sandbox)
        result = t2c_protocol.encode_t2c_line({
            "type": "result", "session_id": _C2_ALIAS_SID, "subtype": "success",
            "is_error": False, "result": "synthetic response",
        })
        with self.assertRaises(t2c_launch.T2cRefusal) as refused:
            holder.process_child_line(result, write_child=child.append, write_sandbox=sandbox.append)
        self.assertEqual(refused.exception.code, "session_id_mismatch")
        self.assertEqual(len(sandbox), before)

    def test_stderr_ring_and_messages(self):
        ring = t2c_holder.BoundedStderrRing(max_bytes=6)
        ring.append(b"")
        ring.append(b"abcd")
        ring.append(b"efgh")
        self.assertEqual(ring.snapshot(), b"cdefgh")
        self.assertEqual(ring.total_bytes, 8)
        self.assertIn("personal", t2c_holder._foreign_switch_message(_C2_OPAQUE_PERSONAL, {_C2_OPAQUE_PERSONAL: "personal"}))
        self.assertIn("Switched Claude account", t2c_holder._foreign_switch_message("unknown", {}))
        self.assertIn("2 MiB", t2c_holder._format_refusal_user_message(t2c_launch.T2cRefusal("x", refusal_class="compaction"), route_retired=False))
        self.assertIn("retired", t2c_holder._format_refusal_user_message(t2c_launch.T2cRefusal("x"), route_retired=True))

    def test_holder_effort_uses_the_launch_model(self):
        cfg = _c2_holder_config()
        strikes = t2c_correlator.JobStrikeTracker()
        child_out, sandbox_out = [], []

        def start(opaque, real):
            holder = t2c_holder.ClaudeT2cHolder(
                replace(cfg, initial_opaque_model=opaque, initial_real_model=real),
                strike_tracker=strikes,
            )
            _c2_handshake_primary(holder, child_out, sandbox_out)
            return holder

        holder = start(_C2_OPAQUE_WORK, _C2_REAL_SONNET)

        def send(request_id, **request):
            return holder.process_sandbox_line(
                t2c_protocol.encode_t2c_line({
                    "type": "control_request", "request_id": request_id, "request": request,
                }),
                write_child=child_out.append, write_sandbox=sandbox_out.append,
            )

        def ack(request_id):
            before = len(child_out)
            self.assertTrue(holder.process_child_line(
                t2c_protocol.encode_t2c_line({
                    "type": "control_response", "response": {"subtype": "success", "request_id": request_id, "response": {}},
                }),
                write_child=child_out.append, write_sandbox=sandbox_out.append,
            ))
            self.assertEqual(len(child_out), before)

        def effort(request_id, level):
            return send(request_id, subtype="apply_flag_settings", settings={"effortLevel": level})

        def assert_refused(request_id, level, message="Allowed Claude effort levels are low, medium, high, max."):
            before = len(child_out), len(sandbox_out)
            self.assertTrue(effort(request_id, level))
            self.assertEqual((len(child_out), len(sandbox_out)), (before[0], before[1] + 1))
            self.assertEqual(json.loads(sandbox_out[-1]), {
                "type": "control_response",
                "response": {
                    "subtype": "error", "request_id": request_id,
                    "error": message,
                },
            })

        def assert_forwarded(request_id, level):
            before = len(child_out)
            self.assertTrue(effort(request_id, level))
            self.assertEqual(len(child_out), before + 1)
            self.assertEqual(json.loads(child_out[-1]), {
                "type": "control_request", "request_id": request_id,
                "request": {"subtype": "apply_flag_settings", "settings": {"effortLevel": level}},
            })
            ack(request_id)

        self.assertEqual(holder.active_real_model, _C2_REAL_SONNET)
        sonnet_choices = "Allowed effort levels for Claude Sonnet 4.6 are low, medium, high, max."
        opus_choices = "Allowed effort levels for Claude Opus 4.6 are low, medium, high, max."
        assert_refused("sonnet_effort", "xhigh", sonnet_choices)
        self.assertTrue(effort("native_effort", "high"))
        native_error = "synthetic provider thinking refusal"
        self.assertTrue(holder.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_response",
                "response": {"subtype": "error", "request_id": "native_effort", "error": native_error},
            }),
            write_child=child_out.append, write_sandbox=sandbox_out.append,
        ))
        self.assertEqual(json.loads(sandbox_out[-1]), {
            "type": "control_response",
            "response": {
                "subtype": "error", "request_id": "native_effort",
                "error": "Claude could not change the thinking level. If your question was not answered, send it again.",
            },
        })
        self.assertNotIn(native_error.encode(), b"".join(sandbox_out))
        assert_forwarded("sonnet_effort", "high")  # The refused request left no pending ID.
        holder = start(_C2_OPAQUE_OPUS, _C2_REAL_OPUS)
        before_child = len(child_out)
        assert_refused("opus_effort", "xhigh", opus_choices)
        assert_refused("opus_repeat", "xhigh", opus_choices)
        self.assertEqual(strikes.strikes, 0)
        self.assertTrue(holder.process_sandbox_line(
            _c2_user_line("Question after two refusals"), write_child=child_out.append, write_sandbox=sandbox_out.append,
        ))
        self.assertEqual([json.loads(raw)["type"] for raw in child_out[before_child:]], ["user"])
        reply = "Answer after two refusals"
        for response in (
            {"type": "assistant", "session_id": _C2_HOLDER_SID, "message": {
                "id": "msg_after_effort", "role": "assistant", "model": _C2_REAL_OPUS,
                "content": [{"type": "text", "text": reply}], "usage": {"input_tokens": 5, "output_tokens": 2},
            }},
            {"type": "result", "session_id": _C2_HOLDER_SID, "subtype": "success", "is_error": False,
             "stop_reason": "end_turn", "result": reply, "usage": {"input_tokens": 5, "output_tokens": 2}},
        ):
            self.assertTrue(holder.process_child_line(
                t2c_protocol.encode_t2c_line(response), write_child=child_out.append, write_sandbox=sandbox_out.append,
            ))
        self.assertEqual(json.loads(sandbox_out[-2])["message"]["content"], [{"type": "text", "text": reply}])
        self.assertEqual(json.loads(sandbox_out[-1])["result"], reply)
        self.assertEqual(strikes.strikes, 0)
        assert_forwarded("opus_effort", "max")

        holder = start("oc-work-sonnet-5-6", "claude-sonnet-5-6")
        assert_forwarded("new_effort", "xhigh")
        assert_forwarded("reset_effort", None)

        holder = start("oc-work-unlisted", "claude-unlisted-model")
        assert_refused("unlisted_effort", "high", "No explicit Claude effort level is available. Choose Default.")
        assert_forwarded("unlisted_reset", None)

        for request_id, settings, code in (
            ("malformed_effort", {"effortLevel": 3}, "invalid_effort_level"),
            ("malformed_settings", {"effortLevel": None, "extra": 1}, "invalid_flag_settings"),
            ("bad id", {"effortLevel": "xhigh"}, "invalid_control_request_id"),
        ):
            with self.subTest(request_id=request_id):
                with self.assertRaises(t2c_launch.T2cRefusal) as invalid:
                    send(request_id, subtype="apply_flag_settings", settings=settings)
                self.assertEqual(invalid.exception.code, code)

        before = len(child_out), len(sandbox_out)
        with self.assertRaises(t2c_launch.T2cRefusal) as unknown:
            effort("unknown_effort", "unknown-private-marker")
        self.assertEqual(unknown.exception.code, "invalid_effort_level")
        self.assertEqual((len(child_out), len(sandbox_out)), before)
        kill_child = Mock()
        outcome = holder.handle_refusal(unknown.exception, kill_child=kill_child, write_sandbox=sandbox_out.append)
        kill_child.assert_called_once_with()
        self.assertEqual(strikes.strikes, 1)
        self.assertEqual(outcome.exit_reason, "refused")
        self.assertNotIn(b"unknown-private-marker", sandbox_out[-1])

    def test_holder_backpressure_preserves_child_and_fifo_progress_with_local_replies(self):
        holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config(out_buf_high_water=8), clock=lambda: 0.0)
        holder._init_done = True
        io = t2c_holder._LoopIO(10, 11, 12, 13, 14, started_at=0.0, last_tick_at=0.0)
        request = t2c_protocol.encode_t2c_line({
            "type": "control_request", "request_id": "effort",
            "request": {"subtype": "apply_flag_settings", "settings": {"effortLevel": "xhigh"}},
        })
        self.assertTrue(holder._dispatch_sandbox_line(io, request))
        reply = bytes(io.to_sandbox)
        self.assertEqual(json.loads(reply)["response"]["request_id"], "effort")
        self.assertEqual(io.pending_child_output_bytes, 0)
        io.enqueue_child(b"input", 0.0)
        self.assertEqual(holder._build_select_sets(io), ([io.c_err_fd, io.c_out_fd], [io.c_in_fd, io.sandbox_wfd]))

        def child_output(target):
            target.enqueue_sandbox(b"abcdefgh", 1.0)
            return True

        with (
            patch.object(t2c_holder, "_read_nonblocking", return_value=(b"safe stderr", False)) as read,
            patch.object(holder, "_read_child_stdout", side_effect=child_output) as child,
            patch.object(holder, "_read_sandbox_stdin") as sandbox,
        ):
            self.assertTrue(holder._service_reads(io, [io.c_err_fd, io.c_out_fd, io.sandbox_rfd]))
            read.assert_called_once_with(io.c_err_fd, 4096)
            child.assert_called_once_with(io)
            sandbox.assert_not_called()
        self.assertEqual(holder.stderr_snapshot, b"safe stderr")
        self.assertEqual(io.pending_child_output_bytes, 8)

        io.enqueue_sandbox(b"x", 1.0, local_reply=True)
        io.enqueue_sandbox(b"y", 1.0, local_reply=True)
        sent = bytearray()
        flush_sizes = iter((len(reply) - 2, 8, 4))

        def partial_write(fd, buf):
            self.assertEqual(fd, io.sandbox_wfd)
            written = next(flush_sizes)
            sent.extend(buf[:written])
            return written

        with patch.object(t2c_holder.os, "write", side_effect=partial_write):
            holder._flush_sandbox_pipe(io, 2.0)
            self.assertEqual(io.pending_child_output_bytes, 8)
            self.assertEqual(holder._build_select_sets(io)[0], [io.c_err_fd, io.sandbox_rfd])
            holder._flush_sandbox_pipe(io, 3.0)
        self.assertEqual(bytes(sent + io.to_sandbox), reply + b"abcdefghxy")
        self.assertEqual(io.to_sandbox, b"ghxy")
        self.assertEqual(io.pending_child_output_bytes, 2)
        self.assertEqual(holder._build_select_sets(io)[0], [io.c_err_fd, io.c_out_fd, io.sandbox_rfd])
        with patch.object(holder, "_read_sandbox_stdin", return_value=True) as sandbox:
            self.assertTrue(holder._service_reads(io, [io.sandbox_rfd]))
            sandbox.assert_called_once_with(io)
        with patch.object(t2c_holder.os, "write", side_effect=partial_write):
            holder._flush_sandbox_pipe(io, 4.0)
        self.assertEqual(bytes(sent), reply + b"abcdefghxy")
        self.assertFalse(io.to_sandbox)
        self.assertEqual(io.pending_child_output_bytes, 0)
        self.assertIsNone(io.sandbox_stall_since)

    def test_holder_rechecks_sandbox_backpressure_and_stops_on_stalled_or_closed_output(self):
        now = [0.0]
        holder = t2c_holder.ClaudeT2cHolder(
            _c2_holder_config(out_buf_high_water=8, write_stall_s=1.0), clock=lambda: now[0],
        )
        io = t2c_holder._LoopIO(10, 11, 12, 13, 14, started_at=0.0, last_tick_at=0.0)
        ready, _ = holder._build_select_sets(io)
        self.assertIn(io.sandbox_rfd, ready)

        def child_output(target):
            target.enqueue_sandbox(b"abcdefgh", now[0])
            return True

        with (
            patch.object(holder, "_read_child_stdout", side_effect=child_output),
            patch.object(holder, "_read_sandbox_stdin", return_value=True) as sandbox,
        ):
            self.assertTrue(holder._service_reads(io, [io.c_out_fd, io.sandbox_rfd]))
            sandbox.assert_called_once_with(io)

        io.enqueue_sandbox(b"reply123", now[0], local_reply=True)

        def stalled_select(reads, writes, _errors, _timeout):
            self.assertEqual(reads, [io.c_err_fd])
            self.assertEqual(writes, [io.sandbox_wfd])
            now[0] = 2.0
            return [], [], []

        holder._run_io_loop(io, select_fn=stalled_select, poll_timeout_s=0.05)
        self.assertEqual(holder._outcome.exit_reason, "sandbox_write_stall")
        with patch.object(t2c_holder.os, "write", side_effect=BrokenPipeError):
            holder._flush_sandbox_pipe(io, now[0])
        self.assertEqual(holder._outcome.exit_reason, "sandbox_closed")
        self.assertFalse(io.s_w_open)
        self.assertFalse(io.to_sandbox)
        self.assertEqual(io.pending_child_output_bytes, 0)

    def test_holder_forwards_interrupt_while_slow_client_has_a_full_claude_output_queue(self):
        holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config(), clock=lambda: 0.0)
        holder._init_done = True
        holder._turn_claim_open = True
        io = t2c_holder._LoopIO(10, 11, 12, 13, 14, started_at=0.0, last_tick_at=0.0)
        backlog_size = t2c_holder.DEFAULT_OUT_BUF_HIGH_WATER + 32
        io.enqueue_sandbox(b"x" * backlog_size, 0.0)
        interrupt = t2c_protocol.encode_t2c_line({
            "type": "control_request", "request_id": "stop", "request": {"subtype": "interrupt"},
        })

        def slow_client_round(reads, writes, _errors, _timeout):
            self.assertIn(io.sandbox_rfd, reads)
            self.assertIn(io.c_out_fd, reads)
            self.assertEqual(writes, [io.sandbox_wfd])
            return [io.sandbox_rfd], [io.sandbox_wfd], []

        def forward_interrupt_round(reads, writes, _errors, _timeout):
            self.assertTrue(holder._interrupt_in_flight)
            self.assertEqual(bytes(io.to_child), interrupt)
            self.assertEqual(len(io.to_sandbox), backlog_size - 1)
            self.assertIn(io.sandbox_rfd, reads)
            self.assertIn(io.c_in_fd, writes)
            return [io.sandbox_rfd], [io.c_in_fd], []

        rounds = iter((slow_client_round, forward_interrupt_round))

        def select_ready(*args):
            return next(rounds)(*args)

        def write_ready(fd, buf):
            if fd == io.sandbox_wfd:
                self.assertEqual(len(buf), backlog_size)
                return 1
            self.assertEqual(fd, io.c_in_fd)
            self.assertEqual(bytes(buf), interrupt)
            return len(buf)

        with (
            patch.object(t2c_holder, "_read_nonblocking", side_effect=[(interrupt, False), (b"", True)]) as read,
            patch.object(t2c_holder.os, "write", side_effect=write_ready) as write,
        ):
            holder._run_io_loop(io, select_fn=select_ready, poll_timeout_s=0.05)
        self.assertEqual(read.call_args_list, [call(io.sandbox_rfd, 65_536)] * 2)
        self.assertEqual([written.args[0] for written in write.call_args_list], [io.sandbox_wfd, io.c_in_fd])
        self.assertFalse(io.to_child)
        self.assertEqual(len(io.to_sandbox), backlog_size - 1)
        self.assertEqual(io.stop_reason, "sandbox_closed")

    def test_full_child_input_and_local_reply_queues_bound_esc_delay_despite_trickle_writes(self):
        for queue, stop_reason in (("child", "child_write_stall"), ("local", "sandbox_write_stall")):
            with self.subTest(queue=queue):
                now = [0.0]
                holder = t2c_holder.ClaudeT2cHolder(
                    _c2_holder_config(out_buf_high_water=8, write_stall_s=1.0), clock=lambda: now[0],
                )
                holder._init_done = True
                holder._set_turn_claim_open(True)
                io = t2c_holder._LoopIO(10, 11, 12, 13, 14, started_at=0.0, last_tick_at=0.0)
                if queue == "child":
                    io.enqueue_child(b"x" * 12, now[0])
                    blocked_fd = io.c_in_fd
                else:
                    io.enqueue_sandbox(b"x" * 12, now[0], local_reply=True)
                    blocked_fd = io.sandbox_wfd
                ticks = iter((0.75, 1.5))

                def select_trickle(reads, writes, _errors, _timeout):
                    self.assertNotIn(io.sandbox_rfd, reads)
                    self.assertIn(blocked_fd, writes)
                    now[0] = next(ticks)
                    return [], [blocked_fd], []

                with patch.object(t2c_holder.os, "write", return_value=1) as write:
                    holder._run_io_loop(io, select_fn=select_trickle, poll_timeout_s=0.05)
                self.assertEqual(write.call_count, 2)
                self.assertEqual(holder._outcome.exit_reason, stop_reason)

    def test_pending_credential_verdict_bounds_the_esc_delay(self):
        now = [1.0]
        holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config(), clock=lambda: now[0])
        holder._enter_verdict_pending("synthetic-pending-prefix", block_index=0, field="text", now=now[0])
        io = t2c_holder._LoopIO(10, 11, 12, 13, 14, started_at=now[0], last_tick_at=now[0])

        def select_at_deadline(reads, _writes, _errors, _timeout):
            self.assertNotIn(io.sandbox_rfd, reads)
            self.assertIn(io.c_out_fd, reads)
            now[0] += t2c_holder.VERDICT_PENDING_TIMEOUT_S + 0.01
            return [], [], []

        with self.assertRaises(t2c_launch.T2cRefusal) as pending_timeout:
            holder._run_io_loop(io, select_fn=select_at_deadline, poll_timeout_s=0.05)
        self.assertEqual(pending_timeout.exception.code, "credential_shape_leaked")
        self.assertEqual(pending_timeout.exception.field, "verdict_pending_timeout")
        self.assertIsNone(holder._verdict_pending_token)

    def test_m1d_e0_normal_same_foreign_and_shell_esc_foreign(self):
        # 1. Long-lived mode (exit_after_normal_result=False): Esc -> result(interrupted) stays alive -> next user + late reply dropped.
        now = [100.0]
        claims, rechecks, settles = [], [], []
        h = t2c_holder.ClaudeT2cHolder(
            _c2_holder_config(exit_after_normal_result=False),
            clock=lambda: now[0],
            on_turn_claim=claims.append,
            on_mid_dispatch_recheck=rechecks.append,
            on_turn_settle=lambda res, ok: settles.append((res.get("stop_reason"), ok)),
        )
        child_out, sbox_out = [], []
        _c2_handshake_primary(h, child_out, sbox_out)
        self.assertTrue(h.process_sandbox_line(_c2_user_line("turn1"), write_child=child_out.append, write_sandbox=sbox_out.append))
        self.assertTrue(h.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_request", "request_id": "tc1",
                "request": {"subtype": "mcp_message", "server_name": "opencode",
                            "message": {"jsonrpc": "2.0", "id": 101, "method": "tools/call", "params": {"name": "read"}}},
            }),
            write_child=child_out.append, write_sandbox=sbox_out.append,
        ))
        self.assertTrue(h.process_sandbox_line(
            t2c_protocol.encode_t2c_line({"type": "control_request", "request_id": "int1", "request": {"subtype": "interrupt"}}),
            write_child=child_out.append, write_sandbox=sbox_out.append,
        ))
        self.assertTrue(h.process_child_line(
            t2c_protocol.encode_t2c_line({"type": "control_response", "response": {"subtype": "success", "request_id": "int1", "response": {}}}),
            write_child=child_out.append, write_sandbox=sbox_out.append,
        ))
        # Interrupted result MUST keep process alive under (e0) (M1d rule)!
        self.assertTrue(h.process_child_line(
            t2c_protocol.encode_t2c_line({"type": "result", "subtype": "error_during_execution", "is_error": True, "stop_reason": "interrupted", "session_id": _C2_HOLDER_SID}),
            write_child=child_out.append, write_sandbox=sbox_out.append,
        ))
        self.assertFalse(h.check_post_interrupt_timeout())
        now[0] = 100.5
        self.assertTrue(h.process_sandbox_line(_c2_user_line("turn2"), write_child=child_out.append, write_sandbox=sbox_out.append))
        # Late "Cancelled by user." arrives 0.08ms later -> dropped with zero strike, never written to child!
        before_late = len(child_out)
        self.assertTrue(h.process_sandbox_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_response", "response": {"subtype": "success", "request_id": "tc1", "response": {
                    "mcp_response": {"jsonrpc": "2.0", "id": 101, "result": {"content": [{"type": "text", "text": "Cancelled by user."}], "isError": True}},
                }},
            }),
            write_child=child_out.append, write_sandbox=sbox_out.append,
        ))
        self.assertEqual(len(child_out), before_late)
        # Normal result keeps long-lived holder alive; with exit_after_normal_result=True it exits cleanly
        self.assertTrue(h.process_child_line(
            t2c_protocol.encode_t2c_line({"type": "result", "subtype": "success", "is_error": False, "stop_reason": "end_turn", "session_id": _C2_HOLDER_SID}),
            write_child=child_out.append, write_sandbox=sbox_out.append,
        ))
        self.assertEqual(claims, ["user", "user"])
        self.assertEqual(settles, [("interrupted", True), ("end_turn", True)])

        # 2. M1d e0_normal_foreign & pt4 (shell Esc -> foreign account): ZERO user frames reach old account!
        for mode in ("after_interrupt", "after_parked_shell"):
            h2 = t2c_holder.ClaudeT2cHolder(_c2_holder_config(exit_after_normal_result=False), clock=lambda: now[0])
            c2, s2 = [], []
            _c2_handshake_primary(h2, c2, s2)
            h2.process_sandbox_line(_c2_user_line("t1"), write_child=c2.append, write_sandbox=s2.append)
            h2.process_child_line(
                t2c_protocol.encode_t2c_line({
                    "type": "control_request", "request_id": "tc_s",
                    "request": {"subtype": "mcp_message", "server_name": "opencode",
                                "message": {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "read"}}},
                }),
                write_child=c2.append, write_sandbox=s2.append,
            )
            if mode == "after_interrupt":
                h2.process_sandbox_line(
                    t2c_protocol.encode_t2c_line({"type": "control_request", "request_id": "i2", "request": {"subtype": "interrupt"}}),
                    write_child=c2.append, write_sandbox=s2.append,
                )
                h2.process_child_line(
                    t2c_protocol.encode_t2c_line({"type": "result", "subtype": "error_during_execution", "is_error": True, "stop_reason": "interrupted", "session_id": _C2_HOLDER_SID}),
                    write_child=c2.append, write_sandbox=s2.append,
                )
            before_sw = len(c2)
            keep_going = h2.process_sandbox_line(
                t2c_protocol.encode_t2c_line({"type": "control_request", "request_id": "sm1", "request": {"subtype": "set_model", "model": _C2_OPAQUE_PERSONAL}}),
                write_child=c2.append, write_sandbox=s2.append,
            )
            self.assertFalse(keep_going)
            self.assertEqual(len(c2), before_sw)
            err_reply = json.loads(s2[-1])
            self.assertEqual(err_reply["response"]["error"], "Switched to Claude (personal). Please send your message again.")

    def test_holder_controls_hooks_parked_priority_next_can_use_tool_and_refusals(self):
        now = [50.0]
        claims, rechecks = [], []
        h = t2c_holder.ClaudeT2cHolder(
            _c2_holder_config(exit_after_normal_result=False),
            clock=lambda: now[0],
            on_turn_claim=claims.append,
            on_mid_dispatch_recheck=rechecks.append,
        )
        c, s = [], []
        _c2_handshake_primary(h, c, s)
        # Drop-listed system subtype returns True without writing sandbox
        before_s = len(s)
        self.assertTrue(h.process_child_line(t2c_protocol.encode_t2c_line({"type": "system", "subtype": "status"}), write_child=c.append, write_sandbox=s.append))
        self.assertEqual(len(s), before_s)
        # Item 7: interrupt with NO open turn does NOT latch _interrupt_in_flight
        h_idle_int = t2c_holder.ClaudeT2cHolder(_c2_holder_config(exit_after_normal_result=True), clock=lambda: now[0])
        ci, si = [], []
        _c2_handshake_primary(h_idle_int, ci, si)
        h_idle_int.process_sandbox_line(
            t2c_protocol.encode_t2c_line({"type": "control_request", "request_id": "i_idle", "request": {"subtype": "interrupt"}}),
            write_child=ci.append, write_sandbox=si.append,
        )
        self.assertFalse(h_idle_int._interrupt_in_flight)
        self.assertFalse(h_idle_int.process_child_line(
            t2c_protocol.encode_t2c_line({"type": "result", "subtype": "success", "is_error": False, "stop_reason": "end_turn", "session_id": _C2_HOLDER_SID}),
            write_child=ci.append, write_sandbox=si.append,
        ))
        self.assertTrue(h.process_sandbox_line(t2c_protocol.encode_t2c_line({"type": "keep_alive"}), write_child=c.append, write_sandbox=s.append))
        self.assertTrue(h.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_request", "request_id": "hk_pre",
                "request": {
                    "subtype": "hook_callback", "callback_id": "hook_0", "tool_use_id": "tu1",
                    "input": {
                        "session_id": _C2_HOLDER_SID, "cwd": "/host/work", "hook_event_name": "PreToolUse",
                        "tool_name": "mcp__opencode__read", "tool_input": {"path": "/home/app/a"}, "tool_use_id": "tu1",
                    },
                },
            }),
            write_child=c.append, write_sandbox=s.append,
        ))
        self.assertTrue(h.process_sandbox_line(
            t2c_protocol.encode_t2c_line({"type": "control_cancel_request", "request_id": "hk_pre"}),
            write_child=c.append, write_sandbox=s.append,
        ))
        # M1c Path B: active tools/call + user(priority="next") claims ZERO extra turns; tool reply triggers 1 recheck
        h._turn_claim_open = True
        self.assertTrue(h.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_request", "request_id": "tc_b",
                "request": {"subtype": "mcp_message", "server_name": "opencode",
                            "message": {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "read"}}},
            }),
            write_child=c.append, write_sandbox=s.append,
        ))
        # Also test notifications/cancelled path through holder
        self.assertTrue(h.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_request", "request_id": "tc_c",
                "request": {"subtype": "mcp_message", "server_name": "opencode",
                            "message": {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "read"}}},
            }),
            write_child=c.append, write_sandbox=s.append,
        ))
        self.assertTrue(h.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_request", "request_id": "nc_c",
                "request": {"subtype": "mcp_message", "server_name": "opencode",
                            "message": {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 8}}},
            }),
            write_child=c.append, write_sandbox=s.append,
        ))
        self.assertTrue(h.process_sandbox_line(_c2_user_line("queued", priority="next"), write_child=c.append, write_sandbox=s.append))
        self.assertEqual(claims, [])
        self.assertTrue(h.process_sandbox_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_response", "response": {"subtype": "success", "request_id": "tc_b", "response": {
                    "mcp_response": {"jsonrpc": "2.0", "id": 7, "result": {"content": [{"type": "text", "text": "err"}], "isError": True}},
                }},
            }),
            write_child=c.append, write_sandbox=s.append,
        ))
        self.assertEqual(rechecks, ["mid_dispatch_reply"])
        # Also cover tools/call reply when on_mid_dispatch_recheck is None
        h_no_cb = t2c_holder.ClaudeT2cHolder(_c2_holder_config(exit_after_normal_result=False), clock=lambda: now[0])
        c_nc, s_nc = [], []
        _c2_handshake_primary(h_no_cb, c_nc, s_nc)
        h_no_cb.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_request", "request_id": "tc_nc",
                "request": {"subtype": "mcp_message", "server_name": "opencode",
                            "message": {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "read"}}},
            }),
            write_child=c_nc.append, write_sandbox=s_nc.append,
        )
        self.assertTrue(h_no_cb.process_sandbox_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_response", "response": {"subtype": "success", "request_id": "tc_nc", "response": {
                    "mcp_response": {"jsonrpc": "2.0", "id": 11, "result": {"content": [{"type": "text", "text": "ok"}], "isError": False}},
                }},
            }),
            write_child=c_nc.append, write_sandbox=s_nc.append,
        ))
        # Warm 1-instance normal result returns True (stays alive!)
        self.assertTrue(h.process_child_line(
            t2c_protocol.encode_t2c_line({"type": "stream_event", "session_id": _C2_HOLDER_SID, "event": {"type": "ping"}}),
            write_child=c.append, write_sandbox=s.append,
        ))
        self.assertTrue(h.process_child_line(
            t2c_protocol.encode_t2c_line({"type": "result", "subtype": "success", "is_error": False, "stop_reason": "end_turn", "session_id": _C2_HOLDER_SID}),
            write_child=c.append, write_sandbox=s.append,
        ))

        # Refusal branches: duplicate init, invalid cancel, disallowed frame, bad child ctrl resp, disallowed child frame, can_use_tool local deny
        for bad_sbox in (
            _c2_init_req("init_dup"),
            t2c_protocol.encode_t2c_line({"type": "control_cancel_request", "request_id": 123}),
            t2c_protocol.encode_t2c_line({"type": "update_environment_variables"}),
        ):
            with self.assertRaises(t2c_launch.T2cRefusal):
                h.process_sandbox_line(bad_sbox, write_child=c.append, write_sandbox=s.append)
        for bad_child in (
            t2c_protocol.encode_t2c_line({"type": "control_response", "response": {"subtype": "success", "request_id": 1}}),
            t2c_protocol.encode_t2c_line({"type": "control_cancel_request", "request_id": "x", "extra": 1}),
        ):
            with self.assertRaises(t2c_launch.T2cRefusal):
                h.process_child_line(bad_child, write_child=c.append, write_sandbox=s.append)
        # Quota telemetry is consumed by the holder and never forwarded in either direction.
        before_s_info, before_c_info = len(s), len(c)
        info_frames = h._budget.turn_frames_to_sandbox
        self.assertTrue(h.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "rate_limit_event", "session_id": _C2_HOLDER_SID,
                "rate_limit_info": {"status": "rejected", "rateLimitType": "five_hour", "resetsAt": 100_000},
            }),
            write_child=c.append, write_sandbox=s.append,
        ))
        self.assertEqual(len(s), before_s_info)
        self.assertEqual(len(c), before_c_info)
        self.assertEqual(h._budget.turn_frames_to_sandbox, info_frames + 1)
        self.assertNotIn("rate_limit_event", h._outcome.dropped_info_types)
        before_c = len(c)
        with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
            h.process_child_line(
                t2c_protocol.encode_t2c_line({"type": "control_request", "request_id": "cu1", "request": {"subtype": "can_use_tool"}}),
                write_child=c.append, write_sandbox=s.append,
            )
        self.assertEqual(ctx.exception.code, "can_use_tool_refused")
        self.assertEqual(json.loads(c[-1])["response"]["response"]["behavior"], "deny")
        self.assertEqual(len(c), before_c + 1)
        # General P2-1: OSError while sending local can_use_tool deny still raises can_use_tool_refused
        with self.assertRaises(t2c_launch.T2cRefusal) as ctx_bp:
            h.process_child_line(
                t2c_protocol.encode_t2c_line({"type": "control_request", "request_id": "cu2", "request": {"subtype": "can_use_tool"}}),
                write_child=lambda _b: (_ for _ in ()).throw(BrokenPipeError("gone")), write_sandbox=s.append,
            )
        self.assertEqual(ctx_bp.exception.code, "can_use_tool_refused")

        # Side-call probe init + pre-init error result + post-interrupt wait timeout (long-lived mode)
        h_probe = t2c_holder.ClaudeT2cHolder(
            _c2_holder_config(tools_enabled=False, exit_after_normal_result=False),
            clock=lambda: now[0],
        )
        # Security P1-2: pre-initialize sandbox frames (user, set_model) & pre-init child frames refused!
        with self.assertRaises(t2c_launch.T2cRefusal) as ctx_pi1:
            h_probe.process_sandbox_line(_c2_user_line("too early"), write_child=c.append, write_sandbox=s.append)
        self.assertEqual(ctx_pi1.exception.code, "sandbox_frame_before_initialize")
        with self.assertRaises(t2c_launch.T2cRefusal) as ctx_pi2:
            h_probe.process_sandbox_line(
                t2c_protocol.encode_t2c_line({"type": "control_request", "request_id": "sm_early", "request": {"subtype": "set_model", "model": _C2_OPAQUE_OPUS}}),
                write_child=c.append, write_sandbox=s.append,
            )
        self.assertEqual(ctx_pi2.exception.code, "sandbox_control_before_initialize")
        with self.assertRaises(t2c_launch.T2cRefusal) as ctx_si:
            h_probe.process_child_line(
                t2c_protocol.encode_t2c_line({
                    "type": "system", "subtype": "init", "uuid": _C2_SYS_UUID, "session_id": _C2_HOLDER_SID,
                    "cwd": "/host", "tools": [], "mcp_servers": [], "model": _C2_REAL_SONNET,
                    "permissionMode": "default", "slash_commands": [], "plugins": [], "skills": [],
                    "apiKeySource": "none", "claude_code_version": "2.1.257",
                }),
                write_child=c.append, write_sandbox=s.append,
            )
        self.assertEqual(ctx_si.exception.code, "system_init_before_initialize")
        h_probe.process_sandbox_line(
            t2c_protocol.encode_t2c_line({"type": "control_request", "request_id": "p1", "request": {"subtype": "initialize", "systemPrompt": [""], "skills": []}}),
            write_child=c.append, write_sandbox=s.append,
        )
        # Holder refuses initialize reply if remote control is not explicitly False or permission mode != default
        for bad_init_override, exp_init_code in (
            ({"remote_control_available": True}, "remote_control_not_disabled"),
            ({"remote_control_auto_enable": None}, "remote_control_not_disabled"),
            ({"ide_rc_auto_enable_gate": True}, "remote_control_not_disabled"),
            ({"current_permission_mode": "dontAsk"}, "unexpected_permission_mode"),
        ):
            bad_body = {
                "commands": [], "agents": [],
                "account": {"apiProvider": "firstParty", "subscriptionType": "Claude Max"},
                "claude_code_version": "2.1.257",
                "remote_control_available": False, "remote_control_auto_enable": False,
                "ide_rc_auto_enable_gate": False, "current_permission_mode": "default",
                **bad_init_override,
            }
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx_bi:
                h_probe.process_child_line(
                    t2c_protocol.encode_t2c_line({"type": "control_response", "response": {"subtype": "success", "request_id": "p1", "response": bad_body}}),
                    write_child=c.append, write_sandbox=s.append,
                )
            self.assertEqual(ctx_bi.exception.code, exp_init_code)
        h_probe.process_child_line(_c2_init_resp("p1"), write_child=c.append, write_sandbox=s.append)
        # Holder refuses system/init with permissionMode="dontAsk" (exact "default" only)
        with self.assertRaises(t2c_launch.T2cRefusal) as ctx_pm:
            h_probe.process_child_line(
                t2c_protocol.encode_t2c_line({
                    "type": "system", "subtype": "init", "uuid": _C2_SYS_UUID, "session_id": _C2_HOLDER_SID,
                    "cwd": "/host", "tools": [], "mcp_servers": [], "model": _C2_REAL_SONNET,
                    "permissionMode": "dontAsk", "slash_commands": [], "plugins": [], "skills": [],
                    "apiKeySource": "none", "claude_code_version": "2.1.257",
                }),
                write_child=c.append, write_sandbox=s.append,
            )
        self.assertEqual(ctx_pm.exception.code, "system_init_predicate_failed")
        # Before system/init passes: tools/call, hook_callback, stream_event, assistant, non-error result ALL refused!
        for bad_pre_child, exp_code in (
            ({"type": "control_request", "request_id": "tc_early", "request": {"subtype": "mcp_message", "server_name": "opencode", "message": {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read"}}}}, "mcp_call_before_init_predicate"),
            ({"type": "control_request", "request_id": "hk_early", "request": {"subtype": "hook_callback", "callback_id": "hook_0", "tool_use_id": "tu1", "input": {"session_id": _C2_HOLDER_SID, "cwd": "/host", "hook_event_name": "PreToolUse", "tool_name": "mcp__opencode__read", "tool_input": {}, "tool_use_id": "tu1"}}}, "hook_callback_before_init_predicate"),
            ({"type": "stream_event", "session_id": _C2_HOLDER_SID, "event": {"type": "ping"}}, "output_before_init_predicate"),
            ({"type": "assistant", "session_id": _C2_HOLDER_SID, "message": {"role": "assistant", "model": _C2_REAL_SONNET, "content": [{"type": "text", "text": "hi"}]}}, "output_before_init_predicate"),
            ({"type": "result", "subtype": "success", "is_error": False, "stop_reason": "end_turn", "session_id": _C2_HOLDER_SID}, "output_before_init_predicate"),
        ):
            with self.subTest(exp_code=exp_code), self.assertRaises(t2c_launch.T2cRefusal) as ctx_pre:
                h_probe.process_child_line(t2c_protocol.encode_t2c_line(bad_pre_child), write_child=c.append, write_sandbox=s.append)
            self.assertEqual(ctx_pre.exception.code, exp_code)
        # Pre-init is_error=True result (startup failure) returns False cleanly with conservative settlement & zero strike!
        pre_err_settles: list[bool] = []
        h_pre_err = t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=False), clock=lambda: now[0], on_turn_settle=lambda _r, ok: pre_err_settles.append(ok))
        h_pre_err.process_sandbox_line(_c2_init_req("pe1", with_mcp=False), write_child=c.append, write_sandbox=s.append)
        h_pre_err.process_child_line(_c2_init_resp("pe1"), write_child=c.append, write_sandbox=s.append)
        h_pre_err.process_sandbox_line(_c2_user_line("start"), write_child=c.append, write_sandbox=s.append)
        self.assertFalse(h_pre_err.process_child_line(
            t2c_protocol.encode_t2c_line({"type": "result", "subtype": "error_during_execution", "is_error": True, "errors": ["authentication_error"], "session_id": _C2_HOLDER_SID}),
            write_child=c.append, write_sandbox=s.append,
        ))
        self.assertEqual(h_pre_err._outcome.exit_reason, "pre_init_error_result")
        self.assertEqual(pre_err_settles, [False])
        h_pre_err_nocb = t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=False), clock=lambda: now[0])
        h_pre_err_nocb.process_sandbox_line(_c2_init_req("pe2", with_mcp=False), write_child=c.append, write_sandbox=s.append)
        h_pre_err_nocb.process_child_line(_c2_init_resp("pe2"), write_child=c.append, write_sandbox=s.append)
        h_pre_err_nocb.process_sandbox_line(_c2_user_line("start2"), write_child=c.append, write_sandbox=s.append)
        self.assertFalse(h_pre_err_nocb.process_child_line(
            t2c_protocol.encode_t2c_line({"type": "result", "subtype": "error_during_execution", "is_error": True, "errors": ["api_error"], "session_id": _C2_HOLDER_SID}),
            write_child=c.append, write_sandbox=s.append,
        ))
        h_pre_err_idle = t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=False), clock=lambda: now[0])
        h_pre_err_idle.process_sandbox_line(_c2_init_req("pe3", with_mcp=False), write_child=c.append, write_sandbox=s.append)
        h_pre_err_idle.process_child_line(_c2_init_resp("pe3"), write_child=c.append, write_sandbox=s.append)
        self.assertFalse(h_pre_err_idle.process_child_line(
            t2c_protocol.encode_t2c_line({"type": "result", "subtype": "error_during_execution", "is_error": True, "errors": ["api_error"], "session_id": _C2_HOLDER_SID}),
            write_child=c.append, write_sandbox=s.append,
        ))
        # Probe with system/init passed -> interrupted result arms post_interrupt_deadline
        h_probe.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "system", "subtype": "init", "uuid": _C2_SYS_UUID, "session_id": _C2_HOLDER_SID,
                "cwd": "/host", "tools": [], "mcp_servers": [], "model": _C2_REAL_SONNET,
                "permissionMode": "default", "slash_commands": [], "plugins": [], "skills": [],
                "apiKeySource": "none", "claude_code_version": "2.1.257",
            }),
            write_child=c.append, write_sandbox=s.append,
        )
        # Second system/init on next turn re-checks frozen tools cleanly
        h_probe.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "system", "subtype": "init", "uuid": _C2_SYS_UUID, "session_id": _C2_HOLDER_SID,
                "cwd": "/host", "tools": [], "mcp_servers": [], "model": _C2_REAL_SONNET,
                "permissionMode": "default", "slash_commands": [], "plugins": [], "skills": [],
                "apiKeySource": "none", "claude_code_version": "2.1.257",
            }),
            write_child=c.append, write_sandbox=s.append,
        )
        h_probe.process_child_line(
            t2c_protocol.encode_t2c_line({"type": "result", "subtype": "error_during_execution", "is_error": True, "stop_reason": "interrupted", "session_id": _C2_HOLDER_SID}),
            write_child=c.append, write_sandbox=s.append,
        )
        now[0] += 500.0
        self.assertTrue(h_probe.check_post_interrupt_timeout())

        # Security P1-3: refusal during an active parked tools/call MUST settle the open turn claim ONCE!
        parked_settles: list[bool] = []
        h_park = t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=True), clock=lambda: now[0], on_turn_settle=lambda _r, ok: parked_settles.append(ok))
        cp, sp = [], []
        _c2_handshake_primary(h_park, cp, sp)
        h_park.process_sandbox_line(_c2_user_line("run tool"), write_child=cp.append, write_sandbox=sp.append)
        h_park.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_request", "request_id": "tc_park",
                "request": {"subtype": "mcp_message", "server_name": "opencode",
                            "message": {"jsonrpc": "2.0", "id": 50, "method": "tools/call", "params": {"name": "read"}}},
            }),
            write_child=cp.append, write_sandbox=sp.append,
        )
        self.assertTrue(h_park._turn_claim_open)
        h_park.handle_refusal(t2c_launch.T2cRefusal("boom"), kill_child=lambda: None, write_sandbox=sp.append)
        self.assertEqual(parked_settles, [False])
        self.assertFalse(h_park._turn_claim_open)

    def test_text_only_account_answers_when_opencode_declares_its_tools(self):
        holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=False))
        to_child, to_sandbox = [], []
        channels = {"write_child": to_child.append, "write_sandbox": to_sandbox.append}
        holder.process_sandbox_line(_c2_init_req(), **channels)
        request = json.loads(to_child[0])["request"]
        self.assertNotIn("sdkMcpServers", request)
        self.assertNotIn("sdkMcpServerManifests", request)
        holder.process_child_line(_c2_init_resp(), **channels)
        holder.process_sandbox_line(_c2_user_line("hello"), **channels)
        started = {
            "type": "system", "subtype": "init", "uuid": _C2_SYS_UUID, "session_id": _C2_HOLDER_SID,
            "cwd": "/host", "tools": [], "mcp_servers": [], "model": _C2_REAL_SONNET, "permissionMode": "default",
            "slash_commands": [], "plugins": [], "skills": [], "apiKeySource": "none", "claude_code_version": "2.1.257",
        }
        holder.process_child_line(t2c_protocol.encode_t2c_line(started), **channels)
        shown = json.loads(to_sandbox[-1])
        self.assertEqual((shown["tools"], shown["mcp_servers"]), ([], [{"name": "opencode", "status": "connected"}]))
        # Claude itself never got the server, so a call to it is refused.
        call = {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "read"}}
        with self.assertRaises(t2c_launch.T2cRefusal):
            holder.process_child_line(t2c_protocol.encode_t2c_line({
                "type": "control_request", "request_id": "m1",
                "request": {"subtype": "mcp_message", "server_name": "opencode", "message": call},
            }), **channels)

    def test_claude_without_a_server_never_reaches_the_one_of_opencode(self):
        hooks = json.loads(_c2_init_req())["request"]["hooks"]
        side_call = {"subtype": "initialize", "hooks": hooks, "systemPrompt": "Write a title", "skills": []}
        probe = {"subtype": "initialize", "systemPrompt": [""], "skills": []}

        def frame(request):
            return t2c_protocol.encode_t2c_line({"type": "control_request", "request_id": "init_1", "request": request})

        starts = {
            "text only": (False, _c2_init_req()),
            "nothing declared": (True, _c2_init_req(with_mcp=False)),
            "side call": (True, frame(side_call)),
            "probe": (True, frame(probe)),
            "with tools": (True, _c2_init_req()),
        }
        messages = {
            "initialize": {"id": 5, "params": {
                "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "claude-code", "version": "2.1.257"},
            }},
            "notifications/initialized": {},
            "tools/list": {"id": 5},
            "ping": {"id": 5},
        }
        for (name, (tools_enabled, start)), (method, rest), started in itertools.product(
            starts.items(), messages.items(), (False, True),
        ):
            if name == "with tools" and started and method == "tools/list":
                continue  # A list after the start is refused for every account.
            with self.subTest(start=name, method=method, started=started):
                holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=tools_enabled))
                to_child, to_sandbox = [], []
                channels = {"write_child": to_child.append, "write_sandbox": to_sandbox.append}
                holder.process_sandbox_line(start, **channels)
                holder.process_child_line(_c2_init_resp(), **channels)
                if started:
                    holder._correlator.mark_init_predicate_passed(tools=frozenset(), manifest_tools=None)
                to_child.clear()
                to_sandbox.clear()
                request = t2c_protocol.encode_t2c_line({
                    "type": "control_request", "request_id": "m1",
                    "request": {
                        "subtype": "mcp_message", "server_name": "opencode",
                        "message": {"jsonrpc": "2.0", "method": method, **rest},
                    },
                })
                if name == "with tools":
                    holder.process_child_line(request, **channels)
                    self.assertEqual(json.loads(to_sandbox[0])["request"]["message"]["method"], method)
                    continue
                with self.assertRaises(t2c_launch.T2cRefusal) as caught:
                    holder.process_child_line(request, **channels)
                self.assertEqual(caught.exception.code, "mcp_message_without_server")
                tools = {"tools": [{"name": "read", "description": "Read a file", "inputSchema": {"type": "object"}}]}
                reply = {"jsonrpc": "2.0", "id": 5, "result": tools}
                with self.assertRaises(t2c_launch.T2cRefusal):
                    holder.process_sandbox_line(t2c_protocol.encode_t2c_line({
                        "type": "control_response",
                        "response": {"subtype": "success", "request_id": "m1", "response": {"mcp_response": reply}},
                    }), **channels)
                self.assertEqual((to_child, to_sandbox), ([], []))

    def test_refused_initialize_without_a_usable_id_gets_no_answer(self):
        for request_id in (None, 7, "", "x" * 5000):
            holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config())
            frame = {**json.loads(_c2_init_req()), "request_id": request_id}
            with self.subTest(request_id=str(request_id)[:8]), self.assertRaises(t2c_launch.T2cRefusal) as caught:
                holder.process_sandbox_line(
                    t2c_protocol.encode_t2c_line(frame), write_child=self.fail, write_sandbox=self.fail,
                )
            lines = []
            holder.handle_refusal(caught.exception, kill_child=lambda: None, write_sandbox=lines.append)
            self.assertEqual([json.loads(line)["type"] for line in lines], ["holder_error"])

    def test_real_subprocess_fake_claude_replay_and_refusal_and_timeout(self):
        fake_script = f"""
import json, sys
sys.stderr.write("HOST_STDERR_SECRET_MARKER\\n")
sys.stderr.flush()
for line in sys.stdin:
    msg = json.loads(line)
    t = msg.get("type")
    if t == "control_request" and msg["request"]["subtype"] == "initialize":
        sys.stdout.write(json.dumps({{
            "type": "control_response",
            "response": {{"subtype": "success", "request_id": msg["request_id"], "response": {{
                "commands": [], "agents": [],
                "account": {{"apiProvider": "firstParty", "subscriptionType": "Claude Max"}},
                "claude_code_version": "2.1.257",
                "remote_control_available": False,
                "remote_control_auto_enable": False,
                "ide_rc_auto_enable_gate": False,
                "current_permission_mode": "default",
            }}}},
        }}) + "\\n")
        sys.stdout.flush()
    elif t == "user":
        mode = msg["message"]["content"][0]["text"]
        if mode == "CRASH":
            sys.exit(2)
        if mode == "INTERRUPT_ONLY":
            sys.stdout.write(json.dumps({{
                "type": "assistant", "session_id": "{_C2_HOLDER_SID}",
                "message": {{"id": "msg_late_esc", "role": "assistant", "model": "{_C2_REAL_SONNET}",
                            "stop_reason": "end_turn", "usage": {{"input_tokens": 12, "output_tokens": 3}}}},
            }}) + "\\n")
            sys.stdout.write(json.dumps({{
                "type": "result", "subtype": "success", "is_error": False,
                "stop_reason": "interrupted", "session_id": "{_C2_HOLDER_SID}",
            }}) + "\\n")
            sys.stdout.flush()
            continue
        sys.stdout.write(json.dumps({{
            "type": "system", "subtype": "init", "uuid": "{_C2_SYS_UUID}", "session_id": "{_C2_HOLDER_SID}",
            "cwd": "/host", "tools": [], "mcp_servers": [], "model": "{_C2_REAL_SONNET}",
            "permissionMode": "default", "slash_commands": [], "plugins": [], "skills": [],
            "apiKeySource": "none", "claude_code_version": "2.1.257",
        }}) + "\\n")
        sys.stdout.write(json.dumps({{
            "type": "result", "subtype": "success", "is_error": False, "stop_reason": "end_turn",
            "result": "ok", "session_id": "{_C2_HOLDER_SID}",
        }}) + "\\n")
        sys.stdout.flush()
"""
        # 1. Clean end-to-end replay under (e0) in REAL CLI order (initialize -> reply -> user -> system/init -> result) + stderr isolated
        s_in_r, s_in_w = os.pipe()
        s_out_r, s_out_w = os.pipe()
        proc = subprocess.Popen(
            [sys.executable, "-u", "-c", fake_script],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            def _send_turn_after_init():
                os.write(s_in_w, _c2_init_req(with_mcp=False))
                buf = b""
                while b"\n" not in buf:
                    buf += os.read(s_out_r, 4096)
                os.write(s_in_w, _c2_user_line("hello"))
                return buf

            init_buf_holder: list[bytes] = []
            import threading
            driver = threading.Thread(target=lambda: init_buf_holder.append(_send_turn_after_init()), daemon=True)
            driver.start()
            h = t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=False, exit_after_normal_result=True))
            outcome = h.run_subprocess_session(proc, sandbox_rfd=s_in_r, sandbox_wfd=s_out_w)
            driver.join(timeout=2.0)
            os.close(s_in_w)
            os.close(s_out_w)
            sandbox_received = (init_buf_holder[0] if init_buf_holder else b"") + os.read(s_out_r, 65_536)
        finally:
            os.close(s_in_r)
            os.close(s_out_r)
        self.assertEqual(outcome.exit_reason, "e0_normal_result_exit")
        self.assertEqual(outcome.turns_settled, 1)
        self.assertIn(b"HOST_STDERR_SECRET_MARKER", h.stderr_snapshot)
        self.assertNotIn(b"HOST_STDERR_SECRET_MARKER", sandbox_received)

        # 2. Refusal on sandbox violation while call in flight -> kills child, settles ambiguous, answers the
        #    initialize request (OpenCode shows that text) and emits the typed error
        s_in_r, s_in_w = os.pipe()
        s_out_r, s_out_w = os.pipe()
        proc2 = subprocess.Popen(
            [sys.executable, "-u", "-c", fake_script],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        killed, settled = [], []
        try:
            refused_init = json.loads(_c2_init_req(with_mcp=True))
            refused_init["request"]["skills"] = ["unexpected"]
            os.write(s_in_w, t2c_protocol.encode_t2c_line(refused_init))
            h2 = t2c_holder.ClaudeT2cHolder(
                _c2_holder_config(tools_enabled=False),
                on_turn_settle=lambda res, ok: settled.append(ok),
            )
            h2._turn_claim_open = True
            out2 = h2.run_subprocess_session(
                proc2, sandbox_rfd=s_in_r, sandbox_wfd=s_out_w,
                kill_fn=lambda: (killed.append(True), proc2.kill()),
            )
            os.close(s_in_w)
            os.close(s_out_w)
            err_bytes = os.read(s_out_r, 65_536)
        finally:
            os.close(s_in_r)
            os.close(s_out_r)
        self.assertEqual(out2.exit_reason, "refused")
        self.assertEqual(killed, [True])
        self.assertEqual(settled, [False])
        answer, typed = (json.loads(line) for line in err_bytes.splitlines())
        self.assertEqual((answer["response"]["subtype"], answer["response"]["request_id"]), ("error", "init_1"))
        self.assertIn("disallowed_skills", answer["response"]["error"])
        self.assertEqual((typed["type"], typed["code"]), ("holder_error", "disallowed_skills"))

        # 3. Child crash while call in flight -> child_exited settles ambiguous cleanly
        s_in_r, s_in_w = os.pipe()
        s_out_r, s_out_w = os.pipe()
        proc3 = subprocess.Popen(
            [sys.executable, "-u", "-c", fake_script],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        settled3 = []
        try:
            h3 = t2c_holder.ClaudeT2cHolder(
                _c2_holder_config(tools_enabled=False),
                on_turn_settle=lambda res, ok: settled3.append(ok),
            )
            h3._init_done = True
            os.write(s_in_w, _c2_user_line("CRASH"))
            out3 = h3.run_subprocess_session(proc3, sandbox_rfd=s_in_r, sandbox_wfd=s_out_w)
            os.close(s_in_w)
            os.close(s_out_w)
            os.read(s_out_r, 65_536)
        finally:
            os.close(s_in_r)
            os.close(s_out_r)
        self.assertEqual(out3.exit_reason, "child_exited")
        self.assertEqual(settled3, [False])

        # 4. Deterministic fake-clock + fake-select post-interrupt wait timeout (long-lived mode; zero hold!)
        now = [10.0]
        s_in_r, s_in_w = os.pipe()
        s_out_r, s_out_w = os.pipe()
        proc4 = subprocess.Popen(
            [sys.executable, "-u", "-c", fake_script],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        settled4 = []
        tripped = [False]
        h4 = t2c_holder.ClaudeT2cHolder(
            _c2_holder_config(tools_enabled=False, exit_after_normal_result=False),
            clock=lambda: now[0],
            on_turn_settle=lambda res, ok: settled4.append(ok),
        )

        def _fake_select(rlist, wlist, xlist, timeout):
            if not tripped[0] and h4._post_interrupt_deadline is not None:
                tripped[0] = True
                now[0] = h4._post_interrupt_deadline + 1.0
                return [], [], []
            return select.select(rlist, wlist, xlist, timeout)

        try:
            os.write(s_in_w, _c2_user_line("INTERRUPT_ONLY"))
            h4._init_done = True
            h4._correlator.mark_init_predicate_passed(tools=frozenset(), manifest_tools=None)
            out4 = h4.run_subprocess_session(proc4, sandbox_rfd=s_in_r, sandbox_wfd=s_out_w, select_fn=_fake_select)
            os.close(s_in_w)
            os.close(s_out_w)
            os.read(s_out_r, 65_536)
        finally:
            os.close(s_in_r)
            os.close(s_out_r)
        self.assertEqual(out4.exit_reason, "post_interrupt_wait_timeout")
        self.assertEqual(settled4, [True])

        # 5. Sandbox foreign set_model causes clean break from sandbox_rfd path
        s_in_r, s_in_w = os.pipe()
        s_out_r, s_out_w = os.pipe()
        proc5 = subprocess.Popen(
            [sys.executable, "-u", "-c", fake_script],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            os.write(s_in_w, t2c_protocol.encode_t2c_line({"type": "control_request", "request_id": "sm_f", "request": {"subtype": "set_model", "model": _C2_OPAQUE_PERSONAL}}))
            h5 = t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=False))
            h5._init_done = True
            out5 = h5.run_subprocess_session(proc5, sandbox_rfd=s_in_r, sandbox_wfd=s_out_w)
            os.close(s_in_w)
            os.close(s_out_w)
            os.read(s_out_r, 65_536)
        finally:
            os.close(s_in_r)
            os.close(s_out_r)
        self.assertEqual(out5.exit_reason, "foreign_set_model_exit")

        # 6. _drain_buffer_lines overflow, non-blocking helpers, mandatory unit stop_fn, and BrokenPipe in handle_refusal
        h6 = t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=False))
        with patch.object(t2c_holder, "MAX_LINE_BYTES", 8):
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
                t2c_holder._drain_buffer_lines(bytearray(b"x" * 16), direction="sandbox_to_holder", handler=lambda _ln: True)
        self.assertEqual(ctx.exception.code, "line_size_invalid")
        seen = []
        self.assertTrue(t2c_holder._drain_buffer_lines(bytearray(b'{"type":"keep_alive"}\n'), direction="sandbox_to_holder", handler=lambda ln: (seen.append(ln), True)[1]))
        self.assertEqual(seen, [b'{"type":"keep_alive"}\n'])

        # _read_nonblocking & _flush_nonblocking error/EAGAIN branches
        r_nb, w_nb = os.pipe()
        os.set_blocking(r_nb, False)
        os.set_blocking(w_nb, False)
        try:
            self.assertEqual(t2c_holder._read_nonblocking(r_nb, 16), (b"", False))
            os.close(r_nb)
            self.assertEqual(t2c_holder._read_nonblocking(r_nb, 16), (b"", True))
            self.assertEqual(t2c_holder._flush_nonblocking(w_nb, bytearray(b"abc")), (False, False))
        finally:
            os.close(w_nb)
        with patch.object(t2c_holder.os, "write", side_effect=BlockingIOError):
            self.assertEqual(t2c_holder._flush_nonblocking(1, bytearray(b"a")), (True, False))

        # Mandatory kill_fn when namespace_plan is bound (Item 6)
        dummy_plan = t2c_namespace.T2cNamespacePlan(
            unit=t2c_namespace.reserve_t2c_unit(), description="d", argv=(),
            workspace_dir=Path("/tmp"), managed_settings_dir=Path("/tmp"),
            etc_dir=Path("/tmp"), scratch_dir=Path("/tmp"),
            config_lock_path=Path("/tmp/l"), post_execve_dumpable_note="n",
        )
        with self.assertRaises(t2c_launch.T2cRefusal) as ctx_ns:
            h6.run_subprocess_session(None, sandbox_rfd=0, sandbox_wfd=1, namespace_plan=dummy_plan)  # type: ignore[arg-type]
        self.assertEqual(ctx_ns.exception.code, "missing_unit_stop_fn")

        def _broken_write(_data: bytes) -> None:
            raise BrokenPipeError("closed")

        out_bp = h6.handle_refusal(t2c_launch.T2cRefusal("boom"), kill_child=lambda: None, write_sandbox=_broken_write)
        self.assertEqual(out_bp.exit_reason, "refused")

        # 7. Per-model-call budget resets cleanly on message_start (and handles non-dict stream event)
        budget7 = t2c_protocol.StreamByteBudget()
        h7 = t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=False), byte_budget=budget7)
        h7._init_done = True
        h7._correlator.mark_init_predicate_passed(tools=frozenset(), manifest_tools=None)
        c7, s7 = [], []
        h7.process_sandbox_line(_c2_user_line("exercise frame count"), write_child=c7.append, write_sandbox=s7.append)
        ms_frame = t2c_protocol.encode_t2c_line({
            "type": "stream_event", "session_id": _C2_HOLDER_SID,
            "event": {"type": "message_start", "message": {"id": "msg_reset_first", "role": "assistant",
                "model": _C2_REAL_SONNET, "content": [], "usage": {"input_tokens": 5, "output_tokens": 1}}},
        })
        delta_frame = t2c_protocol.encode_t2c_line({
            "type": "stream_event", "session_id": _C2_HOLDER_SID,
            "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "hello"}},
        })
        self.assertTrue(h7.process_child_line(ms_frame, write_child=c7.append, write_sandbox=s7.append))
        self.assertTrue(h7.process_child_line(delta_frame, write_child=c7.append, write_sandbox=s7.append))
        self.assertEqual([json.loads(line)["event"]["type"] for line in s7], ["message_start", "content_block_delta"])
        self.assertEqual(budget7.turn_frames_to_sandbox, 2)
        h7.process_child_line(t2c_protocol.encode_t2c_line({
            "type": "stream_event", "session_id": _C2_HOLDER_SID,
            "event": {"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 1}},
        }), write_child=c7.append, write_sandbox=s7.append)
        next_frame = ms_frame.replace(b"msg_reset_first", b"msg_reset_second")
        self.assertTrue(h7.process_child_line(next_frame, write_child=c7.append, write_sandbox=s7.append))
        self.assertEqual(budget7.turn_frames_to_sandbox, 1)
        with self.assertRaises(t2c_launch.T2cRefusal):
            h7.process_child_line(
                t2c_protocol.encode_t2c_line({"type": "stream_event", "session_id": _C2_HOLDER_SID, "event": "bad"}),
                write_child=c7.append, write_sandbox=s7.append,
            )

    def test_nonblocking_session_loop_seven_cases_and_clocks(self):
        # All 7 real-subprocess non-blocking regression cases + turn_wall_timeout (paused on tools/call) & idle_timeout
        def _run_case(child_code: str, *, cfg_kwargs: dict, driver, clock=None):
            s_in_r, s_in_w = os.pipe()
            s_out_r, s_out_w = os.pipe()
            closed_fds: set[int] = set()

            def _close_once(fd: int) -> None:
                if fd not in closed_fds:
                    closed_fds.add(fd)
                    os.close(fd)

            proc = subprocess.Popen(
                [sys.executable, "-u", "-c", child_code],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            settled: list[bool] = []
            cfg = _c2_holder_config(tools_enabled=False, **cfg_kwargs)
            holder = t2c_holder.ClaudeT2cHolder(
                cfg,
                clock=clock if clock is not None else time.monotonic,
                on_turn_settle=lambda _res, ok: settled.append(ok),
            )
            holder._init_done = True
            holder._correlator.mark_init_predicate_passed(tools=frozenset(), manifest_tools=None)
            try:
                driver(s_in_w, s_out_r, _close_once)
                out = holder.run_subprocess_session(proc, sandbox_rfd=s_in_r, sandbox_wfd=s_out_w, poll_timeout_s=0.01)
                with patch.object(os, "set_blocking", os.set_blocking):
                    _close_once(s_in_w)
                    _close_once(s_out_w)
                    if s_out_r not in closed_fds:
                        sbox_bytes = os.read(s_out_r, 65_536)
                    else:
                        sbox_bytes = b""
            finally:
                for fd in (s_in_w, s_out_w, s_in_r, s_out_r):
                    _close_once(fd)
            return out, settled, sbox_bytes

        # Case 1 & 2: sandbox closes its side (child idle, and child reading stdin to EOF) -> sandbox_closed + settled once
        for child_code in ("import time; time.sleep(10)", "import sys; sys.stdin.read()"):
            out, settled, _ = _run_case(
                child_code,
                cfg_kwargs={"exit_after_normal_result": False},
                driver=lambda sw, _sr, close_fd: (os.write(sw, _c2_user_line("hi")), close_fd(sw)),
            )
            self.assertEqual(out.exit_reason, "sandbox_closed")
            self.assertEqual(settled, [True])

        # Case 3: claude exits 1 while sandbox waits -> child_exited + readable error + settled once
        out3, settled3, sbox3 = _run_case(
            "import sys; sys.stdin.readline(); sys.stderr.write('err'); sys.exit(1)",
            cfg_kwargs={"exit_after_normal_result": False},
            driver=lambda sw, _sr, _close_fd: os.write(sw, _c2_user_line("crash")),
        )
        self.assertEqual(out3.exit_reason, "child_exited")
        self.assertEqual(settled3, [False])
        self.assertIn(t2c_holder.CHILD_EXITED_MESSAGE.encode("ascii"), sbox3)

        # Case 4: claude exits immediately, sandbox sends multiple lines -> no BrokenPipeError, child_exited, settled once
        out4, settled4, _ = _run_case(
            "import sys; sys.exit(1)",
            cfg_kwargs={"exit_after_normal_result": False},
            driver=lambda sw, _sr, _close_fd: os.write(sw, _c2_user_line("a") + b'{"type":"keep_alive"}\n'),
        )
        self.assertEqual(out4.exit_reason, "child_exited")
        self.assertLessEqual(len(settled4), 1)

        # Case 5: sandbox does not read the answer (pipe fills) -> sandbox_write_stall + bounded final flush returns
        big_child = (
            f"import json, sys\n"
            f"sys.stdin.readline()\n"
            f"chunk = json.dumps({{'type': 'stream_event', 'session_id': '{_C2_HOLDER_SID}', 'event': {{'type': 'content_block_delta', 'index': 0, 'delta': {{'type': 'text_delta', 'text': 'A' * 16384}}}}}}) + '\\n'\n"
            f"for _ in range(30):\n"
            f"    sys.stdout.write(chunk)\n"
            f"sys.stdout.flush()\n"
            f"import time; time.sleep(5)\n"
        )
        out5, settled5, _ = _run_case(
            big_child,
            cfg_kwargs={"exit_after_normal_result": False, "write_stall_s": 0.08, "final_flush_stall_s": 0.05, "final_flush_max_s": 0.2, "out_buf_high_water": 16_384},
            driver=lambda sw, _sr, _close_fd: os.write(sw, _c2_user_line("flood")),
        )
        self.assertEqual(out5.exit_reason, "sandbox_write_stall")
        self.assertEqual(settled5, [True])

        # Case 6: claude does not read stdin, sandbox sends large payload -> child_write_stall + readable error
        s_in_r6, s_in_w6 = os.pipe()
        s_out_r6, s_out_w6 = os.pipe()
        proc6 = subprocess.Popen(
            [sys.executable, "-u", "-c", "import time; time.sleep(10)"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        settled6: list[bool] = []
        os.set_blocking(s_in_w6, False)
        payload6 = _c2_user_line("X" * 200_000)

        def _feed_payload():
            view = memoryview(payload6)
            while view:
                try:
                    n = os.write(s_in_w6, view)
                    view = view[n:]
                except BlockingIOError:
                    time.sleep(0.005)
                except OSError:
                    break

        import threading
        feeder = threading.Thread(target=_feed_payload, daemon=True)
        feeder.start()
        try:
            h6_stall = t2c_holder.ClaudeT2cHolder(
                _c2_holder_config(tools_enabled=False, exit_after_normal_result=False, write_stall_s=0.08, out_buf_high_water=16_384),
                on_turn_settle=lambda _r, ok: settled6.append(ok),
            )
            h6_stall._init_done = True
            h6_stall._correlator.mark_init_predicate_passed(tools=frozenset(), manifest_tools=None)
            out6 = h6_stall.run_subprocess_session(proc6, sandbox_rfd=s_in_r6, sandbox_wfd=s_out_w6, poll_timeout_s=0.01)
            os.close(s_out_w6)
            s_out_w6 = -1
            sbox6 = os.read(s_out_r6, 65_536)
        finally:
            os.close(s_in_r6)
            feeder.join(timeout=2.0)
            os.close(s_in_w6)
            os.close(s_out_r6)
            if s_out_w6 >= 0:
                os.close(s_out_w6)
        self.assertEqual(out6.exit_reason, "child_write_stall")
        self.assertEqual(settled6, [True])
        self.assertIn(t2c_holder.WRITE_STALL_MESSAGE.encode("ascii"), sbox6)

        # Case 7: sandbox opens and says nothing -> first_message_timeout
        out7, settled7, _ = _run_case(
            "import time; time.sleep(10)",
            cfg_kwargs={"exit_after_normal_result": False, "first_message_wait_s": 0.05},
            driver=lambda _sw, _sr, _close_fd: None,
        )
        self.assertEqual(out7.exit_reason, "first_message_timeout")
        self.assertEqual(settled7, [])

        # Case 8: sandbox_wfd closed while writing -> sandbox_closed cleanly
        out8, _, _ = _run_case(
            f"import json, sys\nsys.stdin.readline()\nsys.stdout.write(json.dumps({{'type':'result','subtype':'success','is_error':False,'stop_reason':'end_turn','session_id':'{_C2_HOLDER_SID}'}}) + '\\n'); sys.stdout.flush()\nimport time; time.sleep(5)\n",
            cfg_kwargs={"exit_after_normal_result": False},
            driver=lambda sw, sr, close_fd: (close_fd(sr), os.write(sw, _c2_user_line("gone"))),
        )
        self.assertEqual(out8.exit_reason, "sandbox_closed")

        # Case 9: deterministic clocks — turn_wall_timeout (PAUSED during active tools/call!) & idle_timeout & trailing partial EOF line
        now = [100.0]
        h_clk = t2c_holder.ClaudeT2cHolder(
            _c2_holder_config(tools_enabled=True, exit_after_normal_result=False, dispatch_wall_s=10.0, idle_between_turns_s=20.0),
            clock=lambda: now[0],
        )
        io_clk = t2c_holder._LoopIO(sandbox_rfd=0, sandbox_wfd=1, c_in_fd=2, c_out_fd=3, c_err_fd=4, started_at=100.0, last_tick_at=100.0, seen_first_turn=True, idle_since=None)
        h_clk._turn_claim_open = True
        now[0] = 105.0
        self.assertIsNone(h_clk._check_loop_clocks(io_clk, now[0]))
        self.assertEqual(io_clk.turn_wall_elapsed, 5.0)
        # Park a tools/call -> turn wall clock MUST PAUSE for 400s (> 120s handshake & > 10s dispatch_wall_s)!
        h_clk._correlator.register_holder_mcp_request(request_id="tc_pause", method="tools/call", jsonrpc_id=1, now=now[0])
        now[0] = 505.0
        self.assertIsNone(h_clk._check_loop_clocks(io_clk, now[0]))
        self.assertEqual(io_clk.turn_wall_elapsed, 5.0)
        # Cancel/finish tools/call -> wall clock resumes and hits 10s limit
        h_clk._correlator.cancel_request("tc_pause", now=now[0])
        now[0] = 511.0
        self.assertEqual(h_clk._check_loop_clocks(io_clk, now[0]), "turn_wall_timeout")
        h_clk._apply_clock_stop(io_clk, "turn_wall_timeout", now[0])
        self.assertIn(b"turn_wall_timeout", bytes(io_clk.to_sandbox))
        # Idle between turns timeout after settlement
        io_clk.to_sandbox.clear()
        io_clk.sandbox_stall_since = None
        h_clk._turn_claim_open = False
        io_clk.idle_since = 600.0
        now[0] = 610.0
        self.assertIsNone(h_clk._check_loop_clocks(io_clk, now[0]))
        now[0] = 625.0
        self.assertEqual(h_clk._check_loop_clocks(io_clk, now[0]), "idle_timeout")

        # Cover trailing non-newline frame on sandbox EOF & child EOF + bounded flush write failure
        r_eof, w_eof = os.pipe()
        os.write(w_eof, b'{"type":"keep_alive"}')
        os.close(w_eof)
        os.set_blocking(r_eof, False)
        try:
            io_eof = t2c_holder._LoopIO(sandbox_rfd=r_eof, sandbox_wfd=1, c_in_fd=2, c_out_fd=3, c_err_fd=4, started_at=0.0, last_tick_at=0.0)
            self.assertTrue(h_clk._read_sandbox_stdin(io_eof))
            self.assertFalse(h_clk._read_sandbox_stdin(io_eof))
            self.assertEqual(io_eof.stop_reason, "sandbox_closed")
        finally:
            os.close(r_eof)

        r_ceof, w_ceof = os.pipe()
        os.write(w_ceof, t2c_protocol.encode_t2c_line({"type": "result", "subtype": "success", "is_error": False, "stop_reason": "end_turn", "session_id": _C2_HOLDER_SID}).rstrip(b"\n"))
        os.close(w_ceof)
        os.set_blocking(r_ceof, False)
        try:
            h_e0 = t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=False, exit_after_normal_result=True))
            h_e0._init_done = True
            h_e0._correlator.mark_init_predicate_passed(tools=frozenset(), manifest_tools=None)
            io_ceof = t2c_holder._LoopIO(sandbox_rfd=0, sandbox_wfd=1, c_in_fd=2, c_out_fd=r_ceof, c_err_fd=4, started_at=0.0, last_tick_at=0.0, c_err_open=False)
            self.assertTrue(h_e0._read_child_stdout(io_ceof))
            self.assertFalse(h_e0._read_child_stdout(io_ceof))
            self.assertEqual(h_e0._outcome.exit_reason, "e0_normal_result_exit")
        finally:
            os.close(r_ceof)

        # Cover _bounded_flush_sandbox when sandbox_wfd fails on write + remaining helper branches
        r_bf, w_bf = os.pipe()
        os.close(r_bf)
        os.set_blocking(w_bf, False)
        try:
            io_bf = t2c_holder._LoopIO(sandbox_rfd=0, sandbox_wfd=w_bf, c_in_fd=w_bf, c_out_fd=3, c_err_fd=4, started_at=0.0, last_tick_at=0.0, to_sandbox=bytearray(b"hello"), to_child=bytearray(b"hi"), c_err_open=False)
            io_bf.enqueue_child(b"", 0.0)
            io_bf.enqueue_sandbox(b"", 0.0)
            h_clk._build_select_sets(io_bf)
            h_clk._service_writes(io_bf, [w_bf])
            self.assertEqual(io_bf.stop_reason, "child_exited")
            io_bf2 = t2c_holder._LoopIO(sandbox_rfd=0, sandbox_wfd=w_bf, c_in_fd=2, c_out_fd=3, c_err_fd=4, started_at=0.0, last_tick_at=0.0, to_sandbox=bytearray(b"hello"))
            h_clk._bounded_flush_sandbox(io_bf2, select_fn=lambda _r, w, _x, _t: ([], list(w), []), poll_timeout_s=0.01)
            self.assertFalse(io_bf2.s_w_open)
            with patch.object(t2c_holder.os, "write", side_effect=BlockingIOError):
                io_blk = t2c_holder._LoopIO(sandbox_rfd=0, sandbox_wfd=1, c_in_fd=2, c_out_fd=3, c_err_fd=4, started_at=0.0, last_tick_at=0.0, to_child=bytearray(b"a"), to_sandbox=bytearray(b"b"))
                h_clk._service_writes(io_blk, [2, 1])
        finally:
            os.close(w_bf)
        h_nocb_settle = t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=False))
        h_nocb_settle._turn_claim_open = True
        h_nocb_settle._settle_open_claim_unknown()

        # Trailing sandbox EOF line that returns False (foreign set_model) + child EOF trailing line that returns True + stderr drain
        r_sf, w_sf = os.pipe()
        os.write(w_sf, t2c_protocol.encode_t2c_line({"type": "control_request", "request_id": "sm_eof", "request": {"subtype": "set_model", "model": _C2_OPAQUE_PERSONAL}}).rstrip(b"\n"))
        os.close(w_sf)
        os.set_blocking(r_sf, False)
        try:
            h_sf = t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=False))
            h_sf._init_done = True
            io_sf = t2c_holder._LoopIO(sandbox_rfd=r_sf, sandbox_wfd=1, c_in_fd=2, c_out_fd=3, c_err_fd=4, started_at=0.0, last_tick_at=0.0)
            self.assertTrue(h_sf._read_sandbox_stdin(io_sf))
            self.assertFalse(h_sf._read_sandbox_stdin(io_sf))
            self.assertEqual(h_sf._outcome.exit_reason, "foreign_set_model_exit")
        finally:
            os.close(r_sf)

        r_cp, w_cp = os.pipe()
        r_ce, w_ce = os.pipe()
        os.write(w_cp, t2c_protocol.encode_t2c_line({"type": "stream_event", "session_id": _C2_HOLDER_SID, "event": {"type": "ping"}}).rstrip(b"\n"))
        os.close(w_cp)
        os.write(w_ce, b"final_stderr")
        os.close(w_ce)
        os.set_blocking(r_cp, False)
        os.set_blocking(r_ce, False)
        try:
            h_cp = t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=False))
            h_cp._init_done = True
            h_cp._correlator.mark_init_predicate_passed(tools=frozenset(), manifest_tools=None)
            io_cp = t2c_holder._LoopIO(sandbox_rfd=0, sandbox_wfd=1, c_in_fd=2, c_out_fd=r_cp, c_err_fd=r_ce, started_at=0.0, last_tick_at=0.0)
            self.assertTrue(h_cp._read_child_stdout(io_cp))
            self.assertFalse(h_cp._read_child_stdout(io_cp))
            self.assertIn(b"final_stderr", h_cp.stderr_snapshot)
            self.assertEqual(h_cp._outcome.exit_reason, "child_exited")
        finally:
            os.close(r_cp)
            os.close(r_ce)
        r_e2, w_e2 = os.pipe()
        os.set_blocking(r_e2, False)
        try:
            io_e2 = t2c_holder._LoopIO(sandbox_rfd=0, sandbox_wfd=1, c_in_fd=2, c_out_fd=3, c_err_fd=r_e2, started_at=0.0, last_tick_at=0.0)
            h_clk._drain_remaining_stderr(io_e2)
            self.assertTrue(io_e2.c_err_open)
        finally:
            os.close(r_e2)
            os.close(w_e2)

    def test_c2_r3_regressions_clocks_teardown_meta_long_tools_flush_and_errors(self):
        # 1. Security P1-1 / claude-acp P2-C: 1 partial byte, keep_alive-only, initialize-only, and hung initialize ALL hit first_message_timeout!
        def _run_clock_case(child_code: str, driver):
            s_in_r, s_in_w = os.pipe()
            s_out_r, s_out_w = os.pipe()
            proc = subprocess.Popen(
                [sys.executable, "-c", child_code],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                driver(s_in_w)
                holder = t2c_holder.ClaudeT2cHolder(
                    _c2_holder_config(tools_enabled=False, exit_after_normal_result=False, first_message_wait_s=0.08),
                )
                return holder.run_subprocess_session(proc, sandbox_rfd=s_in_r, sandbox_wfd=s_out_w, poll_timeout_s=0.01)
            finally:
                for fd in (s_in_r, s_in_w, s_out_r, s_out_w):
                    try:
                        os.close(fd)
                    except OSError:
                        pass

        # 1a: single partial byte b"{"
        self.assertEqual(_run_clock_case("import time; time.sleep(10)", lambda sw: os.write(sw, b"{")).exit_reason, "first_message_timeout")
        # 1b: keep_alive only
        self.assertEqual(_run_clock_case("import time; time.sleep(10)", lambda sw: os.write(sw, b'{"type":"keep_alive"}\n')).exit_reason, "first_message_timeout")
        # 1c: initialize answered by child, no user message
        init_responder = (
            "import json, sys, time\n"
            "msg = json.loads(sys.stdin.readline())\n"
            "sys.stdout.write(json.dumps({'type':'control_response','response':{'subtype':'success','request_id':msg['request_id'],"
            "'response':{'commands':[],'agents':[],'account':{'apiProvider':'firstParty','subscriptionType':'Claude Max'},'claude_code_version':'2.1.257','remote_control_available':False,'remote_control_auto_enable':False,'ide_rc_auto_enable_gate':False,'current_permission_mode':'default'}}})+'\\n')\n"
            "sys.stdout.flush(); time.sleep(10)\n"
        )
        self.assertEqual(_run_clock_case(init_responder, lambda sw: os.write(sw, _c2_init_req("ir1", with_mcp=False))).exit_reason, "first_message_timeout")
        # 1d: claude never answers initialize
        self.assertEqual(_run_clock_case("import time; time.sleep(10)", lambda sw: os.write(sw, _c2_init_req("ir2", with_mcp=False))).exit_reason, "first_message_timeout")

        # 2. Security P2-1 / General P2-2: kill_fn raising unit_stop_unconfirmed STILL settles open claim once, closes pipes, stops before flush, and propagates!
        events: list[str] = []
        s_in_r2, s_in_w2 = os.pipe()
        s_out_r2, s_out_w2 = os.pipe()
        proc2 = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        settled2: list[bool] = []
        os.write(s_in_w2, _c2_user_line("boom"))
        os.close(s_in_w2)
        h2 = t2c_holder.ClaudeT2cHolder(
            _c2_holder_config(tools_enabled=False, exit_after_normal_result=False, child_wait_timeout_s=0.05),
            on_turn_settle=lambda _r, ok: (events.append("settle"), settled2.append(ok)),
        )
        h2._init_done = True
        h2._correlator.mark_init_predicate_passed(tools=frozenset(), manifest_tools=None)

        def _failing_kill() -> None:
            events.append("kill")
            proc2.kill()
            raise t2c_launch.T2cRefusal("unit_stop_unconfirmed", direction="host", message_type="namespace", refusal_class="upstream")

        orig_flush = h2._bounded_flush_sandbox

        def _tracked_flush(*a, **kw):
            events.append("flush")
            return orig_flush(*a, **kw)

        try:
            with patch.object(h2, "_bounded_flush_sandbox", side_effect=_tracked_flush):
                with self.assertRaises(t2c_launch.T2cRefusal) as ctx_k:
                    h2.run_subprocess_session(proc2, sandbox_rfd=s_in_r2, sandbox_wfd=s_out_w2, kill_fn=_failing_kill, poll_timeout_s=0.01)
            self.assertEqual(ctx_k.exception.code, "unit_stop_unconfirmed")
            self.assertEqual(settled2, [False])
            self.assertTrue(proc2.stdin.closed and proc2.stdout.closed and proc2.stderr.closed)
            self.assertLess(events.index("kill"), events.index("flush"))
            self.assertLess(events.index("kill"), events.index("settle"))
        finally:
            for fd in (s_in_r2, s_out_r2, s_out_w2):
                try:
                    os.close(fd)
                except OSError:
                    pass

        # Cover _wait_child_bounded TimeoutExpired fallback (both first and second wait timing out)
        class _StubProc:
            def __init__(self, fail_second: bool) -> None:
                self.killed = False
                self.waits = 0
                self.fail_second = fail_second

            def wait(self, timeout=None):
                self.waits += 1
                if self.waits == 1 or self.fail_second:
                    raise subprocess.TimeoutExpired(["stub"], timeout or 0.01)
                return 0

            def kill(self):
                self.killed = True

        sp1 = _StubProc(fail_second=False)
        t2c_holder._wait_child_bounded(sp1, timeout_s=0.01)  # type: ignore[arg-type]
        self.assertTrue(sp1.killed)
        sp2 = _StubProc(fail_second=True)
        t2c_holder._wait_child_bounded(sp2, timeout_s=0.01)  # type: ignore[arg-type]
        self.assertTrue(sp2.killed)

        # 3. Security P2-2: mid-turn user(priority="next") does NOT reset StreamByteBudget; second non-parked user refused!
        now_b = [100.0]
        bud = t2c_protocol.StreamByteBudget()
        hb = t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=True), byte_budget=bud, clock=lambda: now_b[0])
        cb, sb = [], []
        _c2_handshake_primary(hb, cb, sb)
        hb.process_sandbox_line(_c2_user_line("turn1"), write_child=cb.append, write_sandbox=sb.append)
        bud.record_to_sandbox(1_000_000)
        hb.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_request", "request_id": "tc_meta",
                "request": {
                    "subtype": "mcp_message", "server_name": "opencode",
                    "message": {
                        "jsonrpc": "2.0", "id": 77, "method": "tools/call",
                        "params": {
                            "name": "read", "arguments": {"path": "/sandbox/a.txt"},
                            "_meta": {"claudecode/toolUseId": "toolu_01", "progressToken": 9, "vendorFlag": True},
                        },
                    },
                },
            }),
            write_child=cb.append, write_sandbox=sb.append,
        )
        # claude-acp P1-A: _meta was ACCEPTED and DROPPED before forwarding to sandbox!
        forwarded_tc = json.loads(sb[-1])
        self.assertNotIn("_meta", forwarded_tc["request"]["message"]["params"])
        self.assertEqual(forwarded_tc["request"]["message"]["params"], {"name": "read", "arguments": {"path": "/sandbox/a.txt"}})
        # Mid-turn priority="next" MUST NOT reset turn_bytes_to_sandbox or turn_frames_to_sandbox!
        before_bytes, before_frames = bud.turn_bytes_to_sandbox, bud.turn_frames_to_sandbox
        self.assertGreaterEqual(before_bytes, 1_000_000)
        hb.process_sandbox_line(_c2_user_line("queued", priority="next"), write_child=cb.append, write_sandbox=sb.append)
        self.assertEqual(bud.turn_bytes_to_sandbox, before_bytes)
        self.assertEqual(bud.turn_frames_to_sandbox, before_frames)
        # Second non-parked user while turn is active MUST be refused
        with self.assertRaises(t2c_launch.T2cRefusal) as ctx_u2:
            hb.process_sandbox_line(_c2_user_line("overlap"), write_child=cb.append, write_sandbox=sb.append)
        self.assertEqual(ctx_u2.exception.code, "user_while_turn_active")

        # 4. claude-acp P1-A: _meta on initialize, tools/list, ping accepted & stripped; invalid _meta refused!
        for method, extra_params in (
            ("initialize", {"protocolVersion": "2024-11-05", "_meta": {"progressToken": 1}}),
            ("tools/list", None),
            ("tools/list", {}),
            ("tools/list", {"_meta": {"progressToken": 2}}),
            ("ping", {"_meta": {"progressToken": 3}}),
        ):
            _, _, clean_m = t2c_protocol.validate_holder_control_request(
                {"type": "control_request", "request_id": f"m_{method}",
                 "request": {"subtype": "mcp_message", "server_name": "opencode",
                             "message": {"jsonrpc": "2.0", "id": 1, "method": method, "params": extra_params}}},
                allowed_tools=frozenset({"read"}), registered_hook_ids={},
            )
            self.assertNotIn("_meta", clean_m["request"]["message"]["params"])
        for bad_meta in ("not-a-dict", {f"k{i}": i for i in range(17)}, {"big": "x" * 5000}):
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx_bm:
                t2c_protocol.validate_holder_control_request(
                    {"type": "control_request", "request_id": "m_bad",
                     "request": {"subtype": "mcp_message", "server_name": "opencode",
                                 "message": {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                             "params": {"name": "read", "arguments": {}, "_meta": bad_meta}}}},
                    allowed_tools=frozenset({"read"}), registered_hook_ids={},
                )
            self.assertEqual(ctx_bm.exception.code, "invalid_mcp_meta")

        # 5. claude-acp P1-B & agy-host audit: tools/call lives >120s (400s forwarded!); hooks & handshake stay at 120s;
        # notifications/cancelled ack correlates cleanly; child->sandbox control_cancel_request tombstones & forwards!
        now_b[0] = 500.0  # 400s later!
        self.assertTrue(hb.process_sandbox_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_response",
                "response": {"subtype": "success", "request_id": "tc_meta",
                             "response": {"mcp_response": {"jsonrpc": "2.0", "id": 77, "result": {"content": [{"type": "text", "text": "done after 400s"}], "isError": False}}}},
            }),
            write_child=cb.append, write_sandbox=sb.append,
        ))
        # Hook callback succeeds within 120s and stays short (expires after 120s since OpenCode hooks are synchronous)
        hb._correlator.register_holder_hook_callback(request_id="hk_fast", callback_id="hook_0", hook_event="PreToolUse", tool_use_id="tu1", now=500.0)
        res_hk = hb._correlator.correlate_sandbox_response(
            {"type": "control_response", "response": {"subtype": "success", "request_id": "hk_fast", "response": {}}},
            now=510.0,
        )
        self.assertEqual(res_hk.action, "forward")
        # agy-host #1: notifications/cancelled registers a PendingRequest so OpenCode's mandatory {id: 0, result: {}} ack succeeds!
        hb._correlator.register_holder_mcp_request(request_id="tc_canc", method="tools/call", jsonrpc_id=88, now=520.0)
        hb._correlator.register_holder_mcp_request(request_id="nc_ack", method="notifications/cancelled", jsonrpc_id=88, now=521.0)
        res_nc_ack = hb._correlator.correlate_sandbox_response(
            {"type": "control_response", "response": {"subtype": "success", "request_id": "nc_ack", "response": {"mcp_response": {"jsonrpc": "2.0", "result": {}, "id": 0}}}},
            now=522.0,
        )
        self.assertEqual(res_nc_ack.action, "forward")
        self.assertFalse(res_nc_ack.triggers_upstream)
        # agy-host #2: child->sandbox control_cancel_request tombstones active holder request & forwards cleanly!
        now_b[0] = 525.0
        hb._correlator.register_holder_hook_callback(request_id="hk_abort", callback_id="hook_0", hook_event="PreToolUse", tool_use_id="tu2", now=525.0)
        self.assertTrue(hb.process_child_line(
            t2c_protocol.encode_t2c_line({"type": "control_cancel_request", "request_id": "hk_abort"}),
            write_child=cb.append, write_sandbox=sb.append,
        ))
        self.assertEqual(json.loads(sb[-1]), {"type": "control_cancel_request", "request_id": "hk_abort"})
        # Late reply to aborted hook within grace drops cleanly (zero strike!)
        res_late_hk = hb._correlator.correlate_sandbox_response(
            {"type": "control_response", "response": {"subtype": "success", "request_id": "hk_abort", "response": {}}},
            now=526.0,
        )
        self.assertEqual(res_late_hk.action, "drop_late_cancelled")
        # Unknown/already-finished child control_cancel_request is dropped with note (benign race, zero refusal, never touches sandbox IDs!)
        hb._correlator.register_sandbox_request("sbox_req_1", "set_model")
        before_sb = len(sb)
        self.assertTrue(hb.process_child_line(t2c_protocol.encode_t2c_line({"type": "control_cancel_request", "request_id": "sbox_req_1"}), write_child=cb.append, write_sandbox=sb.append))
        self.assertEqual(len(sb), before_sb)
        self.assertIn("child_cancel_unmatched", hb._outcome.dropped_info_types)
        self.assertEqual(hb._correlator.consume_sandbox_request("sbox_req_1"), "set_model")
        with self.assertRaises(t2c_launch.T2cRefusal) as ctx_hc2:
            hb.process_child_line(t2c_protocol.encode_t2c_line({"type": "control_cancel_request", "request_id": 123}), write_child=cb.append, write_sandbox=sb.append)
        self.assertEqual(ctx_hc2.exception.code, "invalid_holder_cancel_request")

        # claude-acp #3 & #5: Real audited shapes (JSON-RPC ids from 0, 5-key clientInfo, protocolVersion 2025-11-25,
        # tools/list without params, hook transcript_path/permission_mode/duration_ms, PostToolUse tool_response list & str >1 MiB dropped!)
        real_init_mcp = {
            "type": "control_request", "request_id": "real_mc0",
            "request": {"subtype": "mcp_message", "server_name": "opencode", "message": {
                "jsonrpc": "2.0", "id": 0, "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25", "capabilities": {},
                    "clientInfo": {
                        "name": "claude-code", "title": "Claude Code", "version": "2.1.263",
                        "description": "Anthropic's agentic coding tool", "websiteUrl": "https://claude.com/claude-code",
                    },
                },
            }},
        }
        _, _, out_rinit = t2c_protocol.validate_holder_control_request(real_init_mcp, allowed_tools=frozenset({"read"}), registered_hook_ids={})
        self.assertEqual(out_rinit["request"]["message"]["id"], 0)
        real_tl_mcp = {
            "type": "control_request", "request_id": "real_mc1",
            "request": {"subtype": "mcp_message", "server_name": "opencode", "message": {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}},
        }
        _, _, out_rtl = t2c_protocol.validate_holder_control_request(real_tl_mcp, allowed_tools=frozenset({"read"}), registered_hook_ids={})
        self.assertNotIn("params", out_rtl["request"]["message"])
        for resp_shape in ([{"type": "text", "text": "big" * 500_000}], "plain string response"):
            real_post = {
                "type": "control_request", "request_id": "real_hk1",
                "request": {
                    "subtype": "hook_callback", "callback_id": "hook_1", "tool_use_id": "toolu_real_1",
                    "input": {
                        "session_id": _C2_HOLDER_SID, "cwd": "/host/priv",
                        "transcript_path": "/run/oc-holder-priv/transcript.jsonl",
                        "permission_mode": "dontAsk", "duration_ms": 42,
                        "hook_event_name": "PostToolUse", "tool_name": "mcp__opencode__read",
                        "tool_input": {"path": "/sandbox/a"}, "tool_response": resp_shape,
                        "tool_use_id": "toolu_real_1",
                    },
                },
            }
            _, _, out_rp = t2c_protocol.validate_holder_control_request(
                real_post, allowed_tools=frozenset({"read"}), registered_hook_ids={"hook_1": "PostToolUse"},
                expected_holder_session=_C2_HOLDER_SID, session_alias=_C2_ALIAS_SID, derived_cwd="/sandbox/work",
            )
            inp_out = out_rp["request"]["input"]
            self.assertEqual(set(inp_out), {"session_id", "cwd", "hook_event_name", "tool_name", "tool_input", "tool_use_id"})
            self.assertNotIn("tool_response", inp_out)
            self.assertNotIn("transcript_path", inp_out)
        # Handshake tools/list still expires at 120s!
        corr_short = t2c_correlator.ReplyCorrelator(entry_timeout_s=120.0, tool_entry_timeout_s=500.0)
        corr_short.register_holder_mcp_request(request_id="tl_1", method="tools/list", jsonrpc_id=1, now=0.0)
        with self.assertRaises(t2c_launch.T2cRefusal) as ctx_tl:
            corr_short.correlate_sandbox_response(
                {"type": "control_response", "response": {"subtype": "success", "request_id": "tl_1", "response": {"mcp_response": {"jsonrpc": "2.0", "id": 1, "result": {"tools": []}}}}},
                now=130.0,
            )
        self.assertEqual(ctx_tl.exception.code, "unsolicited_or_expired_response")
        # Tool call reply past tool_entry_timeout_s -> clean zero-strike exit with readable message!
        strikes_exp = t2c_correlator.JobStrikeTracker()
        now_e = [0.0]
        he = t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=True, tool_entry_timeout_s=10.0), strike_tracker=strikes_exp, clock=lambda: now_e[0])
        ce, se = [], []
        _c2_handshake_primary(he, ce, se)
        he._correlator.register_holder_mcp_request(request_id="tc_exp", method="tools/call", jsonrpc_id=9, now=0.0)
        now_e[0] = 20.0
        keep_exp = he.process_sandbox_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_response",
                "response": {"subtype": "success", "request_id": "tc_exp",
                             "response": {"mcp_response": {"jsonrpc": "2.0", "id": 9, "result": {"content": [{"type": "text", "text": "too late"}], "isError": False}}}},
            }),
            write_child=ce.append, write_sandbox=se.append,
        )
        self.assertFalse(keep_exp)
        self.assertEqual(he._outcome.exit_reason, "tool_call_expired")
        self.assertEqual(strikes_exp.strikes, 0)
        self.assertIn(t2c_holder.TOOL_CALL_EXPIRED_MESSAGE.encode("ascii"), se[-1])
        # Cover MAX_EXPIRED_LONG_IDS eviction and duplicate id in _expired_long
        corr_ev = t2c_correlator.ReplyCorrelator(tool_entry_timeout_s=1.0)
        for idx in range(t2c_correlator.MAX_EXPIRED_LONG_IDS + 2):
            corr_ev.register_holder_mcp_request(request_id=f"ex_{idx}", method="tools/call", jsonrpc_id=idx + 1, now=float(idx))
        corr_ev._evict_expired(1000.0)
        self.assertEqual(len(corr_ev._expired_long), t2c_correlator.MAX_EXPIRED_LONG_IDS)
        with self.assertRaises(t2c_launch.T2cRefusal) as ctx_dup_exp:
            corr_ev.register_holder_mcp_request(request_id=f"ex_{t2c_correlator.MAX_EXPIRED_LONG_IDS + 1}", method="tools/call", jsonrpc_id=999, now=1001.0)
        self.assertEqual(ctx_dup_exp.exception.code, "duplicate_holder_request_id")

        # 6. claude-acp P2-D: progress-based final flush delivers full 1.9 MiB to slow reader (64 KB / tick) without truncating!
        payload_19 = b"X" * (1900 * 1024)
        r_fl, w_fl = os.pipe()
        os.set_blocking(w_fl, False)
        os.set_blocking(r_fl, False)
        t_fl = [0.0]
        received = bytearray()

        def _slow_select(_r, w, _x, _t):
            # Drain 64 KB every 50 ms (~1.5s total > old 1.0s cap, well under 5s stall / 30s max!)
            try:
                chunk = os.read(r_fl, 65_536)
                if chunk:
                    received.extend(chunk)
            except BlockingIOError:
                pass
            t_fl[0] += 0.05
            return ([], list(w), [])

        try:
            h_fl = t2c_holder.ClaudeT2cHolder(
                _c2_holder_config(tools_enabled=False, final_flush_stall_s=5.0, final_flush_max_s=30.0),
                clock=lambda: t_fl[0],
            )
            io_fl = t2c_holder._LoopIO(sandbox_rfd=0, sandbox_wfd=w_fl, c_in_fd=2, c_out_fd=3, c_err_fd=4, started_at=0.0, last_tick_at=0.0, to_sandbox=bytearray(payload_19))
            h_fl._bounded_flush_sandbox(io_fl, select_fn=_slow_select, poll_timeout_s=0.05)
            # Drain remaining kernel pipe bytes
            while True:
                try:
                    c_rem = os.read(r_fl, 65_536)
                    if not c_rem:
                        break
                    received.extend(c_rem)
                except BlockingIOError:
                    break
            self.assertEqual(len(received), len(payload_19))
            self.assertEqual(len(io_fl.to_sandbox), 0)
            # Cover stall timeout when select returns no writable fd (progressed=False)
            t_st = [0.0]
            h_st = t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=False, final_flush_stall_s=0.2, final_flush_max_s=5.0), clock=lambda: t_st[0])
            io_st = t2c_holder._LoopIO(sandbox_rfd=0, sandbox_wfd=w_fl, c_in_fd=2, c_out_fd=3, c_err_fd=4, started_at=0.0, last_tick_at=0.0, to_sandbox=bytearray(b"stuck"))
            with patch.object(t2c_holder.os, "write", side_effect=BlockingIOError):
                def _stall_sel(_r, w, _x, _t):
                    t_st[0] += 0.1
                    return ([], [], []) if t_st[0] < 0.15 else ([], list(w), [])
                h_st._bounded_flush_sandbox(io_st, select_fn=_stall_sel, poll_timeout_s=0.05)
            self.assertEqual(bytes(io_st.to_sandbox), b"stuck")
        finally:
            os.close(r_fl)
            os.close(w_fl)

        # 7. claude-acp P3-E: fixed host-chosen error summary for result(is_error=True) with zero raw upstream text leak!
        for status, raw_msg, raw_errs, expected_sub in (
            (None, "Not logged in - Please run /login (secret-acct-99)", None, "refused"),
            (402, "Credit balance is too low ($0.00)", None, "out of credit"),
            (529, "", ["overloaded_error"], "still busy"),
            (403, "model_not_available", ["model_not_found"], "choose another model"),
            (None, "internal opaque stack trace XYZ", ["api_error"], "did not finish answering"),
        ):
            out_msg = t2c_holder.classify_claude_error_message({
                "type": "result", "is_error": True, "api_error_status": status, "result": raw_msg, "errors": raw_errs,
            })
            self.assertIn(expected_sub, out_msg.lower())
            self.assertNotIn("secret-acct-99", out_msg)
            self.assertNotIn("XYZ", out_msg)

    def test_c2_r4_priority_next_tool_step_window_and_pure_text_refusal(self):
        # Verify all 3 tool-step orderings, 2-tool mid-step, 9-frame cap, message_start reset, and pure-text zero-strike refusal
        now = [100.0]
        strikes = t2c_correlator.JobStrikeTracker()
        claims: list[str] = []
        settles: list[bool] = []
        bud = t2c_protocol.StreamByteBudget()
        h = t2c_holder.ClaudeT2cHolder(
            _c2_holder_config(tools_enabled=True, exit_after_normal_result=False),
            strike_tracker=strikes, byte_budget=bud, clock=lambda: now[0],
            on_turn_claim=claims.append, on_turn_settle=lambda _r, ok: settles.append(ok),
        )
        c_out, s_out = [], []
        _c2_handshake_primary(h, c_out, s_out)
        h.process_sandbox_line(_c2_user_line("start tool turn"), write_child=c_out.append, write_sandbox=s_out.append)
        self.assertEqual(claims, ["user"])

        # Order 1: right after content_block_start(tool_use) + message_stop (BEFORE PreToolUse or tools/call!)
        h.process_child_line(
            t2c_protocol.encode_t2c_line({"type": "stream_event", "session_id": _C2_HOLDER_SID, "event": {"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": "tu_1", "name": "mcp__opencode__read", "input": {}}}}),
            write_child=c_out.append, write_sandbox=s_out.append,
        )
        h.process_child_line(
            t2c_protocol.encode_t2c_line({"type": "stream_event", "session_id": _C2_HOLDER_SID, "event": {"type": "message_stop"}}),
            write_child=c_out.append, write_sandbox=s_out.append,
        )
        bytes_before = bud.turn_bytes_to_sandbox
        self.assertTrue(h.process_sandbox_line(_c2_user_line("msg after message_stop", priority="next"), write_child=c_out.append, write_sandbox=s_out.append))
        self.assertEqual(claims, ["user"])
        self.assertEqual(bud.turn_bytes_to_sandbox, bytes_before)

        # Order 2: after PreToolUse hook but BEFORE tools/call
        h.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_request", "request_id": "hk_pre1",
                "request": {"subtype": "hook_callback", "callback_id": "hook_0", "tool_use_id": "tu_1",
                            "input": {"session_id": _C2_HOLDER_SID, "cwd": "/host", "hook_event_name": "PreToolUse",
                                      "tool_name": "mcp__opencode__read", "tool_input": {"path": "/sandbox/a"}, "tool_use_id": "tu_1"}},
            }),
            write_child=c_out.append, write_sandbox=s_out.append,
        )
        self.assertTrue(h.process_sandbox_line(_c2_user_line("msg after hook", priority="next"), write_child=c_out.append, write_sandbox=s_out.append))

        # Order 3 + two tools in one message with priority="next" between their calls
        h.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_request", "request_id": "tc_one",
                "request": {"subtype": "mcp_message", "server_name": "opencode",
                            "message": {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "read", "arguments": {"path": "/sandbox/1"}}}},
            }),
            write_child=c_out.append, write_sandbox=s_out.append,
        )
        self.assertTrue(h.process_sandbox_line(_c2_user_line("msg during tool 1", priority="next"), write_child=c_out.append, write_sandbox=s_out.append))
        h.process_sandbox_line(
            t2c_protocol.encode_t2c_line({"type": "control_response", "response": {"subtype": "success", "request_id": "tc_one", "response": {"mcp_response": {"jsonrpc": "2.0", "id": 10, "result": {"content": [{"type": "text", "text": "r1"}], "isError": False}}}}}),
            write_child=c_out.append, write_sandbox=s_out.append,
        )
        # Between tool 1 reply and tool 2 call, window stays open until message_start!
        self.assertTrue(h.process_sandbox_line(_c2_user_line("msg between tools", priority="next"), write_child=c_out.append, write_sandbox=s_out.append))
        h.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_request", "request_id": "tc_two",
                "request": {"subtype": "mcp_message", "server_name": "opencode",
                            "message": {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "read", "arguments": {"path": "/sandbox/2"}}}},
            }),
            write_child=c_out.append, write_sandbox=s_out.append,
        )
        # Send 4 more (total 8 in this tool step) -> all accepted; 9th MUST be refused!
        for idx in range(4):
            self.assertTrue(h.process_sandbox_line(_c2_user_line(f"extra_{idx}", priority="next"), write_child=c_out.append, write_sandbox=s_out.append))
        with self.assertRaises(t2c_launch.T2cRefusal) as ctx_9:
            h.process_sandbox_line(_c2_user_line("ninth", priority="next"), write_child=c_out.append, write_sandbox=s_out.append)
        self.assertEqual(ctx_9.exception.code, "too_many_priority_next_frames")

        # Next message_start resets tool_step_window & counter; assistant(tool_use) also opens window; pure text assistant does NOT!
        h.process_sandbox_line(
            t2c_protocol.encode_t2c_line({"type": "control_response", "response": {"subtype": "success", "request_id": "tc_two", "response": {"mcp_response": {"jsonrpc": "2.0", "id": 11, "result": {"content": [{"type": "text", "text": "r2"}], "isError": False}}}}}),
            write_child=c_out.append, write_sandbox=s_out.append,
        )
        h.process_child_line(
            t2c_protocol.encode_t2c_line({"type": "stream_event", "session_id": _C2_HOLDER_SID, "event": {"type": "message_start", "message": {"id": "msg_priority_tool", "role": "assistant", "model": _C2_REAL_SONNET}}}),
            write_child=c_out.append, write_sandbox=s_out.append,
        )
        self.assertFalse(h._tool_step_window)
        self.assertEqual(h._tool_step_next_count, 0)
        # Assistant frame with tool_use opens window cleanly
        h.process_child_line(
            t2c_protocol.encode_t2c_line({"type": "assistant", "session_id": _C2_HOLDER_SID, "message": {"id": "msg_priority_tool", "role": "assistant", "model": _C2_REAL_SONNET, "stop_reason": "tool_use", "usage": {"input_tokens": 5, "output_tokens": 2}, "content": [{"type": "tool_use", "id": "tu_3", "name": "mcp__opencode__read", "input": {}}]}}),
            write_child=c_out.append, write_sandbox=s_out.append,
        )
        self.assertTrue(h._tool_step_window)
        # Pure text answer (after message_start, no tool_use): priority="next" exits cleanly with ZERO strikes, NOT forwarded, exact STILL_ANSWERING_MESSAGE!
        h.process_child_line(
            t2c_protocol.encode_t2c_line({"type": "stream_event", "session_id": _C2_HOLDER_SID, "event": {"type": "message_start", "message": {"id": "msg_priority_text", "role": "assistant", "model": _C2_REAL_SONNET}}}),
            write_child=c_out.append, write_sandbox=s_out.append,
        )
        h.process_child_line(
            t2c_protocol.encode_t2c_line({"type": "assistant", "session_id": _C2_HOLDER_SID, "message": {"id": "msg_priority_text", "role": "assistant", "model": _C2_REAL_SONNET}}),
            write_child=c_out.append, write_sandbox=s_out.append,
        )
        c_before_pt = len(c_out)
        self.assertFalse(h.process_sandbox_line(_c2_user_line("typed during text", priority="next"), write_child=c_out.append, write_sandbox=s_out.append))
        self.assertEqual(len(c_out), c_before_pt)
        self.assertEqual(h._outcome.exit_reason, "priority_next_while_answering")
        self.assertEqual(strikes.strikes, 0)
        self.assertIn(t2c_holder.STILL_ANSWERING_MESSAGE.encode("ascii"), s_out[-1])
        h._settle_open_claim_unknown()
        self.assertEqual(settles, [False])

        # Guardrail 1 & 4: interrupt clears tool_step_window; idle priority="next" opens a fresh turn claim!
        h._turn_claim_open = True
        h._tool_step_window = True
        h._tool_step_next_count = 3
        h.process_sandbox_line(
            t2c_protocol.encode_t2c_line({"type": "control_request", "request_id": "int_clr", "request": {"subtype": "interrupt"}}),
            write_child=c_out.append, write_sandbox=s_out.append,
        )
        self.assertFalse(h._tool_step_window)
        self.assertEqual(h._tool_step_next_count, 0)
        h._turn_claim_open = False
        self.assertTrue(h.process_sandbox_line(_c2_user_line("idle next", priority="next"), write_child=c_out.append, write_sandbox=s_out.append))
        self.assertEqual(claims, ["user", "user"])

        # Security P2-1: handle_refusal records sandbox strike, receipt, exit_reason, and settles open claim even when kill_child raises unit_stop_unconfirmed!
        st_p21 = t2c_correlator.JobStrikeTracker()
        set_p21: list[bool] = []
        s_p21: list[bytes] = []
        h_p21 = t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=False), strike_tracker=st_p21, on_turn_settle=lambda _r, ok: set_p21.append(ok))
        h_p21._turn_claim_open = True
        with self.assertRaises(t2c_launch.T2cRefusal) as ctx_u:
            h_p21.handle_refusal(
                t2c_launch.T2cRefusal("disallowed_sandbox_frame", direction="sandbox_to_holder", message_type="evil", refusal_class="sandbox"),
                kill_child=lambda: (_ for _ in ()).throw(t2c_launch.T2cRefusal("unit_stop_unconfirmed", direction="host", message_type="namespace", refusal_class="upstream")),
                write_sandbox=s_p21.append,
            )
        self.assertEqual(ctx_u.exception.code, "unit_stop_unconfirmed")
        self.assertEqual(st_p21.strikes, 1)
        self.assertEqual(set_p21, [False])
        self.assertEqual(h_p21._outcome.exit_reason, "refused")
        self.assertIsNotNone(h_p21._outcome.refusal_receipt)
        self.assertTrue(s_p21)

    def test_systemd_user_bus_env_and_stop_calls_fixed_env(self) -> None:
        """All systemctl --user calls get fixed uid/passwd bus env, ignoring os.environ and surviving oc-sandbox env -i."""
        import json as _json
        import pwd as _pwd
        import re as _re
        import stat as _stat
        from types import SimpleNamespace

        uid = os.getuid()
        pw_home = _pwd.getpwuid(uid).pw_dir
        with tempfile.TemporaryDirectory(prefix="oc-t2c-bus-") as td:
            rt_base = Path(td)
            rt_base.chmod(0o700)
            uid_dir = rt_base / str(uid)
            uid_dir.mkdir(mode=0o700)
            expected = {
                "PATH": "/usr/bin:/bin",
                "HOME": pw_home,
                "LANG": "C.UTF-8",
                "XDG_RUNTIME_DIR": str(uid_dir),
                "DBUS_SESSION_BUS_ADDRESS": f"unix:path={uid_dir}/bus",
            }
            unit = t2c_namespace.reserve_t2c_unit()

            # (a) Empty os.environ: stop, show, kill, post-kill show all get exact fixed bus env
            seen_empty: list[tuple[list[str], object]] = []
            states_empty = iter([b"active\n", b"inactive\n"])

            def _rec_empty(argv, **kw):
                seen_empty.append((list(argv), kw.get("env")))
                out = next(states_empty) if "show" in argv else b""
                return subprocess.CompletedProcess(argv, 0, stdout=out, stderr=b"")

            with patch.dict(os.environ, {}, clear=True):
                t2c_namespace.stop_t2c_unit(unit, run_fn=_rec_empty, runtime_base=rt_base)
            self.assertEqual([a[2] for a, _ in seen_empty], ["stop", "show", "kill", "show"])
            for _argv, env_arg in seen_empty:
                self.assertEqual(env_arg, expected)

            # (b) Hostile os.environ has zero effect on systemd_user_bus_env or stop/kill/show
            seen_hostile: list[object] = []
            states_hostile = iter([b"active\n", b"failed\n"])

            def _rec_hostile(argv, **kw):
                seen_hostile.append(kw.get("env"))
                out = next(states_hostile) if "show" in argv else b""
                return subprocess.CompletedProcess(argv, 0, stdout=out, stderr=b"")

            hostile = {
                "XDG_RUNTIME_DIR": "/tmp/evil-xdg",
                "DBUS_SESSION_BUS_ADDRESS": "unix:path=/tmp/evil/bus",
                "HOME": "/tmp/evil-home",
                "PATH": "/tmp/evil-bin",
                "LD_PRELOAD": "/tmp/evil.so",
            }
            with patch.dict(os.environ, hostile, clear=True):
                self.assertEqual(t2c_namespace.systemd_user_bus_env(runtime_base=rt_base), expected)
                t2c_namespace.make_unit_stopper(unit, run_fn=_rec_hostile, runtime_base=rt_base)()
            self.assertEqual(len(seen_hostile), 4)
            for env_arg in seen_hostile:
                self.assertEqual(env_arg, expected)

            # Custody refusals: relative base, dotdot/delim base, bad uid, missing dir, symlink, loose mode, wrong owner, bad passwd
            with self.assertRaises(t2c_launch.T2cRefusal) as c_rel:
                t2c_namespace.systemd_user_bus_env(runtime_base=Path("relative/user"))
            self.assertEqual(c_rel.exception.code, "untrusted_user_runtime_dir")
            for bad_base in (Path("/tmp/../etc"), Path("/tmp/bad,base"), Path("/tmp/bad;base")):
                with self.assertRaises(t2c_launch.T2cRefusal) as c_badb:
                    t2c_namespace.systemd_user_bus_env(runtime_base=bad_base)
                self.assertEqual(c_badb.exception.code, "untrusted_user_runtime_dir")
            with self.assertRaises(t2c_launch.T2cRefusal) as c_neg:
                t2c_namespace.systemd_user_bus_env(uid=-1, runtime_base=rt_base)
            self.assertEqual(c_neg.exception.code, "untrusted_user_runtime_dir")
            with self.assertRaises(t2c_launch.T2cRefusal) as c_miss:
                t2c_namespace.systemd_user_bus_env(runtime_base=rt_base / "missing")
            self.assertEqual(c_miss.exception.code, "untrusted_user_runtime_dir")
            uid_dir.chmod(0o755)
            with self.assertRaises(t2c_launch.T2cRefusal) as c_mode:
                t2c_namespace.systemd_user_bus_env(runtime_base=rt_base)
            self.assertEqual(c_mode.exception.code, "untrusted_user_runtime_dir")
            uid_dir.chmod(0o700)
            other_st = SimpleNamespace(st_uid=uid + 1, st_mode=_stat.S_IFDIR | 0o700)
            with patch.object(t2c_namespace.os, "fstat", return_value=other_st):
                with self.assertRaises(t2c_launch.T2cRefusal) as c_uid:
                    t2c_namespace.systemd_user_bus_env(runtime_base=rt_base)
            self.assertEqual(c_uid.exception.code, "untrusted_user_runtime_dir")

            # Hermetic default Path("/run/user") root-owned ancestor verification (works even when /run/user is empty)
            self.assertEqual(t2c_namespace._USER_RUNTIME_BASE, Path("/run/user"))
            fd_stats: dict[int, SimpleNamespace] = {}
            opened_fds: list[int] = []
            closed_fds: list[int] = []
            next_fd = [100]

            def _sim_open(path_seg, flags, dir_fd=None):
                fd = next_fd[0]
                next_fd[0] += 1
                opened_fds.append(fd)
                if path_seg == "/":
                    fd_stats[fd] = SimpleNamespace(st_uid=0, st_mode=_stat.S_IFDIR | 0o755)
                elif path_seg in ("run", "user"):
                    fd_stats[fd] = SimpleNamespace(st_uid=0, st_mode=_stat.S_IFDIR | 0o755)
                elif path_seg == str(uid):
                    fd_stats[fd] = SimpleNamespace(st_uid=uid, st_mode=_stat.S_IFDIR | 0o700)
                else:
                    raise FileNotFoundError(path_seg)
                return fd

            def _sim_close(fd):
                closed_fds.append(fd)

            with patch.object(t2c_namespace.os, "open", side_effect=_sim_open), \
                 patch.object(t2c_namespace.os, "fstat", side_effect=lambda fd: fd_stats[fd]), \
                 patch.object(t2c_namespace.os, "close", side_effect=_sim_close):
                default_env = t2c_namespace.systemd_user_bus_env()
            self.assertEqual(
                default_env,
                {
                    "PATH": "/usr/bin:/bin",
                    "HOME": pw_home,
                    "LANG": "C.UTF-8",
                    "XDG_RUNTIME_DIR": f"/run/user/{uid}",
                    "DBUS_SESSION_BUS_ADDRESS": f"unix:path=/run/user/{uid}/bus",
                },
            )
            self.assertEqual(sorted(opened_fds), sorted(closed_fds))

            for bad_anc in (
                SimpleNamespace(st_uid=uid, st_mode=_stat.S_IFDIR | 0o755),
                SimpleNamespace(st_uid=0, st_mode=_stat.S_IFDIR | 0o777),
            ):
                anc_opened: list[int] = []
                anc_closed: list[int] = []
                anc_fd = [200]

                def _bad_open(path_seg, flags, dir_fd=None):
                    fd = anc_fd[0]
                    anc_fd[0] += 1
                    anc_opened.append(fd)
                    return fd

                with patch.object(t2c_namespace.os, "open", side_effect=_bad_open), \
                     patch.object(t2c_namespace.os, "fstat", return_value=bad_anc), \
                     patch.object(t2c_namespace.os, "close", side_effect=anc_closed.append):
                    with self.assertRaises(t2c_launch.T2cRefusal) as c_anc:
                        t2c_namespace.systemd_user_bus_env()
                self.assertEqual(c_anc.exception.code, "untrusted_user_runtime_dir")
                self.assertEqual(sorted(anc_opened), sorted(anc_closed))

            sym_base = rt_base / "symbase"
            sym_base.mkdir(mode=0o700)
            (sym_base / str(uid)).symlink_to(uid_dir)
            with self.assertRaises(t2c_launch.T2cRefusal) as c_sym:
                t2c_namespace.systemd_user_bus_env(runtime_base=sym_base)
            self.assertEqual(c_sym.exception.code, "untrusted_user_runtime_dir")
            with patch.object(t2c_namespace.pwd, "getpwuid", side_effect=KeyError("nope")):
                with self.assertRaises(t2c_launch.T2cRefusal) as c_pw:
                    t2c_namespace.systemd_user_bus_env(runtime_base=rt_base)
            self.assertEqual(c_pw.exception.code, "untrusted_user_runtime_dir")
            for bad_home in ("relative", "/home/bad,dir", "/home/bad;dir", "/home/bad\ndir"):
                with patch.object(t2c_namespace.pwd, "getpwuid", return_value=SimpleNamespace(pw_dir=bad_home)):
                    with self.assertRaises(t2c_launch.T2cRefusal) as c_pdir:
                        t2c_namespace.systemd_user_bus_env(runtime_base=rt_base)
                self.assertEqual(c_pdir.exception.code, "untrusted_user_runtime_dir")

            # (c) Real oc-sandbox `env -i` line: child Python gets usable bus address on stop/show/kill (hermetic rt_base)
            repo_root = Path(__file__).resolve().parent.parent
            launcher_text = (repo_root / "oc-sandbox").read_text(encoding="utf-8")
            m = _re.search(r"exec (/usr/bin/env -i HOME=\"\$HOME\" TERM=\"\$\{TERM:-xterm-256color\}\" PATH=/usr/bin:/bin)", launcher_text)
            self.assertIsNotNone(m)
            env_i_cmd = [
                "/usr/bin/env", "-i",
                f"HOME={pw_home}", "TERM=xterm-256color", "PATH=/usr/bin:/bin",
                sys.executable, "-IB", "-c",
                "\n".join((
                    "import json, pathlib, subprocess, sys",
                    "from unittest.mock import patch",
                    "sys.path.insert(0, sys.argv[1])",
                    "from oc_claude import t2c_namespace",
                    "assert t2c_namespace._USER_RUNTIME_BASE == pathlib.Path('/run/user')",
                    "seen = []",
                    "st = iter([b'active\\n', b'inactive\\n'])",
                    "fn = lambda a, **kw: (seen.append((a[2], kw.get('env'))), "
                    "subprocess.CompletedProcess(a, 0, stdout=(next(st) if 'show' in a else b''), stderr=b''))[1]",
                    "with patch.object(t2c_namespace, '_USER_RUNTIME_BASE', pathlib.Path(sys.argv[2])):",
                    "    t2c_namespace.stop_t2c_unit(t2c_namespace.reserve_t2c_unit(), run_fn=fn)",
                    "print(json.dumps(seen))",
                )),
                str(repo_root),
                str(rt_base),
            ]
            res = subprocess.run(env_i_cmd, capture_output=True, text=True, timeout=10.0, check=True)
            captured = _json.loads(res.stdout)
            self.assertEqual([op for op, _ in captured], ["stop", "show", "kill", "show"])
            for _op, env_arg in captured:
                self.assertEqual(env_arg, expected)

    def test_cleanup_stale_oauth_refresh_lock_and_post_run_scan_notes(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            cfg = base / "cfg"
            cfg.mkdir(mode=0o700)
            cfg.chmod(0o700)

            # 1. Clean empty config_dir -> no-op, returns ()
            self.assertEqual(t2c_namespace.cleanup_stale_oauth_refresh_lock(cfg), ())

            # 2. Clean 0700 empty .oauth_refresh.lock dir + 0600 .oauth_refresh.lock.owner -> removed in order + fsync
            lock_dir = cfg / ".oauth_refresh.lock"
            owner_file = cfg / ".oauth_refresh.lock.owner"
            lock_dir.mkdir(mode=0o700)
            owner_file.write_text('{"pid":2}\n', encoding="ascii")
            owner_file.chmod(0o600)

            # First verify scan_post_run_state treats clean lock dir + owner as config_notes (no false hold!)
            ws = base / "ws"
            sc = base / "scratch"
            ws.mkdir(mode=0o700)
            for leaf in ("tmp", "runtime", "home"):
                (sc / leaf).mkdir(parents=True, mode=0o700)
            scan = t2c_namespace.scan_post_run_state(workspace_dir=ws, scratch_dir=sc, config_dir=cfg)
            self.assertEqual(scan.anomalies, ())
            self.assertIn("config_entry:.oauth_refresh.lock", scan.config_notes)
            self.assertIn("config_entry:.oauth_refresh.lock.owner", scan.config_notes)

            # Untrusted .oauth_refresh.lock (non-empty dir) or wide-mode .oauth_refresh.lock.owner MUST be anomalies in scan_post_run_state
            (lock_dir / "bad_child").write_text("x", encoding="ascii")
            owner_file.chmod(0o644)
            bad_scan = t2c_namespace.scan_post_run_state(workspace_dir=ws, scratch_dir=sc, config_dir=cfg)
            self.assertIn("unexpected_config_entry:.oauth_refresh.lock", bad_scan.anomalies)
            self.assertIn("unexpected_config_entry:.oauth_refresh.lock.owner", bad_scan.anomalies)
            (lock_dir / "bad_child").unlink()
            owner_file.chmod(0o600)

            ops: list[str] = []
            real_unlink = os.unlink
            real_rmdir = os.rmdir
            real_fsync = os.fsync
            def _trace_unlink(name, *, dir_fd=None):
                ops.append(f"unlink:{name}")
                return real_unlink(name, dir_fd=dir_fd)
            def _trace_rmdir(name, *, dir_fd=None):
                ops.append(f"rmdir:{name}")
                return real_rmdir(name, dir_fd=dir_fd)
            def _trace_fsync(fd):
                ops.append("fsync")
                return real_fsync(fd)
            with patch.object(t2c_namespace.os, "unlink", side_effect=_trace_unlink), \
                 patch.object(t2c_namespace.os, "rmdir", side_effect=_trace_rmdir), \
                 patch.object(t2c_namespace.os, "fsync", side_effect=_trace_fsync):
                removed = t2c_namespace.cleanup_stale_oauth_refresh_lock(cfg)
            self.assertEqual(removed, (".oauth_refresh.lock.owner", ".oauth_refresh.lock"))
            self.assertEqual(ops, ["unlink:.oauth_refresh.lock.owner", "rmdir:.oauth_refresh.lock", "fsync"])
            self.assertFalse(owner_file.exists())
            self.assertFalse(lock_dir.exists())

            # 3. Regular file .oauth_refresh.lock + owner, owner-only, lock-only (dir & reg)
            lock_dir.write_text("stale", encoding="ascii")
            lock_dir.chmod(0o600)
            owner_file.write_text("2", encoding="ascii")
            owner_file.chmod(0o600)
            self.assertEqual(
                t2c_namespace.cleanup_stale_oauth_refresh_lock(cfg),
                (".oauth_refresh.lock.owner", ".oauth_refresh.lock"),
            )
            owner_file.write_text("2", encoding="ascii")
            owner_file.chmod(0o600)
            self.assertEqual(t2c_namespace.cleanup_stale_oauth_refresh_lock(cfg), (".oauth_refresh.lock.owner",))
            lock_dir.mkdir(mode=0o700)
            self.assertEqual(t2c_namespace.cleanup_stale_oauth_refresh_lock(cfg), (".oauth_refresh.lock",))

            # 4. Non-empty .oauth_refresh.lock dir with valid owner -> refuses WITHOUT deleting either!
            lock_dir.mkdir(mode=0o700)
            (lock_dir / "nested").write_text("keep", encoding="ascii")
            owner_file.write_text("2", encoding="ascii")
            owner_file.chmod(0o600)
            with self.assertRaises(t2c_launch.T2cRefusal) as ne_ctx:
                t2c_namespace.cleanup_stale_oauth_refresh_lock(cfg)
            self.assertEqual(ne_ctx.exception.code, "untrusted_oauth_refresh_lock")
            self.assertTrue(owner_file.exists())
            self.assertTrue((lock_dir / "nested").exists())
            (lock_dir / "nested").unlink()
            lock_dir.rmdir()
            owner_file.unlink()

            # 5. Symlink, dir-as-owner, hardlink, wide-mode, unreadable lock dir, wrong uid -> refuse & delete neither!
            target = base / "outside"
            target.write_text("secret", encoding="ascii")
            owner_file.write_text("2", encoding="ascii")
            owner_file.chmod(0o600)
            lock_dir.symlink_to(target)
            with self.assertRaises(t2c_launch.T2cRefusal) as sym_ctx:
                t2c_namespace.cleanup_stale_oauth_refresh_lock(cfg)
            self.assertEqual(sym_ctx.exception.code, "untrusted_oauth_refresh_lock")
            self.assertTrue(owner_file.exists())
            self.assertTrue(lock_dir.is_symlink())
            lock_dir.unlink()
            owner_file.unlink()

            owner_file.mkdir(mode=0o700)
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_namespace.cleanup_stale_oauth_refresh_lock(cfg)
            owner_file.rmdir()

            # Hardlink owner
            hl_other = cfg / "hl_other"
            owner_file.write_text("2", encoding="ascii")
            owner_file.chmod(0o600)
            os.link(owner_file, hl_other)
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_namespace.cleanup_stale_oauth_refresh_lock(cfg)
            self.assertTrue(owner_file.exists())
            hl_other.unlink()
            owner_file.unlink()

            # Wide-mode owner & wide-mode lock dir & unreadable 0000 lock dir
            owner_file.write_text("2", encoding="ascii")
            owner_file.chmod(0o644)
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_namespace.cleanup_stale_oauth_refresh_lock(cfg)
            owner_file.unlink()

            lock_dir.mkdir(mode=0o755)
            lock_dir.chmod(0o755)
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_namespace.cleanup_stale_oauth_refresh_lock(cfg)
            lock_dir.chmod(0o000)
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_namespace.cleanup_stale_oauth_refresh_lock(cfg)
            lock_dir.chmod(0o700)
            lock_dir.rmdir()

            # Bad config_dir (missing, wide mode, wrong uid) & OS error branches (lstat, fsync)
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_namespace.cleanup_stale_oauth_refresh_lock(base / "missing-cfg")
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_namespace.cleanup_stale_oauth_refresh_lock(cfg, uid=os.getuid() + 1)
            cfg.chmod(0o755)
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_namespace.cleanup_stale_oauth_refresh_lock(cfg)
            cfg.chmod(0o700)
            with patch.object(t2c_namespace.os, "lstat", side_effect=OSError("stat fail")):
                with self.assertRaises(t2c_launch.T2cRefusal):
                    t2c_namespace.cleanup_stale_oauth_refresh_lock(cfg)
            owner_file.write_text("2", encoding="ascii")
            owner_file.chmod(0o600)
            with patch.object(t2c_namespace.os, "unlink", side_effect=OSError("unlink fail")):
                with self.assertRaises(t2c_launch.T2cRefusal):
                    t2c_namespace.cleanup_stale_oauth_refresh_lock(cfg)
            self.assertTrue(owner_file.exists())
            self.assertEqual(t2c_namespace.cleanup_stale_oauth_refresh_lock(cfg), (".oauth_refresh.lock.owner",))

    def test_post_run_known_inbox_socket_strict_allowlist_and_stale_claude_json_cleanup(self):
        import socket as sock_mod
        from oc_claude import t2c_launch, t2c_namespace

        def _bind_sock(path: Path, mode: int = 0o600) -> None:
            path.parent.mkdir(parents=True, exist_ok=True)
            srv = sock_mod.socket(sock_mod.AF_UNIX, sock_mod.SOCK_STREAM)
            try:
                srv.bind(str(path))
            finally:
                srv.close()
            os.chmod(path, mode)

        def _fresh_layout(parent: Path) -> tuple[Path, Path, Path]:
            ws = parent / "w"
            sc = parent / "s"
            cfg = parent / "c"
            for d in (ws, sc, sc / "tmp", sc / "runtime", sc / "home", cfg):
                d.mkdir(mode=0o700, parents=True, exist_ok=True)
                os.chmod(d, 0o700)
            return ws, sc, cfg

        with tempfile.TemporaryDirectory(prefix="oc-sk-") as td:
            root = Path(td)
            os.chmod(root, 0o700)

            # 1. Exact measured socket runtime/cc-socks/2.sock: strict by default, note when opted in
            ws, sc, cfg = _fresh_layout(root / "a")
            cc_dir = sc / "runtime" / "cc-socks"
            cc_dir.mkdir(mode=0o700)
            os.chmod(cc_dir, 0o700)
            sock2 = cc_dir / "2.sock"
            _bind_sock(sock2, 0o600)

            default_scan = t2c_namespace.scan_post_run_state(workspace_dir=ws, scratch_dir=sc, config_dir=cfg)
            self.assertEqual(default_scan.anomalies, ("unexpected_socket:runtime/cc-socks/2.sock",))
            self.assertEqual(default_scan.config_notes, ())

            opted_scan = t2c_namespace.scan_post_run_state(
                workspace_dir=ws, scratch_dir=sc, config_dir=cfg, allow_known_inbox_socket=True,
            )
            self.assertEqual(opted_scan.anomalies, ())
            self.assertEqual(opted_scan.config_notes, ("known_inbox_socket:runtime/cc-socks/2.sock",))

            # Socket mode 0700 (no group/other bits) is also allowed; wide mode 0644/0660 is rejected
            os.chmod(sock2, 0o700)
            self.assertEqual(
                t2c_namespace.scan_post_run_state(
                    workspace_dir=ws, scratch_dir=sc, config_dir=cfg, allow_known_inbox_socket=True,
                ).anomalies,
                (),
            )
            for bad_mode in (0o644, 0o660, 0o604):
                os.chmod(sock2, bad_mode)
                bad_scan = t2c_namespace.scan_post_run_state(
                    workspace_dir=ws, scratch_dir=sc, config_dir=cfg, allow_known_inbox_socket=True,
                )
                self.assertEqual(bad_scan.anomalies, ("unexpected_socket:runtime/cc-socks/2.sock",))
            os.chmod(sock2, 0o600)

            # 2. Second socket in same run stays an anomaly
            sock3 = cc_dir / "3.sock"
            _bind_sock(sock3, 0o600)
            two_scan = t2c_namespace.scan_post_run_state(
                workspace_dir=ws, scratch_dir=sc, config_dir=cfg, allow_known_inbox_socket=True,
            )
            self.assertEqual(two_scan.anomalies, ("unexpected_socket:runtime/cc-socks/3.sock",))
            self.assertEqual(two_scan.config_notes, ("known_inbox_socket:runtime/cc-socks/2.sock",))
            sock3.unlink()

            # 3. Hard-linked socket (st_nlink == 2) is rejected
            hard_sock = cc_dir / "9.sock"
            os.link(sock2, hard_sock)
            hl_scan = t2c_namespace.scan_post_run_state(
                workspace_dir=ws, scratch_dir=sc, config_dir=cfg, allow_known_inbox_socket=True,
            )
            self.assertEqual(
                hl_scan.anomalies,
                ("unexpected_socket:runtime/cc-socks/2.sock", "unexpected_socket:runtime/cc-socks/9.sock"),
            )
            hard_sock.unlink()

            # 4. Wide parent/ancestor modes (cc-socks, runtime, scratch_dir) all reject
            for ancestor in (cc_dir, sc / "runtime", sc):
                os.chmod(ancestor, 0o750)
                anc_scan = t2c_namespace.scan_post_run_state(
                    workspace_dir=ws, scratch_dir=sc, config_dir=cfg, allow_known_inbox_socket=True,
                )
                self.assertEqual(anc_scan.anomalies, ("unexpected_socket:runtime/cc-socks/2.sock",))
                os.chmod(ancestor, 0o700)
            sock2.unlink()

            # 5. Wrong places and wrong names all reject
            bad_rel_paths = (
                sc / "runtime" / "2.sock",
                sc / "runtime" / "cc-socks" / "sub" / "2.sock",
                sc / "runtime" / "other" / "2.sock",
                sc / "tmp" / "cc-socks" / "2.sock",
                sc / "home" / "cc-socks" / "2.sock",
                sc / "runtime" / "cc-socks" / "0.sock",
                sc / "runtime" / "cc-socks" / "foo.sock",
                sc / "runtime" / "cc-socks" / "12345678.sock",
            )
            for idx, bad_path in enumerate(bad_rel_paths):
                ws_i, sc_i, cfg_i = _fresh_layout(root / f"b{idx}")
                rel_from_sc = bad_path.relative_to(sc)
                target = sc_i / rel_from_sc
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                for p in (target.parent, target.parent.parent):
                    if p != sc_i and p.is_dir():
                        os.chmod(p, 0o700)
                _bind_sock(target, 0o600)
                res_i = t2c_namespace.scan_post_run_state(
                    workspace_dir=ws_i, scratch_dir=sc_i, config_dir=cfg_i, allow_known_inbox_socket=True,
                )
                self.assertEqual(res_i.anomalies, (f"unexpected_socket:{rel_from_sc.as_posix()}",))

            # 6. Symlink or FIFO at runtime/cc-socks/2.sock and missing scratch_dir itself
            ws_s, sc_s, cfg_s = _fresh_layout(root / "sym")
            (sc_s / "runtime" / "cc-socks").mkdir(mode=0o700)
            os.chmod(sc_s / "runtime" / "cc-socks", 0o700)
            os.symlink("/nonexistent", sc_s / "runtime" / "cc-socks" / "2.sock")
            self.assertEqual(
                t2c_namespace.scan_post_run_state(
                    workspace_dir=ws_s, scratch_dir=sc_s, config_dir=cfg_s, allow_known_inbox_socket=True,
                ).anomalies,
                ("unexpected_symlink:runtime/cc-socks/2.sock",),
            )
            (sc_s / "runtime" / "cc-socks" / "2.sock").unlink()
            os.mkfifo(sc_s / "runtime" / "cc-socks" / "2.sock", 0o600)
            self.assertEqual(
                t2c_namespace.scan_post_run_state(
                    workspace_dir=ws_s, scratch_dir=sc_s, config_dir=cfg_s, allow_known_inbox_socket=True,
                ).anomalies,
                ("unexpected_special:runtime/cc-socks/2.sock",),
            )
            missing_sc = t2c_namespace.scan_post_run_state(
                workspace_dir=ws_s, scratch_dir=root / "no-such-scratch", config_dir=cfg_s,
                allow_known_inbox_socket=True,
            )
            self.assertEqual(
                missing_sc.anomalies,
                ("missing_scratch_leaf:home", "missing_scratch_leaf:runtime", "missing_scratch_leaf:tmp"),
            )

            # 7. classify_post_run_anomalies: closed-set tokens only, never raw filenames/contents
            self.assertEqual(
                t2c_namespace.classify_post_run_anomalies([
                    "unexpected_socket:runtime/cc-socks/secret-name.sock",
                    "workspace_dir_non_empty",
                    "unexpected_socket:tmp/another-secret.sock",
                ]),
                ("unexpected_socket", "workspace_dir_non_empty"),
            )
            self.assertEqual(t2c_namespace.classify_post_run_anomalies(["totally_unknown:secret"]), ("unknown_anomaly",))
            self.assertEqual(t2c_namespace.classify_post_run_anomalies([]), ("unknown_anomaly",))

            # 8. Stale .claude.json.lock and .claude.json.tmp.<pid>.<hex> cleanup + tamper refusals
            cfg_cl = root / "cfg-clean"
            cfg_cl.mkdir(mode=0o700)
            os.chmod(cfg_cl, 0o700)
            (cfg_cl / ".claude.json").write_text("{}", encoding="ascii")
            os.chmod(cfg_cl / ".claude.json", 0o600)
            (cfg_cl / ".credentials.json").write_text("{}", encoding="ascii")
            os.chmod(cfg_cl / ".credentials.json", 0o600)
            jlock = cfg_cl / ".claude.json.lock"
            jlock.mkdir(mode=0o700)
            os.chmod(jlock, 0o700)
            tmp1 = cfg_cl / ".claude.json.tmp.2.66d0414b2248"
            tmp2 = cfg_cl / ".claude.json.tmp.42.abcdef12"
            for f in (tmp1, tmp2):
                f.write_text("{}", encoding="ascii")
                os.chmod(f, 0o600)
            removed = t2c_namespace.cleanup_stale_oauth_refresh_lock(cfg_cl)
            self.assertEqual(removed, (".claude.json.lock", ".claude.json.tmp.2.66d0414b2248", ".claude.json.tmp.42.abcdef12"))
            self.assertFalse(jlock.exists())
            self.assertFalse(tmp1.exists())
            self.assertFalse(tmp2.exists())
            self.assertTrue((cfg_cl / ".claude.json").is_file())
            self.assertTrue((cfg_cl / ".credentials.json").is_file())

            # Regular .claude.json.lock is also cleaned; tampered tmp/lock fails closed
            jlock.write_text("2", encoding="ascii")
            os.chmod(jlock, 0o600)
            self.assertEqual(t2c_namespace.cleanup_stale_oauth_refresh_lock(cfg_cl), (".claude.json.lock",))
            os.symlink("/etc/passwd", cfg_cl / ".claude.json.tmp.2.deadbeef")
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_namespace.cleanup_stale_oauth_refresh_lock(cfg_cl)
            (cfg_cl / ".claude.json.tmp.2.deadbeef").unlink()
            (cfg_cl / ".claude.json.tmp.2.deadbeef").mkdir(mode=0o700)
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_namespace.cleanup_stale_oauth_refresh_lock(cfg_cl)
            (cfg_cl / ".claude.json.tmp.2.deadbeef").rmdir()

    def test_manifest_tools_holder_m1_m3_post_init_tools_list_and_refusals(self):
        from oc_claude import t2c_holder, t2c_launch, t2c_protocol

        def _make_holder() -> t2c_holder.ClaudeT2cHolder:
            return t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=True), token_canaries=())

        def _sys_init_line(tools: list[str]) -> bytes:
            return t2c_protocol.encode_t2c_line({
                "type": "system",
                "subtype": "init",
                "uuid": _C2_SYS_UUID,
                "session_id": _C2_HOLDER_SID,
                "cwd": "/host/real",
                "tools": tools,
                "mcp_servers": [{"name": "opencode", "status": "connected", "source": "sdk"}],
                "model": _C2_REAL_SONNET,
                "permissionMode": "default",
                "slash_commands": [],
                "plugins": [],
                "skills": [],
                "apiKeySource": "none",
                "claude_code_version": "2.1.257",
            })

        # 1. M1 measured order: manifest supplied, ZERO MCP tools/list, user before system/init -> succeeds & freezes
        h_m1 = _make_holder()
        c_out: list[bytes] = []
        s_out: list[bytes] = []
        h_m1.process_sandbox_line(_c2_init_req(), write_child=c_out.append, write_sandbox=s_out.append)
        h_m1.process_child_line(_c2_init_resp(), write_child=c_out.append, write_sandbox=s_out.append)
        h_m1.process_sandbox_line(
            t2c_protocol.encode_t2c_line({
                "type": "user",
                "uuid": "22222222-2222-4222-8222-222222222222",
                "parent_tool_use_id": None,
                "client_composed": True,
                "message": {"role": "user", "content": [{"type": "text", "text": "hello"}]},
            }),
            write_child=c_out.append,
            write_sandbox=s_out.append,
        )
        h_m1.process_child_line(_sys_init_line(["mcp__opencode__read"]), write_child=c_out.append, write_sandbox=s_out.append)
        self.assertTrue(h_m1._correlator.init_predicate_passed)
        self.assertEqual(h_m1._correlator.frozen_tools, frozenset({"read"}))

        # Tool call for manifested tool succeeds immediately without any prior tools/list
        h_m1.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_request",
                "request_id": "tc_1",
                "request": {
                    "subtype": "mcp_message",
                    "server_name": "opencode",
                    "message": {
                        "jsonrpc": "2.0",
                        "id": 9,
                        "method": "tools/call",
                        "params": {
                            "name": "read",
                            "arguments": {"path": "/sandbox/app/README.md"},
                            "_meta": {"claudecode/toolUseId": "tu_1", "progressToken": 9},
                        },
                    },
                },
            }),
            write_child=c_out.append,
            write_sandbox=s_out.append,
        )

        # Post-init child tools/list request is refused hard and never widens frozen_tools
        with self.assertRaises(t2c_launch.T2cRefusal) as post_err:
            h_m1.process_child_line(
                t2c_protocol.encode_t2c_line({
                    "type": "control_request",
                    "request_id": "late_tl",
                    "request": {
                        "subtype": "mcp_message",
                        "server_name": "opencode",
                        "message": {"jsonrpc": "2.0", "id": 10, "method": "tools/list", "params": {}},
                    },
                }),
                write_child=c_out.append,
                write_sandbox=s_out.append,
            )
        self.assertEqual(post_err.exception.code, "post_init_tools_list_refused")
        self.assertEqual(h_m1._correlator.frozen_tools, frozenset({"read"}))

        # 2. Additional tool or missing tool in system/init under M1 manifest -> refused
        for bad_tools in (["mcp__opencode__read", "mcp__opencode__extra"], []):
            h_bad = _make_holder()
            c_b: list[bytes] = []
            s_b: list[bytes] = []
            h_bad.process_sandbox_line(_c2_init_req(), write_child=c_b.append, write_sandbox=s_b.append)
            h_bad.process_child_line(_c2_init_resp(), write_child=c_b.append, write_sandbox=s_b.append)
            with self.assertRaises(t2c_launch.T2cRefusal) as bad_err:
                h_bad.process_child_line(_sys_init_line(bad_tools), write_child=c_b.append, write_sandbox=s_b.append)
            self.assertEqual(bad_err.exception.code, "system_init_tools_predicate_failed")

        # 3. Manifest without sdkMcpServers or with non-opencode server name stays refused
        init_no_servers = json.loads(_c2_init_req().decode("utf-8"))
        init_no_servers["request"].pop("sdkMcpServers")
        h_ns = _make_holder()
        with self.assertRaises(t2c_launch.T2cRefusal):
            h_ns.process_sandbox_line(t2c_protocol.encode_t2c_line(init_no_servers), write_child=[].append, write_sandbox=[].append)

        init_bad_srv = json.loads(_c2_init_req().decode("utf-8"))
        init_bad_srv["request"]["sdkMcpServerManifests"] = {
            "other": init_bad_srv["request"]["sdkMcpServerManifests"]["opencode"],
        }
        h_bs = _make_holder()
        with self.assertRaises(t2c_launch.T2cRefusal):
            h_bs.process_sandbox_line(t2c_protocol.encode_t2c_line(init_bad_srv), write_child=[].append, write_sandbox=[].append)

        # 4. Pre-init tools/list returning empty set STILL overrides fallback and fails against manifest
        h_empty = _make_holder()
        c_e: list[bytes] = []
        s_e: list[bytes] = []
        h_empty.process_sandbox_line(_c2_init_req(), write_child=c_e.append, write_sandbox=s_e.append)
        h_empty.process_child_line(_c2_init_resp(), write_child=c_e.append, write_sandbox=s_e.append)
        h_empty.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_request",
                "request_id": "tl_e",
                "request": {
                    "subtype": "mcp_message",
                    "server_name": "opencode",
                    "message": {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                },
            }),
            write_child=c_e.append,
            write_sandbox=s_e.append,
        )
        h_empty.process_sandbox_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_response",
                "response": {
                    "subtype": "success",
                    "request_id": "tl_e",
                    "response": {"mcp_response": {"jsonrpc": "2.0", "id": 1, "result": {"tools": []}}},
                },
            }),
            write_child=c_e.append,
            write_sandbox=s_e.append,
        )
        with self.assertRaises(t2c_launch.T2cRefusal) as empty_err:
            h_empty.process_child_line(_sys_init_line(["mcp__opencode__read"]), write_child=c_e.append, write_sandbox=s_e.append)
        self.assertEqual(empty_err.exception.code, "system_init_tools_predicate_failed")

        # 5. Late sandbox reply to an in-flight pre-init tools/list arriving AFTER system/init is refused!
        h_race = _make_holder()
        c_r: list[bytes] = []
        s_r: list[bytes] = []
        h_race.process_sandbox_line(_c2_init_req(), write_child=c_r.append, write_sandbox=s_r.append)
        h_race.process_child_line(_c2_init_resp(), write_child=c_r.append, write_sandbox=s_r.append)
        h_race.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_request",
                "request_id": "tl_race",
                "request": {
                    "subtype": "mcp_message",
                    "server_name": "opencode",
                    "message": {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                },
            }),
            write_child=c_r.append,
            write_sandbox=s_r.append,
        )
        h_race.process_child_line(_sys_init_line(["mcp__opencode__read"]), write_child=c_r.append, write_sandbox=s_r.append)
        self.assertEqual(h_race._correlator.frozen_tools, frozenset({"read"}))
        with self.assertRaises(t2c_launch.T2cRefusal) as race_err:
            h_race.process_sandbox_line(
                t2c_protocol.encode_t2c_line({
                    "type": "control_response",
                    "response": {
                        "subtype": "success",
                        "request_id": "tl_race",
                        "response": {
                            "mcp_response": {
                                "jsonrpc": "2.0",
                                "id": 1,
                                "result": {
                                    "tools": [
                                        {"name": "read", "description": "Read", "inputSchema": {"type": "object"}},
                                        {"name": "extra", "description": "Extra", "inputSchema": {"type": "object"}},
                                    ],
                                },
                            },
                        },
                    },
                }),
                write_child=c_r.append,
                write_sandbox=s_r.append,
            )
        self.assertEqual(race_err.exception.code, "post_init_tools_list_refused")
        self.assertEqual(h_race._correlator.frozen_tools, frozenset({"read"}))

        # 6. Neither tools/list nor manifest -> _expected_init_tools fails closed to empty set
        h_none = _make_holder()
        h_none._expect_opencode_mcp = True
        self.assertEqual(h_none._expected_init_tools(), frozenset())

    def test_tool_call_flush_key_and_interrupt_notifications_cancelled_tombstones(self):
        from oc_claude import t2c_correlator, t2c_holder, t2c_launch, t2c_protocol

        # 1. Mismatch A: holder -> sandbox optional bool "flush" accepted & stripped; bad values & s2h refused
        hooks = {"h0": "PreToolUse", "h1": "PostToolUse"}
        pre_hook = {
            "type": "control_request",
            "request_id": "pre_1",
            "flush": True,
            "request": {
                "subtype": "hook_callback",
                "callback_id": "h0",
                "tool_use_id": "tu_1",
                "input": {
                    "hook_event_name": "PreToolUse",
                    "session_id": _C2_HOLDER_SID,
                    "cwd": "/host/real",
                    "tool_name": "mcp__opencode__read",
                    "tool_input": {"path": "/sandbox/work/README.md"},
                    "tool_use_id": "tu_1",
                    "transcript_path": "/host/scratch/t.jsonl",
                    "permission_mode": "default",
                },
            },
        }
        rid_pre, sub_pre, clean_pre = t2c_protocol.validate_holder_control_request(
            pre_hook,
            allowed_tools=frozenset({"read"}),
            registered_hook_ids=hooks,
            expected_holder_session=_C2_HOLDER_SID,
            session_alias=_C2_ALIAS_SID,
            derived_cwd="/sandbox/work",
        )
        self.assertEqual((rid_pre, sub_pre), ("pre_1", "hook_callback"))
        self.assertNotIn("flush", clean_pre)
        self.assertEqual(set(clean_pre), {"type", "request_id", "request"})

        post_hook = {
            "type": "control_request",
            "request_id": "post_1",
            "request": {
                "subtype": "hook_callback",
                "callback_id": "h1",
                "tool_use_id": "tu_1",
                "input": {
                    "hook_event_name": "PostToolUse",
                    "session_id": _C2_HOLDER_SID,
                    "cwd": "/host/real",
                    "tool_name": "mcp__opencode__read",
                    "tool_input": {"path": "/sandbox/work/README.md"},
                    "tool_use_id": "tu_1",
                    "duration_ms": 12,
                },
            },
        }
        rid_post, sub_post, clean_post = t2c_protocol.validate_holder_control_request(
            post_hook,
            allowed_tools=frozenset({"read"}),
            registered_hook_ids=hooks,
            expected_holder_session=_C2_HOLDER_SID,
            session_alias=_C2_ALIAS_SID,
            derived_cwd="/sandbox/work",
        )
        self.assertEqual((rid_post, sub_post), ("post_1", "hook_callback"))
        self.assertEqual(set(clean_post), {"type", "request_id", "request"})

        tc_flush_false = {
            "type": "control_request",
            "request_id": "tc_1",
            "flush": False,
            "request": {
                "subtype": "mcp_message",
                "server_name": "opencode",
                "message": {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "read", "arguments": {"path": "/sandbox/work/a.txt"}},
                },
            },
        }
        _, _, clean_tc = t2c_protocol.validate_holder_control_request(
            tc_flush_false,
            allowed_tools=frozenset({"read"}),
            registered_hook_ids=hooks,
            expected_holder_session=_C2_HOLDER_SID,
            session_alias=_C2_ALIAS_SID,
            derived_cwd="/sandbox/work",
        )
        self.assertNotIn("flush", clean_tc)

        for bad_flush in (1, "true", None, {}):
            bad_frame = {**tc_flush_false, "flush": bad_flush}
            with self.assertRaises(t2c_launch.T2cRefusal) as bad_err:
                t2c_protocol.validate_holder_control_request(
                    bad_frame,
                    allowed_tools=frozenset({"read"}),
                    registered_hook_ids=hooks,
                    expected_holder_session=_C2_HOLDER_SID,
                    session_alias=_C2_ALIAS_SID,
                    derived_cwd="/sandbox/work",
                )
            self.assertEqual(bad_err.exception.code, "invalid_control_request")

        with self.assertRaises(t2c_launch.T2cRefusal) as extra_err:
            t2c_protocol.validate_holder_control_request(
                {**tc_flush_false, "extra": True},
                allowed_tools=frozenset({"read"}),
                registered_hook_ids=hooks,
                expected_holder_session=_C2_HOLDER_SID,
                session_alias=_C2_ALIAS_SID,
                derived_cwd="/sandbox/work",
            )
        self.assertEqual(extra_err.exception.code, "invalid_control_request")

        with self.assertRaises(t2c_launch.T2cRefusal) as s2h_err:
            t2c_protocol.validate_sandbox_control_request(
                {"type": "control_request", "request_id": "int_1", "flush": True, "request": {"subtype": "interrupt"}},
                allowed_opaque_models={_C2_OPAQUE_WORK: _C2_REAL_SONNET}, supported_efforts=(),
            )
        self.assertEqual(s2h_err.exception.code, "invalid_control_request")

        # 2. Mismatch B: S06b interrupt during active tools/call -> notifications/cancelled + ack + late tool result + next turn
        now = [100.0]
        holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=True), clock=lambda: now[0], token_canaries=())
        c_out: list[bytes] = []
        s_out: list[bytes] = []
        holder.process_sandbox_line(_c2_init_req(), write_child=c_out.append, write_sandbox=s_out.append)
        holder.process_child_line(_c2_init_resp(), write_child=c_out.append, write_sandbox=s_out.append)
        holder.process_sandbox_line(
            t2c_protocol.encode_t2c_line({
                "type": "user", "uuid": "22222222-2222-4222-8222-222222222221",
                "parent_tool_use_id": None, "client_composed": True,
                "message": {"role": "user", "content": [{"type": "text", "text": "run tool"}]},
            }),
            write_child=c_out.append, write_sandbox=s_out.append,
        )
        holder.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "system", "subtype": "init", "uuid": _C2_SYS_UUID, "session_id": _C2_HOLDER_SID,
                "cwd": "/host/real", "tools": ["mcp__opencode__read"],
                "mcp_servers": [{"name": "opencode", "status": "connected", "source": "sdk"}],
                "model": _C2_REAL_SONNET, "permissionMode": "default",
                "slash_commands": [], "plugins": [], "skills": [], "apiKeySource": "none", "claude_code_version": "2.1.257",
            }),
            write_child=c_out.append, write_sandbox=s_out.append,
        )
        # Child emits tools/call with flush=True -> forwarded without flush
        holder.process_child_line(t2c_protocol.encode_t2c_line(tc_flush_false | {"flush": True}), write_child=c_out.append, write_sandbox=s_out.append)
        forwarded_tc = json.loads(s_out[-1].decode("utf-8"))
        self.assertNotIn("flush", forwarded_tc)
        self.assertEqual(forwarded_tc["request_id"], "tc_1")

        # Sandbox interrupts while tools/call is active (moves tc_1 to tombstones + records jsonrpc_id=2)
        holder.process_sandbox_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_request", "request_id": "int_1", "request": {"subtype": "interrupt"},
            }),
            write_child=c_out.append, write_sandbox=s_out.append,
        )
        # Child emits notifications/cancelled with flush=True for jsonrpc_id=2 -> accepted & forwarded without flush
        notif_cancel = {
            "type": "control_request",
            "request_id": "nc_1",
            "flush": True,
            "request": {
                "subtype": "mcp_message",
                "server_name": "opencode",
                "message": {
                    "jsonrpc": "2.0",
                    "method": "notifications/cancelled",
                    "params": {"requestId": 2, "reason": "interrupted"},
                },
            },
        }
        holder.process_child_line(t2c_protocol.encode_t2c_line(notif_cancel), write_child=c_out.append, write_sandbox=s_out.append)
        forwarded_nc = json.loads(s_out[-1].decode("utf-8"))
        self.assertNotIn("flush", forwarded_nc)
        self.assertEqual(forwarded_nc["request_id"], "nc_1")

        # Second notifications/cancelled for the same already-notified jsonrpc_id=2 -> REFUSED
        with self.assertRaises(t2c_launch.T2cRefusal) as dup_err:
            holder.process_child_line(
                t2c_protocol.encode_t2c_line({**notif_cancel, "request_id": "nc_dup"}),
                write_child=c_out.append, write_sandbox=s_out.append,
            )
        self.assertEqual(dup_err.exception.code, "cancel_unmatched_tools_call")

        # Unknown requestId -> REFUSED
        with self.assertRaises(t2c_launch.T2cRefusal) as unk_err:
            holder.process_child_line(
                t2c_protocol.encode_t2c_line({
                    "type": "control_request", "request_id": "nc_unk", "flush": True,
                    "request": {
                        "subtype": "mcp_message", "server_name": "opencode",
                        "message": {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 999}},
                    },
                }),
                write_child=c_out.append, write_sandbox=s_out.append,
            )
        self.assertEqual(unk_err.exception.code, "cancel_unmatched_tools_call")

        # Sandbox sends {id: 0, result: {}} ack for nc_1 -> correlates cleanly!
        c_before_ack = len(c_out)
        holder.process_sandbox_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_response",
                "response": {
                    "subtype": "success", "request_id": "nc_1",
                    "response": {"mcp_response": {"jsonrpc": "2.0", "id": 0, "result": {}}},
                },
            }),
            write_child=c_out.append, write_sandbox=s_out.append,
        )
        self.assertEqual(len(c_out), c_before_ack + 1)

        # Late real tools/call reply after interrupt + notifications/cancelled -> dropped cleanly, NOT forwarded to child!
        c_before_late = len(c_out)
        s_before_late = len(s_out)
        keep_going = holder.process_sandbox_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_response",
                "response": {
                    "subtype": "success", "request_id": "tc_1",
                    "response": {"mcp_response": {"jsonrpc": "2.0", "id": 2, "result": {"content": [{"type": "text", "text": "late"}], "isError": False}}},
                },
            }),
            write_child=c_out.append, write_sandbox=s_out.append,
        )
        self.assertTrue(keep_going)
        self.assertEqual(len(c_out), c_before_late)
        self.assertEqual(len(s_out), s_before_late)
        self.assertIn("late_cancelled_reply_dropped", holder._outcome.dropped_late_receipts)

        # Child finishes interrupted turn; follow-up user turn directly afterwards works on same holder!
        holder.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_response",
                "response": {"subtype": "success", "request_id": "int_1", "response": {}},
            }),
            write_child=c_out.append, write_sandbox=s_out.append,
        )
        holder.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "result", "subtype": "error_during_execution", "is_error": True,
                "result": "interrupted", "session_id": _C2_HOLDER_SID, "stop_reason": "interrupted",
                "usage": {"input_tokens": 10, "output_tokens": 5},
            }),
            write_child=c_out.append, write_sandbox=s_out.append,
        )
        holder.process_sandbox_line(
            t2c_protocol.encode_t2c_line({
                "type": "user", "uuid": "22222222-2222-4222-8222-222222222222",
                "parent_tool_use_id": None, "client_composed": True,
                "message": {"role": "user", "content": [{"type": "text", "text": "next question"}]},
            }),
            write_child=c_out.append, write_sandbox=s_out.append,
        )
        holder.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "result", "subtype": "success", "is_error": False,
                "result": "follow-up ok", "session_id": _C2_HOLDER_SID, "stop_reason": "end_turn",
                "usage": {"input_tokens": 15, "output_tokens": 8},
            }),
            write_child=c_out.append, write_sandbox=s_out.append,
        )
        self.assertEqual(json.loads(s_out[-1].decode("utf-8"))["result"], "follow-up ok")

        # 3. Correlator expiry & bounded cap on _interrupt_cancelled_tool_rpc_ids
        corr = t2c_correlator.ReplyCorrelator()
        for i in range(t2c_correlator.MAX_CANCELLED_TOMBSTONES + 2):
            t_i = i * 0.01
            corr.register_holder_mcp_request(request_id=f"tc_{i}", method="tools/call", jsonrpc_id=i + 1, now=t_i)
            corr.cancel_all_in_flight(now=t_i)
        self.assertEqual(len(corr._interrupt_cancelled_tool_rpc_ids), t2c_correlator.MAX_CANCELLED_TOMBSTONES)
        last_t = (t2c_correlator.MAX_CANCELLED_TOMBSTONES + 2) * 0.01
        # Oldest evicted id (1) is refused; expired entry is refused after grace window
        with self.assertRaises(t2c_launch.T2cRefusal) as ev_err:
            corr.register_holder_mcp_request(
                request_id="nc_evicted", method="notifications/cancelled", jsonrpc_id=1, now=last_t,
            )
        self.assertEqual(ev_err.exception.code, "cancel_unmatched_tools_call")
        with self.assertRaises(t2c_launch.T2cRefusal) as exp_err:
            corr.register_holder_mcp_request(
                request_id="nc_expired",
                method="notifications/cancelled",
                jsonrpc_id=t2c_correlator.MAX_CANCELLED_TOMBSTONES + 2,
                now=last_t + t2c_correlator.LATE_REPLY_GRACE_S + 1.0,
            )
        self.assertEqual(exp_err.exception.code, "cancel_unmatched_tools_call")
        # Reusing a jsonrpc_id for a new tools/call clears any stale interrupt-cancelled slot; reset clears all
        corr.register_holder_mcp_request(request_id="tc_reuse_1", method="tools/call", jsonrpc_id="r1", now=100.0)
        corr.cancel_all_in_flight(now=100.0)
        corr.register_holder_mcp_request(request_id="tc_reuse_2", method="tools/call", jsonrpc_id="r1", now=100.1)
        self.assertNotIn((str, "r1"), corr._interrupt_cancelled_tool_rpc_ids)
        corr.cancel_all_in_flight(now=100.2)
        corr.reset_for_new_process()
        self.assertEqual(corr._interrupt_cancelled_tool_rpc_ids, {})

    def test_account_email_filter_normalization_kmp_holdback_exemption_and_surfaces(self) -> None:
        from oc_claude import t2c_connect, t2c_egress as t2c_email_filter
        from oc_providers import catalog

        # 1. Normalization, ASCII length-preservation, and degenerate-input guards
        self.assertEqual(
            t2c_email_filter.normalize_account_email("  Alice.Bob+1@Example.COM \t"),
            "alice.bob+1@example.com",
        )
        self.assertEqual(len(t2c_email_filter.ascii_lower_preserving_len("\u0130Alice@Ex.CO")), len("\u0130Alice@Ex.CO"))
        for bad in (
            None, 123, "", "a@b.", "a" * 250 + "@b.cd", "a b@c.de", "a@b.c\x7f",
            "no-at-sign.com", "a@b@c.de", "@b.cd", "a@bcde", "a@.b.cd", "a@b.cd.", "a@b..cd",
        ):
            self.assertIsNone(t2c_email_filter.normalize_account_email(bad), repr(bad))
        self.assertIsNone(t2c_email_filter.extract_initialize_account_email({}))
        self.assertIsNone(t2c_email_filter.extract_initialize_account_email({"response": {"response": "bad"}}))
        self.assertIsNone(t2c_email_filter.extract_initialize_account_email({"response": {"response": {"account": "bad"}}}))
        self.assertIsNone(t2c_email_filter.extract_initialize_account_email({"response": {"response": {"account": {}}}}))
        self.assertEqual(
            t2c_email_filter.extract_initialize_account_email({"response": {"response": {"account": {"email": "A@B.CD"}}}}),
            "a@b.cd",
        )

        # 2. KMP holdback across every split position, 1-char splits, mixed case, end-of-block, and overlapping non-matches
        def _make_filter(email: str, *, exemption=None):
            flt = t2c_email_filter.AccountEmailFilter(exemption=exemption)
            self.assertTrue(flt.configure_from_initialize_frame({"response": {"response": {"account": {"email": email}}}}))
            self.assertTrue(flt.is_active)
            return flt

        target = "Alice@Example.com"
        for split_idx in range(1, len(target)):
            flt = _make_filter(target)
            prefix_emit = flt.feed_stream(0, "text", "Hi " + target[:split_idx].swapcase())
            self.assertEqual(prefix_emit, "Hi ")
            self.assertEqual(flt.feed_stream(0, "text", ""), "")
            with self.assertRaises(t2c_launch.T2cRefusal) as err:
                flt.feed_stream(0, "text", target[split_idx:].upper() + " tail")
            self.assertEqual(err.exception.code, t2c_email_filter.ACCOUNT_EMAIL_BLOCKED_CODE)
            self.assertEqual(err.exception.refusal_class, t2c_email_filter.ACCOUNT_EMAIL_REFUSAL_CLASS)

        # 1-char splits with email at end of block and two addresses in a row
        flt_1 = _make_filter(target)
        out_1: list[str] = []
        blocked = False
        for ch in "End: AlIcE@eXaMpLe.CoM":
            try:
                out_1.append(flt_1.feed_stream(0, "text", ch))
            except t2c_launch.T2cRefusal as ref:
                blocked = ref.code == t2c_email_filter.ACCOUNT_EMAIL_BLOCKED_CODE
                break
        self.assertTrue(blocked)
        self.assertEqual("".join(out_1), "End: ")

        flt_two = _make_filter(target)
        with self.assertRaises(t2c_launch.T2cRefusal):
            flt_two.feed_stream(0, "text", f"{target} {target}")

        # Overlapping KMP prefixes that turn out NOT to match: zero chars lost, exact order & case preserved
        flt_ov1 = _make_filter("ab@ab.cd")
        emitted_ov1 = (
            flt_ov1.feed_stream(0, "text", "Ab@A")
            + flt_ov1.feed_stream(0, "text", "b@A")
            + flt_ov1.feed_stream(0, "text", "B.cX")
            + "".join(t for _, _, t in flt_ov1.flush_all())
        )
        self.assertEqual(emitted_ov1, "Ab@Ab@AB.cX")

        flt_ov2 = _make_filter("aa@a.co")
        emitted_ov2 = (
            flt_ov2.feed_stream(0, "text", "Aa")
            + flt_ov2.feed_stream(0, "text", "A@a.C")
            + flt_ov2.feed_stream(0, "text", "x")
            + "".join(t for _, _, t in flt_ov2.flush_all())
        )
        self.assertEqual(emitted_ov2, "AaA@a.Cx")

        # Partial prefix held then exemption flips mid-stream -> flushes held + chunk without losing chars
        ex_mid = t2c_email_filter.LaunchEmailExemptionState()
        flt_mid = _make_filter(target, exemption=ex_mid)
        self.assertEqual(flt_mid.feed_stream(0, "text", "Alice@Ex"), "")
        ex_mid.mark_exempt()
        self.assertTrue(flt_mid.is_exempt)
        self.assertEqual(flt_mid.feed_stream(0, "text", "ample.com"), "Alice@Example.com")
        flt_mid.check_text(f"{target} {target}", message_type="assistant", field="frame")
        flt_mid.check_tree({"a": [target, (target,)]}, message_type="assistant", field="frame")

        # 3. Boundary checks and all sandbox-originated observation surfaces
        for non_boundary in (
            "notalice@example.com",
            "bob.alice@example.com",
            "alice@example.com.evil.org",
            "alice@example.com2",
            "alice@example.com_",
            "",
        ):
            flt_b = _make_filter(target)
            flt_b.observe_sandbox_text(non_boundary)
            self.assertFalse(flt_b.is_exempt, non_boundary)

        # Pre-init prompt buffer observed & dropped after configure
        flt_pre = t2c_email_filter.AccountEmailFilter()
        flt_pre.observe_pre_init_request({})
        flt_pre.observe_pre_init_request({"request": {"appendSystemPrompt": "Author <ALICE@EXAMPLE.COM>"}})
        self.assertTrue(flt_pre.configure_from_initialize_frame({"response": {"response": {"account": {"email": target}}}}))
        self.assertEqual(flt_pre._pre_init_texts, [])
        self.assertTrue(flt_pre.is_exempt)

        # Sandbox user frame (str and list content) + tools/call + PostToolUse control_response
        for obs_fn in (
            lambda f: f.observe_sandbox_user_frame({"message": {"content": "mailto:alice@example.com"}}),
            lambda f: f.observe_sandbox_user_frame({"message": {"content": [{"type": "text", "text": "Use (Alice@Example.com)"}]}}),
            lambda f: f.observe_sandbox_control_response({"response": {"response": {"mcp_response": {"result": {"content": [{"type": "text", "text": "git <alice@example.com>"}]}}}}}),
            lambda f: f.observe_sandbox_control_response({"response": {"response": {"hookSpecificOutput": {"updatedMCPToolOutput": [{"type": "text", "text": "owner: alice@example.com"}]}}}}),
        ):
            flt_s = _make_filter(target)
            obs_fn(flt_s)
            self.assertTrue(flt_s.is_exempt)

        # Defensive non-dict/non-list shapes in sandbox observers and check_tree
        flt_d = _make_filter(target)
        flt_d.observe_sandbox_user_frame({})
        flt_d.observe_sandbox_user_frame({"message": {"content": [{"type": "image"}, {"type": "text", "text": ""}]}})
        flt_d.observe_sandbox_control_response({})
        flt_d.observe_sandbox_control_response({"response": {"response": "bad"}})
        flt_d.observe_sandbox_control_response({"response": {"response": {"mcp_response": {"result": "bad"}}}})
        flt_d.observe_sandbox_control_response({"response": {"response": {"mcp_response": {"result": {"content": "bad"}}}}})
        flt_d.observe_sandbox_control_response({"response": {"response": {"hookSpecificOutput": {"updatedMCPToolOutput": "bad"}}}})
        self.assertFalse(flt_d.is_exempt)
        with self.assertRaises(t2c_launch.T2cRefusal):
            flt_d.check_tree({target: ("ok",)}, message_type="assistant", field="frame")

        # 4. Holder-level streaming flush, multi-surface blocking, missing-email notice, and zero-hold/zero-strike handle_refusal
        def _boot_holder(email_val, *, notices=None, settled=None, strikes=None):
            cfg = _c2_holder_config(tools_enabled=True)
            if notices is not None:
                from dataclasses import replace as _dc_replace
                cfg = _dc_replace(cfg, on_email_filter_inactive=lambda: notices.append("inactive"))
            h = t2c_holder.ClaudeT2cHolder(
                cfg,
                strike_tracker=strikes,
                on_turn_settle=(lambda fr, ok: settled.append((fr, ok))) if settled is not None else None,
            )
            c_out: list[bytes] = []
            s_out: list[bytes] = []
            h.process_sandbox_line(
                t2c_protocol.encode_t2c_line({
                    "type": "control_request", "request_id": "init_1",
                    "request": {
                        "subtype": "initialize", "appendSystemPrompt": "rules", "systemPromptSnapshot": False, "skills": [],
                        "sdkMcpServers": ["opencode"],
                        "sdkMcpServerManifests": {"opencode": {
                            "initializeResult": {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "opencode", "version": "1.0.0"}},
                            "toolsListResult": {"tools": [{"name": "read", "description": "Read", "inputSchema": {"type": "object"}}]},
                        }},
                        "hooks": {"PreToolUse": [{"hookCallbackIds": ["h0"]}], "PostToolUse": [{"hookCallbackIds": ["h1"]}]},
                    },
                }),
                write_child=c_out.append, write_sandbox=s_out.append,
            )
            acct = {"apiKeySource": "none", "apiProvider": "firstParty", "subscriptionType": "max"}
            if email_val is not None:
                acct["email"] = email_val
            h.process_child_line(
                t2c_protocol.encode_t2c_line({
                    "type": "control_response",
                    "response": {
                        "subtype": "success", "request_id": "init_1",
                        "response": {
                            "commands": [], "agents": [], "output_style": "default", "available_output_styles": ["default"],
                            "models": [{"value": _C2_REAL_SONNET, "displayName": "Sonnet", "description": "Sonnet"}],
                            "account": acct, "claude_code_version": "2.1.257",
                            "remote_control_available": False, "remote_control_auto_enable": False,
                            "ide_rc_auto_enable_gate": False, "current_permission_mode": "default",
                        },
                    },
                }),
                write_child=c_out.append, write_sandbox=s_out.append,
            )
            h.process_child_line(
                t2c_protocol.encode_t2c_line({
                    "type": "system", "subtype": "init", "uuid": "11111111-1111-4111-8111-111111111111",
                    "session_id": _C2_HOLDER_SID, "cwd": "/sandbox/work",
                    "tools": ["mcp__opencode__read"], "mcp_servers": [{"name": "opencode", "status": "connected", "source": "sdk"}],
                    "model": _C2_REAL_SONNET, "permissionMode": "default", "slash_commands": [],
                    "plugins": [], "skills": [], "apiKeySource": "none", "claude_code_version": "2.1.257",
                }),
                write_child=c_out.append, write_sandbox=s_out.append,
            )
            return h, c_out, s_out

        # Missing email -> inactive, fires plain notice without crashing
        notices: list[str] = []
        h_no_email, c_ne, s_ne = _boot_holder(None, notices=notices)
        self.assertFalse(h_no_email._outcome.account_email_filter_active)
        self.assertEqual(notices, ["inactive"])
        h_no_email.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "result", "subtype": "success", "is_error": False,
                "result": target, "session_id": _C2_HOLDER_SID, "stop_reason": "end_turn",
                "usage": {"input_tokens": 5, "output_tokens": 3},
            }),
            write_child=c_ne.append, write_sandbox=s_ne.append,
        )
        self.assertEqual(json.loads(s_ne[-1].decode("utf-8"))["result"], target)

        # Active filter: flush held prefix before content_block_stop, index change, and message_delta
        h_fl, c_fl, s_fl = _boot_holder(target)
        h_fl.process_sandbox_line(_c2_user_line("exercise split email"), write_child=c_fl.append, write_sandbox=s_fl.append)
        self.assertTrue(h_fl._outcome.account_email_filter_active)
        for ev in (
            {"type": "message_start", "message": {"id": "m1", "role": "assistant", "model": _C2_REAL_SONNET, "content": [], "usage": {"input_tokens": 5, "output_tokens": 1}}},
            {"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": "Hi Alice@"}},
            {"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": "sig-Alice@"}},
            {"type": "content_block_stop", "index": 0},
            {"type": "content_block_start", "index": 1, "content_block": {"type": "text", "text": ""}},
            {"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": "Alice@Ex"}},
            {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 4}},
            {"type": "message_stop"},
        ):
            h_fl.process_child_line(
                t2c_protocol.encode_t2c_line({"type": "stream_event", "session_id": _C2_HOLDER_SID, "event": ev}),
                write_child=c_fl.append, write_sandbox=s_fl.append,
            )
        decoded_fl = [json.loads(b.decode("utf-8")) for b in s_fl]
        ev_list = [f["event"] for f in decoded_fl if f.get("type") == "stream_event"]
        # Held thinking and signature prefixes flush before content_block_stop(0), held text flushes before message_delta!
        stop0_idx = next(i for i, e in enumerate(ev_list) if e.get("type") == "content_block_stop" and e.get("index") == 0)
        self.assertEqual(ev_list[stop0_idx - 2]["delta"], {"type": "thinking_delta", "thinking": "Alice@"})
        self.assertEqual(ev_list[stop0_idx - 1]["delta"], {"type": "signature_delta", "signature": "Alice@"})
        mdelta_idx = next(i for i, e in enumerate(ev_list) if e.get("type") == "message_delta")
        self.assertEqual(ev_list[mdelta_idx - 1]["delta"], {"type": "text_delta", "text": "Alice@Ex"})

        # Interleaved blocks (block 0 partial -> block 1 delta -> block 0 completion) MUST still catch without leaking!
        h_il, c_il, s_il = _boot_holder(target)
        h_il.process_sandbox_line(_c2_user_line("exercise interleaved email"), write_child=c_il.append, write_sandbox=s_il.append)
        for ev in (
            {"type": "message_start", "message": {"id": "m_il", "role": "assistant", "model": _C2_REAL_SONNET, "content": [], "usage": {"input_tokens": 5, "output_tokens": 1}}},
            {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
            {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Alice@"}},
            {"type": "content_block_start", "index": 1, "content_block": {"type": "text", "text": ""}},
            {"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": "safe"}},
        ):
            h_il.process_child_line(
                t2c_protocol.encode_t2c_line({"type": "stream_event", "session_id": _C2_HOLDER_SID, "event": ev}),
                write_child=c_il.append, write_sandbox=s_il.append,
            )
        self.assertNotIn(b"Alice@", b"".join(s_il))
        with self.assertRaises(t2c_launch.T2cRefusal) as il_err:
            h_il.process_child_line(
                t2c_protocol.encode_t2c_line({
                    "type": "stream_event", "session_id": _C2_HOLDER_SID,
                    "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Example.com"}},
                }),
                write_child=c_il.append, write_sandbox=s_il.append,
            )
        self.assertEqual(il_err.exception.code, t2c_email_filter.ACCOUNT_EMAIL_BLOCKED_CODE)
        self.assertNotIn(b"Alice@", b"".join(s_il))

        # Outbound surfaces: signature_delta, partial_json, assistant, result, tools/call, hook_callback -> all abort!
        for bad_frame in (
            {"type": "stream_event", "session_id": _C2_HOLDER_SID, "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": f"s-{target}"}}},
            {"type": "stream_event", "session_id": _C2_HOLDER_SID, "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": f'{{"e":"{target}"}}'}}},
            {"type": "assistant", "session_id": _C2_HOLDER_SID, "message": {"id": "m2", "role": "assistant", "model": _C2_REAL_SONNET, "content": [{"type": "text", "text": target}], "usage": {"input_tokens": 5, "output_tokens": 2}}},
            {"type": "result", "subtype": "success", "is_error": False, "result": target, "session_id": _C2_HOLDER_SID, "stop_reason": "end_turn", "usage": {"input_tokens": 5, "output_tokens": 2}},
            {"type": "control_request", "request_id": "tc_bad", "flush": True, "request": {"subtype": "mcp_message", "server_name": "opencode", "message": {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read", "arguments": {"path": target}}}}},
            {"type": "control_request", "request_id": "hk_bad", "flush": True, "request": {"subtype": "hook_callback", "callback_id": "h0", "tool_use_id": "tu_1", "input": {"hook_event_name": "PreToolUse", "session_id": _C2_HOLDER_SID, "cwd": "/sandbox/work", "tool_name": "mcp__opencode__read", "tool_input": {"path": target}, "tool_use_id": "tu_1"}}},
        ):
            h_s, c_s, s_s = _boot_holder(target)
            before_n = len(s_s)
            with self.assertRaises(t2c_launch.T2cRefusal) as serr:
                h_s.process_child_line(t2c_protocol.encode_t2c_line(bad_frame), write_child=c_s.append, write_sandbox=s_s.append)
            self.assertEqual(serr.exception.code, t2c_email_filter.ACCOUNT_EMAIL_BLOCKED_CODE)
            self.assertEqual(len(s_s), before_n)

        # Without reaping evidence a direct refusal call settles as unknown and emits the fixed message.
        settled: list[tuple[dict, bool]] = []
        strikes = t2c_correlator.JobStrikeTracker()
        h_ref, c_r, s_r = _boot_holder(target, settled=settled, strikes=strikes)
        h_ref.process_sandbox_line(
            t2c_protocol.encode_t2c_line({
                "type": "user", "uuid": "22222222-2222-4222-8222-222222222229",
                "parent_tool_use_id": None, "client_composed": True,
                "message": {"role": "user", "content": [{"type": "text", "text": "hello"}]},
            }),
            write_child=c_r.append, write_sandbox=s_r.append,
        )
        h_ref._set_turn_claim_open(True)
        killed: list[bool] = []
        ref = t2c_launch.T2cRefusal(
            t2c_email_filter.ACCOUNT_EMAIL_BLOCKED_CODE,
            direction="holder_to_sandbox", message_type="stream_event", field="text",
            refusal_class=t2c_email_filter.ACCOUNT_EMAIL_REFUSAL_CLASS,
        )
        out_r = h_ref.handle_refusal(ref, kill_child=lambda: killed.append(True), write_sandbox=s_r.append)
        self.assertEqual(killed, [True])
        self.assertEqual(out_r.exit_reason, t2c_email_filter.ACCOUNT_EMAIL_BLOCKED_CODE)
        self.assertFalse(out_r.route_retired)
        self.assertEqual(strikes.strikes, 0)
        self.assertEqual(settled, [({}, False)])
        err_fr = json.loads(s_r[-1].decode("utf-8"))
        self.assertEqual(err_fr["result"], t2c_email_filter.ACCOUNT_EMAIL_BLOCKED_MESSAGE)
        self.assertIn("write the address in your question", err_fr["result"])
        self.assertNotIn("alice@example.com", err_fr["result"].lower())
        # OSError in write_sandbox during handle_refusal is swallowed cleanly (also covers on_turn_settle=None & closed claim)
        h_ref2, _, _ = _boot_holder(target)
        h_ref2._set_turn_claim_open(True)
        out_r2 = h_ref2.handle_refusal(ref, kill_child=lambda: None, write_sandbox=lambda _b: (_ for _ in ()).throw(OSError("closed")))
        self.assertFalse(out_r2.route_retired)
        h_ref3, _, s_r3 = _boot_holder(target)
        out_r3 = h_ref3.handle_refusal(ref, kill_child=lambda: None, write_sandbox=s_r3.append)
        self.assertFalse(out_r3.route_retired)

        # 5. Disclosure notices in claude connect and launch catalog
        conn_disc = t2c_connect._build_disclosure_bytes("work").decode("utf-8")
        self.assertIn("account email", conn_disc)
        self.assertIn("spelled-out, encoded, or partial leaks", conn_disc)
        cat_lines: list[str] = []
        class _Term:
            def write(self, msg: str) -> None:
                cat_lines.append(msg)
        spec_stub = type("S", (), {"qualified_name": "claude/work", "label": "work", "tools": "on", "rolling_5h_tokens": None, "rolling_7d_tokens": None})()
        item_stub = type("I", (), {"spec": spec_stub, "handle": None})()
        catalog._write_claude_policy_disclosure(_Term(), item_stub)
        joined_cat = "\n".join(cat_lines)
        self.assertIn("Claude email notice for claude/work:", joined_cat)
        self.assertIn("spelled-out, encoded, or partial leaks", joined_cat)

    def test_account_email_filter_r2_no_flush_on_ping_control_or_system_and_block_start_signature(self) -> None:
        """Regression for P2-1 (no flush on ping/control_response/system/control_request) and P3-1 (block_start signature)."""
        from oc_claude import t2c_egress as t2c_email_filter

        target = "Alice@Example.com"

        def _boot() -> tuple[t2c_holder.ClaudeT2cHolder, list[bytes], list[bytes]]:
            h = t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=True))
            c_out: list[bytes] = []
            s_out: list[bytes] = []
            h.process_sandbox_line(
                t2c_protocol.encode_t2c_line({
                    "type": "control_request", "request_id": "init_1",
                    "request": {
                        "subtype": "initialize", "appendSystemPrompt": "rules", "systemPromptSnapshot": False, "skills": [],
                        "sdkMcpServers": ["opencode"],
                        "sdkMcpServerManifests": {"opencode": {
                            "initializeResult": {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "opencode", "version": "1.0.0"}},
                            "toolsListResult": {"tools": [{"name": "read", "description": "Read", "inputSchema": {"type": "object"}}]},
                        }},
                        "hooks": {"PreToolUse": [{"hookCallbackIds": ["h0"]}], "PostToolUse": [{"hookCallbackIds": ["h1"]}]},
                    },
                }),
                write_child=c_out.append, write_sandbox=s_out.append,
            )
            h.process_child_line(
                t2c_protocol.encode_t2c_line({
                    "type": "control_response",
                    "response": {
                        "subtype": "success", "request_id": "init_1",
                        "response": {
                            "commands": [], "agents": [], "output_style": "default", "available_output_styles": ["default"],
                            "models": [{"value": _C2_REAL_SONNET, "displayName": "Sonnet", "description": "Sonnet"}],
                            "account": {"apiKeySource": "none", "apiProvider": "firstParty", "subscriptionType": "max", "email": target},
                            "claude_code_version": "2.1.257",
                            "remote_control_available": False, "remote_control_auto_enable": False,
                            "ide_rc_auto_enable_gate": False, "current_permission_mode": "default",
                        },
                    },
                }),
                write_child=c_out.append, write_sandbox=s_out.append,
            )
            h.process_child_line(
                t2c_protocol.encode_t2c_line({
                    "type": "system", "subtype": "init", "uuid": "11111111-1111-4111-8111-111111111111",
                    "session_id": _C2_HOLDER_SID, "cwd": "/sandbox/work",
                    "tools": ["mcp__opencode__read"], "mcp_servers": [{"name": "opencode", "status": "connected", "source": "sdk"}],
                    "model": _C2_REAL_SONNET, "permissionMode": "default", "slash_commands": [],
                    "plugins": [], "skills": [], "apiKeySource": "none", "claude_code_version": "2.1.257",
                }),
                write_child=c_out.append, write_sandbox=s_out.append,
            )
            h.process_sandbox_line(_c2_user_line("exercise streaming email filtering"), write_child=c_out.append, write_sandbox=s_out.append)
            return h, c_out, s_out

        # 1. P2-1a: SSE ping between split deltas MUST NOT flush held prefix and MUST block email with 0 bytes leaked
        h_ping, c_p, s_p = _boot()
        for ev in (
            {"type": "message_start", "message": {"id": "mp1", "role": "assistant", "model": _C2_REAL_SONNET, "content": [], "usage": {"input_tokens": 5, "output_tokens": 1}}},
            {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
            {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Hi Alice@"}},
            {"type": "ping"},
        ):
            h_ping.process_child_line(
                t2c_protocol.encode_t2c_line({"type": "stream_event", "session_id": _C2_HOLDER_SID, "event": ev}),
                write_child=c_p.append, write_sandbox=s_p.append,
            )
        self.assertNotIn(b"Alice@", b"".join(s_p))
        with self.assertRaises(t2c_launch.T2cRefusal) as p_err:
            h_ping.process_child_line(
                t2c_protocol.encode_t2c_line({
                    "type": "stream_event", "session_id": _C2_HOLDER_SID,
                    "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Example.com"}},
                }),
                write_child=c_p.append, write_sandbox=s_p.append,
            )
        self.assertEqual(p_err.exception.code, t2c_email_filter.ACCOUNT_EMAIL_BLOCKED_CODE)
        self.assertNotIn(b"Alice@", b"".join(s_p))

        # 2. P2-1b: Mid-stream control_response (context_usage), control_request (tools/call), and system MUST NOT flush held prefix
        h_ctrl, c_c, s_c = _boot()
        for ev in (
            {"type": "message_start", "message": {"id": "mc1", "role": "assistant", "model": _C2_REAL_SONNET, "content": [], "usage": {"input_tokens": 5, "output_tokens": 1}}},
            {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
            {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Alice@"}},
        ):
            h_ctrl.process_child_line(
                t2c_protocol.encode_t2c_line({"type": "stream_event", "session_id": _C2_HOLDER_SID, "event": ev}),
                write_child=c_c.append, write_sandbox=s_c.append,
            )
        h_ctrl.process_sandbox_line(
            t2c_protocol.encode_t2c_line({"type": "control_request", "request_id": "cu_1", "request": {"subtype": "get_context_usage", "detail": "summary"}}),
            write_child=c_c.append, write_sandbox=s_c.append,
        )
        h_ctrl.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_response",
                "response": {"subtype": "success", "request_id": "cu_1", "response": {"totalTokens": 100}},
            }),
            write_child=c_c.append, write_sandbox=s_c.append,
        )
        h_ctrl.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_request", "request_id": "tc_mid", "flush": True,
                "request": {"subtype": "mcp_message", "server_name": "opencode", "message": {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "read", "arguments": {"path": "/sandbox/work/a"}}}},
            }),
            write_child=c_c.append, write_sandbox=s_c.append,
        )
        self.assertNotIn(b"Alice@", b"".join(s_c))
        with self.assertRaises(t2c_launch.T2cRefusal) as c_err:
            h_ctrl.process_child_line(
                t2c_protocol.encode_t2c_line({
                    "type": "stream_event", "session_id": _C2_HOLDER_SID,
                    "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Example.com"}},
                }),
                write_child=c_c.append, write_sandbox=s_c.append,
            )
        self.assertEqual(c_err.exception.code, t2c_email_filter.ACCOUNT_EMAIL_BLOCKED_CODE)
        self.assertNotIn(b"Alice@", b"".join(s_c))

        # 3. Benign non-matching prefix survives ping + control_response and flushes cleanly at content_block_stop
        h_ok, c_o, s_o = _boot()
        for ev in (
            {"type": "message_start", "message": {"id": "mo1", "role": "assistant", "model": _C2_REAL_SONNET, "content": [], "usage": {"input_tokens": 5, "output_tokens": 1}}},
            {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
            {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "See Alice@Ex"}},
            {"type": "ping"},
        ):
            h_ok.process_child_line(
                t2c_protocol.encode_t2c_line({"type": "stream_event", "session_id": _C2_HOLDER_SID, "event": ev}),
                write_child=c_o.append, write_sandbox=s_o.append,
            )
        h_ok.process_sandbox_line(
            t2c_protocol.encode_t2c_line({"type": "control_request", "request_id": "cu_2", "request": {"subtype": "get_context_usage", "detail": "summary"}}),
            write_child=c_o.append, write_sandbox=s_o.append,
        )
        h_ok.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_response",
                "response": {"subtype": "success", "request_id": "cu_2", "response": {"totalTokens": 120}},
            }),
            write_child=c_o.append, write_sandbox=s_o.append,
        )
        self.assertNotIn(b"Alice@Ex", b"".join(s_o))
        h_ok.process_child_line(
            t2c_protocol.encode_t2c_line({"type": "stream_event", "session_id": _C2_HOLDER_SID, "event": {"type": "content_block_stop", "index": 0}}),
            write_child=c_o.append, write_sandbox=s_o.append,
        )
        deltas_ok = [
            json.loads(b.decode("utf-8"))["event"]["delta"]["text"]
            for b in s_o
            if json.loads(b.decode("utf-8")).get("type") == "stream_event"
            and json.loads(b.decode("utf-8"))["event"].get("type") == "content_block_delta"
        ]
        self.assertEqual("".join(deltas_ok), "See Alice@Ex")

        # 4. P3-1: split content_block_start["signature"] + signature_delta["signature"] caught with zero leak
        h_sig, c_sg, s_sg = _boot()
        for ev in (
            {"type": "message_start", "message": {"id": "ms1", "role": "assistant", "model": _C2_REAL_SONNET, "content": [], "usage": {"input_tokens": 5, "output_tokens": 1}}},
            {"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": "", "signature": "sig-Alice@"}},
        ):
            h_sig.process_child_line(
                t2c_protocol.encode_t2c_line({"type": "stream_event", "session_id": _C2_HOLDER_SID, "event": ev}),
                write_child=c_sg.append, write_sandbox=s_sg.append,
            )
        self.assertNotIn(b"Alice@", b"".join(s_sg))
        with self.assertRaises(t2c_launch.T2cRefusal) as sg_err:
            h_sig.process_child_line(
                t2c_protocol.encode_t2c_line({
                    "type": "stream_event", "session_id": _C2_HOLDER_SID,
                    "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": "Example.com"}},
                }),
                write_child=c_sg.append, write_sandbox=s_sg.append,
            )
        self.assertEqual(sg_err.exception.code, t2c_email_filter.ACCOUNT_EMAIL_BLOCKED_CODE)
        self.assertNotIn(b"Alice@", b"".join(s_sg))

        # 5. P3-1 boundary polish (sentence-ending period allowed; @-adjacent rejected) + P3-2 list-shaped systemPrompt
        flt_dot = t2c_email_filter.AccountEmailFilter()
        self.assertTrue(flt_dot.configure_from_initialize_frame({"response": {"response": {"account": {"email": target}}}}))
        for bad_at in ("foo@alice@example.com", "alice@example.com@evil.com", "alice@example.com.evil.org", "alice@example.com.2"):
            flt_dot.observe_sandbox_text(bad_at)
            self.assertFalse(flt_dot.is_exempt, bad_at)
        flt_dot.observe_sandbox_text("Please use alice@example.com.")
        self.assertTrue(flt_dot.is_exempt)

        flt_list = t2c_email_filter.AccountEmailFilter()
        flt_list.observe_pre_init_request({"request": {"systemPrompt": ["User is alice@example.com."]}})
        self.assertTrue(flt_list.configure_from_initialize_frame({"response": {"response": {"account": {"email": target}}}}))
        self.assertTrue(flt_list.is_exempt)

    def test_signed_out_refusal_without_reaping_evidence_settles_unknown(self) -> None:
        """P2-1: only absent/None subscriptionType routes to zero-strike signed-out; disallowed/malformed values strike."""
        from dataclasses import replace as _dc_replace
        so_settled: list[tuple[dict, bool]] = []
        so_ref = t2c_launch.T2cRefusal("missing_subscription_type", direction="holder_to_sandbox", message_type="control_response", refusal_class="upstream")
        h_so1 = t2c_holder.ClaudeT2cHolder(_dc_replace(_c2_holder_config(tools_enabled=True), profile_label="work"), on_turn_settle=lambda fr, ok: so_settled.append((fr, ok)))
        h_so1._outcome.signed_out_trigger = "initialize_missing_subscription"
        h_so1._set_turn_claim_open(True)
        so_out: list[bytes] = []
        o1 = h_so1.handle_refusal(so_ref, kill_child=lambda: None, write_sandbox=so_out.append)
        self.assertEqual(o1.exit_reason, "profile_signed_out")
        self.assertFalse(o1.route_retired)
        self.assertEqual(so_settled, [({}, False)])
        self.assertIn("oc-sandbox claude connect work --install-root PATH", json.loads(so_out[-1].decode("utf-8"))["result"])
        h_so2 = t2c_holder.ClaudeT2cHolder(_dc_replace(_c2_holder_config(tools_enabled=True), profile_label="work"))
        h_so2._outcome.signed_out_trigger = "initialize_missing_subscription"
        h_so2._set_turn_claim_open(True)
        o2 = h_so2.handle_refusal(so_ref, kill_child=lambda: None, write_sandbox=lambda _b: (_ for _ in ()).throw(OSError("closed")))
        self.assertFalse(o2.route_retired)
        h_so3 = t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=True))
        h_so3._outcome.signed_out_trigger = "initialize_missing_subscription"
        o3 = h_so3.handle_refusal(so_ref, kill_child=lambda: None, write_sandbox=so_out.append)
        self.assertFalse(o3.route_retired)

        # P2-1 regression: disallowed tiers ("free", "none", "null", "unknown") and malformed values MUST strike (never signed-out)
        def _init_resp_with_account(acct: dict[str, object]) -> dict[str, object]:
            return {
                "type": "control_response",
                "response": {
                    "subtype": "success",
                    "request_id": "init-p2-1",
                    "response": {
                        "commands": [], "agents": [], "output_style": "default", "available_output_styles": ["default"],
                        "models": [{"value": "claude-sonnet-4-6", "displayName": "Sonnet", "description": "Sonnet"}],
                        "account": acct,
                        "claude_code_version": "2.1.257",
                        "remote_control_available": False, "remote_control_auto_enable": False,
                        "ide_rc_auto_enable_gate": False, "current_permission_mode": "default",
                    },
                },
            }

        for bad_sub in ("free", "none", "null", "unknown", "", "a" * 33, "max\u00e9", 123):
            strikes = t2c_correlator.JobStrikeTracker(max_strikes=1)
            h_bad = t2c_holder.ClaudeT2cHolder(_dc_replace(_c2_holder_config(tools_enabled=True), profile_label="work"), strike_tracker=strikes)
            h_bad._init_req_id = "init-p2-1"
            acct: dict[str, object] = {"apiKeySource": "none", "apiProvider": "firstParty", "subscriptionType": bad_sub}
            with self.assertRaises(t2c_launch.T2cRefusal) as ref_ctx:
                h_bad._handle_child_ctrl_resp(_init_resp_with_account(acct), write_sandbox=lambda _b: None)
            self.assertEqual(ref_ctx.exception.code, "missing_subscription_type")
            self.assertIsNone(h_bad._outcome.signed_out_trigger, f"bad_sub={bad_sub!r} must not set signed_out_trigger")
            bad_out: list[bytes] = []
            bad_res = h_bad.handle_refusal(ref_ctx.exception, kill_child=lambda: None, write_sandbox=bad_out.append)
            self.assertEqual(bad_res.exit_reason, "refused", f"bad_sub={bad_sub!r} must take normal refusal path")
            self.assertEqual(json.loads(bad_out[-1].decode("utf-8"))["type"], "holder_error")

        # Absent or explicit None subscriptionType sets signed_out_trigger cleanly
        for absent_acct in (
            {"apiKeySource": "none", "apiProvider": "firstParty"},
            {"apiKeySource": "none", "apiProvider": "firstParty", "subscriptionType": None},
        ):
            strikes_ok = t2c_correlator.JobStrikeTracker(max_strikes=1)
            h_abs = t2c_holder.ClaudeT2cHolder(_dc_replace(_c2_holder_config(tools_enabled=True), profile_label="work"), strike_tracker=strikes_ok)
            h_abs._init_req_id = "init-p2-1"
            with self.assertRaises(t2c_launch.T2cRefusal) as abs_ctx:
                h_abs._handle_child_ctrl_resp(_init_resp_with_account(absent_acct), write_sandbox=lambda _b: None)
            self.assertEqual(h_abs._outcome.signed_out_trigger, "initialize_missing_subscription")
            abs_out: list[bytes] = []
            abs_res = h_abs.handle_refusal(abs_ctx.exception, kill_child=lambda: None, write_sandbox=abs_out.append)
            self.assertEqual(abs_res.exit_reason, "profile_signed_out")
            self.assertFalse(abs_res.route_retired)

    def test_opencode_230_error_message_registry_and_ast_enforcement(self) -> None:
        """Package 4: OpenCode 2.3.0 exact reading rule across all messages + AST guard against unregistered sites."""
        import ast
        from dataclasses import replace as _dc_replace
        from oc_claude import t2c_accounting, t2c_egress, t2c_profiles, t2c_session_adapter

        def _opencode_230_read_error(frame: dict[str, object]) -> str:
            self.assertEqual(frame.get("type"), "result")
            self.assertIs(frame.get("is_error"), True)
            if frame.get("subtype") == "success":
                return str(frame.get("result", ""))
            errs = frame.get("errors")
            self.assertIsInstance(errs, list)
            return "\n".join(str(x) for x in errs)

        # 1. Single canonical list of every readable error message surfaced via is_error result frames
        all_messages: list[tuple[str, str]] = [
            ("holder:user_media_unsupported", t2c_holder.USER_MEDIA_UNSUPPORTED_MESSAGE),
            ("holder:sandbox_echoed_token", t2c_holder.SANDBOX_ECHOED_TOKEN_MESSAGE),
            ("holder:account_stopped", t2c_holder.ACCOUNT_STOPPED_MESSAGE),
            ("holder:waiting_limit", t2c_holder.TOO_MANY_WAITING_MESSAGES),
            ("holder:text_limit", t2c_holder.MESSAGE_TOO_LARGE),
            ("holder:unknown_tool", t2c_holder.UNKNOWN_TOOL_MESSAGE),
            ("holder:program_error", t2c_holder.HOLDER_PROGRAM_ERROR_MESSAGE),
            ("holder:account_email_blocked", t2c_egress.ACCOUNT_EMAIL_BLOCKED_MESSAGE),
            ("holder:signed_out_named", t2c_profiles.format_signed_out_message("work")),
            ("holder:signed_out_generic", t2c_profiles.format_signed_out_message("")),
            ("holder:classify_sign_in", t2c_holder._ERR_MSG_SIGN_IN),
            ("holder:classify_limit", t2c_holder._ERR_MSG_LIMIT),
            ("holder:classify_overloaded", t2c_holder._ERR_MSG_OVERLOADED),
            ("holder:classify_model", t2c_holder._ERR_MSG_MODEL),
            ("holder:classify_other", t2c_holder._ERR_MSG_OTHER),
            ("holder:classify_incomplete", "Claude did not finish answering. Send your message again."),
            ("holder:classify_incomplete_after_tool", "Claude did not finish answering. Send a message to continue."),
            ("holder:classify_server", t2c_holder._ERR_MSG_SERVER),
            ("holder:output_cap_without_answer", t2c_holder._UNDISPLAYED_CAP_MESSAGE),
            ("holder:plan_limit", t2c_holder._format_plan_limit(None, now=0)),
            ("holder:output_buffer_full", t2c_holder._OUTPUT_BUFFER_FULL_MESSAGE),
            ("broker:route_retired", "Claude route was retired for this launch after repeated protocol violations; start a fresh `oc-sandbox` launch to resume."),
            ("broker:route_revoked", "Claude route was revoked for this launch; start a fresh `oc-sandbox` launch to resume."),
            ("broker:hold_overage", t2c_accounting.format_hold_message("work", "overage_hold")),
            ("broker:hold_post_run", t2c_accounting.format_hold_message("work", "post_run_state_anomaly", finding_kind="post_run_scan_error")),
            ("broker:billing_expired", t2c_profiles.format_billing_refusal_message("work", "billing_attestation_expired")),
            ("broker:previous_run_not_finished", "Previous Claude run for 'work' did not finish cleanly; run `oc-sandbox claude recover-hold work`."),
            ("broker:run_marker_write_failed", "Claude could not create the pre-run safety marker for 'work' (host state folder may not be writable); refusing launch."),
            ("broker:binary_pin_mismatch", f"Claude binary pin mismatch (claude_version_pin_mismatch). {t2c_launch.format_connect_help('work')}"),
            ("broker:stale_oauth_lock", "Claude stale OAuth refresh lock refused (untrusted_refresh_lock) for 'work'; run `oc-sandbox claude connect work --install-root PATH` to re-enroll a clean profile folder."),
            ("broker:holder_launch_refused", "Claude holder launch refused (bwrap_missing); inspect host confinement before retrying."),
            ("broker:post_run_anomaly", "Claude post-run sentinel scan detected an unexpected workspace or scratch artifact (post_run_scan_error); run `oc-sandbox claude recover-hold work`."),
        ]
        for code in (
            "claude_profile_busy", "spawn_queue_full", "spawn_queue_timeout",
            "spawn_hourly_cap_reached", "spawn_job_cap_reached", "spawn_aborted",
        ):
            all_messages.append((
                f"broker:spawn:{code}",
                t2c_accounting.format_spawn_busy_message(code, max_live=1, max_waiters=2, max_wait_s=5.0),
            ))

        for name, expected_msg in all_messages:
            for sub in ("error_during_execution", "success"):
                frame = json.loads(t2c_protocol.encode_error_result_line(expected_msg, session_id="s1", subtype=sub).decode("utf-8"))
                rendered = _opencode_230_read_error(frame)
                self.assertEqual(rendered, expected_msg, f"{name} ({sub})")
                self.assertEqual(frame["usage"], {
                    "input_tokens": 0, "output_tokens": 0, "cache_creation_input_tokens": 0,
                    "cache_read_input_tokens": 0,
                })
                self.assertIn(" ", rendered, f"{name} must be a readable sentence, not a raw code")
            syn = json.loads(t2c_session_adapter._synthetic_error_line(expected_msg).decode("utf-8"))
            self.assertEqual(_opencode_230_read_error(syn), expected_msg, f"synthetic:{name}")

        nonstreaming_holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config(forward_partial_messages=False))
        capped = json.loads(nonstreaming_holder._encode_cap_result())
        self.assertEqual(
            _opencode_230_read_error(capped),
            "Claude reached the output limit for this answer. Ask for a shorter answer, then send your message again.",
        )
        self.assertIsNone(capped["stop_reason"])

        # 2. Classified real Claude errors: zero raw upstream text in any field (result, errors, permission_denials)
        raw_secret = "RAW_UPSTREAM_LEAK_XYZ_98765"
        h_cls = t2c_holder.ClaudeT2cHolder(_dc_replace(_c2_holder_config(tools_enabled=True), profile_label="work"))
        h_cls._init_done = True
        h_cls._correlator._init_predicate_passed = True
        for status, raw_err_txt, expected_cls in (
            (None, f"OAuth token has been revoked {raw_secret}", t2c_profiles.format_signed_out_message("work")),
            (402, f"rate limit reached {raw_secret}", t2c_holder._ERR_MSG_LIMIT),
            (529, f"overloaded {raw_secret}", t2c_holder._ERR_MSG_OVERLOADED),
            (403, f"model_not_available {raw_secret}", t2c_holder._ERR_MSG_MODEL),
            (None, f"unrecognized failure {raw_secret}", "Claude did not finish answering. Send your message again."),
        ):
            for sub in ("error_during_execution", "success"):
                written: list[bytes] = []
                raw_frame = {
                    "type": "result",
                    "subtype": sub,
                    "is_error": True,
                    "api_error_status": status,
                    "session_id": _C2_HOLDER_SID,
                    "result": raw_err_txt,
                    "errors": [raw_err_txt],
                    "permission_denials": [{"tool_name": "Read", "reason": raw_secret}],
                }
                h_cls._handle_child_stream_or_result(raw_frame, now=1.0, write_sandbox=written.append)
                out_frame = json.loads(written[-1].decode("utf-8"))
                self.assertEqual(_opencode_230_read_error(out_frame), expected_cls)
                self.assertNotIn(raw_secret, json.dumps(out_frame))
                self.assertNotIn("permission_denials", out_frame)

        # 3. TokenShapeTripwire & AccountEmailFilter inspect `errors` as well as `result`
        fake_tok = "sk-ant-oat01-" + "A" * 40
        h_tok = t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=True))
        h_tok._init_done = True
        h_tok._correlator._init_predicate_passed = True
        tok_frame = {"type": "result", "subtype": "error_during_execution", "is_error": True, "errors": [fake_tok], "session_id": _C2_HOLDER_SID}
        with self.assertRaises(t2c_launch.T2cRefusal) as tok_err:
            h_tok._scan_child_frame_tokens(t2c_protocol.encode_t2c_line(tok_frame), tok_frame, "result", now=1.0)
        self.assertEqual(tok_err.exception.code, "credential_shape_leaked")

        flt = t2c_egress.AccountEmailFilter()
        self.assertTrue(flt.configure_from_initialize_frame({"response": {"response": {"account": {"email": "alice@example.org"}}}}))
        with self.assertRaises(t2c_launch.T2cRefusal) as em_err:
            flt.check_tree({"type": "result", "is_error": True, "errors": ["contact alice@example.org"]}, message_type="result", field="frame")
        self.assertEqual(em_err.exception.code, t2c_egress.ACCOUNT_EMAIL_BLOCKED_CODE)

        # 4. Pre-initialize control_response error + strict request_id validation
        self.assertTrue(t2c_protocol.is_valid_request_id("init-1_a:b.c/2"))
        for bad_rid in (None, 123, "", "a" * 129, "bad id", "bad\nid", 'bad"id'):
            self.assertFalse(t2c_protocol.is_valid_request_id(bad_rid), repr(bad_rid))
            with self.assertRaises(ValueError):
                t2c_protocol.encode_control_error_response(bad_rid, "msg")  # type: ignore[arg-type]

        # Only a complete start answer without a subscription type counts as signed out
        for frame, absent in (
            ({"response": {"response": {"account": {}}}}, True),
            ({"response": {"response": {"account": {"subscriptionType": None}}}}, True),
            ({"response": {"response": {"account": {"subscriptionType": "max"}}}}, False),
            ({"response": {"response": {"account": None}}}, False),
            ({"response": {"response": []}}, False),
            ({"response": "x"}, False),
            ({}, False),
        ):
            with self.subTest(frame=frame):
                self.assertIs(t2c_holder._is_absent_subscription_type(frame), absent)

        # Pre-init refusal in holder emits control_response(subtype="error") before error frame
        h_pre = t2c_holder.ClaudeT2cHolder(_dc_replace(_c2_holder_config(tools_enabled=True), profile_label="work"))
        h_pre._init_req_id = "init-pre-99"
        h_pre._outcome.signed_out_trigger = "initialize_missing_subscription"
        pre_out: list[bytes] = []
        h_pre.handle_refusal(
            t2c_launch.T2cRefusal("missing_subscription_type", direction="holder_to_sandbox", message_type="control_response", refusal_class="upstream"),
            kill_child=lambda: None,
            write_sandbox=pre_out.append,
        )
        pre_frames = [json.loads(b.decode("utf-8")) for b in pre_out]
        self.assertEqual(pre_frames[0]["type"], "control_response")
        self.assertEqual(pre_frames[0]["response"]["subtype"], "error")
        self.assertEqual(pre_frames[0]["response"]["request_id"], "init-pre-99")
        self.assertEqual(pre_frames[0]["response"]["error"], t2c_profiles.format_signed_out_message("work"))
        self.assertEqual(_opencode_230_read_error(pre_frames[1]), t2c_profiles.format_signed_out_message("work"))

        # 5. AST enforcement: zero hand-built is_error: True dicts & every error call site must be registered
        oc_claude_dir = Path(t2c_protocol.__file__).resolve().parent
        target_callees = {
            "apply_error_result_message",
            "build_error_result_frame",
            "encode_error_result_line",
            "_synthetic_error_line",
            "_send_pre_init_refusal",
            "_reply_pre_init_refusal",
        }
        expected_sites = {
            ("t2c_protocol.py", "build_error_result_frame", "apply_error_result_message"),
            ("t2c_protocol.py", "encode_error_result_line", "build_error_result_frame"),
            ("t2c_holder.py", "_handle_sandbox_user", "encode_error_result_line"),
            ("t2c_holder.py", "_handle_child_stream_or_result", "apply_error_result_message"),
            ("t2c_holder.py", "_handle_sandbox_echoed_token", "encode_error_result_line"),
            ("t2c_holder.py", "_handle_account_email_blocked", "encode_error_result_line"),
            ("t2c_holder.py", "_handle_signed_out_refusal", "encode_error_result_line"),
            ("t2c_holder.py", "_handle_retry_limit_refusal", "encode_error_result_line"),
            ("t2c_holder.py", "_settle_failed_stop", "encode_error_result_line"),
            ("t2c_holder.py", "_write_output_stop_result", "encode_error_result_line"),
            ("t2c_holder.py", "_encode_cap_result", "apply_error_result_message"),
            ("t2c_holder.py", "_apply_clock_stop", "encode_error_result_line"),
            ("t2c_holder.py", "_finish_refusal", "encode_error_result_line"),
            ("t2c_holder.py", "_run_io_loop", "encode_error_result_line"),
            ("t2c_holder.py", "_record_program_error", "encode_error_result_line"),
            ("t2c_session_adapter.py", "_synthetic_error_line", "encode_error_result_line"),
            ("t2c_session_adapter.py", "_close_holder_stream", "encode_error_result_line"),
            ("t2c_session_adapter.py", "_run_started_holder", "encode_error_result_line"),
            ("t2c_session_adapter.py", "_send_pre_init_refusal", "_synthetic_error_line"),
            ("t2c_session_adapter.py", "_reply_pre_init_refusal", "_send_pre_init_refusal"),
            ("t2c_session_adapter.py", "_admit_stream_claim_capacity", "_reply_pre_init_refusal"),
            ("t2c_session_adapter.py", "_serve_client", "_reply_pre_init_refusal"),
            ("t2c_session_adapter.py", "_serve_client", "_synthetic_error_line"),
            ("t2c_session_adapter.py", "_latch_post_run_hold", "_synthetic_error_line"),
            ("t2c_session_adapter.py", "_finalize_holder_post_run", "_synthetic_error_line"),
            ("t2c_session_adapter.py", "_check_previous_run_marker", "_reply_pre_init_refusal"),
            ("t2c_session_adapter.py", "_run_under_profile_lock", "_reply_pre_init_refusal"),
            ("t2c_session_adapter.py", "_handle_authenticated_stream", "_reply_pre_init_refusal"),
        }
        found_sites: set[tuple[str, str, str]] = set()
        hand_built_is_error: list[tuple[str, str]] = []
        for py_path in sorted(oc_claude_dir.glob("*.py")):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for fn in ast.walk(tree):
                if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                for node in ast.walk(fn):
                    if isinstance(node, ast.Dict):
                        for k, v in zip(node.keys, node.values):
                            if isinstance(k, ast.Constant) and k.value == "is_error" and isinstance(v, ast.Constant) and v.value is True:
                                if not (py_path.name == "t2c_protocol.py" and fn.name == "build_error_result_frame"):
                                    hand_built_is_error.append((py_path.name, fn.name))
                    elif isinstance(node, ast.Call):
                        cname = node.func.id if isinstance(node.func, ast.Name) else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
                        if cname in target_callees:
                            found_sites.add((py_path.name, fn.name, cname))
        self.assertEqual(hand_built_is_error, [], f"Hand-built is_error: True dict found outside shared builder: {hand_built_is_error}")
        self.assertEqual(
            found_sites,
            expected_sites,
            f"Unregistered or changed error-frame site(s): added={found_sites - expected_sites}, removed={expected_sites - found_sites}",
        )

    def test_holder_exit_reasons_are_explicitly_classified(self):
        import ast
        import inspect

        tree = ast.parse(inspect.getsource(t2c_holder.ClaudeT2cHolder))
        direct, indirect = set(), set()
        clock_methods = {"_check_idle_clock", "_check_loop_clocks", "_check_write_stalls"}
        for node in ast.walk(tree):
            assignment = isinstance(node, ast.Assign) and any(
                isinstance(target, ast.Attribute) and target.attr == "exit_reason" for target in node.targets
            )
            keyword = isinstance(node, ast.keyword) and node.arg == "exit_reason"
            if assignment or keyword:
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    direct.add(node.value.value)
                else:
                    indirect.add(ast.unparse(node.value))
            if isinstance(node, ast.FunctionDef) and node.name in clock_methods:
                direct.update(
                    leaf.value for result in ast.walk(node) if isinstance(result, ast.Return) and result.value is not None
                    for leaf in ast.walk(result.value) if isinstance(leaf, ast.Constant) and isinstance(leaf.value, str)
                )
        self.assertEqual(indirect, {"reason", "refusal.code", "ACCOUNT_EMAIL_BLOCKED_CODE"})
        direct.update(("claude_retry_limit", "account_email_blocked"))
        self.assertEqual(direct, set(t2c_holder._HOLDER_TRANSPORT_ENDS))

    def test_measured_oauth_refresh_refusal_keeps_signed_out_message(self) -> None:
        holder = t2c_holder.ClaudeT2cHolder(
            replace(_c2_holder_config(tools_enabled=False), profile_label="work"),
        )
        holder._init_done = True
        holder._correlator.mark_init_predicate_passed(tools=frozenset(), manifest_tools=None)
        native_text = "Failed to authenticate: OAuth session expired and could not be refreshed"
        written: list[bytes] = []
        holder.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "result", "subtype": "success", "is_error": True, "stop_reason": "stop_sequence",
                "session_id": _C2_HOLDER_SID, "result": native_text,
            }),
            write_child=self.fail,
            write_sandbox=written.append,
        )

        closing_line, = written
        result = json.loads(closing_line)
        self.assertEqual(result["subtype"], "success")
        self.assertIs(result["is_error"], True)
        self.assertEqual(result["result"], t2c_profiles.format_signed_out_message("work"))
        self.assertEqual(holder._outcome.signed_out_trigger, "auth_error_result")
        self.assertNotIn(native_text.encode("ascii"), closing_line)

    def test_measured_model_access_404_uses_the_selected_model_message(self) -> None:
        native = {
            "subtype": "success",
            "is_error": True,
            "stop_reason": "stop_sequence",
            "api_error_status": 404,
            "result": (
                "There's an issue with the selected model (claude-sonnet-4-6). "
                "It may not exist or you may not have access to it."
            ),
        }
        self.assertEqual(t2c_holder.classify_claude_error_message(native), t2c_holder._ERR_MSG_MODEL)

    def test_final_server_error_statuses_and_request_size_use_fixed_sentences(self):
        messages = {status: "Claude had a problem and stopped answering." for status in range(500, 600)}
        messages.update({
            400: "Claude refused this request. Check your Claude account, then try again.",
            413: "This message is too large. Shorten it, or compact the conversation, then send it again.",
            529: "Claude is still busy. Try again in a few minutes.",
        })
        for status, expected in messages.items():
            with self.subTest(status=status):
                self.assertEqual(t2c_holder.classify_claude_error_message({
                    "type": "result", "is_error": True, "api_error_status": status, "result": "private diagnostic",
                }), expected)

    def test_assistant_error_diagnostic_is_never_forwarded_in_either_streaming_mode(self):
        for partial in (False, True):
            with self.subTest(partial=partial):
                holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config(forward_partial_messages=partial))
                child, sandbox = [], []
                _c2_handshake_primary(holder, child, sandbox)
                self.assertTrue(holder.process_sandbox_line(
                    _c2_user_line("start"), write_child=child.append, write_sandbox=sandbox.append,
                ))
                diagnostic = "invented-diagnostic-zaximor"
                frame = {
                    "type": "assistant", "session_id": _C2_HOLDER_SID, "error": diagnostic,
                    "message": {
                        "id": "message_diagnostic_1", "role": "assistant", "model": _C2_REAL_SONNET,
                        "content": [{"type": "text", "text": diagnostic}], "usage": {"input_tokens": 0, "output_tokens": 0},
                    },
                }
                self.assertTrue(holder.process_child_line(
                    t2c_protocol.encode_t2c_line(frame), write_child=child.append, write_sandbox=sandbox.append,
                ))
                result = json.loads(sandbox[-1])
                self.assertEqual(result["type"], "assistant")
                self.assertIn("error", result)
                self.assertEqual(result["message"]["content"], [])
                self.assertTrue(all(diagnostic.encode("ascii") not in line for line in sandbox))

    def test_typed_status_and_closed_error_phrases(self):
        from oc_claude import t2c_holder

        for status in (401.0, True, "401"):
            with self.subTest(status=status):
                self.assertEqual(t2c_holder.classify_claude_error_message({
                    "api_error_status": status, "result": "Please run /login",
                }), t2c_holder._ERR_MSG_OTHER)
        for text, expected in (
            ("Not allowed for this organization. Please run /login.", t2c_holder._ERR_MSG_OTHER),
            ("Access to this model requires an access grant.", t2c_holder._ERR_MSG_MODEL),
            ("MODEL_NOT_AVAILABLE. OAUTH TOKEN REVOKED.", t2c_holder._ERR_MSG_SIGN_IN),
        ):
            self.assertEqual(t2c_holder.classify_claude_error_message({
                "api_error_status": 403, "result": text,
            }), expected)
        for text, expected in (
            ("Failed to authenticate: OAuth session expired and could not be refreshed", t2c_holder._ERR_MSG_SIGN_IN),
            ("Access to this model requires an access grant.", t2c_holder._ERR_MSG_MODEL),
        ):
            self.assertEqual(t2c_holder.classify_claude_error_message({"result": text}), expected)

    def test_final_errors_without_status_use_neutral_guidance(self):
        native_texts = (
            "API Error: Stream idle timeout - no chunks received",
            "API Error: Stream ended without receiving any events",
            "getaddrinfo EAI_AGAIN foo",
            "getaddrinfo ENOTFOUND example.org",
            "Stream idle timeout - partial response received",
            "Connection error.",
            "Connection closed before the response finished",
            "Request timed out. Check your internet connection and proxy settings",
            "Unable to connect to API. Check your internet connection",
            "Overloaded",
        )
        for native_text in native_texts:
            for finished_tool in (False, True):
                with self.subTest(native_text=native_text, finished_tool=finished_tool):
                    holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config(
                        tools_enabled=False, exit_after_normal_result=True, defer_closing_result=True,
                    ))
                    holder._init_done = True
                    holder._correlator.mark_init_predicate_passed(tools=frozenset(), manifest_tools=None)
                    holder._turn_claim_open = True
                    holder._finished_tool_step = finished_tool
                    frame = {
                        "type": "result", "subtype": "success", "is_error": True, "api_error_status": None,
                        "stop_reason": "stop_sequence", "session_id": _C2_HOLDER_SID, "result": native_text,
                    }
                    self.assertFalse(holder.process_child_line(
                        t2c_protocol.encode_t2c_line(frame), write_child=self.fail, write_sandbox=self.fail,
                    ))
                    line = holder._outcome.closing_result
                    expected = "Send a message to continue." if finished_tool else "Send your message again."
                    self.assertEqual(json.loads(line)["result"], f"Claude did not finish answering. {expected}")
                    self.assertNotIn(native_text.encode("ascii"), line)
                    self.assertEqual(holder._outcome.exit_reason, "e0_normal_result_exit")

    def test_final_account_errors_without_status_keep_account_guidance(self):
        for native_text in (
            "Not logged in - Please run /login",
            "Not logged in",
            "Please run /login",
            "Credit balance is too low",
            "This organization has been disabled",
            "Your account is on hold",
            "Usage limit reached",
            "Authentication required · Sign in again to continue",
            "OAuth access token could not be refreshed: the disk that holds the Claude Code config directory, "
            "or the disk quota on it, is full; delete files you no longer need on that disk and try again",
            "Invalid API key · Fix external API key",
            "You've hit your monthly spend limit",
            "Your org is out of usage · contact your admin",
            "You're out of extra usage",
            "You've reached your Fable limit for this week.",
            "Claude Code isn't included in your plan · Upgrade to Pro to keep going: https://claude.ai/upgrade",
            "OAuth access token has been revoked",
            "Failed to refresh OAuth token: another Claude Code process is refreshing",
            "Could not refresh access token.",
            "You've hit your session limit",
            "Spend limit reached · resets tomorrow",
            "Extra usage is required for long context",
            "Not signed in",
            "invalid x-api-key",
            "Couldn't load credentials",
            "Claude's safeguards flagged this message and stopped the reply",
            "This model's safeguards flagged this message. This sometimes happens with safe, normal conversations.",
            "usage_policy",
            "This request may violate the Usage Policy",
        ):
            for status_fields in ({}, {"api_error_status": None}):
                with self.subTest(native_text=native_text, status_fields=status_fields):
                    holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config(
                        tools_enabled=False, exit_after_normal_result=True, defer_closing_result=True,
                    ))
                    holder._init_done = True
                    holder._correlator.mark_init_predicate_passed(tools=frozenset(), manifest_tools=None)
                    holder._turn_claim_open = True
                    frame = {
                        "type": "result", "subtype": "success", "is_error": True,
                        "session_id": _C2_HOLDER_SID, "result": native_text, **status_fields,
                    }
                    self.assertFalse(holder.process_child_line(
                        t2c_protocol.encode_t2c_line(frame), write_child=self.fail, write_sandbox=self.fail,
                    ))
                    line = holder._outcome.closing_result
                    self.assertEqual(json.loads(line)["result"], t2c_holder._ERR_MSG_OTHER)
                    self.assertNotIn(native_text, json.dumps(json.loads(line), ensure_ascii=False))
                    self.assertIsNone(holder._outcome.signed_out_trigger)

    def _pre_init_error_texts(self, *, finished_tool=False, **fields):
        """Send a final error before Claude's initialization and return the displayed text and the holder."""
        holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=False, profile_label="work"))
        written = []
        for line, handle in (
            (_c2_init_req("pre", with_mcp=False), holder.process_sandbox_line),
            (_c2_init_resp("pre"), holder.process_child_line),
            (_c2_user_line("start"), holder.process_sandbox_line),
        ):
            handle(line, write_child=lambda _line: None, write_sandbox=written.append)
        holder._finished_tool_step = finished_tool
        written.clear()
        self.assertFalse(holder.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "result", "subtype": "error_during_execution", "is_error": True,
                "session_id": _C2_HOLDER_SID, **fields,
            }),
            write_child=self.fail, write_sandbox=written.append,
        ))
        self.assertEqual(holder._outcome.exit_reason, "pre_init_error_result")
        result = json.loads(written[-1])
        self.assertEqual(result["errors"], [result["result"]])
        return result["result"], holder

    def test_error_list_without_status_keeps_its_guidance(self):
        account, model = t2c_holder._ERR_MSG_OTHER, t2c_holder._ERR_MSG_MODEL
        for errors, expected in (
            (["authentication_error"], account),
            (["permission_error"], account),
            (["rate_limit_error"], account),
            (["billing_error"], account),
            (["api_error", "You've hit your weekly limit"], account),
            ([None, 7, {"type": "x"}, "Credit balance is too low"], account),
            (["model_not_available"], model),
        ):
            for status_fields in ({}, {"api_error_status": None}):
                for finished_tool in (False, True):
                    with self.subTest(errors=errors, status_fields=status_fields, finished_tool=finished_tool):
                        text, holder = self._pre_init_error_texts(
                            errors=errors, finished_tool=finished_tool, **status_fields,
                        )
                        self.assertEqual(text, expected)
                        self.assertIsNone(holder._outcome.signed_out_trigger)

        text, holder = self._pre_init_error_texts(errors=["OAuth token has been revoked"])
        self.assertEqual(text, t2c_holder.format_signed_out_message("work"))
        self.assertEqual(holder._outcome.signed_out_trigger, "auth_error_result")

    def test_error_list_without_account_wording_stays_neutral(self):
        for errors in (
            [], ["api_error"], ["overloaded_error", "Stream idle timeout - no chunks received"],
            [None, 7, True, ["authentication_error"], {"type": "authentication_error"}],
            ["sign in", "again"], "authentication_error", {"type": "authentication_error"}, None,
        ):
            for finished_tool, expected in (
                (False, t2c_holder._ERR_MSG_INCOMPLETE), (True, t2c_holder._ERR_MSG_INCOMPLETE_AFTER_TOOL),
            ):
                with self.subTest(errors=errors, finished_tool=finished_tool):
                    text, holder = self._pre_init_error_texts(errors=errors, finished_tool=finished_tool)
                    self.assertEqual(text, expected)
                    self.assertIsNone(holder._outcome.signed_out_trigger)

    def test_too_long_prompt_without_status_asks_to_shorten_the_message(self):
        for native_text in (
            "Prompt is too long",
            "Prompt is too long · compacted, but",
            "Prompt is too long · automatic compaction failed: Stream idle timeout - no chunks received",
        ):
            for fields in ({"result": native_text}, {"errors": [native_text]}):
                for finished_tool in (False, True):
                    with self.subTest(fields=fields, finished_tool=finished_tool):
                        text, holder = self._pre_init_error_texts(finished_tool=finished_tool, **fields)
                        self.assertEqual(text, t2c_holder.MESSAGE_TOO_LARGE)
                        self.assertIsNone(holder._outcome.signed_out_trigger)

        text, _holder = self._pre_init_error_texts(
            result="Prompt is too long · automatic compaction failed: Credit balance is too low",
        )
        self.assertEqual(text, t2c_holder._ERR_MSG_OTHER)
        for status in (400, 403, 404, "400"):
            with self.subTest(status=status):
                self.assertEqual(t2c_holder.classify_claude_error_message({
                    "api_error_status": status, "result": "Prompt is too long",
                }), t2c_holder._ERR_MSG_OTHER)

    def test_error_list_does_not_change_an_error_with_a_status(self):
        for status, expected in (
            (400, t2c_holder._ERR_MSG_OTHER), (402, t2c_holder._ERR_MSG_LIMIT),
            (403, t2c_holder._ERR_MSG_OTHER), (404, t2c_holder._ERR_MSG_OTHER),
            (500, t2c_holder._ERR_MSG_SERVER), (529, t2c_holder._ERR_MSG_OVERLOADED),
            ("403", t2c_holder._ERR_MSG_OTHER),
        ):
            for errors in (["OAuth token has been revoked"], ["model_not_available"], ["authentication_error"]):
                with self.subTest(status=status, errors=errors):
                    self.assertEqual(t2c_holder.classify_claude_error_message({
                        "api_error_status": status, "errors": errors,
                    }), expected)

    def test_error_with_cap_reason_keeps_the_signed_out_result(self):
        holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config(
            tools_enabled=False, exit_after_normal_result=True, defer_closing_result=True, profile_label="work",
        ))
        holder._init_done = True
        holder._correlator.mark_init_predicate_passed(tools=frozenset(), manifest_tools=None)
        holder._turn_claim_open = True
        written = []
        frame = {
            "type": "result", "subtype": "success", "is_error": True, "api_error_status": 401,
            "stop_reason": "max_tokens", "session_id": _C2_HOLDER_SID, "result": "upstream diagnostic",
        }
        self.assertFalse(holder.process_child_line(
            t2c_protocol.encode_t2c_line(frame), write_child=self.fail, write_sandbox=written.append,
        ))
        result = json.loads(holder._outcome.closing_result)
        self.assertEqual(written, [])
        self.assertTrue(result["is_error"])
        self.assertIsNone(result["stop_reason"])
        self.assertEqual(result["result"], t2c_profiles.format_signed_out_message("work"))
        self.assertEqual(holder._outcome.exit_reason, "e0_normal_result_exit")

    def test_plan_limit_requires_rejected_quota_shape_and_formats_bounded_local_time(self):
        holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=False))
        holder._init_done = True
        holder._correlator.mark_init_predicate_passed(tools=frozenset(), manifest_tools=None)
        holder._turn_claim_open = True
        now = datetime(2026, 12, 27, 23, 30).timestamp()
        denial = {"api_error_status": 429, "result": "provider value"}
        generic = "Your Claude usage limit is reached. Check your Claude account to see when it resets."

        def rate_limit(*, kind="five_hour", reset=None, status="rejected"):
            info = {"status": status, "rateLimitType": kind, "resetsAt": reset}
            event = {"type": "rate_limit_event", "session_id": _C2_HOLDER_SID, "rate_limit_info": info}
            holder.process_child_line(t2c_protocol.encode_t2c_line(event), write_child=self.fail, write_sandbox=self.fail)

        with patch.object(t2c_holder.time, "time", return_value=now):
            for bad_time in (None, int(now) - 1, int(now) + 9 * 86_400, "1798353600", True, -45):
                with self.subTest(bad_time=bad_time):
                    rate_limit(reset=bad_time)
                    self.assertEqual(holder._classify_error_result_message(denial), generic)
            rate_limit(reset=int(now) + 10)
            self.assertIn("It resets at 23:30", holder._classify_error_result_message(denial))
            rate_limit(reset=int(now) + 3_600)
            self.assertIn("It resets on Dec 28 at 00:30", holder._classify_error_result_message(denial))
            rate_limit(kind="future_window", reset=None)
            self.assertEqual(holder._classify_error_result_message(denial), generic)
            for kind, status in ((None, "rejected"), ("unexpected value!", "rejected"), ("five_hour", "allowed")):
                rate_limit(kind=kind, status=status, reset=int(now) + 3_600)
                self.assertEqual(holder._classify_error_result_message(denial), t2c_holder._ERR_MSG_OVERLOADED)
            rate_limit(reset=int(now) + 3_600)
            self.assertEqual(holder._classify_error_result_message({"api_error_status": 402}), t2c_holder._ERR_MSG_LIMIT)
            holder._set_turn_claim_open(False)
            holder.process_sandbox_line(
                t2c_protocol.encode_t2c_line({
                    "type": "user", "uuid": "33333333-3333-4333-8333-333333333333",
                    "client_composed": True, "parent_tool_use_id": None,
                    "message": {"role": "user", "content": [{"type": "text", "text": "next"}]},
                }),
                write_child=lambda _raw: None, write_sandbox=self.fail,
            )
            self.assertEqual(holder._classify_error_result_message(denial), t2c_holder._ERR_MSG_OVERLOADED)

    def test_tools_on_filters_native_canaries_across_tool_and_error_surfaces(self):
        marker = "HOST_ONLY_CLAUDE_TOOL_CANARY"
        tool_use = {"type": "tool_use", "id": "toolu_canary", "name": "mcp__opencode__read",
                    "input": {"path": marker}}
        frames = (
            {"type": "assistant", "message": {"role": "assistant", "id": "msg_canary",
                                              "model": _C2_REAL_SONNET, "content": [tool_use]}},
            {"type": "user", "uuid": "55555555-5555-4555-8555-555555555555", "parent_tool_use_id": None,
             "message": {"role": "user", "content": [
                 {"type": "tool_result", "tool_use_id": "toolu_canary", "content": marker},
             ]}},
            {"type": "result", "subtype": "error_during_execution", "is_error": True, "errors": [marker]},
        )
        for frame in frames:
            with self.subTest(frame=frame["type"]):
                holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config(), token_canaries=(marker,))
                child, sandbox = [], []
                _c2_handshake_primary(holder, child, sandbox)
                holder.process_sandbox_line(_c2_user_line(), write_child=child.append, write_sandbox=sandbox.append)
                before = sandbox.copy()
                frame = {**frame, "session_id": _C2_HOLDER_SID}
                with self.assertRaises(t2c_launch.T2cRefusal) as refusal:
                    holder.process_child_line(t2c_protocol.encode_t2c_line(frame), write_child=self.fail, write_sandbox=sandbox.append)
                self.assertEqual(refusal.exception.code, "session_canary_leaked")
                self.assertEqual(sandbox, before)
                self.assertNotIn(marker, str(refusal.exception))
                with self.assertRaises(t2c_launch.T2cRefusal) as stderr_refusal:
                    holder._ingest_stderr_chunk(marker.encode("ascii"))
                self.assertEqual(stderr_refusal.exception.code, "session_canary_leaked")
                self.assertNotIn(marker, str(stderr_refusal.exception))

    def test_tool_result_text_and_block_ceilings_keep_bounded_text(self):
        text = {"type": "text", "text": "synthetic fixture"}
        for content in (
            [text] * (t2c_protocol.MAX_TOOL_BLOCKS + 1),
            [{"type": "text", "text": "x" * t2c_protocol.MAX_TOOL_TEXT_CHARS}, text],
        ):
            with self.subTest(blocks=len(content)), self.assertRaises(t2c_launch.T2cRefusal) as refused:
                t2c_protocol.validate_tools_call_result({"content": content, "isError": False})
            self.assertIn(refused.exception.code, ("tools_call_blocks_invalid", "tool_result_text_cap"))
        bounded = {"content": [text] * t2c_protocol.MAX_TOOL_BLOCKS, "isError": False}
        self.assertEqual(t2c_protocol.validate_tools_call_result(bounded), bounded)

    def test_concurrent_holders_cannot_accept_each_others_tool_results(self):
        left = t2c_holder.ClaudeT2cHolder(_c2_holder_config())
        right = t2c_holder.ClaudeT2cHolder(replace(
            _c2_holder_config(), holder_session_id="33333333-3333-4333-8333-333333333333",
            session_alias="44444444-4444-4444-8444-444444444444",
        ))
        holders = ((left, "left-tool", 7), (right, "right-tool", 7))
        for holder, request_id, jsonrpc_id in holders:
            holder._init_done = True
            holder._init_mode = "primary"
            holder._correlator.mark_init_predicate_passed(tools=frozenset({"read"}), manifest_tools=None)
            holder._set_turn_claim_open(True)
            holder._correlator.register_holder_mcp_request(
                request_id=request_id, method="tools/call", jsonrpc_id=jsonrpc_id, now=holder._clock(),
            )

        def reply(request_id, jsonrpc_id, text):
            return t2c_protocol.encode_t2c_line({
                "type": "control_response", "response": {
                    "request_id": request_id, "subtype": "success",
                    "response": {"mcp_response": {"jsonrpc": "2.0", "id": jsonrpc_id,
                                 "result": {"content": [{"type": "text", "text": text}], "isError": False}}},
                },
            })

        with self.assertRaises(t2c_launch.T2cRefusal):
            right.process_sandbox_line(reply("left-tool", 7, "left fixture"),
                                       write_child=self.fail, write_sandbox=self.fail)
        with self.assertRaises(t2c_launch.T2cRefusal):
            left.process_sandbox_line(reply("right-tool", 7, "right fixture"),
                                      write_child=self.fail, write_sandbox=self.fail)
        for holder, request_id, jsonrpc_id in holders:
            native = []
            self.assertTrue(holder.process_sandbox_line(
                reply(request_id, jsonrpc_id, request_id), write_child=native.append, write_sandbox=self.fail,
            ))
            frame, = native
            self.assertEqual(json.loads(frame)["response"]["request_id"], request_id)
            self.assertIn(request_id.encode("ascii"), frame)

    def test_set_model_is_handled_without_a_native_write(self):
        for claim_open in (False, True):
            for requested in (_C2_OPAQUE_WORK, _C2_OPAQUE_OPUS):
                with self.subTest(claim_open=claim_open, requested=requested):
                    holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=False))
                    holder._init_done = True
                    holder._init_mode = "primary"
                    holder._correlator.mark_init_predicate_passed(tools=frozenset(), manifest_tools=None)
                    holder._set_turn_claim_open(claim_open)
                    responses = []

                    running = holder.process_sandbox_line(t2c_protocol.encode_t2c_line({
                        "type": "control_request", "request_id": "model-on-host",
                        "request": {"subtype": "set_model", "model": requested},
                    }), write_child=self.fail, write_sandbox=responses.append)

                    response, = (json.loads(raw)["response"] for raw in responses)
                    self.assertEqual(response["request_id"], "model-on-host")
                    self.assertEqual(holder.active_real_model, _C2_REAL_SONNET)
                    if requested == _C2_OPAQUE_WORK:
                        self.assertTrue(running)
                        self.assertEqual(response["subtype"], "success")
                    else:
                        self.assertEqual(response["subtype"], "error")
                        self.assertEqual(response["error"],
                                         "Claude could not change the model. If your question was not answered, send it again.")
                        self.assertFalse(running)
                        self.assertEqual(holder._outcome.exit_reason, "set_model_refused")
                        self.assertIs(t2c_holder._HOLDER_TRANSPORT_ENDS[holder._outcome.exit_reason], True)

    def test_answering_model_notice_uses_last_call_inputs_and_skips_side_calls(self):
        for mode, explicit_limit, expected in (("primary", False, 1), ("side_call", False, 0), ("primary", True, 0)):
            with self.subTest(mode=mode, explicit_limit=explicit_limit):
                holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config(
                    tools_enabled=False, exit_after_normal_result=True, explicit_output_limit=explicit_limit,
                ))
                holder._init_done = True
                holder._correlator.mark_init_predicate_passed(tools=frozenset(), manifest_tools=None)
                holder._init_mode = mode
                holder._turn_claim_open = True
                written = []
                for frame in (
                    {"type": "assistant", "message": {
                        "type": "message", "role": "assistant", "id": "msg_fallback", "model": "claude-opus-4-6",
                        "content": [{"type": "text", "text": "answer"}], "stop_reason": "end_turn",
                        "usage": {"input_tokens": 12, "output_tokens": 8, "cache_read_input_tokens": 2},
                    }},
                    {"type": "result", "subtype": "success", "is_error": False, "result": "answer",
                     "num_turns": 2, "usage": {"input_tokens": 25, "output_tokens": 18}},
                ):
                    holder.process_child_line(
                        t2c_protocol.encode_t2c_line({**frame, "session_id": _C2_HOLDER_SID}),
                        write_child=self.fail, write_sandbox=written.append,
                    )
                frames = [json.loads(item) for item in written]
                self.assertEqual(len(frames), 2 + expected)
                if expected:
                    self.assertEqual(frames[-2]["message"]["usage"], {
                        "input_tokens": 12, "output_tokens": 0, "cache_read_input_tokens": 2,
                        "cache_creation_input_tokens": 0,
                    })
                    self.assertIn("Claude answered with", frames[-2]["message"]["content"][0]["text"])
                self.assertEqual(frames[-1]["num_turns"], 1)
                self.assertEqual(frames[-1]["usage"], {
                    "input_tokens": 12, "output_tokens": 8, "cache_read_input_tokens": 2,
                    "cache_creation_input_tokens": 0,
                })

    def test_context_usage_reply_refuses_the_account_email(self):
        holder = t2c_holder.ClaudeT2cHolder(_c2_holder_config())
        child, sandbox = [], []
        _c2_handshake_primary(holder, child, sandbox)
        holder.process_sandbox_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_request", "request_id": "fixture-context",
                "request": {"subtype": "get_context_usage", "detail": "summary"},
            }),
            write_child=child.append, write_sandbox=sandbox.append,
        )
        before = len(sandbox)
        reply = t2c_protocol.encode_t2c_line({
            "type": "control_response",
            "response": {"subtype": "success", "request_id": "fixture-context", "response": {
                "categories": [{"name": "u@example.invalid", "tokens": 1}],
            }},
        })
        with self.assertRaises(t2c_launch.T2cRefusal) as refused:
            holder.process_child_line(reply, write_child=child.append, write_sandbox=sandbox.append)
        self.assertEqual(refused.exception.code, "account_email_blocked")
        self.assertEqual(len(sandbox), before)

    def test_pkg4_r2_pre_init_control_error_and_non_success_result_regressions(self) -> None:
        """Regressions for Package 4 r2: P2-2 pre-init email/result/exit control_response errors & P3-1 non-success result."""
        from dataclasses import replace as _dc_replace
        from oc_claude import t2c_egress

        def _opencode_230_read_error(frame: dict[str, object]) -> str:
            sub = frame.get("subtype")
            if sub == "success":
                return str(frame.get("result", ""))
            errs = frame.get("errors")
            return "\n".join(str(e) for e in errs) if isinstance(errs, list) else ""

        # P2-2 Site A: account-email filter blocking initialize response must keep _init_done=False and emit control_response(error)
        base_cfg = _c2_holder_config(tools_enabled=True)
        cfg_em = _dc_replace(
            base_cfg,
            projected_models=({"value": base_cfg.initial_opaque_model, "displayName": "alice@example.org", "description": "m"},),
        )
        init_resp_with_email = json.loads(_c2_init_resp("init-em-1").decode("utf-8"))
        init_resp_with_email["response"]["response"]["account"]["email"] = "alice@example.org"
        h_em = t2c_holder.ClaudeT2cHolder(cfg_em)
        h_em._init_req_id = "init-em-1"
        em_out: list[bytes] = []
        with self.assertRaises(t2c_launch.T2cRefusal) as em_ctx:
            h_em._handle_child_ctrl_resp(init_resp_with_email, write_sandbox=em_out.append)
        self.assertEqual(em_ctx.exception.code, t2c_egress.ACCOUNT_EMAIL_BLOCKED_CODE)
        self.assertFalse(h_em._init_done, "_init_done must remain False when outbound email filter rejects initialize response")
        h_em.handle_refusal(em_ctx.exception, kill_child=lambda: None, write_sandbox=em_out.append)
        em_frames = [json.loads(b.decode("utf-8")) for b in em_out]
        self.assertEqual(len(em_frames), 2)
        self.assertEqual(em_frames[0]["type"], "control_response")
        self.assertEqual(em_frames[0]["response"], {
            "subtype": "error",
            "request_id": "init-em-1",
            "error": t2c_egress.ACCOUNT_EMAIL_BLOCKED_MESSAGE,
        })
        self.assertEqual(_opencode_230_read_error(em_frames[1]), t2c_egress.ACCOUNT_EMAIL_BLOCKED_MESSAGE)

        # P2-2 Site B: pre-init error result from Claude must emit control_response(error) before result
        h_res = t2c_holder.ClaudeT2cHolder(_dc_replace(_c2_holder_config(tools_enabled=True), profile_label="work"))
        h_res._init_req_id = "init-err-2"
        res_out: list[bytes] = []
        pre_err = {
            "type": "result",
            "subtype": "error_during_execution",
            "is_error": True,
            "session_id": _C2_HOLDER_SID,
            "api_error_status": 529,
            "result": "overloaded RAW_SECRET_XYZ",
            "errors": ["overloaded RAW_SECRET_XYZ"],
        }
        keep = h_res._handle_child_stream_or_result(pre_err, now=1.0, write_sandbox=res_out.append)
        self.assertFalse(keep)
        res_frames = [json.loads(b.decode("utf-8")) for b in res_out]
        self.assertEqual(len(res_frames), 2)
        self.assertEqual(res_frames[0]["type"], "control_response")
        self.assertEqual(res_frames[0]["response"], {
            "subtype": "error",
            "request_id": "init-err-2",
            "error": t2c_holder._ERR_MSG_OVERLOADED,
        })
        self.assertEqual(_opencode_230_read_error(res_frames[1]), t2c_holder._ERR_MSG_OVERLOADED)
        self.assertNotIn("RAW_SECRET_XYZ", json.dumps(res_frames))

        # Same bug class: child exit / egress refusal / child_write_stall pre-init answers waiting initialize
        h_ex = t2c_holder.ClaudeT2cHolder(
            _c2_holder_config(tools_enabled=True),
            consume_egress_refusal=lambda: ("evil.example", "disallowed_egress_host"),
        )
        h_ex._init_req_id = "init-ex-3"
        io_ex = t2c_holder._LoopIO(0, 1, 2, 3, 4, started_at=0.0, last_tick_at=0.0)
        h_ex._mark_child_exited(io_ex, 1.0)
        ex_frames = [json.loads(ln.decode("utf-8")) for ln in bytes(io_ex.to_sandbox).splitlines()]
        self.assertEqual(len(ex_frames), 2)
        self.assertEqual(ex_frames[0]["type"], "control_response")
        self.assertEqual(ex_frames[0]["response"]["subtype"], "error")
        self.assertEqual(ex_frames[0]["response"]["request_id"], "init-ex-3")
        self.assertIn("evil.example", ex_frames[0]["response"]["error"])
        self.assertEqual(ex_frames[1]["type"], "holder_error")

        h_st = t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=True))
        h_st._init_req_id = "init-st-4"
        io_st = t2c_holder._LoopIO(0, 1, 2, 3, 4, started_at=0.0, last_tick_at=0.0)
        h_st._apply_clock_stop(io_st, "child_write_stall", 1.0)
        st_frames = [json.loads(ln.decode("utf-8")) for ln in bytes(io_st.to_sandbox).splitlines()]
        self.assertEqual(st_frames[0]["type"], "control_response")
        self.assertEqual(st_frames[0]["response"]["request_id"], "init-st-4")
        self.assertEqual(st_frames[0]["response"]["error"], t2c_holder.WRITE_STALL_MESSAGE)

        # P3-1: non-success result with is_error=False & stop_reason!=interrupted gets readable error & strips permission_denials
        h_ns = t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=True))
        h_ns._init_done = True
        h_ns._correlator._init_predicate_passed = True
        ns_out: list[bytes] = []
        raw_ns = {
            "type": "result",
            "subtype": "error_max_turns",
            "is_error": False,
            "session_id": _C2_HOLDER_SID,
            "api_error_status": 529,
            "errors": ["overloaded RAW_LEAK_NS"],
            "permission_denials": [{"tool_name": "Bash", "reason": "RAW_LEAK_NS"}],
        }
        h_ns._handle_child_stream_or_result(raw_ns, now=1.0, write_sandbox=ns_out.append)
        ns_frame = json.loads(ns_out[-1].decode("utf-8"))
        self.assertEqual(_opencode_230_read_error(ns_frame), t2c_holder._ERR_MSG_OVERLOADED)
        self.assertEqual(ns_frame["result"], t2c_holder._ERR_MSG_OVERLOADED)
        self.assertNotIn("permission_denials", ns_frame)
        self.assertNotIn("RAW_LEAK_NS", json.dumps(ns_frame))

        # Preserve stop_reason="interrupted" with is_error=False untouched (not rewritten as an error)
        int_out: list[bytes] = []
        raw_int = {
            "type": "result",
            "subtype": "interrupted",
            "is_error": False,
            "stop_reason": "interrupted",
            "session_id": _C2_HOLDER_SID,
            "result": "",
        }
        h_ns._handle_child_stream_or_result(raw_int, now=2.0, write_sandbox=int_out.append)
        int_frame = json.loads(int_out[-1].decode("utf-8"))
        self.assertEqual(int_frame["result"], "")
        self.assertNotIn("errors", int_frame)

    def _measured_stop_fixture(self, *, exit_after_result=True, open_turn=True):
        settle = Mock()
        holder = t2c_holder.ClaudeT2cHolder(
            _c2_holder_config(profile_label="work", exit_after_normal_result=exit_after_result),
            on_turn_settle=settle,
        )
        child, sandbox = [], []
        _c2_handshake_primary(holder, child, sandbox)

        def send(raw_line):
            return holder.process_sandbox_line(raw_line, write_child=child.append, write_sandbox=sandbox.append)

        def receive(frame):
            return holder.process_child_line(
                t2c_protocol.encode_t2c_line(frame), write_child=child.append, write_sandbox=sandbox.append,
            )

        if open_turn:
            self.assertTrue(send(_c2_user_line("start")))
        return holder, send, receive, sandbox, settle

    def _send_stop_request(self, send, request_id="stop-1"):
        self.assertTrue(send(t2c_protocol.encode_t2c_line({
            "type": "control_request", "request_id": request_id, "request": {"subtype": "interrupt"},
        })))

    def _receive_stop_ack(self, receive, *, request_id="stop-1", accepted=True):
        response = {"request_id": request_id, **(
            {"subtype": "success", "response": {}} if accepted else {"subtype": "error", "error": "busy"}
        )}
        self.assertTrue(receive({"type": "control_response", "response": response}))

    @staticmethod
    def _native_stop_result(reason=None):
        return {
            "type": "result", "session_id": _C2_HOLDER_SID, "subtype": "error_during_execution",
            "is_error": True, "stop_reason": reason,
            "errors": ["[ede_diagnostic] result_type=user last_content_type=n/a stop_reason="
                       + ("null" if reason is None else reason)],
        }

    def _assert_stop_stayed_error(self, sandbox, *, message="Claude did not finish answering. Send your message again."):
        result = json.loads(sandbox[-1])
        self.assertIs(result["is_error"], True)
        self.assertEqual((result["result"], result["errors"]), (message, [message]))
        self.assertNotIn(b"ede_diagnostic", sandbox[-1])
        return result

    def test_accepted_current_turn_stop_displays_both_measured_terminal_forms(self):
        for reason in (None, "tool_use"):
            with self.subTest(reason=reason):
                holder, send, receive, sandbox, settle = self._measured_stop_fixture()
                self._send_stop_request(send)
                self._receive_stop_ack(receive)
                self.assertEqual(json.loads(sandbox[-1])["response"], {
                    "subtype": "success", "request_id": "stop-1", "response": {},
                })
                self.assertFalse(receive(self._native_stop_result(reason)))
                result = json.loads(sandbox[-1])
                self.assertEqual(result["session_id"], _C2_ALIAS_SID)
                self.assertEqual((result["subtype"], result["is_error"], result["stop_reason"], result["result"]),
                                 ("success", False, "interrupted", ""))
                self.assertNotIn("errors", result)
                self.assertEqual(result["usage"], t2c_protocol.complete_token_usage())
                settle.assert_called_once()
                native_error, completed = settle.call_args.args
                self.assertTrue(completed)
                self.assertTrue(native_error["_user_interrupted"])
                self.assertTrue(native_error["_failed_attempts_accounted"])
                self.assertFalse(native_error["_normal_success"])
                self.assertEqual(native_error["stop_reason"], reason)
                self.assertEqual(holder._outcome.exit_reason, "e0_normal_result_exit")

    def test_refused_stop_keeps_the_turn_open_for_a_fresh_stop(self):
        holder, send, receive, sandbox, settle = self._measured_stop_fixture()
        self._send_stop_request(send)
        self._receive_stop_ack(receive, accepted=False)
        self.assertEqual(json.loads(sandbox[-1])["response"], {
            "subtype": "error", "request_id": "stop-1",
            "error": "Claude could not confirm the stop and may still be working.",
        })
        self.assertTrue(holder._turn_claim_open)
        self.assertTrue(holder._interrupt_in_flight)
        self.assertFalse(holder._turn_interrupt_accepted)
        settle.assert_not_called()

        self._send_stop_request(send, "stop-2")
        self._receive_stop_ack(receive, request_id="stop-2")
        self.assertFalse(receive(self._native_stop_result()))
        result = json.loads(sandbox[-1])
        self.assertEqual((result["subtype"], result["is_error"], result["stop_reason"]),
                         ("success", False, "interrupted"))
        settle.assert_called_once()

    def test_measured_stop_requires_a_successful_ack_for_this_request(self):
        for ack in ("missing", "denied", "different", "before turn"):
            with self.subTest(ack=ack):
                _, send, receive, sandbox, _ = self._measured_stop_fixture(open_turn=ack != "before turn")
                self._send_stop_request(send)
                if ack == "denied":
                    self._receive_stop_ack(receive, accepted=False)
                elif ack == "different":
                    self.assertTrue(send(t2c_protocol.encode_t2c_line({
                        "type": "control_request", "request_id": "effort",
                        "request": {"subtype": "apply_flag_settings", "settings": {"effortLevel": None}},
                    })))
                    self._receive_stop_ack(receive, request_id="effort")
                elif ack == "before turn":
                    self._receive_stop_ack(receive)
                    self.assertTrue(send(_c2_user_line("new turn")))
                self.assertFalse(receive(self._native_stop_result()))
                self._assert_stop_stayed_error(sandbox)

    def test_ack_for_previous_turn_is_inapplicable_before_or_after_new_turn(self):
        for early in (False, True):
            with self.subTest(early=early):
                _, send, receive, sandbox, settle = self._measured_stop_fixture(exit_after_result=False)
                self._send_stop_request(send)
                if early:
                    self._receive_stop_ack(receive)
                self.assertTrue(receive({
                    "type": "result", "session_id": _C2_HOLDER_SID, "subtype": "success",
                    "is_error": False, "stop_reason": "end_turn", "result": "completed before stop",
                }))
                self.assertTrue(send(_c2_user_line("next turn")))
                if not early:
                    self._receive_stop_ack(receive)
                self.assertTrue(receive(self._native_stop_result()))
                self._assert_stop_stayed_error(sandbox)
                self.assertEqual(settle.call_count, 2)

    def test_accepted_stop_preserves_a_different_subtype_or_false_error_flag(self):
        for change in ({"subtype": "error_max_turns"}, {"is_error": False}):
            with self.subTest(change=change):
                _, send, receive, sandbox, _ = self._measured_stop_fixture()
                self._send_stop_request(send)
                self._receive_stop_ack(receive)
                self.assertFalse(receive({**self._native_stop_result(), **change}))
                result = self._assert_stop_stayed_error(sandbox)
                self.assertEqual(result["subtype"], change.get("subtype", "error_during_execution"))

    def test_accepted_stop_requires_exact_diagnostic_and_explicit_matching_reason(self):
        measured = self._native_stop_result()
        diagnostic, = measured["errors"]
        malformed = [
            {key: value for key, value in measured.items() if key != "stop_reason"},
            {**measured, "stop_reason": "tool_use"},
            {**measured, "stop_reason": "end_turn"},
            {**measured, "errors": [diagnostic + " "]},
            {**measured, "errors": [diagnostic, "Request timed out."]},
            {**measured, "errors": ["Request timed out."]},
            {**measured, "errors": []},
            {**measured, "result": "Request timed out."},
            {**measured, "api_error": {"type": "provider_error"}},
            {**measured, "api_error_type": "provider_error"},
            {**measured, "api_error_origin": "synthetic"},
            {**measured, "error_status": 429},
        ]
        for frame in malformed:
            with self.subTest(frame=frame):
                _, send, receive, sandbox, _ = self._measured_stop_fixture()
                self._send_stop_request(send)
                self._receive_stop_ack(receive)
                self.assertFalse(receive(frame))
                self._assert_stop_stayed_error(sandbox)

    def test_accepted_stop_preserves_typed_api_error_display(self):
        messages = {
            401: t2c_profiles.format_signed_out_message("work"),
            402: t2c_holder._ERR_MSG_LIMIT,
            403: t2c_holder._ERR_MSG_OTHER,
            429: t2c_holder._ERR_MSG_OVERLOADED,
            "401": t2c_holder._ERR_MSG_OTHER,
        }
        for status, message in messages.items():
            with self.subTest(status=status):
                holder, send, receive, sandbox, _ = self._measured_stop_fixture()
                self._send_stop_request(send)
                self._receive_stop_ack(receive)
                self.assertFalse(receive({**self._native_stop_result(), "api_error_status": status}))
                self._assert_stop_stayed_error(sandbox, message=message)
                self.assertEqual(holder._outcome.signed_out_trigger, "auth_error_result" if status == 401 else None)

    def test_after_interrupt_exit_tool_wait_settlement_and_adversarial_holds(self) -> None:
        """Settled interrupt exits immediately; tool-wait EOF settles only when all host-proven conditions hold.

        measured where:
        - Measured with OpenCode 2.3.0 (@176289122, @178117659 R(), @178128000-@178129600 ClaudeSessions):
          Esc mid-answer sends control_request(interrupt); Esc on permission prompt sends zero frames and arms
          a 300 s idle wait; closing OpenCode via /exit, Ctrl+C, or closed terminal sends SIGTERM first (~37-42 ms
          ahead of control_request(interrupt)), so the sandbox shim exits with sandbox_closed EOF.
        - Immediate 0 ms exit after interrupt result verified empirically against pinned OpenCode 2.3.0
          across all 3 frame orders (control_response+result, result+control_response, result alone):
          follow-up spawns a fresh process, replays history via <conversation-checkpoint>, and shows 0 errors.
        """
        from oc_claude import t2c_accounting, t2c_egress_bridge

        # 1. Settled interrupted answer with exit_after_normal_result=True exits immediately (0 ms, no 300s wait)
        now = [100.0]
        settles_int: list[tuple[object, bool]] = []
        h_int = t2c_holder.ClaudeT2cHolder(
            _c2_holder_config(tools_enabled=True, exit_after_normal_result=True),
            clock=lambda: now[0],
            on_turn_settle=lambda res, ok: settles_int.append((res.get("stop_reason"), ok)),
        )
        ci, si = [], []
        _c2_handshake_primary(h_int, ci, si)
        self.assertTrue(h_int.process_sandbox_line(_c2_user_line("mid-answer esc"), write_child=ci.append, write_sandbox=si.append))
        self.assertTrue(h_int.process_sandbox_line(
            t2c_protocol.encode_t2c_line({"type": "control_request", "request_id": "int-r1", "request": {"subtype": "interrupt"}}),
            write_child=ci.append, write_sandbox=si.append,
        ))
        self.assertTrue(h_int.process_child_line(
            t2c_protocol.encode_t2c_line({"type": "control_response", "response": {"subtype": "success", "request_id": "int-r1", "response": {}}}),
            write_child=ci.append, write_sandbox=si.append,
        ))
        keep_after_int = h_int.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "result", "subtype": "success", "is_error": False,
                "stop_reason": "interrupted", "session_id": _C2_HOLDER_SID,
                "result": "", "usage": {"input_tokens": 10, "output_tokens": 5},
            }),
            write_child=ci.append, write_sandbox=si.append,
        )
        self.assertFalse(keep_after_int, "settled interrupt under exit_after_normal_result=True must exit immediately")
        self.assertEqual(h_int._outcome.exit_reason, "e0_normal_result_exit")
        self.assertEqual(settles_int, [("interrupted", True)])
        self.assertIsNone(h_int._post_interrupt_deadline)

        # 2. Host-proven tool-wait EOF settlement helper following OpenCode 2.3.0 wire order
        idle_entry = t2c_egress_bridge.EgressActivitySnapshot(
            conns_started_seq=1, c2u_bytes=500, u2c_bytes=1200,
            active_handshakes=0, pending_to_upstream=0, pending_to_client=0,
            awaiting_reply_conns=0, workers_drained=False,
        )
        idle_final = t2c_egress_bridge.EgressActivitySnapshot(
            conns_started_seq=1, c2u_bytes=500, u2c_bytes=1200,
            active_handshakes=0, pending_to_upstream=0, pending_to_client=0,
            awaiting_reply_conns=0, workers_drained=True,
        )

        def _run_tool_wait_scenario(
            *,
            child_frames: list[dict[str, object]],
            extra_sandbox_frames: list[dict[str, object]] = (),
            query_cb=None,
            exit_mode: str = "sandbox_closed",
            advance_clock_after_tool: float = 0.0,
            queued_to_child: bytes = b"",
        ) -> list[tuple[dict[str, object], bool]]:
            clk = [200.0]
            settled: list[tuple[dict[str, object], bool]] = []
            h = t2c_holder.ClaudeT2cHolder(
                _c2_holder_config(tools_enabled=True, exit_after_normal_result=True),
                clock=lambda: clk[0],
                on_turn_settle=lambda res, ok: settled.append((dict(res), ok)),
                query_egress_snapshot=query_cb,
            )
            c_buf, s_buf = [], []
            _c2_handshake_primary(h, c_buf, s_buf)
            h.process_sandbox_line(_c2_user_line("read .env"), write_child=c_buf.append, write_sandbox=s_buf.append)
            for fr in child_frames:
                h.process_child_line(t2c_protocol.encode_t2c_line(fr), write_child=c_buf.append, write_sandbox=s_buf.append)
            for sfr in extra_sandbox_frames:
                h.process_sandbox_line(t2c_protocol.encode_t2c_line(sfr), write_child=c_buf.append, write_sandbox=s_buf.append)
            if advance_clock_after_tool:
                clk[0] += advance_clock_after_tool
            io_st = t2c_holder._LoopIO(0, 1, 2, 3, 4, started_at=200.0, last_tick_at=clk[0])
            io_st.to_child.extend(queued_to_child)
            h._outcome.exit_reason = exit_mode
            usage = h._verify_and_freeze_tool_wait_settlement(io_st)
            if usage is not None:
                h._settle_open_claim_known(usage)
            else:
                h._settle_open_claim_unknown()
            return settled

        streaming_tool_frames: list[dict[str, object]] = [
            {"type": "stream_event", "session_id": _C2_HOLDER_SID, "parent_tool_use_id": None, "event": {
                "type": "message_start", "message": {
                    "id": "msg_tw_1", "type": "message", "role": "assistant", "model": _C2_REAL_SONNET,
                    "content": [], "usage": {"input_tokens": 120, "output_tokens": 1},
                },
            }},
            {"type": "stream_event", "session_id": _C2_HOLDER_SID, "parent_tool_use_id": None, "event": {
                "type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""},
            }},
            {"type": "assistant", "session_id": _C2_HOLDER_SID, "parent_tool_use_id": None, "message": {
                "id": "msg_tw_1", "type": "message", "role": "assistant", "model": _C2_REAL_SONNET,
                "content": [{"type": "text", "text": "Checking file."}],
                "usage": {"input_tokens": 120, "output_tokens": 4},
            }},
            {"type": "stream_event", "session_id": _C2_HOLDER_SID, "parent_tool_use_id": None, "event": {
                "type": "content_block_start", "index": 1,
                "content_block": {"type": "tool_use", "id": "tu_1", "name": "mcp__opencode__read", "input": {}},
            }},
            {"type": "assistant", "session_id": _C2_HOLDER_SID, "parent_tool_use_id": None, "message": {
                "id": "msg_tw_1", "type": "message", "role": "assistant", "model": _C2_REAL_SONNET,
                "content": [{"type": "tool_use", "id": "tu_1", "name": "mcp__opencode__read", "input": {"file": ".env"}}],
                "usage": {"input_tokens": 120, "output_tokens": 10},
            }},
            {"type": "stream_event", "session_id": _C2_HOLDER_SID, "parent_tool_use_id": None, "event": {
                "type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 42},
            }},
            {"type": "stream_event", "session_id": _C2_HOLDER_SID, "parent_tool_use_id": None, "event": {"type": "message_stop"}},
            {"type": "control_request", "request_id": "tc_perm_1", "request": {
                "subtype": "mcp_message", "server_name": "opencode",
                "message": {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "read", "arguments": {}}},
            }},
        ]

        # Positive A: streaming multi-block assistant + message_delta final usage + message_stop + tools/call + idle bridge -> settled!
        res_ok = _run_tool_wait_scenario(
            child_frames=streaming_tool_frames,
            query_cb=lambda rev: idle_final if rev else idle_entry,
        )
        self.assertEqual(res_ok, [({"usage": {"input_tokens": 120, "output_tokens": 42}}, True)])

        # Positive B: assistant frame arriving AFTER message_stop -> settled!
        reordered = [streaming_tool_frames[0], streaming_tool_frames[3], streaming_tool_frames[5], streaming_tool_frames[6], streaming_tool_frames[4], streaming_tool_frames[7]]
        res_after = _run_tool_wait_scenario(
            child_frames=reordered,
            query_cb=lambda rev: idle_final if rev else idle_entry,
        )
        self.assertEqual(res_after, [({"usage": {"input_tokens": 120, "output_tokens": 42}}, True)])

        # Positive C: non-streaming complete assistant with explicit stop_reason="tool_use" + tools/call + idle bridge -> settled!
        nonstream_frames: list[dict[str, object]] = [
            {"type": "assistant", "session_id": _C2_HOLDER_SID, "parent_tool_use_id": None, "message": {
                "id": "msg_ns_1", "type": "message", "role": "assistant", "model": _C2_REAL_SONNET,
                "stop_reason": "tool_use",
                "content": [{"type": "tool_use", "id": "tu_ns", "name": "mcp__opencode__read", "input": {}}],
                "usage": {"input_tokens": 88, "output_tokens": 19},
            }},
            streaming_tool_frames[7],
        ]
        res_ns = _run_tool_wait_scenario(
            child_frames=nonstream_frames,
            query_cb=lambda rev: idle_final if rev else idle_entry,
        )
        self.assertEqual(res_ns, [({"usage": {"input_tokens": 88, "output_tokens": 19}}, True)])

        # Also cover duplicate-id non-streaming assistant where block 0 is text and block 1 is tool_use with stop_reason="tool_use"
        nonstream_dup_frames: list[dict[str, object]] = [
            {"type": "assistant", "session_id": _C2_HOLDER_SID, "parent_tool_use_id": None, "message": {
                "id": "msg_ns_dup", "type": "message", "role": "assistant", "model": _C2_REAL_SONNET,
                "content": [{"type": "text", "text": "One moment."}],
                "usage": {"input_tokens": 88, "output_tokens": 5},
            }},
            {"type": "assistant", "session_id": _C2_HOLDER_SID, "parent_tool_use_id": None, "message": {
                "id": "msg_ns_dup", "type": "message", "role": "assistant", "model": _C2_REAL_SONNET,
                "stop_reason": "tool_use",
                "content": [{"type": "tool_use", "id": "tu_dup", "name": "mcp__opencode__read", "input": {}}],
                "usage": {"input_tokens": 88, "output_tokens": 21},
            }},
            streaming_tool_frames[7],
        ]
        self.assertEqual(
            _run_tool_wait_scenario(child_frames=nonstream_dup_frames, query_cb=lambda rev: idle_final if rev else idle_entry),
            [({"usage": {"input_tokens": 88, "output_tokens": 21}}, True)],
        )

        # Positive D: run_subprocess_session end-to-end with real child process & sandbox EOF during tool wait!
        tool_wait_script = (
            "import json, sys, time\n"
            f"for fr in {json.dumps(streaming_tool_frames)!r}:\n"
            "    pass\n"
            f"frames = json.loads({json.dumps(streaming_tool_frames)!r})\n"
            "for line in sys.stdin:\n"
            "    msg = json.loads(line)\n"
            "    if msg.get('type') == 'user':\n"
            "        for fr in frames:\n"
            "            sys.stdout.write(json.dumps(fr) + '\\n')\n"
            "        sys.stdout.flush()\n"
            "        time.sleep(30)\n"
        )
        s_in_r, s_in_w = os.pipe()
        s_out_r, s_out_w = os.pipe()
        proc_tw = subprocess.Popen(
            [sys.executable, "-u", "-c", tool_wait_script],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        tw_settles: list[tuple[dict[str, object], bool]] = []
        revoke_seen: list[bool] = []

        def _tw_snap(rev: bool):
            revoke_seen.append(rev)
            return idle_final if rev else idle_entry

        def _close_sbox_on_tool() -> None:
            buf = b""
            while b'"tools/call"' not in buf:
                chunk = os.read(s_out_r, 65_536)
                if not chunk:
                    break
                buf += chunk
            os.close(s_in_w)

        import threading as _th
        closer = _th.Thread(target=_close_sbox_on_tool, daemon=True)
        closer.start()
        try:
            os.write(s_in_w, _c2_user_line("read .env"))
            h_tw = t2c_holder.ClaudeT2cHolder(
                _c2_holder_config(tools_enabled=True, exit_after_normal_result=True),
                on_turn_settle=lambda res, ok: tw_settles.append((dict(res), ok)),
                query_egress_snapshot=_tw_snap,
            )
            h_tw._init_done = h_tw._expect_opencode_mcp = True
            h_tw._correlator.mark_init_predicate_passed(tools=frozenset({"read"}), manifest_tools=None)
            out_tw = h_tw.run_subprocess_session(proc_tw, sandbox_rfd=s_in_r, sandbox_wfd=s_out_w)
            os.close(s_out_w)
            closer.join(timeout=3.0)
        finally:
            os.close(s_in_r)
            os.close(s_out_r)
        self.assertEqual(out_tw.exit_reason, "sandbox_closed")
        self.assertEqual(revoke_seen, [False, True])
        self.assertEqual(tw_settles, [({"usage": {"input_tokens": 120, "output_tokens": 42}}, True)])

        # 3. ADVERSARIAL NEGATIVE MATRIX: every single breach MUST stay ambiguous (upstream_completed=False)!
        from dataclasses import replace as _dc_replace

        # (a)-(f) Egress bridge anomalies
        for label, cb in (
            ("keepalive_c2u_byte", lambda rev: _dc_replace(idle_final, c2u_bytes=501) if rev else idle_entry),
            ("new_conn_started", lambda rev: _dc_replace(idle_final, conns_started_seq=2) if rev else idle_entry),
            ("bg_u2c_streaming", lambda rev: _dc_replace(idle_final, u2c_bytes=1201) if rev else idle_entry),
            ("entry_awaiting_reply", lambda rev: idle_final if rev else _dc_replace(idle_entry, awaiting_reply_conns=1)),
            ("entry_active_handshake", lambda rev: idle_final if rev else _dc_replace(idle_entry, active_handshakes=1)),
            ("entry_pending_bytes", lambda rev: idle_final if rev else _dc_replace(idle_entry, pending_to_upstream=1)),
            ("entry_pending_to_client", lambda rev: idle_final if rev else _dc_replace(idle_entry, pending_to_client=1)),
            ("workers_not_drained", lambda rev: _dc_replace(idle_final, workers_drained=False) if rev else idle_entry),
            ("no_bridge_callback", None),
            ("bridge_returns_none_on_revoke", lambda rev: None if rev else idle_entry),
            ("bridge_raises_oserror", lambda _rev: (_ for _ in ()).throw(OSError("ctl gone"))),
        ):
            with self.subTest(bridge_case=label):
                self.assertEqual(
                    _run_tool_wait_scenario(child_frames=streaming_tool_frames, query_cb=cb),
                    [({}, False)],
                )

        # (g) Tool result already handed to Claude (even with a 2nd parallel tools/call still open!)
        two_tools = [*streaming_tool_frames, {
            "type": "control_request", "request_id": "tc_perm_2", "request": {
                "subtype": "mcp_message", "server_name": "opencode",
                "message": {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "read", "arguments": {}}},
            },
        }]
        tool_reply = {"type": "control_response", "response": {
            "subtype": "success", "request_id": "tc_perm_1", "response": {
                "mcp_response": {"jsonrpc": "2.0", "id": 7, "result": {"content": [{"type": "text", "text": "ok"}], "isError": False}},
            },
        }}
        self.assertEqual(
            _run_tool_wait_scenario(
                child_frames=two_tools,
                extra_sandbox_frames=[tool_reply],
                query_cb=lambda rev: idle_final if rev else idle_entry,
            ),
            [({}, False)],
        )

        # (h) priority="next" user frame written to Claude during tool wait -> HOLD
        self.assertEqual(
            _run_tool_wait_scenario(
                child_frames=streaming_tool_frames,
                extra_sandbox_frames=[json.loads(_c2_user_line("extra", priority="next").decode("utf-8"))],
                query_cb=lambda rev: idle_final if rev else idle_entry,
            ),
            [({}, False)],
        )

        # (i) control_cancel_request or interrupt sent during tool wait -> HOLD
        for extra_ctrl in (
            {"type": "control_cancel_request", "request_id": "tc_perm_1"},
            {"type": "control_request", "request_id": "int-tw", "request": {"subtype": "interrupt"}},
        ):
            self.assertEqual(
                _run_tool_wait_scenario(
                    child_frames=streaming_tool_frames,
                    extra_sandbox_frames=[extra_ctrl],
                    query_cb=lambda rev: idle_final if rev else idle_entry,
                ),
                [({}, False)],
            )

        # (j) Incomplete assistant message: missing message_stop, wrong stop_reason, non-streaming missing stop_reason, or new msg_id
        for bad_label, bad_frames in (
            ("missing_message_stop", [f for f in streaming_tool_frames if f.get("event", {}).get("type") != "message_stop"]),
            ("wrong_stop_reason", [
                ({**f, "event": {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 42}}}
                 if f.get("event", {}).get("type") == "message_delta" else f)
                for f in streaming_tool_frames
            ]),
            ("nonstream_without_tool_stop", [
                {"type": "assistant", "session_id": _C2_HOLDER_SID, "parent_tool_use_id": None, "message": {
                    "id": "msg_partial", "type": "message", "role": "assistant", "model": _C2_REAL_SONNET,
                    "content": [{"type": "tool_use", "id": "tu_p", "name": "mcp__opencode__read", "input": {}}],
                    "usage": {"input_tokens": 88, "output_tokens": 1},
                }},
                streaming_tool_frames[7],
            ]),
            ("second_assistant_new_msg_id", [
                *streaming_tool_frames,
                {"type": "assistant", "session_id": _C2_HOLDER_SID, "parent_tool_use_id": None, "message": {
                    "id": "msg_tw_2", "type": "message", "role": "assistant", "model": _C2_REAL_SONNET,
                    "content": [{"type": "text", "text": "next step"}],
                    "usage": {"input_tokens": 130, "output_tokens": 2},
                }},
            ]),
        ):
            with self.subTest(bad_assistant=bad_label):
                self.assertEqual(
                    _run_tool_wait_scenario(child_frames=bad_frames, query_cb=lambda rev: idle_final if rev else idle_entry),
                    [({}, False)],
                )

        # (k) No open tools/call, expired tools/call, non-sandbox_closed exit, or queued to_child bytes -> HOLD
        self.assertEqual(
            _run_tool_wait_scenario(child_frames=streaming_tool_frames[:-1], query_cb=lambda rev: idle_final if rev else idle_entry),
            [({}, False)],
        )
        self.assertEqual(
            _run_tool_wait_scenario(
                child_frames=streaming_tool_frames,
                query_cb=lambda rev: idle_final if rev else idle_entry,
                advance_clock_after_tool=10_000.0,
            ),
            [({}, False)],
        )
        self.assertEqual(
            _run_tool_wait_scenario(
                child_frames=streaming_tool_frames,
                query_cb=lambda rev: idle_final if rev else idle_entry,
                exit_mode="child_exited",
            ),
            [({}, False)],
        )
        self.assertEqual(
            _run_tool_wait_scenario(
                child_frames=streaming_tool_frames,
                query_cb=lambda rev: idle_final if rev else idle_entry,
                queued_to_child=b"pending\n",
            ),
            [({}, False)],
        )

        # (l) Subagent frames (parent_tool_use_id != None) must NOT overwrite _last_step_usage, must NOT clear
        #     handed_tool_result, and MUST disqualify tool-wait EOF settlement for the turn!
        sub_msg_start = {
            "type": "stream_event", "session_id": _C2_HOLDER_SID, "parent_tool_use_id": "tu_sub",
            "event": {"type": "message_start", "message": {
                "id": "msg_sub_1", "type": "message", "role": "assistant", "model": _C2_REAL_SONNET,
                "content": [], "usage": {"input_tokens": 5, "output_tokens": 1},
            }},
        }
        sub_assistant = {
            "type": "assistant", "session_id": _C2_HOLDER_SID, "parent_tool_use_id": "tu_sub",
            "message": {
                "id": "msg_sub_1", "type": "message", "role": "assistant", "model": _C2_REAL_SONNET,
                "content": [{"type": "text", "text": "subagent"}],
                "usage": {"input_tokens": 5, "output_tokens": 2},
            },
        }
        self.assertEqual(
            _run_tool_wait_scenario(
                child_frames=[streaming_tool_frames[0], sub_msg_start, sub_assistant, *streaming_tool_frames[1:]],
                query_cb=lambda rev: idle_final if rev else idle_entry,
            ),
            [({}, False)],
        )
        # Verify non-top-level message_start never overwrites top-level _last_step_usage or clears handed_tool_result
        h_sub = t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=True, exit_after_normal_result=True))
        cs, ss = [], []
        _c2_handshake_primary(h_sub, cs, ss)
        h_sub.process_sandbox_line(_c2_user_line("sub check"), write_child=cs.append, write_sandbox=ss.append)
        h_sub.process_child_line(t2c_protocol.encode_t2c_line(streaming_tool_frames[0]), write_child=cs.append, write_sandbox=ss.append)
        h_sub._tool_result_handed_to_child = True
        h_sub.process_child_line(t2c_protocol.encode_t2c_line(sub_msg_start), write_child=cs.append, write_sandbox=ss.append)
        h_sub.process_child_line(t2c_protocol.encode_t2c_line(sub_assistant), write_child=cs.append, write_sandbox=ss.append)
        self.assertEqual(h_sub._last_step_usage, (120, 1))
        self.assertTrue(h_sub._tool_result_handed_to_child)
        self.assertTrue(h_sub._turn_disqualified_tool_wait_eof)

        # (m) Non-mcp__opencode__* tool_use block (stream_event or mixed assistant) MUST disqualify tool-wait EOF!
        mixed_assistant_frame = {
            "type": "assistant", "session_id": _C2_HOLDER_SID, "parent_tool_use_id": None,
            "message": {
                "id": "msg_mix", "type": "message", "role": "assistant", "model": _C2_REAL_SONNET,
                "stop_reason": "tool_use",
                "content": [
                    {"type": "tool_use", "id": "tu_m1", "name": "mcp__opencode__read", "input": {}},
                    {"type": "tool_use", "id": "tu_m2", "name": "Agent", "input": {}},
                ],
                "usage": {"input_tokens": 90, "output_tokens": 20},
            },
        }
        non_mcp_stream_frame = {
            "type": "stream_event", "session_id": _C2_HOLDER_SID, "parent_tool_use_id": None,
            "event": {"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": "tu_nm", "name": "Agent", "input": {}}},
        }
        self.assertEqual(t2c_holder._classify_frame_tool_uses(mixed_assistant_frame), (True, True))
        self.assertFalse(t2c_holder._frame_starts_opencode_tool_use(mixed_assistant_frame))
        self.assertEqual(t2c_holder._classify_frame_tool_uses(non_mcp_stream_frame), (False, True))
        h_mix = t2c_holder.ClaudeT2cHolder(
            _c2_holder_config(tools_enabled=True, exit_after_normal_result=True),
            query_egress_snapshot=lambda rev: idle_final if rev else idle_entry,
        )
        cm, sm = [], []
        _c2_handshake_primary(h_mix, cm, sm)
        h_mix.process_sandbox_line(_c2_user_line("mix"), write_child=cm.append, write_sandbox=sm.append)
        h_mix._observe_post_init_step_frame(mixed_assistant_frame)
        self.assertTrue(h_mix._turn_disqualified_tool_wait_eof)
        self.assertFalse(h_mix._step_assistant_complete)

        # (n) An error assistant without usage still invalidates the completed step snapshot.
        err_assistant = {
            "type": "assistant", "session_id": _C2_HOLDER_SID, "parent_tool_use_id": None,
            "error": "rate_limit",
            "message": {
                "id": "msg_tw_err", "type": "message", "role": "assistant", "model": _C2_REAL_SONNET,
                "content": [{"type": "text", "text": "err"}],
                "usage": {"input_tokens": 0, "output_tokens": 0},
            },
        }
        self.assertEqual(
            _run_tool_wait_scenario(
                child_frames=[*streaming_tool_frames, err_assistant],
                query_cb=lambda rev: idle_final if rev else idle_entry,
            ),
            [({}, False)],
        )

        # (o) Both calls stay in the open claim and their final usage is charged.
        step2_entry = _dc_replace(idle_entry, c2u_bytes=900, u2c_bytes=2100)
        step2_final = _dc_replace(idle_final, c2u_bytes=900, u2c_bytes=2100)
        step2_stream_frames: list[dict[str, object]] = [
            {"type": "stream_event", "session_id": _C2_HOLDER_SID, "parent_tool_use_id": None, "event": {
                "type": "message_start", "message": {
                    "id": "msg_tw_step2", "type": "message", "role": "assistant", "model": _C2_REAL_SONNET,
                    "content": [], "usage": {"input_tokens": 240, "output_tokens": 1},
                },
            }},
            {"type": "stream_event", "session_id": _C2_HOLDER_SID, "parent_tool_use_id": None, "event": {
                "type": "content_block_start", "index": 0,
                "content_block": {"type": "tool_use", "id": "tu_s2", "name": "mcp__opencode__read", "input": {}},
            }},
            {"type": "assistant", "session_id": _C2_HOLDER_SID, "parent_tool_use_id": None, "message": {
                "id": "msg_tw_step2", "type": "message", "role": "assistant", "model": _C2_REAL_SONNET,
                "content": [{"type": "tool_use", "id": "tu_s2", "name": "mcp__opencode__read", "input": {"file": "b.txt"}}],
                "usage": {"input_tokens": 240, "output_tokens": 12},
            }},
            {"type": "stream_event", "session_id": _C2_HOLDER_SID, "parent_tool_use_id": None, "event": {
                "type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 55},
            }},
            {"type": "stream_event", "session_id": _C2_HOLDER_SID, "parent_tool_use_id": None, "event": {"type": "message_stop"}},
            {"type": "control_request", "request_id": "tc_perm_s2", "request": {
                "subtype": "mcp_message", "server_name": "opencode",
                "message": {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "read", "arguments": {}}},
            }},
        ]
        step2_nonstream_frames: list[dict[str, object]] = [
            {"type": "assistant", "session_id": _C2_HOLDER_SID, "parent_tool_use_id": None, "message": {
                "id": "msg_ns_step2", "type": "message", "role": "assistant", "model": _C2_REAL_SONNET,
                "stop_reason": "tool_use",
                "content": [{"type": "tool_use", "id": "tu_ns2", "name": "mcp__opencode__read", "input": {}}],
                "usage": {"input_tokens": 260, "output_tokens": 33},
            }},
            {"type": "control_request", "request_id": "tc_perm_s2", "request": {
                "subtype": "mcp_message", "server_name": "opencode",
                "message": {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "read", "arguments": {}}},
            }},
        ]
        for step2_label, step1_fr, step2_fr, expected_usage in (
            ("streaming_step2", streaming_tool_frames, step2_stream_frames, {"input_tokens": 360, "output_tokens": 97}),
            ("nonstreaming_step2", nonstream_frames, step2_nonstream_frames, {"input_tokens": 348, "output_tokens": 52}),
        ):
            with self.subTest(multi_step=step2_label):
                snaps_ms = iter([idle_entry, step2_entry, step2_final])
                settles_ms: list[tuple[dict[str, object], bool]] = []
                h_ms = t2c_holder.ClaudeT2cHolder(
                    _c2_holder_config(tools_enabled=True, exit_after_normal_result=True),
                    clock=lambda: 200.0,
                    on_turn_settle=lambda res, ok: settles_ms.append((dict(res), ok)),
                    query_egress_snapshot=lambda _rev: next(snaps_ms),
                )
                c_ms, s_ms = [], []
                _c2_handshake_primary(h_ms, c_ms, s_ms)
                h_ms.process_sandbox_line(_c2_user_line("two step"), write_child=c_ms.append, write_sandbox=s_ms.append)
                for fr in step1_fr:
                    h_ms.process_child_line(t2c_protocol.encode_t2c_line(fr), write_child=c_ms.append, write_sandbox=s_ms.append)
                h_ms.process_sandbox_line(t2c_protocol.encode_t2c_line(tool_reply), write_child=c_ms.append, write_sandbox=s_ms.append)
                for fr in step2_fr:
                    h_ms.process_child_line(t2c_protocol.encode_t2c_line(fr), write_child=c_ms.append, write_sandbox=s_ms.append)
                io_ms = t2c_holder._LoopIO(0, 1, 2, 3, 4, started_at=200.0, last_tick_at=200.0)
                h_ms._outcome.exit_reason = "sandbox_closed"
                u_ms = h_ms._verify_and_freeze_tool_wait_settlement(io_ms)
                self.assertIsNotNone(u_ms)
                assert u_ms is not None
                h_ms._settle_open_claim_known(u_ms)
                self.assertEqual(settles_ms, [({"usage": expected_usage}, True)])

        # 4. Busy refusal message wording matches exact user-facing guidance
        expected_busy = (
            "Claude is busy with another answer; only one can run at a time, including subagents. "
            "If you stopped at a permission question, send a message in that conversation or wait up to 5 minutes."
        )
        self.assertEqual(t2c_accounting.format_spawn_busy_message("claude_profile_busy"), expected_busy)
        self.assertEqual(t2c_accounting.format_spawn_busy_message("spawn_queue_timeout"), expected_busy)

        # Cover _settle_open_claim_known when on_turn_settle is None
        h_nocb = t2c_holder.ClaudeT2cHolder(_c2_holder_config(tools_enabled=True))
        h_nocb._turn_claim_open = True
        h_nocb._settle_open_claim_known((10, 5))
        self.assertFalse(h_nocb._turn_claim_open)
        self.assertEqual(h_nocb._outcome.turns_settled, 1)
