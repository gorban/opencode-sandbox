"""Prereview protocol checks using synthetic in-memory messages."""

from hashlib import sha256
from http.client import HTTPResponse
import io
import json
import time
import unittest

from e2e import claude_named_text_child as child
from oc_claude import t2c_accounting, t2c_profiles, t2c_session_adapter
from oc_claude import t2c_correlator as t2c_corr
from oc_claude import t2c_launch as t2c_launch
from oc_claude import t2c_protocol as t2c_proto
from oc_claude import text_protocol as wire
from oc_openai.session_protocol import RequestRefused
from oc_providers import claude_effort
from tests.fixtures.seccomp_profile import guard_real_accounts

setUpModule = guard_real_accounts


MODEL = "claude-fixture"
SESSION = "1" * 32
CHALLENGE = "2" * 32
TOKEN = "synthetic-worker-token"
PORT = 8401
PROFILE = "fixture-profile"
ACCOUNT = "fixture-account"
INSTRUCTIONS = "Pinned stock startup instructions in the unit fixture."
TEXT = "Summarize this local Unicode sample. ☀"


def _request(body, *, token=TOKEN):
    encoded = json.dumps(body).encode("utf-8")
    return _request_bytes(encoded, token=token)


def _request_bytes(encoded, *, token=TOKEN):
    return (
        "POST /v1/responses HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{PORT}\r\n"
        f"Authorization: Bearer {token}\r\n"
        "Content-Type: application/json\r\n"
        f"Content-Length: {len(encoded)}\r\n\r\n"
    ).encode("ascii") + encoded


def _lower(raw):
    return wire.lower_stock_request(
        raw, token=TOKEN, port=PORT, model=MODEL,
        instructions_digest=sha256(INSTRUCTIONS.encode()).hexdigest(), stock_output_limit=16384,
    )


def _body(text=TEXT):
    return {
        "model": MODEL, "store": False, "stream": True, "instructions": INSTRUCTIONS,
        "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": text}]}],
        "max_output_tokens": 16384, "include": ["reasoning.encrypted_content"], "prompt_cache_key": "ses_measured",
    }


def _packet(text=TEXT):
    return wire.native_packet(text, session=SESSION, challenge=CHALLENGE, pipe_buf=4096)


def _child_output(stdin):
    output = io.BytesIO()
    status = child._exchange(
        io.BytesIO(stdin), output, session=SESSION, model=MODEL, profile=PROFILE, account=ACCOUNT,
    )
    return status, output.getvalue().splitlines(keepends=True)


def _ready(frame):
    wire.verify_ready(frame, session=SESSION, model=MODEL, profile=PROFILE, account=ACCOUNT)


def _result(frames):
    return wire.read_native_turn(
        frames, session=SESSION, challenge=CHALLENGE, model=MODEL, max_input=512, max_output=1024,
    )


def _frame_update(raw, **edits):
    return json.dumps({**json.loads(raw), **edits}).encode() + b"\n"


class _ReplySocket:
    def __init__(self, payload):
        self.stream = io.BytesIO(payload)

    def makefile(self, _mode):
        return self.stream


class NamedClaudeTextProtocolTests(unittest.TestCase):
    def test_translates_one_fresh_message_to_bounded_native_text_and_stock_sse(self):
        text = _lower(_request(_body()))
        packet = _packet(text)
        self.assertEqual(json.loads(packet), {
            "type": "user", "role": "user", "text": TEXT, "session": SESSION, "challenge": CHALLENGE,
        })
        status, (ready, *frames) = _child_output(packet)
        self.assertEqual(status, 0)
        _ready(ready)
        result = _result(frames)
        self.assertEqual(result.text, f"fixture: {TEXT}")
        self.assertEqual(result.terminal_digest, sha256(frames[-1]).hexdigest())
        response = HTTPResponse(_ReplySocket(wire.render_stock_reply(result, response_id=SESSION, model=MODEL)))
        response.begin()
        self.assertEqual(response.status, 200)
        self.assertEqual(response.getheader("Content-Type"), "text/event-stream")
        events = [
            json.loads(line.removeprefix(b"data: "))
            for line in response.read().splitlines()
            if line.startswith(b"data: ")
        ]
        self.assertEqual([event["type"] for event in events], [
            "response.created", "response.output_item.added", "response.content_part.added",
            "response.output_text.delta", "response.output_text.done", "response.content_part.done",
            "response.output_item.done", "response.completed",
        ])
        self.assertEqual(events[3]["delta"], result.text)
        completed = events[-1]["response"]
        self.assertEqual(completed["model"], MODEL)
        self.assertEqual(completed["output"], [events[-2]["item"]])
        self.assertEqual(completed["usage"]["total_tokens"], result.input_tokens + result.output_tokens)

    def test_stock_envelopes_outside_the_measured_shape_refuse(self):
        edits_examples = (
            {"instructions": "Generate a conversation title"}, {"instructions": "\ud800"},
            {"tools": []}, {"tools": [{"type": "web_search"}]}, {"tool_choice": "auto"},
            {"previous_response_id": "resp_replay"}, {"store": True}, {"stream": False},
            {"model": "claude-other"}, {"include": []}, {"max_output_tokens": 16383},
            {"max_output_tokens": 16384.0}, {"prompt_cache_key": "wrong-cache"},
        )
        for edits in edits_examples:
            with self.subTest(edits=edits):
                request = _request({**_body(), **edits})
                with self.assertRaises((wire.TextWireError, RequestRefused)):
                    _lower(request)

    def test_only_one_fresh_user_message_and_one_bounded_plain_text_part(self):
        original = _body()["input"]
        for change in (
            original * 2,
            [{**original[0], "role": "assistant"}],
            [{**original[0], "id": "replayed-message"}],
            [{**original[0], "content": original[0]["content"] * 2}],
            [{**original[0], "content": [{**original[0]["content"][0], "type": "input_image"}]}],
        ):
            request = _request({**_body(), "input": change})
            with self.assertRaises((wire.TextWireError, RequestRefused)):
                _lower(request)
        for prompt in ("", " ", "ab\0cd", "\ud800", "é" * 257):
            request = _request(_body(prompt))
            with self.assertRaises((wire.TextWireError, RequestRefused)):
                _lower(request)
        self.assertEqual(_lower(_request(_body("é" * 256))), "é" * 256)

    def test_stock_non_string_role_and_part_type_are_refused(self):
        for value in ([], {}, 1, None):
            for field in ("role", "part_type"):
                with self.subTest(field=field, value=value):
                    body = _body()
                    item = body["input"][0]
                    if field == "role":
                        item["role"] = value
                    else:
                        item["content"][0]["type"] = value
                    request = _request(body)
                    with self.assertRaises((wire.TextWireError, RequestRefused)):
                        _lower(request)

    def test_other_token_and_duplicate_json_refuse(self):
        wrong_token = _request(_body(), token="different-job-token")
        with self.assertRaises(RequestRefused):
            _lower(wrong_token)
        duplicate = b'{"store":true,' + json.dumps(_body()).encode("utf-8")[1:]
        duplicate_request = _request_bytes(duplicate)
        with self.assertRaises((wire.TextWireError, RequestRefused)):
            _lower(duplicate_request)
        utf16_request = _request_bytes(json.dumps(_body()).encode("utf-16"))
        with self.assertRaises(wire.TextWireError):
            _lower(utf16_request)
        body = {**_body(), "extra": "x" * (32 * 1024)}
        oversized_request = _request(body)
        with self.assertRaises(wire.TextWireError):
            _lower(oversized_request)

    def test_fake_child_requires_one_packet_followed_by_eof(self):
        status, (ready,) = _child_output(_packet() * 2)
        self.assertEqual(status, 1)
        _ready(ready)
        with self.assertRaises(wire.TextWireError):
            wire.native_packet(TEXT, session=SESSION, challenge=CHALLENGE, pipe_buf=16)

    def test_fake_child_refuses_duplicate_packet_fields(self):
        for extra in (b'"role":"user",', b'"role":"assistant",', b'"text":"discarded",'):
            with self.subTest(extra=extra):
                status, frames = _child_output(b"{" + extra + _packet()[1:])
                self.assertEqual(status, 1)
                self.assertEqual(len(frames), 1)
                _ready(frames[0])

    def test_native_stdout_requires_exactly_one_line_per_frame(self):
        _, (ready, delta, terminal) = _child_output(_packet())
        pretty_ready = json.dumps(json.loads(ready), indent=2).encode() + b"\n"
        for kind, frame in (("pretty READY", pretty_ready), ("CRLF READY", ready[:-1] + b"\r\n")):
            with self.subTest(kind=kind), self.assertRaises(wire.TextWireError):
                _ready(frame)
        for index, raw in enumerate((delta, terminal)):
            with self.subTest(frame=json.loads(raw)["type"]):
                frames = [delta, terminal]
                frames[index] = json.dumps(json.loads(raw), indent=2).encode() + b"\n"
                with self.assertRaises(wire.TextWireError):
                    _result(frames)
        self.assertEqual(_result(_child_output(_packet("one\ntwo"))[1][1:]).text, "fixture: one\ntwo")

    def test_ready_requires_the_exact_model_profile_and_empty_tool_inventory(self):
        _, (ready, *_) = _child_output(_packet())
        for edits in (
            {"session": "3" * 32}, {"model": "alternate"}, {"profile": "wrong"},
            {"account": "wrong"}, {"hooks": ["unexpected"]}, {"tools": ["unexpected"]}, {"mcp": ["unexpected"]},
        ):
            frame = _frame_update(ready, **edits)
            with self.assertRaises(wire.TextWireError):
                _ready(frame)

    def test_native_uncertainty_yields_no_completed_reply(self):
        _, (_, delta, terminal) = _child_output(_packet())
        for frames in (
            [], [delta], [terminal], [delta, terminal, delta], [delta] * 17 + [terminal],
            [_frame_update(delta, text="é" * 2049), terminal],
            [_frame_update(delta, type="tool_call"), terminal],
            [_frame_update(delta, model="alternate"), terminal],
            [_frame_update(delta, challenge="3" * 32), terminal],
            [delta, _frame_update(terminal, model="alternate")],
            [delta, _frame_update(terminal, tool_calls=True)],
            [delta, _frame_update(terminal, tool_calls=1)],
            [delta, _frame_update(terminal, output_tokens=False)],
            [delta, _frame_update(terminal, input_tokens=513)],
            [delta, _frame_update(terminal, output_tokens=1025)],
            [delta, _frame_update(terminal, output_tokens=1.5)],
            [delta, b'{"type":"result","type":"result"}\n'],
        ):
            with self.assertRaises(wire.TextWireError):
                _result(frames)


import base64
from unittest import mock


_T2C_UUID_A = "3d27398f-65fc-4af1-a0ca-bba0278db71d"
_T2C_UUID_B = "8672988d-e53f-41e8-bc86-696048ae5478"
_T2C_OPAQUE_WORK = "oc-claude-work-sonnet46"
_T2C_OPAQUE_OPUS = "oc-claude-work-opus46"
_T2C_REAL_SONNET = "claude-sonnet-4-6"
_T2C_REAL_OPUS = "claude-opus-4-6"
_T2C_MODELS = {_T2C_OPAQUE_WORK: _T2C_REAL_SONNET, _T2C_OPAQUE_OPUS: _T2C_REAL_OPUS}
_T2C_SUPPORTED_EFFORTS = ("low", "medium", "high", "max")
_T2C_PNG_B64 = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16).decode("ascii")
_T2C_JPG_B64 = base64.b64encode(b"\xff\xd8\xff\xe0" + b"\x00" * 16).decode("ascii")
_T2C_GIF_B64 = base64.b64encode(b"GIF89a" + b"\x00" * 16).decode("ascii")
_T2C_WEBP_B64 = base64.b64encode(b"RIFF\x00\x00\x00\x00WEBP" + b"\x00" * 8).decode("ascii")
_T2C_PDF_B64 = base64.b64encode(b"%PDF-1.4\n%%EOF\n").decode("ascii")


def _t2c_base_argv(*extra):
    return [
        "/run/oc-claude/shim",
        "--output-format", "stream-json",
        "--verbose",
        "--input-format", "stream-json",
        "--thinking=adaptive",
        "--thinking-display=summarized",
        f"--model={_T2C_OPAQUE_WORK}",
        "--allowedTools=mcp__opencode__*",
        "--tools=",
        "--setting-sources=",
        "--strict-mcp-config",
        "--permission-mode=dontAsk",
        "--include-partial-messages",
        f"--session-id={_T2C_UUID_A}",
        "--settings", '{"disableAllHooks":true}',
        *extra,
    ]


def _t2c_base_env(**extra):
    return {
        **t2c_launch.EXPECTED_SDK_ENV_CONSTANTS,
        "CLAUDE_CONFIG_DIR": t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR,
        "HOME": "/root",
        "PATH": "/usr/bin:/bin",
        **extra,
    }


def _t2c_sample_tool(name="read", schema=None, *, annotations=True, meta=True):
    tool = {
        "name": name,
        "description": "Read a file",
        "inputSchema": schema if schema is not None else {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    }
    if annotations:
        tool["annotations"] = {"readOnlyHint": False}
    if meta:
        tool["_meta"] = {"anthropic/alwaysLoad": True, "anthropic/maxResultSizeChars": 500000}
    return tool


def _t2c_primary_init(req_id="req_init_1", *, with_mcp=True, append="You are in OpenCode.\nAGENTS rules."):
    req = {
        "subtype": "initialize",
        "hooks": {
            "PreToolUse": [{"hookCallbackIds": ["hook_0"]}],
            "PostToolUse": [{"hookCallbackIds": ["hook_1"]}],
        },
        "appendSystemPrompt": append,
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
                "toolsListResult": {"tools": [_t2c_sample_tool("read")]},
            }
        }
    return {"type": "control_request", "request_id": req_id, "request": req}


class TestClaudeT2cLaunch(unittest.TestCase):
    def test_derive_host_workspace_path_valid_and_rejected(self):
        self.assertEqual(t2c_launch.derive_host_workspace_path(""), "/sandbox")
        self.assertEqual(t2c_launch.derive_host_workspace_path("proj/sub"), "/sandbox/proj/sub")
        self.assertEqual(
            t2c_launch.derive_host_workspace_path("proj", holder_mounts=["/run/oc-claude"]),
            "/sandbox/proj",
        )
        for bad in (123, "a\x00b", "a\x07b", "a\x7fb", "/abs", "trail/", "a//b", "../x", "a/./b", "a\ud800b", "a" * 260):
            with self.subTest(bad=bad), self.assertRaises(t2c_launch.T2cRefusal) as ctx:
                t2c_launch.derive_host_workspace_path(bad)
            self.assertEqual(ctx.exception.receipt()["field"], "cwd")
        for mount in ("/sandbox", "/sandbox/proj", "/sandbox/proj/sub", "/", "rel", "/bad\x00m"):
            with self.subTest(mount=mount), self.assertRaises(t2c_launch.T2cRefusal):
                t2c_launch.derive_host_workspace_path("proj", holder_mounts=[mount])
        with mock.patch.object(t2c_launch, "FORBIDDEN_WORKSPACE_PREFIXES", ("/sandbox",)):
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
                t2c_launch.derive_host_workspace_path("proj")
            self.assertEqual(ctx.exception.code, "workspace_cwd_forbidden_prefix")

    def test_validate_launch_inputs_valid_and_all_groups(self):
        parsed = t2c_launch.validate_launch_inputs(
            _t2c_base_argv("--effort=high", "--no-session-persistence"),
            "/sandbox/work",
            _t2c_base_env(CLAUDE_CODE_MAX_OUTPUT_TOKENS="8192", HTTP_PROXY="http://ignored", NO_PROXY="localhost"),
            expected_derived_cwd="/sandbox/work",
            allowed_opaque_models=_T2C_MODELS,
            model_supported_efforts={_T2C_REAL_SONNET: frozenset({"low", "high"})},
            model_max_output_tokens={_T2C_REAL_SONNET: 16384},
        )
        self.assertEqual(parsed.opaque_model_id, _T2C_OPAQUE_WORK)
        self.assertEqual(parsed.real_model_slug, _T2C_REAL_SONNET)
        self.assertEqual(parsed.effort, "high")
        self.assertEqual(parsed.max_output_tokens, 8192)
        self.assertEqual(parsed.session_alias, _T2C_UUID_A)
        self.assertTrue(parsed.include_partial_messages)
        self.assertTrue(parsed.no_session_persistence_requested)
        self.assertEqual(parsed.ignored_env_names, ("HTTP_PROXY", "NO_PROXY"))

        probe = t2c_launch.validate_launch_inputs(
            ["/run/oc-claude/shim", "--output-format=stream-json", "--no-session-persistence"],
            "/sandbox",
            _t2c_base_env(),
            expected_derived_cwd="/sandbox",
            allowed_opaque_models=_T2C_MODELS,
        )
        self.assertIsNone(probe.opaque_model_id)
        self.assertIsNone(probe.session_alias)
        self.assertFalse(probe.include_partial_messages)

    def test_launch_effort_uses_the_exact_model_and_preserves_output_limits(self):
        efforts_4_6 = (None, "low", "medium", "high", "max")
        models = (
            (_T2C_OPAQUE_WORK, _T2C_REAL_SONNET, efforts_4_6),
            (_T2C_OPAQUE_OPUS, _T2C_REAL_OPUS, efforts_4_6),
            ("oc-claude-work-sonnet56", "claude-sonnet-5-6", (None, "low", "medium", "high", "xhigh", "max")),
        )
        admitted = {opaque: real for opaque, real, _ in models}
        for opaque_model, real_model, efforts in models:
            for effort in efforts:
                with self.subTest(model=real_model, effort=effort):
                    args = ["/shim", f"--model={opaque_model}", "--settings", '{"disableAllHooks":true}']
                    if effort is not None:
                        args.extend(("--effort", effort))
                    launch = t2c_launch.validate_launch_inputs(
                        args, "/sandbox", _t2c_base_env(CLAUDE_CODE_MAX_OUTPUT_TOKENS="64000"),
                        expected_derived_cwd="/sandbox", allowed_opaque_models=admitted,
                    )
                    self.assertEqual(launch.real_model_slug, real_model)
                    self.assertEqual(launch.effort, effort)
                    holder_argv = t2c_launch.build_holder_argv(
                        launch, executable_path="/run/oc-claude-bin/claude", holder_session_id=_T2C_UUID_B,
                    )
                    effort_flags = [arg for arg in holder_argv if arg.startswith("--effort")]
                    self.assertEqual(effort_flags, [] if effort is None else [f"--effort={effort}"])
                    context, model_output = t2c_profiles.claude_reservation_limits(real_model)
                    holder_env = t2c_launch.build_holder_env(
                        pinned_bin_dir="/run/oc-claude-bin", claude_config_dir="/run/oc-holder/cfg",
                        home_dir="/run/oc-holder/home", tmp_dir="/run/oc-holder/tmp", runtime_dir="/run/oc-holder/rt",
                        max_output_tokens=launch.max_output_tokens, model_max_output=model_output,
                    )
                    self.assertEqual(holder_env["CLAUDE_CODE_MAX_OUTPUT_TOKENS"], "32768")
                    self.assertNotIn("CLAUDE_CODE_EFFORT_LEVEL", holder_env)
                    self.assertEqual(t2c_accounting.compute_claude_call_reservation(
                        context_window=context, requested_max_output=launch.max_output_tokens, model_max_output=model_output,
                    ), (context, 32_768, context + 32_768))

    def test_launch_refuses_effort_without_model_evidence(self):
        admitted = {**_T2C_MODELS, "preview": "claude-sonnet-4-6-preview"}
        sonnet_hint = "Allowed effort levels for Claude Sonnet 4.6 are low, medium, high, max."
        opus_hint = "Allowed effort levels for Claude Opus 4.6 are low, medium, high, max."
        default_hint = "No explicit Claude effort level is available. Choose Default."
        cases = (
            (_T2C_OPAQUE_WORK, "xhigh", "unsupported_effort_level", sonnet_hint),
            (_T2C_OPAQUE_OPUS, "xhigh", "unsupported_effort_level", opus_hint),
            ("preview", "low", "unsupported_effort_level", default_hint),
            (None, "low", "unsupported_effort_level", default_hint),
            (_T2C_OPAQUE_WORK, "sandbox-value", "invalid_effort_level", sonnet_hint),
            (_T2C_OPAQUE_WORK, "", "invalid_effort_level", sonnet_hint),
        )
        for model, effort, code, hint in cases:
            with self.subTest(model=model, effort=effort):
                args = ["/shim", f"--effort={effort}"]
                if model is not None:
                    args.append(f"--model={model}")
                with self.assertRaises(t2c_launch.T2cEffortLaunchRefusal) as error:
                    t2c_launch.validate_launch_inputs(
                        args, "/sandbox", _t2c_base_env(),
                        expected_derived_cwd="/sandbox", allowed_opaque_models=admitted,
                    )
                self.assertEqual(error.exception.receipt(), {
                    "code": code, "direction": "sandbox_to_holder", "message_type": "launch",
                    "subtype": "", "field": "effort", "refusal_class": "sandbox",
                })
                self.assertEqual(error.exception.model_slug, admitted.get(model))
                self.assertEqual(t2c_session_adapter._format_authenticated_refusal_message(error.exception), hint)

        default = t2c_launch.validate_launch_inputs(
            ["/shim", "--model=preview"], "/sandbox", _t2c_base_env(),
            expected_derived_cwd="/sandbox", allowed_opaque_models=admitted,
        )
        self.assertEqual(default.real_model_slug, "claude-sonnet-4-6-preview")
        self.assertIsNone(default.effort)

    def test_effort_refusal_with_no_display_name_lists_the_allowed_levels(self):
        self.assertEqual(
            claude_effort.format_effort_refusal(("low", "medium")),
            "Allowed Claude effort levels are low, medium.",
        )

    def test_validate_launch_inputs_rejects_tampering_and_disallowed_flags_env(self):
        for bad_cwd in (None, "/sandbox/other"):
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_launch.validate_launch_inputs(
                    _t2c_base_argv(), bad_cwd, _t2c_base_env(),
                    expected_derived_cwd="/sandbox/work", allowed_opaque_models=_T2C_MODELS,
                )
        bad_argvs = [
            [],
            [""],
            ["/shim", "positional"],
            ["/shim", "--resume=abc"],
            ["/shim", "--continue"],
            ["/shim", "--betas=x"],
            ["/shim", "--max-thinking-tokens=100"],
            ["/shim", "--verbose", "--verbose"],
            ["/shim", "--model"],
            ["/shim", "--model=default"],
            ["/shim", "--model=unknown-model"],
            ["/shim", f"--model={_T2C_OPAQUE_WORK}", f"--model={_T2C_OPAQUE_OPUS}"],
            ["/shim", f"--model={_T2C_OPAQUE_WORK}", "--effort=ultra"],
            ["/shim", f"--model={_T2C_OPAQUE_WORK}", "--effort=max"],
            ["/shim", "--session-id=not-a-uuid"],
            ["/shim", "--tools=Bash"],
            ["/shim", "--permission-mode=bypassPermissions"],
            ["/shim", "--settings", "not-json"],
            ["/shim", "--settings", '{"disableAllHooks":true,"disableAllHooks":false}'],
            ["/shim", "--settings", '{"disableAllHooks":NaN}'],
            ["/shim", "--settings", '{"disableAllHooks":1}'],
            ["/shim", "--settings", '{"disableAllHooks":false}'],
            ["/shim", "--settings", '{"disableAllHooks":true,"effortLevel":"high"}'],
            ["/shim", "--model", 123],
        ]
        for bad_argv in bad_argvs:
            with self.subTest(bad_argv=bad_argv), self.assertRaises(t2c_launch.T2cRefusal) as ctx:
                t2c_launch.validate_launch_inputs(
                    bad_argv, "/sandbox", _t2c_base_env(),
                    expected_derived_cwd="/sandbox",
                    allowed_opaque_models=_T2C_MODELS,
                    model_supported_efforts={_T2C_REAL_SONNET: frozenset({"low", "high"})},
                )
            self.assertEqual(ctx.exception.refusal_class, "sandbox")

        env_no_sdk = _t2c_base_env()
        del env_no_sdk["CLAUDE_AGENT_SDK_VERSION"]
        bad_sandbox_envs = [
            "not-a-dict",
            {1: "x"},
            {"CLAUDE_AGENT_SDK_VERSION": "0.3.301", "BAD\x00KEY": "1"},
            env_no_sdk,
            _t2c_base_env(CLAUDE_AGENT_SDK_VERSION="9.9.9"),
            _t2c_base_env(ENABLE_TOOL_SEARCH="true"),
            _t2c_base_env(CLAUDE_CODE_MAX_OUTPUT_TOKENS="0"),
            _t2c_base_env(CLAUDE_CODE_MAX_OUTPUT_TOKENS="1023"),
            _t2c_base_env(CLAUDE_CODE_MAX_OUTPUT_TOKENS="999999"),
            _t2c_base_env(CLAUDE_CONFIG_DIR="/tmp/evil"),
            _t2c_base_env(ANTHROPIC_API_KEY="sk-ant-test"),
            _t2c_base_env(ANTHROPIC_BASE_URL="https://evil.example"),
            _t2c_base_env(CLAUDE_CODE_USE_BEDROCK="1"),
            _t2c_base_env(CLAUDE_CODE_OAUTH_TOKEN="tok"),
            _t2c_base_env(CLAUDE_CODE_SIMPLE="1"),
            _t2c_base_env(CLAUDE_CODE_EFFORT_LEVEL="high"),
            _t2c_base_env(LD_PRELOAD="/tmp/a.so"),
        ]
        for bad_env in bad_sandbox_envs:
            with self.subTest(bad_env=bad_env), self.assertRaises(t2c_launch.T2cRefusal) as ctx:
                t2c_launch.validate_launch_inputs(
                    _t2c_base_argv(), "/sandbox", bad_env,
                    expected_derived_cwd="/sandbox", allowed_opaque_models=_T2C_MODELS,
                    model_max_output_tokens={_T2C_REAL_SONNET: 16384},
                )
            self.assertEqual(ctx.exception.refusal_class, "sandbox")

        # Point 3 ruling: ambient unlisted CLAUDE_*/MCP_*/MAX_THINKING_TOKENS/DISABLE_*/ENABLE_*
        # fail closed BEFORE spawn with 0 strikes (refusal_class="env") and message naming var only, never value.
        for var_name in ("CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS", "MCP_DEBUG", "MAX_THINKING_TOKENS", "DISABLE_CUSTOM", "ENABLE_CUSTOM"):
            secret_val = "secret-val-do-not-log"
            with self.subTest(var_name=var_name), self.assertRaises(t2c_launch.T2cRefusal) as ctx:
                t2c_launch.validate_launch_inputs(
                    _t2c_base_argv(), "/sandbox", _t2c_base_env(**{var_name: secret_val}),
                    expected_derived_cwd="/sandbox", allowed_opaque_models=_T2C_MODELS,
                )
            self.assertEqual(ctx.exception.refusal_class, "env")
            self.assertEqual(ctx.exception.field, var_name)
            self.assertIn(var_name, str(ctx.exception))
            self.assertNotIn(secret_val, str(ctx.exception))

    def test_build_holder_argv_env_output_cap_and_managed_settings(self):
        parsed = t2c_launch.validate_launch_inputs(
            _t2c_base_argv("--effort=medium"),
            "/sandbox",
            _t2c_base_env(),
            expected_derived_cwd="/sandbox",
            allowed_opaque_models=_T2C_MODELS,
        )
        argv = t2c_launch.build_holder_argv(
            parsed, executable_path="/run/oc-claude-bin/claude", holder_session_id=_T2C_UUID_B,
        )
        self.assertIn(f"--model={_T2C_REAL_SONNET}", argv)
        self.assertIn("--effort=medium", argv)
        self.assertIn("--disable-slash-commands", argv)
        self.assertIn("--permission-mode=default", argv)
        self.assertNotIn("--permission-mode=dontAsk", argv)
        self.assertIn("--no-session-persistence", argv)
        self.assertIn(f"--session-id={_T2C_UUID_B}", argv)
        self.assertNotIn(_T2C_UUID_A, " ".join(argv))

        probe = t2c_launch.validate_launch_inputs(
            ["/shim", "--no-session-persistence"], "/sandbox", _t2c_base_env(),
            expected_derived_cwd="/sandbox", allowed_opaque_models=_T2C_MODELS,
        )
        probe_argv = t2c_launch.build_holder_argv(
            probe, executable_path="/run/oc-claude-bin/claude", holder_session_id=_T2C_UUID_B,
        )
        self.assertFalse(probe.include_partial_messages)
        self.assertIn("--include-partial-messages", probe_argv)
        self.assertIn("--disable-slash-commands", probe_argv)
        self.assertNotIn("--model=", " ".join(probe_argv))
        self.assertFalse(any(arg.startswith("--effort") for arg in probe_argv))

        for bad_exec, bad_sid in (
            ("relative", _T2C_UUID_B),
            ("/bin/claude", "bad-uuid"),
            ("/bin/claude", _T2C_UUID_A),
        ):
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_launch.build_holder_argv(parsed, executable_path=bad_exec, holder_session_id=bad_sid)

        self.assertEqual(t2c_launch.resolve_effective_output_tokens(None, model_max_output=64000), 32768)
        self.assertEqual(t2c_launch.resolve_effective_output_tokens(8192, model_max_output=64000), 8192)
        self.assertEqual(t2c_launch.resolve_effective_output_tokens(50000, model_max_output=64000), 32768)
        self.assertEqual(t2c_launch.resolve_effective_output_tokens(32768, model_max_output=16384), 16384)
        for bad_args in (
            (0, 32768, 32768),
            (True, 32768, 32768),
            (None, 0, 32768),
            (None, 32768, 0),
        ):
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_launch.resolve_effective_output_tokens(
                    bad_args[0], model_max_output=bad_args[1], reserved_cap=bad_args[2],
                )

        env = t2c_launch.build_holder_env(
            pinned_bin_dir="/run/oc-claude-bin",
            claude_config_dir="/run/oc-holder/cfg",
            home_dir="/run/oc-holder/home",
            tmp_dir="/run/oc-holder/tmp",
            runtime_dir="/run/oc-holder/rt",
            max_output_tokens=None,
            model_max_output=64000,
        )
        self.assertEqual(env["CLAUDE_CODE_MAX_OUTPUT_TOKENS"], "32768")
        self.assertEqual(env["CLAUDE_CODE_DISABLE_FILE_MENTIONS"], "1")
        self.assertFalse(any(k.startswith("ANTHROPIC_") for k in env))
        with self.assertRaises(t2c_launch.T2cRefusal):
            t2c_launch.build_holder_env(
                pinned_bin_dir="relative", claude_config_dir="/a", home_dir="/b", tmp_dir="/c", runtime_dir="/d",
            )
        ms = t2c_launch.managed_settings_payload()
        self.assertEqual(ms["crossSessionInbound"], "refuse")
        self.assertEqual(ms["forceLoginMethod"], "claudeai")
        self.assertEqual(ms["permissions"], {"deny": ["SendMessage", "ListAgents"]})
        self.assertEqual(ms["sandbox"], {"bwrapPath": "/usr/bin/bwrap"})
        self.assertEqual(ms["extraKnownMarketplaces"], {})
        self.assertEqual(ms["strictKnownMarketplaces"], [])
        expected_plugins = {
            "cc-plugin-agents-md": False,
            "cc-plugin-agents-md@builtin": False,
            "cc-plugin-flag": False,
            "cc-plugin-flag@builtin": False,
            "cc-plugin-flag-gate": False,
            "cc-plugin-flag-gate@builtin": False,
            "cc-plugin-plugin-authoring": False,
            "cc-plugin-plugin-authoring@builtin": False,
            "cc-plugin-privacy": False,
            "cc-plugin-privacy@builtin": False,
            "cc-plugin-sec-default": False,
            "cc-plugin-sec-default@builtin": False,
            "cc-plugin-verbs": False,
            "cc-plugin-verbs@builtin": False,
        }
        self.assertEqual(ms["enabledPlugins"], expected_plugins)
        ms["sandbox"]["bwrapPath"] = "/tmp/mutated"
        ms["enabledPlugins"]["cc-plugin-flag"] = True
        ms["extraKnownMarketplaces"]["evil"] = {"source": "git"}
        ms["strictKnownMarketplaces"].append("evil")
        fresh_ms = t2c_launch.managed_settings_payload()
        self.assertEqual(fresh_ms["sandbox"], {"bwrapPath": "/usr/bin/bwrap"})
        self.assertEqual(fresh_ms["enabledPlugins"], expected_plugins)
        self.assertEqual(fresh_ms["extraKnownMarketplaces"], {})
        self.assertEqual(fresh_ms["strictKnownMarketplaces"], [])


class TestClaudeT2cProtocol(unittest.TestCase):
    def test_decode_encode_parser_differential_hardening(self):
        frame = t2c_proto.decode_t2c_line(b'{"type":"keep_alive"}\n')
        self.assertEqual(frame, {"type": "keep_alive"})
        self.assertEqual(t2c_proto.encode_t2c_line(frame), b'{"type":"keep_alive"}\n')
        self.assertEqual(t2c_proto.decode_t2c_line(b'{"type":"keep_alive"}'), frame)
        self.assertEqual(t2c_proto.decode_t2c_line(b'{"a":1,"b":[1,{"c":2}]}\n')["a"], 1)

        nested_ok: object = {"a": 1}
        for _ in range(30):
            nested_ok = [nested_ok]
        self.assertEqual(type(t2c_proto.decode_t2c_line(json.dumps({"x": nested_ok}).encode() + b"\n")), dict)

        nested_bad: object = {"a": 1}
        for _ in range(34):
            nested_bad = [nested_bad]
        for raw, direction in (
            ("not-bytes", "sandbox_to_holder"),
            (b"", "sandbox_to_holder"),
            (b"{" + b" " * 100 + b"}\n", "sandbox_to_holder"),
            (b"\n", "sandbox_to_holder"),
            (b'{"a":1}\r\n', "sandbox_to_holder"),
            (b'{"a":1}\n{"b":2}\n', "sandbox_to_holder"),
            (b'{"a":1,"a":2}\n', "sandbox_to_holder"),
            (b'{"a":NaN}\n', "sandbox_to_holder"),
            (b'{"a":Infinity}\n', "holder_to_sandbox"),
            (b'{"a":"\xed\xa0\x80"}\n', "sandbox_to_holder"),
            (b'{"k\\ud800":1}\n', "sandbox_to_holder"),
            (b'{"k\\udfff":1}\n', "holder_to_sandbox"),
            (b"[]\n", "sandbox_to_holder"),
            (json.dumps({"x": nested_bad}).encode() + b"\n", "holder_to_sandbox"),
        ):
            with self.subTest(raw=raw), self.assertRaises(t2c_launch.T2cRefusal):
                t2c_proto.decode_t2c_line(raw, direction=direction, max_bytes=80 if raw == b"{" + b" " * 100 + b"}\n" else t2c_proto.MAX_LINE_BYTES)

        # claude-lone-surrogates-20261223 + agy-review ruling:
        # Lone UTF-16 surrogates in string VALUES become U+FFFD (no crash, no refusal, no strike);
        # valid surrogate pairs stay intact; lone surrogates in object KEYS or IDs are refused.
        decoded_tool = t2c_proto.decode_t2c_line(
            b'{"type":"control_response","response":{"subtype":"success","request_id":"tc1","response":{"mcp_response":{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"hi \\ud83d"}],"isError":false}}}}}\n',
            direction="sandbox_to_holder",
        )
        self.assertEqual(
            decoded_tool["response"]["response"]["mcp_response"]["result"]["content"][0]["text"],
            "hi \ufffd",
        )
        valid_pair = t2c_proto.decode_t2c_line(b'{"text":"ok \\ud83d\\ude00","arr":["end\\ud83d"]}\n', direction="holder_to_sandbox")
        self.assertEqual(valid_pair["text"], "ok \U0001f600")
        self.assertEqual(valid_pair["arr"], ["end\ufffd"])
        bad_req_id = t2c_proto.decode_t2c_line(
            b'{"type":"control_request","request_id":"r\\ud800","request":{"subtype":"interrupt"}}\n',
            direction="sandbox_to_holder",
        )
        with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
            t2c_proto.validate_sandbox_control_request(
                bad_req_id, allowed_opaque_models=_T2C_MODELS, supported_efforts=_T2C_SUPPORTED_EFFORTS,
            )
        self.assertEqual(ctx.exception.refusal_class, "sandbox")

    def test_prompt_sanitization_private_path_metadata_scrub_and_error_mapping(self):
        self.assertEqual(t2c_proto.sanitize_prompt_text("a\nb\tc\x07d", max_bytes=16, field="p"), "a\nb\tc?d")
        for bad in (123, "a\x00b", "x" * 20):
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_proto.sanitize_prompt_text(bad, max_bytes=10, field="p")
        paths = t2c_proto.HolderPrivatePaths(
            private_paths=("/run/oc-claude-holder/cfg-9a8b7c6d5e4f3a2b/", "/"),
            known_paths=("/etc/claude-code", "/opt/oc-claude-pinned/v2.1.257"),
            host_home="/home/alice/",
        )
        self.assertEqual(paths.private_paths, ("/run/oc-claude-holder/cfg-9a8b7c6d5e4f3a2b",))
        self.assertEqual(paths.host_home, "/home/alice")
        self.assertEqual(
            paths.scrub_metadata("err at /home/alice/secret and /etc/claude-code/managed-settings.json and /run/oc-claude-holder/cfg-9a8b7c6d5e4f3a2b/x and /home/app"),
            "err at <redacted-path>/secret and <redacted-path>/managed-settings.json and <redacted-path>/x and /home/app",
        )
        for non_random in ("/etc/claude-code", "/opt/oc-claude-pinned/v2.1.257", "/run/oc-holder-priv", "rel/a1b2c3d4e5f67890"):
            with self.subTest(non_random=non_random), self.assertRaises(t2c_launch.T2cRefusal) as ctx:
                t2c_proto.HolderPrivatePaths(private_paths=(non_random,))
            self.assertEqual(ctx.exception.code, "non_random_private_path")
        self.assertIsNone(t2c_proto.HolderPrivatePaths(host_home="/").host_home)
        self.assertEqual(t2c_proto.HolderPrivatePaths().scrub_metadata("plain"), "plain")
        t2c_proto.PrivatePathTripwire().check_text("plain", message_type="result", field="result")
        self.assertEqual(t2c_proto.map_upstream_error_type({"type": "rate_limit_error", "message": "secret"}), "rate_limit_error")
        self.assertEqual(t2c_proto.map_upstream_error_type({"type": "unknown"}), "api_error")
        self.assertEqual(t2c_proto.map_upstream_error_type("raw"), "api_error")

    def test_private_path_needs_a_random_part_and_is_judged_in_linear_time(self):
        def refused(path):
            try:
                t2c_proto.HolderPrivatePaths(private_paths=(path,))
            except t2c_launch.T2cRefusal as refusal:
                self.assertEqual(refusal.code, "non_random_private_path")
                return True
            return False

        for path in ("/x/0123456789012345", "/x/abcdefabcdefabcd", "/x/ghijklmnopqrstu7", "/x/GHIJKLMNOPQRSTUV-7"):
            with self.subTest(random=path):
                self.assertFalse(refused(path))
        for path in ("/x/abcdefabcdefabc", "/x/ghijklmnopqrstuv", "/x/7-ghijklmnopqrstuv", "/x/ghijklmnopqrstuv\n7",
                     "/x/ghijklmnopqrstuv/7", "/x/ghijklmnopqrstuv\u0667", "/x/ABCDEFABCDEFABCD"):
            with self.subTest(not_random=path):
                self.assertTrue(refused(path))
        started = time.process_time()
        self.assertTrue(refused("/" + "g-" * 20000))
        self.assertLess(time.process_time() - started, 2.0)

    def test_initialize_request_primary_side_call_probe_and_refusals(self):
        prim = t2c_proto.validate_initialize_request(_t2c_primary_init(with_mcp=True), tools_enabled=True)
        self.assertEqual(prim.mode, "primary")
        self.assertTrue(prim.has_opencode_mcp)
        self.assertEqual(prim.manifest_tools, frozenset({"read"}))
        self.assertEqual((prim.pre_hook_id, prim.post_hook_id), ("hook_0", "hook_1"))

        prim_off = t2c_proto.validate_initialize_request(_t2c_primary_init(with_mcp=False), tools_enabled=False)
        self.assertFalse(prim_off.has_opencode_mcp)
        self.assertFalse(prim_off.declares_opencode_mcp)

        # OpenCode declares its tools for every model. Without tools the declaration is checked and goes no further.
        declared = t2c_proto.validate_initialize_request(_t2c_primary_init(with_mcp=True), tools_enabled=False)
        self.assertEqual(declared.frame, prim_off.frame)
        self.assertEqual((declared.pre_hook_id, declared.post_hook_id), ("hook_0", "hook_1"))
        self.assertFalse(declared.has_opencode_mcp)
        self.assertTrue(declared.declares_opencode_mcp)
        self.assertIsNone(declared.manifest_tools)
        foreign = _t2c_primary_init(with_mcp=True)
        foreign["request"]["sdkMcpServers"] = ["other"]
        for tools_enabled in (True, False):
            with self.subTest(tools_enabled=tools_enabled), self.assertRaises(t2c_launch.T2cRefusal):
                t2c_proto.validate_initialize_request(foreign, tools_enabled=tools_enabled)

        side_list = {
            "type": "control_request",
            "request_id": "req_side",
            "request": {
                "subtype": "initialize",
                "hooks": {
                    "PreToolUse": [{"hookCallbackIds": ["h0"]}],
                    "PostToolUse": [{"hookCallbackIds": ["h1"]}],
                },
                "systemPrompt": ["Name this session"],
                "skills": [],
            },
        }
        res_side = t2c_proto.validate_initialize_request(side_list, tools_enabled=True)
        self.assertEqual(res_side.mode, "side_call")
        self.assertFalse(res_side.has_opencode_mcp)

        side_str = {**side_list, "request": {**side_list["request"], "systemPrompt": "Plain prompt"}}
        self.assertEqual(t2c_proto.validate_initialize_request(side_str, tools_enabled=True).mode, "side_call")

        probe = {
            "type": "control_request",
            "request_id": "req_probe",
            "request": {"subtype": "initialize", "systemPrompt": [""], "skills": []},
        }
        self.assertEqual(t2c_proto.validate_initialize_request(probe, tools_enabled=False).mode, "probe")

        bad_inits = [
            _t2c_primary_init(append="a" * (t2c_proto.MAX_INITIALIZE_BYTES + 10)),
            {**_t2c_primary_init(), "request": {**_t2c_primary_init()["request"], "skills": ["x"]}},
            {**_t2c_primary_init(), "request": {**_t2c_primary_init()["request"], "systemPromptSnapshot": True}},
            {**_t2c_primary_init(), "request": {**_t2c_primary_init()["request"], "agents": []}},
            {**_t2c_primary_init(), "request": {**_t2c_primary_init()["request"], "sdkMcpServers": ["other"]}},
            {**_t2c_primary_init(), "request": {**_t2c_primary_init()["request"], "sdkMcpServerManifests": {"other": {}}}},
            {**_t2c_primary_init(), "request": {**_t2c_primary_init()["request"], "sdkMcpServerManifests": {"opencode": {"bad": 1}}}},
            {**_t2c_primary_init(), "request": {**_t2c_primary_init()["request"], "sdkMcpServerManifests": {"opencode": {
                "initializeResult": {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "opencode", "version": "1"}},
                "toolsListResult": {"tools": []},
            }}}},
            {**_t2c_primary_init(), "request": {**_t2c_primary_init()["request"], "hooks": {"PreToolUse": [{"hookCallbackIds": ["h0"]}]}}},
            {**_t2c_primary_init(), "request": {**_t2c_primary_init()["request"], "hooks": {"PreToolUse": [{"hookCallbackIds": ["h0"]}], "PostToolUse": [{"hookCallbackIds": ["h0"]}]}}},
            {**_t2c_primary_init(), "request": {**_t2c_primary_init()["request"], "hooks": {"PreToolUse": [{"hookCallbackIds": ["h0"], "matcher": "*"}], "PostToolUse": [{"hookCallbackIds": ["h1"]}]}}},
            {**_t2c_primary_init(), "request": {**_t2c_primary_init()["request"], "hooks": {"PreToolUse": [], "PostToolUse": [{"hookCallbackIds": ["h1"]}]}}},
            {**_t2c_primary_init(), "request": {**_t2c_primary_init()["request"], "hooks": {"PreToolUse": [{"hookCallbackIds": ["bad id"]}], "PostToolUse": [{"hookCallbackIds": ["h1"]}]}}},
            {**side_list, "request": {**side_list["request"], "extra": 1}},
            {**side_list, "request": {**side_list["request"], "systemPrompt": ["a", "b"]}},
            {**probe, "request": {**probe["request"], "systemPrompt": ["nonempty"]}},
            {"type": "control_request", "request_id": "r1", "request": {"subtype": "initialize", "skills": []}},
        ]
        for bad in bad_inits:
            with self.subTest(bad=str(bad)[:80]), self.assertRaises(t2c_launch.T2cRefusal):
                t2c_proto.validate_initialize_request(bad, tools_enabled=True)

    def test_user_frame_blocks_media_and_compaction_cap(self):
        good = {
            "type": "user",
            "uuid": _T2C_UUID_A,
            "parent_tool_use_id": None,
            "client_composed": True,
            "priority": "next",
            "message": {
                "role": "user",
                "content": [
                    {"type": "text", "text": "hello"},
                    {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": _T2C_PNG_B64}},
                    {"type": "image", "source": {"type": "base64", "media_type": "image/jpeg", "data": _T2C_JPG_B64}},
                    {"type": "image", "source": {"type": "base64", "media_type": "image/gif", "data": _T2C_GIF_B64}},
                    {"type": "image", "source": {"type": "base64", "media_type": "image/webp", "data": _T2C_WEBP_B64}},
                    {"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": _T2C_PDF_B64}},
                ],
            },
        }
        clean = t2c_proto.validate_user_frame(good)
        self.assertEqual(clean["priority"], "next")
        self.assertTrue(clean["client_composed"])

        no_prio = {k: v for k, v in good.items() if k != "priority"}
        self.assertNotIn("priority", t2c_proto.validate_user_frame(no_prio))

        with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
            t2c_proto.validate_user_frame({
                **no_prio,
                "message": {"role": "user", "content": [{"type": "text", "text": "x" * (t2c_proto.MAX_USER_TEXT_BYTES + 1)}]},
            })
        self.assertEqual(ctx.exception.refusal_class, "compaction")

        with mock.patch.object(t2c_proto, "MAX_USER_TEXT_BLOCKS", 2):
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
                t2c_proto.validate_user_frame({
                    **no_prio,
                    "message": {"role": "user", "content": [{"type": "text", "text": "a"}] * 3},
                })
            self.assertEqual(ctx.exception.code, "text_block_cap")

        bad_users = [
            {**no_prio, "extra": 1},
            {**no_prio, "uuid": "bad"},
            {**no_prio, "client_composed": False},
            {**no_prio, "priority": "later"},
            {**no_prio, "message": {"role": "assistant", "content": [{"type": "text", "text": "a"}]}},
            {**no_prio, "message": {"role": "user", "content": "bare string"}},
            {**no_prio, "message": {"role": "user", "content": ["not-dict"]}},
            {**no_prio, "message": {"role": "user", "content": [{"type": "text", "text": 5}]}},
            {**no_prio, "message": {"role": "user", "content": [{"type": "tool_result"}]}},
            {**no_prio, "message": {"role": "user", "content": [{"type": "image", "source": {"type": "url", "url": "file:///etc/passwd"}}]}},
            {**no_prio, "message": {"role": "user", "content": [{"type": "image", "extra": 1, "source": {"type": "base64", "media_type": "image/png", "data": _T2C_PNG_B64}}]}},
            {**no_prio, "message": {"role": "user", "content": [{"type": "image", "source": {"type": "url", "media_type": "image/png", "data": _T2C_PNG_B64}}]}},
            {**no_prio, "message": {"role": "user", "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/svg+xml", "data": _T2C_PNG_B64}}]}},
            {**no_prio, "message": {"role": "user", "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "non-ascii-\u2603"}}]}},
            {**no_prio, "message": {"role": "user", "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "!!!notb64!!!"}}]}},
            {**no_prio, "message": {"role": "user", "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": _T2C_JPG_B64}}]}},
            {**no_prio, "message": {"role": "user", "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "A" * ((t2c_proto.MAX_IMAGE_INPUT_BYTES // 3) * 4 + 8)}}]}},
            {**no_prio, "message": {"role": "user", "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": _T2C_PNG_B64}}] * 9}},
            {**no_prio, "message": {"role": "user", "content": [{"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": _T2C_PDF_B64}}] * 3}},
        ]
        for bad in bad_users:
            with self.subTest(bad=str(bad)[:80]), self.assertRaises(t2c_launch.T2cRefusal):
                t2c_proto.validate_user_frame(bad)

        self.assertFalse(t2c_proto._matches_magic_bytes(b"abc", "application/octet-stream"))
        with mock.patch.object(t2c_proto, "MAX_IMAGE_INPUT_BYTES", 2):
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_proto._validate_base64_media(
                    base64.b64encode(b"123").decode("ascii"),
                    "image/png",
                    allowed_types=t2c_proto.ALLOWED_IMAGE_MEDIA_TYPES,
                    max_decoded_bytes=2,
                    message_type="user",
                    field="image",
                )
        with self.assertRaises(t2c_launch.T2cRefusal):
            t2c_proto._validate_base64_media(
                "====", "image/png", allowed_types=t2c_proto.ALLOWED_IMAGE_MEDIA_TYPES,
                max_decoded_bytes=8, message_type="user", field="image",
            )
        with self.assertRaises(t2c_launch.T2cRefusal):
            t2c_proto._validate_anthropic_media_block(
                {"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": _T2C_PDF_B64}},
                allow_pdf=False,
                message_type="user",
            )
        with mock.patch.object(t2c_proto, "base64") as fake_b64:
            fake_b64.b64decode.return_value = b""
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_proto._validate_base64_media(
                    "AAAA", "image/png", allowed_types=t2c_proto.ALLOWED_IMAGE_MEDIA_TYPES,
                    max_decoded_bytes=8, message_type="user", field="image",
                )

    def test_mcp_init_tools_list_tools_call_and_hooks(self):
        init_res = t2c_proto.validate_mcp_initialize_result({
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "opencode", "version": "1.0.0"},
            "instructions": "brief",
        })
        self.assertEqual(init_res["instructions"], "brief")
        for bad_init in (
            {},
            {"protocolVersion": "", "capabilities": {"tools": {}}, "serverInfo": {"name": "opencode", "version": "1"}},
            {"protocolVersion": "1", "capabilities": {"tools": {}, "resources": {}}, "serverInfo": {"name": "opencode", "version": "1"}},
            {"protocolVersion": "1", "capabilities": {"tools": {"listChanged": True}}, "serverInfo": {"name": "opencode", "version": "1"}},
            {"protocolVersion": "1", "capabilities": {"tools": {}}, "serverInfo": {"name": "evil", "version": "1"}},
            {"protocolVersion": "1", "capabilities": {"tools": {}}, "serverInfo": {"name": "opencode", "version": ""}},
            {"protocolVersion": "1", "capabilities": {"tools": {}}, "serverInfo": {"name": "opencode", "version": "1"}, "instructions": "x" * (t2c_proto.MAX_MCP_INSTRUCTIONS_BYTES + 1)},
        ):
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_proto.validate_mcp_initialize_result(bad_init)

        local_ref_schema = {"type": "object", "enum": ["a", "b"], "items": [{"$ref": "#/defs/a"}], "defs": {"a": {"type": "string"}}}
        clean_list, names = t2c_proto.validate_tools_list_result({
            "tools": [
                _t2c_sample_tool("read", local_ref_schema),
                _t2c_sample_tool("write", annotations=False, meta=False),
                {**_t2c_sample_tool("glob", meta=False), "_meta": {"anthropic/alwaysLoad": False}},
                {**_t2c_sample_tool("grep", meta=False), "_meta": {"anthropic/maxResultSizeChars": 100}},
            ],
        })
        self.assertEqual(names, frozenset({"read", "write", "glob", "grep"}))
        self.assertEqual(len(clean_list["tools"]), 4)

        deep_schema: object = {"type": "string"}
        for _ in range(18):
            deep_schema = {"items": [deep_schema]}
        for bad_list in (
            "bad",
            {"tools": [_t2c_sample_tool(f"t{i}") for i in range(129)]},
            {"tools": [_t2c_sample_tool("read"), _t2c_sample_tool("read")]},
            {"tools": [{"name": "read"}]},
            {"tools": [_t2c_sample_tool("bad name!")]},
            {"tools": [{**_t2c_sample_tool("read"), "description": "d" * (t2c_proto.MAX_TOOL_DESC_BYTES + 1)}]},
            {"tools": [{**_t2c_sample_tool("read"), "inputSchema": "not-dict"}]},
            {"tools": [_t2c_sample_tool("read", {"big": "x" * (t2c_proto.MAX_TOOL_SCHEMA_BYTES + 1)})]},
            {"tools": [_t2c_sample_tool("read", deep_schema)]},
            {"tools": [_t2c_sample_tool("read", {"$id": "https://evil"})]},
            {"tools": [_t2c_sample_tool("read", {"$ref": "https://evil/s.json"})]},
            {"tools": [{**_t2c_sample_tool("read"), "annotations": {"readOnlyHint": "no"}}]},
            {"tools": [{**_t2c_sample_tool("read"), "_meta": {"extra": 1}}]},
            {"tools": [{**_t2c_sample_tool("read"), "_meta": {"anthropic/alwaysLoad": "yes"}}]},
            {"tools": [{**_t2c_sample_tool("read"), "_meta": {"anthropic/maxResultSizeChars": 999999}}]},
        ):
            with self.subTest(bad_list=str(bad_list)[:70]), self.assertRaises(t2c_launch.T2cRefusal):
                t2c_proto.validate_tools_list_result(bad_list)

        tc_ok = t2c_proto.validate_tools_call_result({
            "content": [{"type": "text", "text": "ok"}, {"type": "image", "data": _T2C_PNG_B64, "mimeType": "image/png"}],
            "isError": False,
        })
        self.assertEqual(len(tc_ok["content"]), 2)
        for bad_tc in (
            {"content": []},
            {"content": [{"type": "text", "text": "a"}] * 17, "isError": False},
            {"content": ["bad"], "isError": False},
            {"content": [{"type": "text", "text": "a" * (t2c_proto.MAX_TOOL_TEXT_CHARS + 1)}], "isError": False},
            {"content": [{"type": "image", "data": _T2C_PNG_B64, "mimeType": "image/png"}] * 7, "isError": False},
            {"content": [{"type": "image", "source": {}}], "isError": False},
            {"content": [{"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": _T2C_PDF_B64}}], "isError": False},
            {"content": [{"type": "resource"}], "isError": False},
        ):
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_proto.validate_tools_call_result(bad_tc)

        self.assertEqual(t2c_proto.validate_hook_callback_response({}, hook_event="PreToolUse"), {})
        post_ok = t2c_proto.validate_hook_callback_response({
            "hookSpecificOutput": {
                "hookEventName": "PostToolUse",
                "updatedMCPToolOutput": [
                    {"type": "text", "text": "pdf"},
                    {"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": _T2C_PDF_B64}},
                    {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": _T2C_PNG_B64}},
                ],
            }
        }, hook_event="PostToolUse")
        self.assertEqual(len(post_ok["hookSpecificOutput"]["updatedMCPToolOutput"]), 3)
        for ev, bad_hook in (
            ("PreToolUse", "bad"),
            ("PreToolUse", {"permissionDecision": "allow"}),
            ("PostToolUse", {"hookSpecificOutput": {"hookEventName": "PreToolUse", "updatedMCPToolOutput": []}}),
            ("PostToolUse", {"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedMCPToolOutput": []}}),
            ("PostToolUse", {"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedMCPToolOutput": ["bad"]}}),
            ("PostToolUse", {"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedMCPToolOutput": [{"type": "text", "text": "x" * (t2c_proto.MAX_TOOL_TEXT_CHARS + 1)}]}}),
            ("PostToolUse", {"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedMCPToolOutput": [{"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": _T2C_PDF_B64}}] * 3}}),
            ("PostToolUse", {"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedMCPToolOutput": [{"type": "audio"}]}}),
        ):
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_proto.validate_hook_callback_response(bad_hook, hook_event=ev)

    def test_jsonrpc_and_control_requests_and_holder_frames(self):
        err_ok, _ = t2c_proto.validate_jsonrpc_error_or_result(
            {"jsonrpc": "2.0", "id": 1, "error": {"code": -32603, "message": "denied"}},
            expected_id=1, method="tools/call",
        )
        self.assertEqual(err_ok["error"]["code"], -32603)
        self.assertEqual(
            t2c_proto.validate_jsonrpc_error_or_result({"jsonrpc": "2.0", "id": 5, "result": {}}, expected_id=5, method="ping")[0]["result"],
            {},
        )
        self.assertEqual(
            t2c_proto.validate_jsonrpc_error_or_result(
                {"jsonrpc": "2.0", "id": 2, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "opencode", "version": "1"}}},
                expected_id=2, method="initialize",
            )[0]["id"],
            2,
        )
        self.assertEqual(
            t2c_proto.validate_jsonrpc_error_or_result(
                {"jsonrpc": "2.0", "id": 3, "result": {"tools": [_t2c_sample_tool("read")]}},
                expected_id=3, method="tools/list",
            )[1],
            frozenset({"read"}),
        )
        self.assertEqual(
            t2c_proto.validate_jsonrpc_error_or_result(
                {"jsonrpc": "2.0", "id": 4, "result": {"content": [], "isError": False}},
                expected_id=4, method="tools/call",
            )[0]["id"],
            4,
        )
        for bad_rpc, meth in (
            ({"jsonrpc": "2.0", "id": 9, "result": {}}, "ping"),
            ({"jsonrpc": "2.0", "id": True, "result": {}}, "ping"),
            ({"jsonrpc": "2.0", "id": 1, "result": {}, "error": {"code": 1, "message": "x"}}, "ping"),
            ({"jsonrpc": "2.0", "id": 1, "error": {"code": 1, "message": "x", "data": 1}}, "ping"),
            ({"jsonrpc": "2.0", "id": 1, "result": {"extra": 1}}, "ping"),
            ({"jsonrpc": "2.0", "id": 1, "result": {}}, "unknown/method"),
        ):
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_proto.validate_jsonrpc_error_or_result(bad_rpc, expected_id=1, method=meth)

        req_id, sub, out, foreign = t2c_proto.validate_sandbox_control_request(
            {"type": "control_request", "request_id": "r1", "request": {"subtype": "set_model", "model": _T2C_OPAQUE_OPUS}},
            allowed_opaque_models=_T2C_MODELS, supported_efforts=_T2C_SUPPORTED_EFFORTS,
        )
        self.assertEqual((req_id, sub, out["request"]["model"], foreign), ("r1", "set_model", _T2C_REAL_OPUS, None))
        _, _, _, foreign_id = t2c_proto.validate_sandbox_control_request(
            {"type": "control_request", "request_id": "r2", "request": {"subtype": "set_model", "model": "oc-personal-sonnet"}},
            allowed_opaque_models=_T2C_MODELS, supported_efforts=_T2C_SUPPORTED_EFFORTS,
        )
        self.assertEqual(foreign_id, "oc-personal-sonnet")
        self.assertEqual(
            t2c_proto.validate_sandbox_control_request(
                {"type": "control_request", "request_id": "r3", "request": {"subtype": "apply_flag_settings", "settings": {"effortLevel": None}}},
                allowed_opaque_models=_T2C_MODELS, supported_efforts=_T2C_SUPPORTED_EFFORTS,
            )[2]["request"]["settings"]["effortLevel"],
            None,
        )
        self.assertEqual(
            t2c_proto.validate_sandbox_control_request(
                {"type": "control_request", "request_id": "r4", "request": {"subtype": "get_context_usage", "detail": "summary"}},
                allowed_opaque_models=_T2C_MODELS, supported_efforts=_T2C_SUPPORTED_EFFORTS,
            )[1],
            "get_context_usage",
        )
        self.assertEqual(
            t2c_proto.validate_sandbox_control_request(
                {"type": "control_request", "request_id": "r5", "request": {"subtype": "interrupt"}},
                allowed_opaque_models=_T2C_MODELS, supported_efforts=_T2C_SUPPORTED_EFFORTS,
            )[1],
            "interrupt",
        )
        for bad_cr in (
            {"type": "other"},
            {"type": "control_request", "request_id": "bad id", "request": {"subtype": "interrupt"}},
            {"type": "control_request", "request_id": "r1", "request": {"subtype": 123}},
            {"type": "control_request", "request_id": "r1", "request": {"subtype": "set_model", "model": "default"}},
            {"type": "control_request", "request_id": "r1", "request": {"subtype": "set_model"}},
            {"type": "control_request", "request_id": "r1", "request": {"subtype": "apply_flag_settings", "settings": "bad"}},
            {"type": "control_request", "request_id": "r1", "request": {"subtype": "apply_flag_settings", "settings": {"apiKeyHelper": "x"}}},
            {"type": "control_request", "request_id": "r1", "request": {"subtype": "apply_flag_settings", "settings": {"effortLevel": "ultra"}}},
            {"type": "control_request", "request_id": "r1", "request": {"subtype": "get_context_usage", "detail": "full"}},
            {"type": "control_request", "request_id": "r1", "request": {"subtype": "interrupt", "extra": 1}},
            {"type": "control_request", "request_id": "r1", "request": {"subtype": "mcp_set_servers"}},
        ):
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_proto.validate_sandbox_control_request(
                    bad_cr, allowed_opaque_models=_T2C_MODELS, supported_efforts=_T2C_SUPPORTED_EFFORTS,
                )

    def test_holder_to_sandbox_init_system_control_stream_result_and_budgets(self):
        init_reply = {
            "type": "control_response",
            "response": {
                "subtype": "success",
                "request_id": "r1",
                "response": {
                    "commands": ["secret"],
                    "agents": ["a"],
                    "account": {"email": "secret-user@example.invalid", "organization": "org", "apiProvider": "firstParty", "subscriptionType": "Claude Max"},
                    "claude_code_version": "2.1.257",
                    "remote_control_available": False,
                    "remote_control_auto_enable": False,
                    "ide_rc_auto_enable_gate": False,
                    "current_permission_mode": "default",
                },
            },
        }
        redacted = t2c_proto.verify_and_redact_initialize_response(
            init_reply, expected_request_id="r1", pinned_claude_version="2.1.257",
            projected_models=[{"value": _T2C_OPAQUE_WORK}],
        )
        body = redacted["response"]["response"]
        self.assertEqual(body["commands"], [])
        self.assertEqual(body["account"], {"apiKeySource": "none", "apiProvider": "firstParty"})
        serialized_redacted = json.dumps(redacted)
        self.assertNotIn("secret-user@example.invalid", serialized_redacted)
        self.assertNotIn("Claude Max", serialized_redacted)
        self.assertNotIn("subscriptionType", serialized_redacted)
        valid_init_body = {
            "claude_code_version": "2.1.257",
            "account": {"apiProvider": "firstParty", "subscriptionType": "Claude Max"},
            "remote_control_available": False,
            "remote_control_auto_enable": False,
            "ide_rc_auto_enable_gate": False,
            "current_permission_mode": "default",
        }
        for ok_sub in ("max", "pro", "Claude Max", "a" * 32):
            ok_reply = {
                "type": "control_response",
                "response": {"subtype": "success", "request_id": "r1", "response": {
                    **valid_init_body,
                    "account": {"email": "leak@example.invalid", "apiProvider": "firstParty", "subscriptionType": ok_sub},
                }},
            }
            ok_out = t2c_proto.verify_and_redact_initialize_response(
                ok_reply, expected_request_id="r1", pinned_claude_version="2.1.257", projected_models=[],
            )
            self.assertEqual(ok_out["response"]["response"]["account"], {"apiKeySource": "none", "apiProvider": "firstParty"})
        bad_init_cases = [
            {"type": "other", "response": {}},
            {"type": "control_response", "response": {"subtype": "error", "request_id": "r1", "error": "x"}},
            {"type": "control_response", "response": {"subtype": "success", "request_id": "r1", "pending_permission_requests": [{"id": "1"}], "response": dict(valid_init_body)}},
            {"type": "control_response", "response": {"subtype": "success", "request_id": "r1", "response": {**valid_init_body, "claude_code_version": "9.0"}}},
            {"type": "control_response", "response": {"subtype": "success", "request_id": "r1", "response": {**valid_init_body, "account": "bad"}}},
            {"type": "control_response", "response": {"subtype": "success", "request_id": "r1", "response": {**valid_init_body, "account": {"apiKeySource": "env", "apiProvider": "firstParty", "subscriptionType": "Claude Max"}}}},
            {"type": "control_response", "response": {"subtype": "success", "request_id": "r1", "response": {**valid_init_body, "account": {"apiProvider": "bedrock", "subscriptionType": "Claude Max"}}}},
            {"type": "control_response", "response": {"subtype": "success", "request_id": "r1", "response": {**valid_init_body, "account": {"apiProvider": "firstParty"}}}},
            {"type": "control_response", "response": {"subtype": "success", "request_id": "r1", "response": {**valid_init_body, "current_permission_mode": "dontAsk"}}},
            {"type": "control_response", "response": {"subtype": "success", "request_id": "r1", "response": {**valid_init_body, "current_permission_mode": "bypassPermissions"}}},
            {"type": "control_response", "response": {"subtype": "success", "request_id": "r1", "response": {k: v for k, v in valid_init_body.items() if k != "current_permission_mode"}}},
        ]
        for bad_sub in (
            None, 123, "", " ", " max", "max ", "Claude  Max", "max\t", "max\n", "max\x00",
            "a" * 33, "max\u00e9", "none", "None", "NONE", "null", "NULL", "unknown", "Unknown", "free", "Free",
        ):
            bad_sub_reply = {
                "type": "control_response",
                "response": {"subtype": "success", "request_id": "r1", "response": {
                    **valid_init_body,
                    "account": {"email": "private-email@example.invalid", "apiProvider": "firstParty", "subscriptionType": bad_sub},
                }},
            }
            with self.assertRaises(t2c_launch.T2cRefusal) as sub_ctx:
                t2c_proto.verify_and_redact_initialize_response(
                    bad_sub_reply, expected_request_id="r1", pinned_claude_version="2.1.257", projected_models=[],
                )
            self.assertEqual(sub_ctx.exception.code, "missing_subscription_type")
            self.assertEqual(sub_ctx.exception.field, "subscriptionType")
            err_blob = str(sub_ctx.exception) + json.dumps(sub_ctx.exception.receipt())
            self.assertNotIn("private-email@example.invalid", err_blob)
            if isinstance(bad_sub, str) and len(bad_sub.strip()) >= 2:
                self.assertNotIn(bad_sub, err_blob)
        for rc_key in ("remote_control_available", "remote_control_auto_enable", "ide_rc_auto_enable_gate"):
            bad_init_cases.append({"type": "control_response", "response": {"subtype": "success", "request_id": "r1", "response": {k: v for k, v in valid_init_body.items() if k != rc_key}}})
            for bad_rc_val in (True, 0, "false", None):
                bad_init_cases.append({"type": "control_response", "response": {"subtype": "success", "request_id": "r1", "response": {**valid_init_body, rc_key: bad_rc_val}}})
        for bad_ir in bad_init_cases:
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_proto.verify_and_redact_initialize_response(
                    bad_ir, expected_request_id="r1", pinned_claude_version="2.1.257", projected_models=[],
                )
        # Empty pending_permission_requests / pending_user_dialog_requests are stripped cleanly
        init_with_empty_pending = {
            "type": "control_response",
            "response": {
                "subtype": "success", "request_id": "r1",
                "pending_permission_requests": [], "pending_user_dialog_requests": [],
                "future_meta": True,
                "response": {**valid_init_body, "future_body": 1},
            },
        }
        redacted_ep = t2c_proto.verify_and_redact_initialize_response(
            init_with_empty_pending, expected_request_id="r1", pinned_claude_version="2.1.257", projected_models=[],
        )
        self.assertNotIn("pending_permission_requests", redacted_ep["response"])
        self.assertNotIn("future_meta", redacted_ep["response"])
        with mock.patch.object(t2c_proto, "MAX_INIT_REPLY_BYTES", 10):
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_proto.verify_and_redact_initialize_response(
                    init_reply, expected_request_id="r1", pinned_claude_version="2.1.257", projected_models=[],
                )

        sys_drops: list[str] = []
        self.assertIsNone(t2c_proto.validate_system_frame(
            {"type": "system", "subtype": "status"},
            expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A,
            expected_real_model=_T2C_REAL_SONNET, opaque_model_id=_T2C_OPAQUE_WORK,
            pinned_claude_version="2.1.257", expected_tools=frozenset(), expect_opencode_mcp=False, derived_cwd="/sandbox",
            drop_log=sys_drops,
        ))
        self.assertIsNone(t2c_proto.validate_system_frame(
            {"type": "system", "subtype": "session_state_changed"},
            expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A,
            expected_real_model=_T2C_REAL_SONNET, opaque_model_id=_T2C_OPAQUE_WORK,
            pinned_claude_version="2.1.257", expected_tools=frozenset(), expect_opencode_mcp=False, derived_cwd="/sandbox",
            drop_log=sys_drops,
        ))
        self.assertEqual(sys_drops, ["system:status", "system:session_state_changed"])
        sys_init = {
            "type": "system", "subtype": "init", "uuid": _T2C_UUID_A, "session_id": _T2C_UUID_B,
            "cwd": "/host/secret", "tools": ["mcp__opencode__read"],
            "mcp_servers": [{"name": "opencode", "status": "connected", "source": "sdk"}],
            "model": _T2C_REAL_SONNET, "permissionMode": "default",
            "slash_commands": [], "plugins": [], "skills": [], "apiKeySource": "none", "claude_code_version": "2.1.257",
        }
        clean_sys = t2c_proto.validate_system_frame(
            sys_init,
            expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A,
            expected_real_model=_T2C_REAL_SONNET, opaque_model_id=_T2C_OPAQUE_WORK,
            pinned_claude_version="2.1.257", expected_tools=frozenset({"read"}), expect_opencode_mcp=True, derived_cwd="/sandbox",
        )
        self.assertEqual(clean_sys["session_id"], _T2C_UUID_A)
        self.assertEqual(clean_sys["model"], _T2C_OPAQUE_WORK)
        self.assertEqual(clean_sys["cwd"], "/sandbox")
        self.assertEqual(clean_sys["mcp_servers"], [{"name": "opencode", "status": "connected"}])
        # Without tools, Claude must report no server and no tool. OpenCode still sees the server it declared.
        no_tools = {**sys_init, "tools": [], "mcp_servers": []}
        frame_rules = {
            "expected_holder_session": _T2C_UUID_B, "session_alias": _T2C_UUID_A,
            "expected_real_model": _T2C_REAL_SONNET, "opaque_model_id": _T2C_OPAQUE_WORK,
            "pinned_claude_version": "2.1.257", "expected_tools": frozenset(), "expect_opencode_mcp": False,
            "derived_cwd": "/sandbox",
        }
        shown = t2c_proto.validate_system_frame(no_tools, report_opencode_mcp=True, **frame_rules)
        self.assertEqual((shown["tools"], shown["mcp_servers"]), ([], [{"name": "opencode", "status": "connected"}]))
        self.assertEqual(t2c_proto.validate_system_frame(no_tools, **frame_rules)["mcp_servers"], [])
        for unexpected in (sys_init, {**no_tools, "tools": ["Bash"]}, {**no_tools, "mcp_servers": sys_init["mcp_servers"]}):
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_proto.validate_system_frame(unexpected, report_opencode_mcp=True, **frame_rules)
        # terminal_slash_commands: [] is also accepted on system/init
        self.assertEqual(
            t2c_proto.validate_system_frame(
                {**sys_init, "terminal_slash_commands": []},
                expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A,
                expected_real_model=_T2C_REAL_SONNET, opaque_model_id=_T2C_OPAQUE_WORK,
                pinned_claude_version="2.1.257", expected_tools=frozenset({"read"}), expect_opencode_mcp=True, derived_cwd="/sandbox",
            )["apiKeySource"],
            "none",
        )
        for bad_sys in (
            {"type": "system", "subtype": 1},
            {"type": "system", "subtype": ""},
            {**sys_init, "permissionMode": "dontAsk"},
            {**sys_init, "permissionMode": "bypassPermissions"},
            {k: v for k, v in sys_init.items() if k != "apiKeySource"},
            {**sys_init, "apiKeySource": None},
            {**sys_init, "apiKeySource": "env"},
            {k: v for k, v in sys_init.items() if k != "skills"},
            {**sys_init, "skills": ["builtin-skill"]},
            {**sys_init, "terminal_slash_commands": ["help"]},
            {**sys_init, "terminal_slash_commands": "[]"},
            {**sys_init, "plugins": ["cc-plugin-flag"]},
            {**sys_init, "slash_commands": ["/help"]},
            {**sys_init, "mcp_servers": []},
            {**sys_init, "mcp_servers": [{"name": "opencode", "status": "connected"}]},
            {**sys_init, "mcp_servers": [{"name": "opencode", "status": "connected", "source": "user"}]},
            {**sys_init, "mcp_servers": [{"name": "opencode", "status": "connected", "source": "sdk", "extra": "x"}]},
            {**sys_init, "mcp_servers": [
                {"name": "opencode", "status": "connected", "source": "sdk"},
                {"name": "other", "status": "connected", "source": "sdk"},
            ]},
            {**sys_init, "tools": ["Bash"]},
        ):
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_proto.validate_system_frame(
                    bad_sys,
                    expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A,
                    expected_real_model=_T2C_REAL_SONNET, opaque_model_id=_T2C_OPAQUE_WORK,
                    pinned_claude_version="2.1.257", expected_tools=frozenset({"read"}), expect_opencode_mcp=True, derived_cwd="/sandbox",
                )

        # General P1-1: nested SDK 0.3.301 PreToolUse & PostToolUse hook_callback schema
        pre_hook_req = {
            "type": "control_request", "request_id": "cli_req_26_4",
            "request": {
                "subtype": "hook_callback", "callback_id": "hook_0", "tool_use_id": "toolu_m1b_26_1",
                "input": {
                    "session_id": _T2C_UUID_B, "cwd": "/host/holder/work",
                    "transcript_path": "/run/oc-priv/transcript.jsonl",
                    "permission_mode": "dontAsk",
                    "hook_event_name": "PreToolUse", "tool_name": "mcp__opencode__read",
                    "tool_input": {"path": "/sandbox/proj/tiny.pdf"}, "tool_use_id": "toolu_m1b_26_1",
                },
            },
        }
        _, sub_pre, clean_pre = t2c_proto.validate_holder_control_request(
            pre_hook_req, allowed_tools=frozenset({"read"}), registered_hook_ids={"hook_0": "PreToolUse", "hook_1": "PostToolUse"},
            expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A, derived_cwd="/sandbox/proj",
        )
        self.assertEqual(sub_pre, "hook_callback")
        self.assertEqual(clean_pre["request"]["input"]["session_id"], _T2C_UUID_A)
        self.assertEqual(clean_pre["request"]["input"]["cwd"], "/sandbox/proj")
        self.assertNotIn("transcript_path", clean_pre["request"]["input"])
        self.assertNotIn("permission_mode", clean_pre["request"]["input"])

        post_hook_req = {
            "type": "control_request", "request_id": "cli_req_26_6",
            "request": {
                "subtype": "hook_callback", "callback_id": "hook_1", "tool_use_id": "toolu_m1b_26_1",
                "input": {
                    "session_id": _T2C_UUID_B, "cwd": "/host/holder/work",
                    "hook_event_name": "PostToolUse", "tool_name": "mcp__opencode__read",
                    "tool_input": {"path": "/sandbox/proj/tiny.pdf"},
                    "tool_response": {"content": [{"type": "text", "text": "PDF read"}], "isError": False},
                    "tool_use_id": "toolu_m1b_26_1",
                },
            },
        }
        _, sub_post, clean_post = t2c_proto.validate_holder_control_request(
            post_hook_req, allowed_tools=frozenset({"read"}), registered_hook_ids={"hook_0": "PreToolUse", "hook_1": "PostToolUse"},
            expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A, derived_cwd="/sandbox/proj",
        )
        self.assertEqual(sub_post, "hook_callback")
        self.assertNotIn("tool_response", clean_post["request"]["input"])

        mcp_req = {
            "type": "control_request", "request_id": "mc1",
            "request": {"subtype": "mcp_message", "server_name": "opencode",
                        "message": {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read", "arguments": {"path": "/home/app/a.txt"}}}},
        }
        self.assertEqual(
            t2c_proto.validate_holder_control_request(
                mcp_req, allowed_tools=frozenset({"read"}), registered_hook_ids={},
                expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A, derived_cwd="/sandbox/proj",
            )[1],
            "mcp_message",
        )
        for good_mcp in (
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "claude-code", "version": "2.1.257"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1, "reason": "user"}},
            {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": "req-1"}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "ping"},
        ):
            self.assertEqual(
                t2c_proto.validate_holder_control_request(
                    {"type": "control_request", "request_id": "mp1",
                     "request": {"subtype": "mcp_message", "server_name": "opencode", "message": good_mcp}},
                    allowed_tools=frozenset({"read"}), registered_hook_ids={},
                    expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A, derived_cwd="/sandbox/proj",
                )[1],
                "mcp_message",
            )
        flat_hook_req = {
            "type": "control_request", "request_id": "hc_flat",
            "request": {"subtype": "hook_callback", "callback_id": "hook_0", "hook_event_name": "PreToolUse",
                        "tool_name": "mcp__opencode__read", "tool_use_id": "toolu_1", "tool_input": {"path": "a"}},
        }
        for bad_hcr in (
            {"type": "control_request", "request_id": "cu1", "request": {"subtype": "can_use_tool"}},
            flat_hook_req,
            {**pre_hook_req, "request": {**pre_hook_req["request"], "tool_use_id": "bad id"}},
            {**pre_hook_req, "request": {**pre_hook_req["request"], "input": {**pre_hook_req["request"]["input"], "session_id": _T2C_UUID_A}}},
            {**pre_hook_req, "request": {**pre_hook_req["request"], "input": {**pre_hook_req["request"]["input"], "tool_name": "Bash"}}},
            {**pre_hook_req, "request": {**pre_hook_req["request"], "input": {**pre_hook_req["request"]["input"], "tool_use_id": "other"}}},
            {**mcp_req, "request": {**mcp_req["request"], "server_name": "evil"}},
            {**mcp_req, "request": {**mcp_req["request"], "message": {"jsonrpc": "2.0", "id": 1, "method": "resources/read"}}},
            {**mcp_req, "request": {**mcp_req["request"], "message": {"jsonrpc": "2.0", "id": True, "method": "ping"}}},
            {**mcp_req, "request": {**mcp_req["request"], "message": {"jsonrpc": "2.0", "id": 1, "method": "ping", "extra": 1}}},
            {**mcp_req, "request": {**mcp_req["request"], "message": {"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {"extra": 1}}}},
            {**mcp_req, "request": {**mcp_req["request"], "message": {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"extra": 1}}}},
            {**mcp_req, "request": {**mcp_req["request"], "message": {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "shell"}}}},
            {**mcp_req, "request": {**mcp_req["request"], "message": {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read", "extra": 1}}}},
            {**mcp_req, "request": {**mcp_req["request"], "message": {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": True}}}},
            {**mcp_req, "request": {**mcp_req["request"], "message": {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1, "reason": 99}}}},
        ):
            with self.subTest(bad_hcr=str(bad_hcr)[:80]), self.assertRaises(t2c_launch.T2cRefusal):
                t2c_proto.validate_holder_control_request(
                    bad_hcr, allowed_tools=frozenset({"read"}), registered_hook_ids={"hook_0": "PreToolUse", "hook_1": "PostToolUse"},
                    expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A, derived_cwd="/sandbox/proj",
                )
        with mock.patch.object(t2c_proto, "MAX_HOOK_TOOL_INPUT_BYTES", 5):
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_proto.validate_holder_control_request(
                    pre_hook_req, allowed_tools=frozenset({"read"}), registered_hook_ids={"hook_0": "PreToolUse"},
                    expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A, derived_cwd="/sandbox/proj",
                )
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_proto.validate_holder_control_request(
                    mcp_req, allowed_tools=frozenset({"read"}), registered_hook_ids={},
                    expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A, derived_cwd="/sandbox/proj",
                )
        # P2-3: hook_callback refuses empty/non-UUID holder context
        with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
            t2c_proto.validate_holder_control_request(
                pre_hook_req, allowed_tools=frozenset({"read"}), registered_hook_ids={"hook_0": "PreToolUse"},
            )
        self.assertEqual(ctx.exception.code, "invalid_hook_context")

        priv_paths = t2c_proto.HolderPrivatePaths(
            private_paths=("/run/oc-holder-priv/a1b2c3d4e5f67890",),
            known_paths=("/etc/claude-code",),
            host_home="/home/alice",
        )
        for good_h2s in (
            {"type": "stream_event", "session_id": _T2C_UUID_B, "uuid": _T2C_UUID_A, "parent_tool_use_id": None, "event": {"type": "message_start", "message": {"role": "assistant", "model": _T2C_REAL_SONNET, "content": [], "usage": {"input_tokens": 10, "cache_creation_input_tokens": None, "service_tier": "standard"}}}},
            {"type": "stream_event", "session_id": _T2C_UUID_B, "event": {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}},
            {"type": "stream_event", "session_id": _T2C_UUID_B, "event": {"type": "content_block_start", "index": 0, "content_block": {"type": "redacted_thinking", "data": "opaque"}}},
            {"type": "stream_event", "session_id": _T2C_UUID_B, "event": {"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use", "id": "tu1", "name": "mcp__opencode__read", "input": {}}}},
            {"type": "stream_event", "session_id": _T2C_UUID_B, "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "in /home/app/x"}}},
            {"type": "stream_event", "session_id": _T2C_UUID_B, "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "check /tmp/build"}}},
            {"type": "stream_event", "session_id": _T2C_UUID_B, "event": {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": "{\"path\":\"/home/app\"}"}}},
            {"type": "stream_event", "session_id": _T2C_UUID_B, "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": "s" * (100 * 1024)}}},
            {"type": "stream_event", "session_id": _T2C_UUID_B, "event": {"type": "content_block_stop", "index": 0}},
            {"type": "stream_event", "session_id": _T2C_UUID_B, "event": {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 5, "iterations": []}}},
            {"type": "stream_event", "session_id": _T2C_UUID_B, "event": {"type": "message_delta", "delta": {"stop_reason": "end_turn"}}},
            {"type": "stream_event", "session_id": _T2C_UUID_B, "event": {"type": "message_stop"}},
            {"type": "stream_event", "session_id": _T2C_UUID_B, "event": {"type": "error", "error": {"type": "overloaded_error", "message": "secret"}}},
            {"type": "stream_event", "session_id": _T2C_UUID_B, "event": {"type": "ping"}},
            {"type": "assistant", "session_id": _T2C_UUID_B, "error": {"type": "rate_limit_error"}, "message": {"role": "assistant", "model": _T2C_REAL_SONNET, "content": [{"type": "text", "text": "/tmp/build"}, {"type": "thinking", "thinking": "/home/app"}, {"type": "redacted_thinking", "data": "abc"}, {"type": "tool_use", "name": "mcp__opencode__read", "input": {"path": "/home/app"}}]}},
            {"type": "assistant", "session_id": _T2C_UUID_B, "message": {"role": "assistant", "model": _T2C_REAL_SONNET}},
            {"type": "user", "session_id": _T2C_UUID_B, "message": {"role": "user", "content": []}},
            {"type": "result", "session_id": _T2C_UUID_B, "uuid": _T2C_UUID_A, "subtype": "success", "is_error": False, "stop_reason": "end_turn", "num_turns": 1, "duration_ms": 10, "duration_api_ms": 5, "total_cost_usd": 0.0, "usage": {"input_tokens": 1, "output_tokens": 2, "service_tier": "standard"}, "result": "/home/alice/y", "permission_denials": [{"/home/alice/k": "denied at /home/alice/x", "n": 1}], "modelUsage": {_T2C_REAL_SONNET: {"inputTokens": 1, "canonicalModel": _T2C_REAL_SONNET}, "claude-haiku-4-5": {"inputTokens": 9}}},
            {"type": "result", "session_id": _T2C_UUID_B, "subtype": "error_during_execution", "is_error": True, "result": "raw leak /run/oc-holder-priv/a1b2c3d4e5f67890", "errors": ["rate_limit_error", 1], "stop_reason": "interrupted"},
            {"type": "result", "session_id": _T2C_UUID_B, "subtype": "error_during_execution", "is_error": True, "errors": "bad", "stop_reason": "interrupted"},
            {"type": "result", "session_id": _T2C_UUID_B, "subtype": "error_during_execution", "is_error": False, "result": "raw secret", "errors": ["rate_limit_error", "raw secret"], "stop_reason": "interrupted"},
            {"type": "result", "session_id": _T2C_UUID_B, "subtype": "error_during_execution", "is_error": True, "stop_reason": "interrupted"},
            {"type": "result", "session_id": _T2C_UUID_B, "subtype": "success", "is_error": False, "result": "x" * (300 * 1024)},
            {"type": "result", "session_id": _T2C_UUID_B, "subtype": "success", "is_error": False},
            {"type": "result", "session_id": _T2C_UUID_B, "subtype": "success", "is_error": False, "modelUsage": {"other": {"inputTokens": 1}}},
        ):
            rewritten = t2c_proto.validate_stream_or_result_frame(
                good_h2s, expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A,
                opaque_model_id=_T2C_OPAQUE_WORK, real_model_slug=_T2C_REAL_SONNET,
                allowed_tools=frozenset({"read"}), private_paths=priv_paths,
            )
            self.assertEqual(rewritten["session_id"], _T2C_UUID_A)
            if good_h2s.get("is_error") is True or (good_h2s["type"] == "result" and good_h2s.get("subtype") != "success"):
                self.assertEqual(rewritten.get("result", ""), "")
            if good_h2s["type"] == "result" and good_h2s.get("is_error") is False and "errors" in good_h2s:
                self.assertIs(rewritten["is_error"], False)
                self.assertEqual(rewritten["errors"], ["rate_limit_error", "api_error"])
            if good_h2s["type"] == "result" and "permission_denials" in good_h2s:
                self.assertNotIn("permission_denials", rewritten)
                self.assertEqual(list(rewritten["modelUsage"].keys()), [_T2C_OPAQUE_WORK])
                self.assertNotIn("canonicalModel", rewritten["modelUsage"][_T2C_OPAQUE_WORK])

        # P1-1 PoC_B3: tripwire-only call inherits tripwire.paths for metadata scrubbing (both keys & values)
        tw_only = t2c_proto.PrivatePathTripwire(priv_paths)
        res_inherited = t2c_proto.validate_stream_or_result_frame(
            {"type": "result", "session_id": _T2C_UUID_B, "subtype": "success", "is_error": False,
             "permission_denials": [{"/home/alice/key": "/run/oc-holder-priv/a1b2c3d4e5f67890/tok"}]},
            expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A,
            opaque_model_id=_T2C_OPAQUE_WORK, real_model_slug=_T2C_REAL_SONNET, tripwire=tw_only,
        )
        self.assertNotIn("permission_denials", res_inherited)
        with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
            t2c_proto.validate_stream_or_result_frame(
                {"type": "result", "session_id": _T2C_UUID_B, "subtype": "success", "is_error": False},
                expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A,
                opaque_model_id=_T2C_OPAQUE_WORK, real_model_slug=_T2C_REAL_SONNET,
                tripwire=tw_only, private_paths=t2c_proto.HolderPrivatePaths(),
            )
        self.assertEqual(ctx.exception.code, "mismatched_private_paths")

        for bad_h2s in (
            {"type": 123, "session_id": _T2C_UUID_B},
            {"type": "control_request", "session_id": _T2C_UUID_B},
            {"type": "control_response", "session_id": _T2C_UUID_B},
            {"type": "control_cancel_request", "session_id": _T2C_UUID_B},
            {"type": "custom_command", "request_id": "r1", "request": {"subtype": "x"}},
            {"type": "stream_event", "session_id": "wrong", "event": {"type": "ping"}},
            {"type": "stream_event", "session_id": _T2C_UUID_B, "uuid": "bad", "event": {"type": "ping"}},
            {"type": "stream_event", "session_id": _T2C_UUID_B, "parent_tool_use_id": 123, "event": {"type": "ping"}},
            {"type": "stream_event", "session_id": _T2C_UUID_B, "event": "bad"},
            {"type": "stream_event", "session_id": _T2C_UUID_B, "event": {"type": "unlisted"}},
            {"type": "stream_event", "session_id": _T2C_UUID_B, "event": {"type": "message_start", "message": {"role": "user"}}},
            {"type": "stream_event", "session_id": _T2C_UUID_B, "event": {"type": "message_start", "message": {"role": "assistant", "content": [{"type": "server_tool_use"}]}}},
            {"type": "stream_event", "session_id": _T2C_UUID_B, "event": {"type": "content_block_start", "index": 0}},
            {"type": "stream_event", "session_id": _T2C_UUID_B, "event": {"type": "content_block_start", "index": -1, "content_block": {"type": "text"}}},
            {"type": "stream_event", "session_id": _T2C_UUID_B, "event": {"type": "content_block_start", "index": 0, "content_block": {"type": "server_tool_use"}}},
            {"type": "stream_event", "session_id": _T2C_UUID_B, "event": {"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "name": "Bash"}}},
            {"type": "stream_event", "session_id": _T2C_UUID_B, "event": {"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "name": "mcp__opencode__shell"}}},
            {"type": "stream_event", "session_id": _T2C_UUID_B, "event": {"type": "message_delta", "delta": "bad"}},
            {"type": "stream_event", "session_id": _T2C_UUID_B, "event": {"type": "message_delta", "delta": {}, "usage": "bad"}},
            {"type": "stream_event", "session_id": _T2C_UUID_B, "event": {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "x"}}},
            {"type": "stream_event", "session_id": _T2C_UUID_B, "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "bad"}}},
            {"type": "stream_event", "session_id": _T2C_UUID_B, "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "x" * (t2c_proto.MAX_DELTA_TEXT_BYTES + 1)}}},
            {"type": "assistant", "session_id": _T2C_UUID_B, "message": "bad"},
            {"type": "assistant", "session_id": _T2C_UUID_B, "message": {"role": "user", "content": []}},
            {"type": "assistant", "session_id": _T2C_UUID_B, "message": {"role": "assistant", "content": "not-list"}},
            {"type": "assistant", "session_id": _T2C_UUID_B, "message": {"role": "assistant", "content": [{"type": "server_tool_use", "name": "web_search"}]}},
            {"type": "assistant", "session_id": _T2C_UUID_B, "message": {"role": "assistant", "content": [{"type": "tool_use", "name": "Bash"}]}},
            {"type": "user", "session_id": _T2C_UUID_B, "message": "bad"},
            {"type": "user", "session_id": _T2C_UUID_B, "message": {"role": "assistant", "content": []}},
            {"type": "result", "session_id": _T2C_UUID_B, "is_error": "yes"},
            {"type": "result", "session_id": _T2C_UUID_B, "is_error": False, "errors": "not-list"},
            {"type": "result", "session_id": _T2C_UUID_B, "modelUsage": ["not-dict"]},
            {"type": "result", "session_id": _T2C_UUID_B, "modelUsage": {_T2C_REAL_SONNET: "not-dict"}},
            {"type": "result", "session_id": _T2C_UUID_B, "modelUsage": {_T2C_REAL_SONNET: {"inputTokens": -1}}},
            {"type": "result", "session_id": _T2C_UUID_B, "permission_denials": "not-list"},
            {"type": "result", "session_id": _T2C_UUID_B, "num_turns": -1},
            {"type": "result", "session_id": _T2C_UUID_B, "uuid": "bad"},
            {"type": "result", "session_id": _T2C_UUID_B, "subtype": "bad subtype!"},
            {"type": "result", "session_id": _T2C_UUID_B, "stop_reason": "bad reason!"},
            {"type": "result", "session_id": _T2C_UUID_B, "usage": {"input_tokens": -5}},
            {"type": "result", "session_id": _T2C_UUID_B, "duration_ms": -1},
            {"type": "result", "session_id": _T2C_UUID_B, "is_error": False, "result": 123},
        ):
            with self.subTest(bad_h2s=str(bad_h2s)[:80]), self.assertRaises(t2c_launch.T2cRefusal):
                t2c_proto.validate_stream_or_result_frame(
                    bad_h2s, expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A,
                    opaque_model_id=_T2C_OPAQUE_WORK, real_model_slug=_T2C_REAL_SONNET,
                    allowed_tools=frozenset({"read"}), private_paths=priv_paths,
                )
        with mock.patch.object(t2c_proto, "MAX_STREAM_FRAME_BYTES", 10):
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_proto.validate_stream_or_result_frame(
                    {"type": "assistant", "session_id": _T2C_UUID_B, "message": {"role": "assistant"}},
                    expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A,
                    opaque_model_id=_T2C_OPAQUE_WORK, real_model_slug=_T2C_REAL_SONNET,
                )
        with mock.patch.object(t2c_proto, "MAX_RESULT_FRAME_BYTES", 10):
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_proto.validate_stream_or_result_frame(
                    {"type": "result", "session_id": _T2C_UUID_B, "subtype": "success", "is_error": False},
                    expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A,
                    opaque_model_id=_T2C_OPAQUE_WORK, real_model_slug=_T2C_REAL_SONNET,
                )

        self.assertEqual(
            t2c_proto.validate_holder_control_response(
                {"type": "control_response", "response": {"subtype": "success", "request_id": "r1"}},
                expected_subtype="set_model",
            )["response"]["response"],
            {},
        )
        ctx_reply = t2c_proto.validate_holder_control_response(
            {"type": "control_response", "response": {"subtype": "success", "request_id": "r1", "response": {
                "totalTokens": 1200, "maxTokens": 200000, "rawMaxTokens": 200000, "percentage": 1,
                "model": _T2C_REAL_SONNET,
                "categories": [
                    {"name": "Messages in /home/alice", "tokens": 1200, "color": "/home/alice/blue", "isDeferred": False},
                    {"name": "Plain", "tokens": 10},
                ],
                "memoryFiles": [{"path": "/home/alice/CLAUDE.md", "type": "user", "tokens": 50}],
                "gridRows": [[]], "future_field": 1,
            }}},
            expected_subtype="get_context_usage", private_paths=priv_paths, opaque_model_id=_T2C_OPAQUE_WORK,
        )["response"]["response"]
        self.assertEqual(ctx_reply["rawMaxTokens"], 200000)
        self.assertEqual(ctx_reply["model"], _T2C_OPAQUE_WORK)
        self.assertNotIn("memoryFiles", ctx_reply)
        self.assertNotIn("gridRows", ctx_reply)
        self.assertNotIn("/home/alice", ctx_reply["categories"][0]["name"])
        self.assertNotIn("/home/alice", ctx_reply["categories"][0]["color"])
        self.assertIn("<redacted-path>", ctx_reply["categories"][0]["color"])
        self.assertEqual(
            t2c_proto.validate_holder_control_response(
                {"type": "control_response", "response": {"subtype": "success", "request_id": "r1", "response": {"totalTokens": 5}}},
                expected_subtype="get_context_usage",
            )["response"]["response"],
            {"totalTokens": 5},
        )
        self.assertEqual(
            t2c_proto.validate_holder_control_response(
                {"type": "control_response", "response": {"subtype": "error", "request_id": "r1", "error": "fail /home/alice/x"}},
                expected_subtype="get_context_usage",
                private_paths=priv_paths,
            )["response"],
            {"subtype": "error", "request_id": "r1", "error": "Claude could not report how much context is used."},
        )
        for bad_hresp, exp_sub in (
            ({"type": "other"}, "set_model"),
            ({"type": "control_response", "response": {"subtype": "success", "request_id": "bad id", "response": {}}}, "set_model"),
            ({"type": "control_response", "response": {"subtype": "error", "request_id": "r1", "error": 123}}, "set_model"),
            ({"type": "control_response", "response": {"subtype": "unknown", "request_id": "r1"}}, "set_model"),
            ({"type": "control_response", "response": {"subtype": "success", "request_id": "r1", "pending_user_dialog_requests": [{"id": "d1"}], "response": {}}}, "set_model"),
            ({"type": "control_response", "response": {"subtype": "success", "request_id": "r1", "response": {"rawMaxTokens": -1}}}, "get_context_usage"),
            ({"type": "control_response", "response": {"subtype": "success", "request_id": "r1", "response": {"categories": "bad"}}}, "get_context_usage"),
            ({"type": "control_response", "response": {"subtype": "success", "request_id": "r1", "response": {"categories": [{"name": "x", "tokens": -1}]}}}, "get_context_usage"),
        ):
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_proto.validate_holder_control_response(bad_hresp, expected_subtype=exp_sub)

        budget = t2c_proto.StreamByteBudget()
        budget.record_to_holder(10)
        budget.record_to_sandbox(20)
        for bad_n in (-1, True, 1.5):
            with self.assertRaises(t2c_launch.T2cRefusal):
                budget.record_to_holder(bad_n)  # type: ignore[arg-type]
            with self.assertRaises(t2c_launch.T2cRefusal):
                budget.record_to_sandbox(bad_n)  # type: ignore[arg-type]
        budget.reset_turn()
        budget.reset_conversation()
        with mock.patch.object(t2c_proto, "MAX_CONV_BYTES_PER_DIR", 5):
            with self.assertRaises(t2c_launch.T2cRefusal):
                budget.record_to_holder(10)
        budget.reset_conversation()
        with mock.patch.object(t2c_proto, "MAX_JOB_BYTES_TO_HOLDER", 5):
            with self.assertRaises(t2c_launch.T2cRefusal):
                budget.record_to_holder(10)
        budget.reset_conversation()
        with mock.patch.object(t2c_proto, "MAX_TURN_BYTES", 5):
            with self.assertRaises(t2c_launch.T2cRefusal):
                budget.record_to_sandbox(10)
        budget.reset_conversation()
        with mock.patch.object(t2c_proto, "MAX_CONV_BYTES_PER_DIR", 5):
            with self.assertRaises(t2c_launch.T2cRefusal):
                budget.record_to_sandbox(10)
        budget.reset_conversation()
        with mock.patch.object(t2c_proto, "MAX_JOB_BYTES_TO_SANDBOX", 5):
            with self.assertRaises(t2c_launch.T2cRefusal):
                budget.record_to_sandbox(10)

    def test_exact_private_path_tripwire_and_user_path_preservation(self):
        priv = t2c_proto.HolderPrivatePaths(
            private_paths=(
                "/run/oc-claude-holder/cfg-9a8b7c6d5e4f3a2b",
                "/run/oc-claude-holder/home-9a8b7c6d5e4f3a2b",
                "/run/oc-claude-holder/tmp-9a8b7c6d5e4f3a2b",
                "/run/oc-claude-holder/rt-9a8b7c6d5e4f3a2b",
            ),
            known_paths=("/etc/claude-code", "/opt/oc-claude-pinned/v2.1.257"),
            host_home="/home/realuser",
        )
        tw = t2c_proto.PrivatePathTripwire(priv)
        user_content = (
            "WORKDIR /home/app\n"
            "RUN cp /tmp/build /run/user/1000/x /dev/shm/y /home/realuser/repo /sandbox/proj "
            "/etc/claude-code/managed-settings.json /opt/oc-claude-pinned/v2.1.257/claude"
        )

        # 1. tools/call write and streamed partial_json deltas preserve user AND well-known constant paths byte-for-byte
        tc = {
            "type": "control_request", "request_id": "mc_preserve",
            "request": {
                "subtype": "mcp_message", "server_name": "opencode",
                "message": {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                            "params": {"name": "write", "arguments": {"path": "/sandbox/proj/Dockerfile", "content": user_content}}},
            },
        }
        _, _, clean_tc = t2c_proto.validate_holder_control_request(
            tc, allowed_tools=frozenset({"write"}), registered_hook_ids={},
            expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A, derived_cwd="/sandbox/proj", tripwire=tw,
        )
        self.assertEqual(clean_tc["request"]["message"]["params"]["arguments"]["content"], user_content)

        # Streamed partial_json chunks preserve all user and known constant paths byte-for-byte
        chunks = ['{"path":"/home/app/Dockerfile","content":"', "/tmp/build ", "/run/user/1000/x ", "/dev/shm/y ", '/etc/claude-code/managed-settings.json /home/realuser/repo"}']
        rebuilt = ""
        for ch in chunks:
            ev = t2c_proto.validate_stream_or_result_frame(
                {"type": "stream_event", "session_id": _T2C_UUID_B, "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": ch}}},
                expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A,
                opaque_model_id=_T2C_OPAQUE_WORK, real_model_slug=_T2C_REAL_SONNET, tripwire=tw,
            )
            rebuilt += ev["event"]["delta"]["partial_json"]
        self.assertEqual(rebuilt, "".join(chunks))

        # Answer text, thinking, user echo, result, and hook tool_input/tool_response stay byte-for-byte unchanged
        asst = t2c_proto.validate_stream_or_result_frame(
            {"type": "assistant", "session_id": _T2C_UUID_B, "message": {"role": "assistant", "model": _T2C_REAL_SONNET, "content": [
                {"type": "text", "text": user_content}, {"type": "thinking", "thinking": user_content},
            ]}},
            expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A,
            opaque_model_id=_T2C_OPAQUE_WORK, real_model_slug=_T2C_REAL_SONNET, tripwire=tw,
        )
        self.assertEqual(asst["message"]["content"][0]["text"], user_content)
        self.assertEqual(asst["message"]["content"][1]["thinking"], user_content)

        res_ok = t2c_proto.validate_stream_or_result_frame(
            {"type": "result", "session_id": _T2C_UUID_B, "subtype": "success", "is_error": False, "result": user_content},
            expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A,
            opaque_model_id=_T2C_OPAQUE_WORK, real_model_slug=_T2C_REAL_SONNET, tripwire=tw, private_paths=priv,
        )
        self.assertEqual(res_ok["result"], user_content)

        # Tail reset across content blocks: end of thinking block + start of text block MUST NOT false-trip!
        p0 = priv.private_paths[0]
        mid0 = len(p0) // 2
        tw_blk = t2c_proto.PrivatePathTripwire(priv)
        for blk_ev in (
            {"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": ""}},
            {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "prefix " + p0[:mid0]}},
            {"type": "content_block_stop", "index": 0},
            {"type": "content_block_start", "index": 1, "content_block": {"type": "text", "text": ""}},
            {"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": p0[mid0:] + " suffix"}},
        ):
            t2c_proto.validate_stream_or_result_frame(
                {"type": "stream_event", "session_id": _T2C_UUID_B, "event": blk_ev},
                expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A,
                opaque_model_id=_T2C_OPAQUE_WORK, real_model_slug=_T2C_REAL_SONNET, tripwire=tw_blk,
            )

        # 2. Every randomized private path triggers immediate upstream refusal in every field (incl. split deltas)
        for p in priv.private_paths:
            tw_split = t2c_proto.PrivatePathTripwire(priv)
            mid = len(p) // 2
            t2c_proto.validate_stream_or_result_frame(
                {"type": "stream_event", "session_id": _T2C_UUID_B, "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "prefix " + p[:mid]}}},
                expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A,
                opaque_model_id=_T2C_OPAQUE_WORK, real_model_slug=_T2C_REAL_SONNET, tripwire=tw_split,
            )
            with self.subTest(split_path=p), self.assertRaises(t2c_launch.T2cRefusal) as ctx:
                t2c_proto.validate_stream_or_result_frame(
                    {"type": "stream_event", "session_id": _T2C_UUID_B, "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": p[mid:] + " suffix"}}},
                    expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A,
                    opaque_model_id=_T2C_OPAQUE_WORK, real_model_slug=_T2C_REAL_SONNET, tripwire=tw_split,
                )
            self.assertEqual((ctx.exception.code, ctx.exception.refusal_class), ("holder_private_path_leaked", "upstream"))

            for leak_frame in (
                {"type": "assistant", "session_id": _T2C_UUID_B, "message": {"role": "assistant", "model": _T2C_REAL_SONNET, "content": [{"type": "thinking", "thinking": f"saw {p}"}]}},
                {"type": "user", "session_id": _T2C_UUID_B, "message": {"role": "user", "content": [{"type": "text", "text": f"saw {p}"}]}},
                {"type": "result", "session_id": _T2C_UUID_B, "subtype": "success", "is_error": False, "result": f"saw {p}"},
            ):
                with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
                    t2c_proto.validate_stream_or_result_frame(
                        leak_frame, expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A,
                        opaque_model_id=_T2C_OPAQUE_WORK, real_model_slug=_T2C_REAL_SONNET, private_paths=priv,
                    )
                self.assertEqual(ctx.exception.refusal_class, "upstream")

            for leak_ctrl in (
                {"type": "control_request", "request_id": "mc_leak", "request": {"subtype": "mcp_message", "server_name": "opencode", "message": {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "write", "arguments": {"content": p}}}}},
                {"type": "control_request", "request_id": "hk_leak1", "request": {"subtype": "hook_callback", "callback_id": "hook_0", "tool_use_id": "tu1", "input": {"session_id": _T2C_UUID_B, "cwd": "/x", "hook_event_name": "PreToolUse", "tool_name": "mcp__opencode__write", "tool_input": {"path": p}, "tool_use_id": "tu1"}}},
            ):
                with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
                    t2c_proto.validate_holder_control_request(
                        leak_ctrl, allowed_tools=frozenset({"write"}), registered_hook_ids={"hook_0": "PreToolUse", "hook_1": "PostToolUse"},
                        expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A, derived_cwd="/sandbox/proj", tripwire=t2c_proto.PrivatePathTripwire(priv),
                    )
                self.assertEqual(ctx.exception.refusal_class, "upstream")

    def test_official_sdk_03263_full_frames_and_future_keys_dropped(self):
        # Built directly from official @anthropic-ai/claude-agent-sdk 0.3.263 (sdk.d.ts) and
        # @anthropic-ai/sdk 0.93.0 (resources/beta/messages/messages.d.ts) with every field + invented future keys.
        priv = t2c_proto.HolderPrivatePaths(
            private_paths=("/run/oc-holder/priv-0123456789abcdef",),
            known_paths=("/etc/claude-code",),
            host_home="/home/alice",
        )
        tw = t2c_proto.PrivatePathTripwire(priv)
        drops: list[str] = []

        # 1. SDKPartialAssistantMessage (message_start + message_delta) with container, context_management, stop_details, ttft_ms, future keys
        ms = t2c_proto.validate_stream_or_result_frame(
            {
                "type": "stream_event", "uuid": _T2C_UUID_A, "session_id": _T2C_UUID_B, "parent_tool_use_id": None,
                "ttft_ms": 42, "user_message_uuid": _T2C_UUID_A, "user_message_uuids": [_T2C_UUID_A], "future_top": 1,
                "event": {
                    "type": "message_start", "future_ev": 2,
                    "message": {
                        "id": "msg_1", "type": "message", "role": "assistant", "model": _T2C_REAL_SONNET,
                        "content": [], "stop_reason": None, "stop_sequence": None,
                        "container": None, "context_management": {"applied_edits": []}, "stop_details": None, "future_msg": 3,
                        "usage": {
                            "input_tokens": 100, "output_tokens": 1, "cache_creation_input_tokens": 50,
                            "cache_read_input_tokens": 25, "cache_creation": {"ephemeral_5m_input_tokens": 50},
                            "server_tool_use": {"web_search_requests": 0}, "service_tier": "standard",
                            "iterations": [], "inference_geo": "us", "future_usage": 4,
                        },
                    },
                },
            },
            expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A,
            opaque_model_id=_T2C_OPAQUE_WORK, real_model_slug=_T2C_REAL_SONNET, tripwire=tw,
        )
        self.assertNotIn("ttft_ms", ms)
        self.assertNotIn("future_top", ms)
        self.assertNotIn("container", ms["event"]["message"])
        self.assertNotIn("context_management", ms["event"]["message"])
        self.assertNotIn("service_tier", ms["event"]["message"]["usage"])
        self.assertEqual(ms["event"]["message"]["usage"], {"input_tokens": 100, "output_tokens": 1, "cache_creation_input_tokens": 50, "cache_read_input_tokens": 25})

        md = t2c_proto.validate_stream_or_result_frame(
            {
                "type": "stream_event", "uuid": _T2C_UUID_A, "session_id": _T2C_UUID_B, "parent_tool_use_id": None,
                "event": {
                    "type": "message_delta", "context_management": None, "future_md": True,
                    "delta": {"stop_reason": "end_turn", "stop_sequence": None, "stop_details": None, "future_d": 1},
                    "usage": {"output_tokens": 42, "iterations": [], "server_tool_use": None, "future_u": 1},
                },
            },
            expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A,
            opaque_model_id=_T2C_OPAQUE_WORK, real_model_slug=_T2C_REAL_SONNET, tripwire=tw,
        )
        self.assertNotIn("context_management", md["event"])
        self.assertNotIn("stop_details", md["event"]["delta"])
        self.assertEqual(md["event"]["usage"], {"output_tokens": 42})

        # 2. SDKAssistantMessage WITH top-level request_id (claude-c1-requestid-20261223) + supersedes + aborted + redacted_thinking
        asst = t2c_proto.validate_stream_or_result_frame(
            {
                "type": "assistant", "uuid": _T2C_UUID_A, "session_id": _T2C_UUID_B, "parent_tool_use_id": None,
                "request_id": "req_01ABC", "user_message_uuid": _T2C_UUID_A, "user_message_uuids": [_T2C_UUID_A],
                "resumed_from_incomplete_thinking": True, "supersedes": [_T2C_UUID_A], "aborted": True,
                "subagent_type": "main", "future_asst": 9,
                "message": {
                    "id": "msg_1", "type": "message", "role": "assistant", "model": _T2C_REAL_SONNET,
                    "content": [{"type": "redacted_thinking", "data": "enc"}, {"type": "text", "text": "hello"}],
                    "container": None, "context_management": None, "stop_details": None, "future_m": 1,
                    "usage": {"input_tokens": 10, "output_tokens": 5, "service_tier": "priority"},
                },
            },
            expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A,
            opaque_model_id=_T2C_OPAQUE_WORK, real_model_slug=_T2C_REAL_SONNET, tripwire=tw,
        )
        for dropped_key in ("request_id", "supersedes", "aborted", "future_asst"):
            self.assertNotIn(dropped_key, asst)
        self.assertNotIn("container", asst["message"])

        # 3. SDKUserMessage echo with isSynthetic / tool_use_result / origin / timestamp / future_user
        ue = t2c_proto.validate_stream_or_result_frame(
            {
                "type": "user", "uuid": _T2C_UUID_A, "session_id": _T2C_UUID_B, "parent_tool_use_id": None,
                "isSynthetic": False, "tool_use_result": {"raw": 1}, "origin": {"kind": "human"},
                "timestamp": "2026-12-23T00:00:00Z", "future_user": 1,
                "message": {"role": "user", "content": [{"type": "text", "text": "hi"}], "future_um": 2},
            },
            expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A,
            opaque_model_id=_T2C_OPAQUE_WORK, real_model_slug=_T2C_REAL_SONNET, tripwire=tw,
        )
        self.assertNotIn("isSynthetic", ue)
        self.assertNotIn("tool_use_result", ue)
        self.assertNotIn("future_um", ue["message"])

        # 4. SDKResultSuccess with full official timing/usage/modelUsage fields + future keys
        res = t2c_proto.validate_stream_or_result_frame(
            {
                "type": "result", "subtype": "success", "uuid": _T2C_UUID_A, "session_id": _T2C_UUID_B,
                "is_error": False, "num_turns": 1, "duration_ms": 100, "duration_api_ms": 80,
                "ttft_ms": 20, "time_to_request_ms": 5, "api_error_status": None, "queued_turn_count": 0,
                "terminal_reason": "completed", "fast_mode_state": "off", "user_message_uuid": _T2C_UUID_A,
                "total_cost_usd": 0.01, "stop_reason": "end_turn", "result": "done", "future_res": 1,
                "usage": {
                    "input_tokens": 100, "output_tokens": 20, "cache_creation_input_tokens": 0,
                    "cache_read_input_tokens": 0, "cache_creation": {}, "server_tool_use": {},
                    "service_tier": "standard", "iterations": [], "future_ru": 1,
                },
                "modelUsage": {
                    _T2C_REAL_SONNET: {
                        "inputTokens": 100, "outputTokens": 20, "thinkingTokens": 0,
                        "cacheReadInputTokens": 0, "cacheCreationInputTokens": 0, "webSearchRequests": 0,
                        "costUSD": 0.01, "contextWindow": 200000, "maxOutputTokens": 32768,
                        "canonicalModel": _T2C_REAL_SONNET, "provider": "firstParty", "costBasis": "list", "future_mu": 1,
                    },
                },
                "permission_denials": [],
            },
            expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A,
            opaque_model_id=_T2C_OPAQUE_WORK, real_model_slug=_T2C_REAL_SONNET, tripwire=tw,
        )
        for dropped_key in ("ttft_ms", "fast_mode_state", "terminal_reason", "future_res"):
            self.assertNotIn(dropped_key, res)
        self.assertEqual(res["usage"], {"input_tokens": 100, "output_tokens": 20, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0})
        self.assertNotIn("canonicalModel", res["modelUsage"][_T2C_OPAQUE_WORK])
        self.assertNotIn("future_mu", res["modelUsage"][_T2C_OPAQUE_WORK])

        # 5. Unknown informational SDKMessage top-level types dropped & counted (bounded, sanitized <= 40 chars)
        for info_type in ("rate_limit_event", "tool_progress", "thinking_tokens", "session_state_changed", "x" * 60 + " bad!"):
            self.assertIsNone(t2c_proto.validate_stream_or_result_frame(
                {"type": info_type, "session_id": _T2C_UUID_B, "detail": "ignored"},
                expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A,
                opaque_model_id=_T2C_OPAQUE_WORK, real_model_slug=_T2C_REAL_SONNET, drop_log=drops,
            ))
        self.assertEqual(drops[:4], ["rate_limit_event", "tool_progress", "thinking_tokens", "session_state_changed"])
        self.assertEqual(len(drops[4]), t2c_proto.MAX_DROP_NAME_LEN)
        self.assertIsNone(t2c_proto.validate_stream_or_result_frame(
            {"type": "rate_limit_event", "session_id": _T2C_UUID_B},
            expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A,
            opaque_model_id=_T2C_OPAQUE_WORK, real_model_slug=_T2C_REAL_SONNET,
        ))

    def test_real_recorded_m1b_m1c_wire_frames_replay(self):
        # Verbatim recorded SDK 0.3.301 frames from M1b (pid26 PDF / pid199 PNG) and M1c (pid27 Path A/B)
        holder_sid = "f10f293d-e09a-4b54-9681-cfea484572f7"
        alias_sid = _T2C_UUID_A
        opaque = "oc-work--claude-sonnet-4-6"
        real_slug = "claude-sonnet-4-6"
        tools = frozenset({"read", "edit"})
        hooks = {"hook_0": "PreToolUse", "hook_1": "PostToolUse"}
        priv = t2c_proto.HolderPrivatePaths(
            private_paths=("/run/oc-holder-priv/a1b2c3d4e5f67890",),
            known_paths=("/etc/claude-code",),
            host_home="/home/realuser",
        )
        tw = t2c_proto.PrivatePathTripwire(priv)
        corr = t2c_corr.ReplyCorrelator(entry_timeout_s=30.0)

        init_req = {
            "request_id": "ssm47vcfzad", "type": "control_request",
            "request": {
                "subtype": "initialize",
                "hooks": {"PreToolUse": [{"hookCallbackIds": ["hook_0"]}], "PostToolUse": [{"hookCallbackIds": ["hook_1"]}]},
                "sdkMcpServers": ["opencode"],
                "sdkMcpServerManifests": {"opencode": {
                    "initializeResult": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "opencode", "version": "1.0.0"}},
                    "toolsListResult": {"tools": [_t2c_sample_tool("read"), _t2c_sample_tool("edit")]},
                }},
                "appendSystemPrompt": "You are OpenCode.", "systemPromptSnapshot": False, "skills": [],
            },
        }
        v_init = t2c_proto.validate_initialize_request(init_req, tools_enabled=True)
        self.assertEqual(v_init.manifest_tools, tools)

        # Recorded MCP initialize + notifications/initialized + tools/list
        for rid, meth, jid, reply_mcp in (
            ("cli_req_26_1", "initialize", 1, {"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "opencode", "version": "1.0.0"}}}),
            ("cli_req_26_2", "notifications/initialized", None, {"jsonrpc": "2.0", "result": {}, "id": 0}),
            ("cli_req_26_3", "tools/list", 2, {"jsonrpc": "2.0", "id": 2, "result": {"tools": [_t2c_sample_tool("read"), _t2c_sample_tool("edit")]}}),
        ):
            msg_body = {"jsonrpc": "2.0", "method": meth}
            if jid is not None:
                msg_body["id"] = jid
                msg_body["params"] = {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "claude-code", "version": "2.1.257"}} if meth == "initialize" else {}
            t2c_proto.validate_holder_control_request(
                {"type": "control_request", "request_id": rid, "request": {"subtype": "mcp_message", "server_name": "opencode", "message": msg_body}},
                allowed_tools=tools, registered_hook_ids=hooks, expected_holder_session=holder_sid, session_alias=alias_sid, derived_cwd="/sandbox/work", tripwire=tw,
            )
            corr.register_holder_mcp_request(request_id=rid, method=meth, jsonrpc_id=jid, now=1.0)
            corr.correlate_sandbox_response(
                {"type": "control_response", "response": {"subtype": "success", "request_id": rid, "response": {"mcp_response": reply_mcp}}},
                now=1.1,
            )

        # Recorded system/init + stream_event + assistant + PreToolUse + tools/call + PostToolUse + result
        t2c_proto.validate_system_frame(
            {"type": "system", "subtype": "init", "uuid": "a98415d8-68e3-446a-b2fd-e41decc5237b", "session_id": holder_sid, "cwd": "/tmp/scratch/work",
             "tools": ["mcp__opencode__edit", "mcp__opencode__read"], "mcp_servers": [{"name": "opencode", "status": "connected", "source": "sdk"}],
             "model": real_slug, "permissionMode": "default", "slash_commands": [], "plugins": [], "skills": [], "apiKeySource": "none", "claude_code_version": "2.1.257"},
            expected_holder_session=holder_sid, session_alias=alias_sid, expected_real_model=real_slug, opaque_model_id=opaque,
            pinned_claude_version="2.1.257", expected_tools=tools, expect_opencode_mcp=True, derived_cwd="/sandbox/work",
        )
        recorded_pre = {
            "type": "control_request", "request_id": "cli_req_26_4",
            "request": {"subtype": "hook_callback", "callback_id": "hook_0",
                        "input": {"session_id": holder_sid, "cwd": "/tmp/scratch/work", "hook_event_name": "PreToolUse",
                                  "tool_name": "mcp__opencode__read", "tool_input": {"path": "/tmp/scratch/work/tiny.pdf"}, "tool_use_id": "toolu_m1b_26_1"},
                        "tool_use_id": "toolu_m1b_26_1"},
        }
        _, _, out_pre = t2c_proto.validate_holder_control_request(
            recorded_pre, allowed_tools=tools, registered_hook_ids=hooks,
            expected_holder_session=holder_sid, session_alias=alias_sid, derived_cwd="/sandbox/work", tripwire=tw,
        )
        self.assertEqual(out_pre["request"]["input"]["tool_input"]["path"], "/tmp/scratch/work/tiny.pdf")
        self.assertEqual(out_pre["request"]["input"]["cwd"], "/sandbox/work")

        recorded_post = {
            "type": "control_request", "request_id": "cli_req_26_6",
            "request": {"subtype": "hook_callback", "callback_id": "hook_1",
                        "input": {"session_id": holder_sid, "cwd": "/tmp/scratch/work", "hook_event_name": "PostToolUse",
                                  "tool_name": "mcp__opencode__read", "tool_input": {"path": "/tmp/scratch/work/tiny.pdf"},
                                  "tool_response": {"content": [{"type": "text", "text": "PDF read successfully"}], "isError": False},
                                  "tool_use_id": "toolu_m1b_26_1"},
                        "tool_use_id": "toolu_m1b_26_1"},
        }
        _, _, out_post = t2c_proto.validate_holder_control_request(
            recorded_post, allowed_tools=tools, registered_hook_ids=hooks,
            expected_holder_session=holder_sid, session_alias=alias_sid, derived_cwd="/sandbox/work", tripwire=tw,
        )
        self.assertNotIn("tool_response", out_post["request"]["input"])


class TestClaudeT2cCorrelator(unittest.TestCase):
    def test_mcp_init_notif_tools_list_tools_call_and_hooks_correlation(self):
        corr = t2c_corr.ReplyCorrelator(entry_timeout_s=30.0)
        self.assertFalse(corr.init_predicate_passed)
        self.assertIsNone(corr.frozen_tools)
        corr.register_sandbox_request("sr1", "set_model")
        with self.assertRaises(t2c_launch.T2cRefusal):
            corr.register_sandbox_request("sr1", "set_model")
        self.assertEqual(corr.consume_sandbox_request("sr1"), "set_model")
        with self.assertRaises(t2c_launch.T2cRefusal):
            corr.consume_sandbox_request("sr1")

        corr.register_holder_mcp_request(request_id="c1", method="initialize", jsonrpc_id=1, now=10.0)
        r_init = corr.correlate_sandbox_response({
            "type": "control_response",
            "response": {"subtype": "success", "request_id": "c1", "response": {
                "mcp_response": {"jsonrpc": "2.0", "id": 1, "result": {
                    "protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                    "serverInfo": {"name": "opencode", "version": "1.0.0"},
                }},
            }},
        }, now=11.0)
        self.assertFalse(r_init.triggers_upstream)

        corr.register_holder_mcp_request(request_id="c2", method="notifications/initialized", jsonrpc_id=None, now=11.0)
        with self.assertRaises(t2c_launch.T2cRefusal):
            corr.register_holder_mcp_request(request_id="c2_dup", method="notifications/initialized", jsonrpc_id=None, now=11.0)
        with self.assertRaises(t2c_launch.T2cRefusal):
            corr.cancel_request("c2", now=11.5)
        r_notif = corr.correlate_sandbox_response({
            "type": "control_response",
            "response": {"subtype": "success", "request_id": "c2", "response": {
                "mcp_response": {"jsonrpc": "2.0", "result": {}, "id": 0},
            }},
        }, now=12.0)
        self.assertEqual(r_notif.action, "forward")

        corr.register_holder_mcp_request(request_id="c3", method="tools/list", jsonrpc_id=2, now=12.0)
        r_list = corr.correlate_sandbox_response({
            "type": "control_response",
            "response": {"subtype": "success", "request_id": "c3", "response": {
                "mcp_response": {"jsonrpc": "2.0", "id": 2, "result": {"tools": [_t2c_sample_tool("read")]}},
            }},
        }, now=13.0)
        self.assertEqual(r_list.discovered_tools, frozenset({"read"}))
        with self.assertRaises(t2c_launch.T2cRefusal):
            corr.mark_init_predicate_passed(tools=frozenset({"read"}), manifest_tools=frozenset({"write"}))
        corr.mark_init_predicate_passed(tools=frozenset({"read"}), manifest_tools=frozenset({"read"}))
        self.assertTrue(corr.init_predicate_passed)
        self.assertEqual(corr.frozen_tools, frozenset({"read"}))
        with self.assertRaises(t2c_launch.T2cRefusal):
            corr.register_holder_mcp_request(request_id="c3_late", method="tools/list", jsonrpc_id=3, now=14.0)

        corr.register_holder_mcp_request(request_id="c4", method="tools/call", jsonrpc_id=10, now=15.0)
        r_call = corr.correlate_sandbox_response({
            "type": "control_response",
            "response": {"subtype": "success", "request_id": "c4", "response": {
                "mcp_response": {"jsonrpc": "2.0", "id": 10, "result": {"content": [{"type": "text", "text": "ok"}], "isError": False}},
            }},
        }, now=16.0)
        self.assertTrue(r_call.triggers_upstream)

        corr.register_holder_hook_callback(request_id="h1", callback_id="hook_0", hook_event="PreToolUse", tool_use_id="tu1", now=16.0)
        self.assertFalse(corr.correlate_sandbox_response(
            {"type": "control_response", "response": {"subtype": "success", "request_id": "h1", "response": {}}}, now=17.0,
        ).triggers_upstream)
        corr.register_holder_hook_callback(request_id="h2", callback_id="hook_1", hook_event="PostToolUse", tool_use_id="tu1", now=17.0)
        self.assertTrue(corr.correlate_sandbox_response(
            {"type": "control_response", "response": {"subtype": "error", "request_id": "h2", "error": "hook failed"}}, now=18.0,
        ).triggers_upstream)

        corr.register_holder_mcp_request(request_id="c5", method="tools/call", jsonrpc_id=11, now=18.0)
        self.assertTrue(corr.correlate_sandbox_response(
            {"type": "control_response", "response": {"subtype": "error", "request_id": "c5", "error": "boom"}}, now=19.0,
        ).triggers_upstream)

    def test_cancelled_tombstones_item_4b_and_all_refusals(self):
        corr = t2c_corr.ReplyCorrelator(entry_timeout_s=30.0)
        corr.register_holder_mcp_request(request_id="tc1", method="tools/call", jsonrpc_id=1, now=100.0)
        corr.cancel_request("tc1", now=102.0)
        dropped = corr.correlate_sandbox_response({
            "type": "control_response",
            "response": {"subtype": "success", "request_id": "tc1", "response": {"mcp_response": {"jsonrpc": "2.0", "id": 1, "result": {}}}},
        }, now=105.0)
        self.assertEqual(dropped.action, "drop_late_cancelled")
        self.assertEqual(dropped.receipt_code, "late_cancelled_reply_dropped")
        self.assertFalse(dropped.triggers_upstream)

        with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
            corr.correlate_sandbox_response({
                "type": "control_response",
                "response": {"subtype": "success", "request_id": "tc1", "response": {"mcp_response": {"jsonrpc": "2.0", "id": 1, "result": {}}}},
            }, now=105.5)
        self.assertEqual(ctx.exception.code, "duplicate_control_response")

        corr.register_holder_mcp_request(request_id="tc_other", method="ping", jsonrpc_id=99, now=100.0)
        corr.register_holder_mcp_request(request_id="tc2", method="tools/call", jsonrpc_id=2, now=100.0)
        corr.register_holder_mcp_request(request_id="nc1", method="notifications/cancelled", jsonrpc_id=2, now=101.0)
        with self.assertRaises(t2c_launch.T2cRefusal):
            corr.correlate_sandbox_response({
                "type": "control_response",
                "response": {"subtype": "success", "request_id": "tc2", "response": {"mcp_response": {"jsonrpc": "2.0", "id": 2, "result": {}}}},
            }, now=110.0)

        corr.register_holder_hook_callback(request_id="hk1", callback_id="h0", hook_event="PreToolUse", tool_use_id="tu", now=100.0)
        corr.cancel_all_in_flight(now=101.0)
        with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
            corr.correlate_sandbox_response({
                "type": "control_response",
                "response": {"subtype": "success", "request_id": "hk1", "response": {"mcp_response": {"jsonrpc": "2.0", "id": 1, "result": {}}}},
            }, now=102.0)
        self.assertEqual(ctx.exception.code, "mismatched_cancelled_reply_kind")

        # Security P1-4 / General P2-1: malformed tombstoned replies MUST fail as sandbox violations (+1 strike),
        # never be silently dropped, for BOTH hook_callback and mcp_message tombstones.
        bad_tombstone_replies = [
            {"subtype": "error", "request_id": "t", "error": 123},
            {"subtype": "error", "request_id": "t", "error": "x", "extra": 1},
            {"subtype": "success", "request_id": "t", "response": "not-a-dict"},
            {"subtype": "success", "request_id": "t", "extra": 1},
            {"subtype": "success", "request_id": "t", "response": {"mcp_response": "garbage"}},
            {"subtype": "success", "request_id": "t", "response": {"mcp_response": {"jsonrpc": "2.0", "id": True, "result": {}}}},
            {"subtype": "success", "request_id": "t", "response": {"mcp_response": {"jsonrpc": "2.0", "id": 1, "extra": 1}}},
            {"subtype": "success", "request_id": "t", "response": {"hookSpecificOutput": "not-dict"}},
            {"subtype": "success", "request_id": "t", "response": {"unexpected": 1}},
        ]
        for idx, body_tpl in enumerate(bad_tombstone_replies):
            for kind in ("hook", "mcp"):
                rid = f"mal_{kind}_{idx}"
                if kind == "hook":
                    corr.register_holder_hook_callback(request_id=rid, callback_id="h0", hook_event="PreToolUse", tool_use_id="tu", now=100.0)
                else:
                    corr.register_holder_mcp_request(request_id=rid, method="tools/call", jsonrpc_id=500 + idx, now=100.0)
                corr.cancel_request(rid, now=101.0)
                body = {**body_tpl, "request_id": rid}
                with self.subTest(rid=rid), self.assertRaises(t2c_launch.T2cRefusal) as ctx:
                    corr.correlate_sandbox_response({"type": "control_response", "response": body}, now=102.0)
                self.assertEqual(ctx.exception.refusal_class, "sandbox")

        # Security P1-4: bool JSON-RPC IDs rejected on registration, notifications/cancelled, and notifications/initialized ack
        with self.assertRaises(t2c_launch.T2cRefusal):
            corr.register_holder_mcp_request(request_id="bool_rpc", method="tools/call", jsonrpc_id=True, now=100.0)
        with self.assertRaises(t2c_launch.T2cRefusal):
            corr.register_holder_mcp_request(request_id="bool_cancel", method="notifications/cancelled", jsonrpc_id=True, now=100.0)
        corr.reset_for_new_process()
        corr.register_holder_mcp_request(request_id="ni_bool", method="notifications/initialized", jsonrpc_id=None, now=100.0)
        with self.assertRaises(t2c_launch.T2cRefusal):
            corr.correlate_sandbox_response(
                {"type": "control_response", "response": {"subtype": "success", "request_id": "ni_bool", "response": {"mcp_response": {"jsonrpc": "2.0", "result": {}, "id": False}}}},
                now=101.0,
            )
        corr.reset_for_new_process()
        # Security P2-1: bound _sandbox_requests to MAX_OUTSTANDING_SANDBOX_REQUESTS
        with mock.patch.object(t2c_corr, "MAX_OUTSTANDING_SANDBOX_REQUESTS", 2):
            corr.register_sandbox_request("b1", "interrupt")
            corr.register_sandbox_request("b2", "interrupt")
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
                corr.register_sandbox_request("b3", "interrupt")
            self.assertEqual(ctx.exception.code, "too_many_sandbox_requests")
        corr.reset_for_new_process()
        # Security P1-4: permissionDecision inside control_response triggers can_use_tool refusal
        corr.register_holder_hook_callback(request_id="pd1", callback_id="h0", hook_event="PreToolUse", tool_use_id="tu", now=100.0)
        with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
            corr.correlate_sandbox_response(
                {"type": "control_response", "response": {"subtype": "success", "request_id": "pd1", "response": {"permissionDecision": "allow"}}},
                now=101.0,
            )
        self.assertEqual(ctx.exception.code, "can_use_tool_reply_refused")
        corr.reset_for_new_process()

        corr.register_holder_hook_callback(request_id="hk2", callback_id="h0", hook_event="PreToolUse", tool_use_id="tu", now=100.0)
        corr.cancel_request("hk2", now=101.0)
        self.assertEqual(
            corr.correlate_sandbox_response(
                {"type": "control_response", "response": {"subtype": "error", "request_id": "hk2", "error": "x"}}, now=102.0,
            ).action,
            "drop_late_cancelled",
        )

        corr.register_holder_hook_callback(request_id="hk3", callback_id="h0", hook_event="PreToolUse", tool_use_id="tu", now=100.0)
        corr.cancel_request("hk3", now=101.0)
        with mock.patch.object(t2c_corr, "LATE_CANCELLED_REPLY_IS_VIOLATION", True):
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
                corr.correlate_sandbox_response(
                    {"type": "control_response", "response": {"subtype": "success", "request_id": "hk3", "response": {}}}, now=102.0,
                )
            self.assertEqual(ctx.exception.code, "late_cancelled_reply")

        with mock.patch.object(t2c_corr, "MAX_CANCELLED_TOMBSTONES", 2):
            for idx in range(3):
                corr.register_holder_hook_callback(request_id=f"ev{idx}", callback_id="h0", hook_event="PreToolUse", tool_use_id="tu", now=200.0 + idx)
                corr.cancel_request(f"ev{idx}", now=200.5 + idx)
            with self.assertRaises(t2c_launch.T2cRefusal):
                corr.correlate_sandbox_response(
                    {"type": "control_response", "response": {"subtype": "success", "request_id": "ev0", "response": {}}}, now=203.0,
                )

        corr.reset_for_new_process()
        with self.assertRaises(t2c_launch.T2cRefusal):
            corr.register_holder_mcp_request(request_id="bad_n", method="tools/call", jsonrpc_id=None, now=1.0)
        with self.assertRaises(t2c_launch.T2cRefusal):
            corr.register_holder_mcp_request(request_id="bad_c", method="notifications/cancelled", jsonrpc_id=999, now=1.0)
        corr.register_holder_mcp_request(request_id="dup1", method="ping", jsonrpc_id=1, now=1.0)
        with self.assertRaises(t2c_launch.T2cRefusal):
            corr.register_holder_mcp_request(request_id="dup1", method="ping", jsonrpc_id=2, now=1.0)
        with self.assertRaises(t2c_launch.T2cRefusal):
            corr.correlate_sandbox_response(
                {"type": "control_response", "response": {"subtype": "success", "request_id": "dup1", "response": {"behavior": "allow"}}}, now=2.0,
            )
        with self.assertRaises(t2c_launch.T2cRefusal):
            corr.correlate_sandbox_response({"type": "other"}, now=2.0)
        with self.assertRaises(t2c_launch.T2cRefusal):
            corr.correlate_sandbox_response({"type": "control_response", "response": "bad"}, now=2.0)
        with self.assertRaises(t2c_launch.T2cRefusal):
            corr.correlate_sandbox_response({"type": "control_response", "response": {"subtype": "other", "request_id": "dup1"}}, now=2.0)
        with self.assertRaises(t2c_launch.T2cRefusal):
            corr.correlate_sandbox_response({"type": "control_response", "response": {"subtype": "success", "request_id": "dup1", "response": "bad"}}, now=2.0)
        corr.register_holder_mcp_request(request_id="bad_wrap", method="ping", jsonrpc_id=5, now=2.0)
        with self.assertRaises(t2c_launch.T2cRefusal):
            corr.correlate_sandbox_response({"type": "control_response", "response": {"subtype": "success", "request_id": "bad_wrap", "response": {"wrong": 1}}}, now=3.0)
        corr.register_holder_mcp_request(request_id="bad_err1", method="ping", jsonrpc_id=6, now=2.0)
        with self.assertRaises(t2c_launch.T2cRefusal):
            corr.correlate_sandbox_response({"type": "control_response", "response": {"subtype": "error", "request_id": "bad_err1", "error": "x", "extra": 1}}, now=3.0)
        corr.register_holder_mcp_request(request_id="bad_err2", method="ping", jsonrpc_id=7, now=2.0)
        with self.assertRaises(t2c_launch.T2cRefusal):
            corr.correlate_sandbox_response({"type": "control_response", "response": {"subtype": "error", "request_id": "bad_err2", "error": 123}}, now=3.0)
        corr.register_holder_mcp_request(request_id="n_err", method="notifications/initialized", jsonrpc_id=None, now=2.0)
        with self.assertRaises(t2c_launch.T2cRefusal):
            corr.correlate_sandbox_response({"type": "control_response", "response": {"subtype": "error", "request_id": "n_err", "error": "no"}}, now=3.0)
        corr.reset_for_new_process()
        corr.register_holder_mcp_request(request_id="n_bad", method="notifications/initialized", jsonrpc_id=None, now=2.0)
        with self.assertRaises(t2c_launch.T2cRefusal):
            corr.correlate_sandbox_response({"type": "control_response", "response": {"subtype": "success", "request_id": "n_bad", "response": {"mcp_response": {}}}}, now=3.0)
        corr.register_holder_mcp_request(request_id="exp1", method="ping", jsonrpc_id=8, now=2.0)
        with self.assertRaises(t2c_launch.T2cRefusal):
            corr.correlate_sandbox_response({"type": "control_response", "response": {"subtype": "success", "request_id": "exp1", "response": {"mcp_response": {"jsonrpc": "2.0", "id": 8, "result": {}}}}}, now=100.0)
        corr.reset_for_new_process()
        corr.register_holder_mcp_request(request_id="ni_stay", method="notifications/initialized", jsonrpc_id=None, now=100.0)
        corr.cancel_all_in_flight(now=101.0)
        self.assertEqual(
            corr.correlate_sandbox_response(
                {"type": "control_response", "response": {"subtype": "success", "request_id": "ni_stay", "response": {"mcp_response": {"jsonrpc": "2.0", "result": {}, "id": 0}}}},
                now=102.0,
            ).action,
            "forward",
        )

    def test_keep_alive_and_two_strike_tracker(self):
        ka = t2c_corr.KeepAliveTracker(min_interval_s=1.0)
        self.assertEqual(ka.check({"type": "keep_alive"}, now=10.0), {"type": "keep_alive"})
        with self.assertRaises(t2c_launch.T2cRefusal):
            ka.check({"type": "keep_alive"}, now=10.5)
        self.assertEqual(ka.check({"type": "keep_alive"}, now=11.0), {"type": "keep_alive"})
        with self.assertRaises(t2c_launch.T2cRefusal):
            ka.check({"type": "keep_alive", "extra": 1}, now=15.0)

        tracker = t2c_corr.JobStrikeTracker()
        self.assertFalse(tracker.record_refusal(t2c_launch.T2cRefusal("c1", refusal_class="upstream")))
        self.assertFalse(tracker.record_refusal(t2c_launch.T2cRefusal("c2", refusal_class="compaction")))
        self.assertEqual(tracker.strikes, 0)
        self.assertFalse(tracker.record_refusal(t2c_launch.T2cRefusal("s1", refusal_class="sandbox")))
        self.assertEqual(tracker.strikes, 1)
        self.assertFalse(tracker.route_retired)
        self.assertTrue(tracker.record_refusal(t2c_launch.T2cRefusal("s2", refusal_class="sandbox")))
        self.assertEqual(tracker.strikes, 2)
        self.assertTrue(tracker.route_retired)

    def test_m1c_path_a_twice_in_a_row_zero_strikes_and_path_b_parked_tool(self):
        corr = t2c_corr.ReplyCorrelator(entry_timeout_s=30.0)
        strikes = t2c_corr.JobStrikeTracker()
        # Scenario 1 (M1c Path A): Esc during permission.asked TWICE in a row; late "Cancelled by user."
        # arrives 0.08 ms after the next turn's user frame -> tombstoned on interrupt/result, dropped, 0 strikes.
        for idx, (req_id, rpc_id, t0) in enumerate((("cli_req_27_5", 101, 10.0), ("cli_req_27_7", 102, 20.0)), start=1):
            corr.register_holder_mcp_request(request_id=req_id, method="tools/call", jsonrpc_id=rpc_id, now=t0)
            self.assertTrue(corr.has_active_tools_call(now=t0 + 0.01))
            # OpenCode sends interrupt, receives terminal result with is_error=True (ensure errors array present)
            corr.cancel_all_in_flight(now=t0 + 0.25)
            self.assertFalse(corr.has_active_tools_call(now=t0 + 0.25))
            res_frame = t2c_proto.validate_stream_or_result_frame(
                {"type": "result", "session_id": _T2C_UUID_B, "subtype": "error_during_execution", "is_error": True, "stop_reason": "interrupted"},
                expected_holder_session=_T2C_UUID_B, session_alias=_T2C_UUID_A,
                opaque_model_id=_T2C_OPAQUE_WORK, real_model_slug=_T2C_REAL_SONNET,
            )
            self.assertEqual(res_frame["errors"], ["api_error"])
            # Next turn's user frame arrives, followed 0.08 ms later by late "Cancelled by user." control_response
            t2c_proto.validate_user_frame({
                "type": "user", "uuid": _T2C_UUID_A, "parent_tool_use_id": None, "client_composed": True,
                "message": {"role": "user", "content": [{"type": "text", "text": f"Recovery turn {idx}"}]},
            })
            late = corr.correlate_sandbox_response({
                "type": "control_response",
                "response": {"subtype": "success", "request_id": req_id, "response": {
                    "mcp_response": {"jsonrpc": "2.0", "id": rpc_id, "result": {
                        "content": [{"type": "text", "text": "Cancelled by user."}], "isError": True,
                    }},
                }},
            }, now=t0 + 0.63)
            self.assertEqual(late.action, "drop_late_cancelled")
            self.assertEqual(late.receipt_code, "late_cancelled_reply_dropped")
            self.assertFalse(late.triggers_upstream)
        self.assertEqual(strikes.strikes, 0)
        self.assertFalse(strikes.route_retired)

        # Scenario 2 (M1c Path B): Esc during running shell tool -> no interrupt; parked process receives
        # user(priority="next") while tools/call stays active, then valid isError=True tools/call reply.
        corr.register_holder_mcp_request(request_id="cli_req_27_9", method="tools/call", jsonrpc_id=103, now=30.0)
        self.assertTrue(corr.has_active_tools_call(now=30.5))
        queued_user = t2c_proto.validate_user_frame({
            "type": "user", "uuid": _T2C_UUID_A, "parent_tool_use_id": None, "client_composed": True,
            "priority": "next",
            "message": {"role": "user", "content": [{"type": "text", "text": "Follow-up after shell Esc"}]},
        })
        self.assertEqual(queued_user["priority"], "next")
        self.assertTrue(corr.has_active_tools_call(now=30.5))
        shell_reply = corr.correlate_sandbox_response({
            "type": "control_response",
            "response": {"subtype": "success", "request_id": "cli_req_27_9", "response": {
                "mcp_response": {"jsonrpc": "2.0", "id": 103, "result": {
                    "content": [{"type": "text", "text": "Command interrupted by the user"}], "isError": True,
                }},
            }},
        }, now=30.50008)
        self.assertEqual(shell_reply.action, "forward")
        self.assertTrue(shell_reply.triggers_upstream)
        self.assertFalse(corr.has_active_tools_call(now=30.501))
