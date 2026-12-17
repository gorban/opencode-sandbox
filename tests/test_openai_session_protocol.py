"""Tests for interactive Responses request sanitizer, reasoning vault, and fail-closed SSE projector."""

import hashlib
import json
import re
import unittest
from unittest.mock import patch

from oc_openai import session_protocol
from oc_openai.session_protocol import (
    HANDLE_PREFIX,
    ContinuationSlot,
    EmittedToolCall,
    ExpectedOutputItem,
    ForegroundTurnAdmission,
    FrozenToolProjection,
    OrdinaryToolPolicy,
    OrdinaryTranscriptState,
    ReasoningVault,
    RequestRefused,
    SessionStreamProjector,
    StreamAborted,
    format_models_response,
    ordinary_tool_declaration_sha256,
    ordinary_wave1_tools,
    parse_ordinary_worker_request,
    parse_worker_request,
)
from oc_providers import contracts


def _http_req(method, path, body=None, *, token="tok-secret", host="127.0.0.1:8401", extra_headers=None):
    raw_body = b"" if body is None else json.dumps(body).encode("utf-8")
    lines = [
        f"{method} {path} HTTP/1.1",
        f"Host: {host}",
        f"Authorization: Bearer {token}",
    ]
    if body is not None:
        lines.append("Content-Type: application/json")
        lines.append(f"Content-Length: {len(raw_body)}")
    if extra_headers:
        lines.extend(extra_headers)
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + raw_body


class SessionProtocolTests(unittest.TestCase):
    def setUp(self):
        self.models = frozenset({"gpt-6.2-sol", "gpt-6.2-mini"})
        self.vault = ReasoningVault()

    def test_header_name_token_alphabet_matches_previous_parser(self):
        old_name_pattern = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
        names = [bytes([byte]) for byte in range(256)]
        names.extend((b"", b"X-Session-ID", b"!#$%&'*+-.^_`|~", b"X-\xff", b"X Y", b"X\n"))
        # Admit all candidates at the separate header allowlist to exercise the lexer.
        with patch.object(session_protocol, "_ALLOWED_HEADERS", {name.lower() for name in names}):
            for name in names:
                with self.subTest(name=name):
                    if old_name_pattern.fullmatch(name):
                        self.assertEqual(session_protocol._parse_headers([name + b": v"]), {name.lower(): b"v"})
                    else:
                        with self.assertRaises(RequestRefused) as error:
                            session_protocol._parse_headers([name + b": v"])
                        self.assertEqual((error.exception.status, error.exception.code), (400, "invalid_request"))

    def test_header_name_classification_order_and_normalization(self):
        self.assertEqual(
            session_protocol._parse_headers([b"HoSt:\t127.0.0.1:8401  ", b"X-Session-ID: abc"]),
            {b"host": b"127.0.0.1:8401", b"x-session-id": b"abc"},
        )
        for lines, (expected_status, expected_code) in (
            ([b"OrIgIn: \xff"], (403, "forbidden_header")),
            ([b"Sec-Fetch-Site: local"], (403, "forbidden_header")),
            ([b"sEc-Ch-Ua: client"], (403, "forbidden_header")),
            ([b"Sec-Fetch-\xff: local"], (400, "invalid_request")),
            ([b"Host: first", b"hOsT: second"], (400, "invalid_request")),
            ([b"Origin"], (400, "invalid_request")),
            ([b": origin"], (400, "invalid_request")),
            ([b"Unknown: value"], (400, "invalid_request")),
        ):
            with self.subTest(lines=lines):
                with self.assertRaises(RequestRefused) as error:
                    session_protocol._parse_headers(lines)
                self.assertEqual(error.exception.status, expected_status)
                self.assertEqual(error.exception.code, expected_code)

    def test_rejects_csrf_bad_host_bad_auth_and_forbidden_fields(self):
        base = {"model": "gpt-6.2-sol", "stream": True, "store": False,
                "input": [{"role": "user", "content": "hello"}]}
        bad_requests = [
            (_http_req("POST", "/v1/responses", base, extra_headers=["Origin: http://evil.invalid"]), 403),
            (_http_req("POST", "/v1/responses", base, extra_headers=["Sec-Fetch-Site: cross-site"]), 403),
            (_http_req("POST", "/v1/responses", base, extra_headers=["Cookie: a=1"]), 403),
            (_http_req("POST", "/v1/responses", base, host="evil.invalid:8401"), 403),
            (_http_req("POST", "/v1/responses", base, token="wrong"), 401),
            (_http_req("POST", "/v1/responses", {**base, "store": True}), 400),
            (_http_req("POST", "/v1/responses", {**base, "stream": False}), 400),
            (_http_req("POST", "/v1/responses", {**base, "previous_response_id": "resp_1"}), 400),
            (_http_req("POST", "/v1/responses", {**base, "metadata": {"a": "b"}}), 400),
            (_http_req("POST", "/v1/responses", {**base, "tools": [{"type": "web_search"}]}), 400),
            (_http_req("POST", "/v1/responses", {**base, "tool_choice": {"type": "web_search"}}), 400),
            (_http_req("POST", "/v1/responses", {**base, "input": [{"type": "item_reference", "id": "x"}]}), 400),
            (_http_req("POST", "/v1/responses", {**base, "input": [{"role": "user", "content": [{"type": "input_image", "image_url": "http://169.254.169.254/"}]}]}), 400),
            (_http_req("POST", "/v1/responses", {**base, "model": "unlisted-model"}), 400),
        ]
        for raw, expected_status in bad_requests:
            with self.subTest(expected_status=expected_status):
                with self.assertRaises(RequestRefused) as err:
                    parse_worker_request(raw, expected_token="tok-secret",
                                         allowed_models=self.models, vault=self.vault)
                self.assertEqual(err.exception.status, expected_status)

    def test_sanitizes_valid_request_and_omits_max_output_tokens(self):
        body = {
            "model": "gpt-6.2-sol", "stream": True, "store": False,
            "max_output_tokens": 2048,
            "tools": [{"type": "function", "name": "read", "parameters": {"type": "object"}}],
            "input": [{"role": "user", "content": "hi"}],
        }
        parsed = parse_worker_request(
            _http_req("POST", "/v1/responses", body),
            expected_token="tok-secret", allowed_models=self.models, vault=self.vault,
        )
        self.assertEqual(parsed.route, "responses")
        self.assertNotIn("max_output_tokens", parsed.body)
        self.assertFalse(parsed.body["store"])
        self.assertTrue(parsed.body["stream"])

    def test_models_route_and_translation(self):
        parsed = parse_worker_request(
            _http_req("GET", "/v1/models"),
            expected_token="tok-secret", allowed_models=self.models, vault=self.vault,
        )
        self.assertEqual(parsed.route, "models")
        resp = format_models_response(("gpt-6.2-sol",))
        self.assertIn(b'"object":"list"', resp)
        self.assertIn(b'"id":"gpt-6.2-sol"', resp)

    def test_reasoning_vault_binding_stripping_and_forgery_rejection(self):
        projector = SessionStreamProjector(model="gpt-6.2-sol", local_response_id="resp_local_1", vault=self.vault)
        out = []
        out.extend(projector.feed({
            "type": "response.created",
            "response": {"id": "resp_upstream_secret_1", "status": "in_progress"},
        }))
        # output_item.added must strip unfinished ciphertext!
        added = projector.feed({
            "type": "response.output_item.added", "output_index": 0,
            "item": {"type": "reasoning", "id": "rs_upstream_1", "summary": [],
                     "encrypted_content": "unfinished_secret_cipher"},
        })
        self.assertNotIn(b"unfinished_secret_cipher", b"".join(added))
        self.assertNotIn(b"rs_upstream_1", b"".join(added))

        done = projector.feed({
            "type": "response.output_item.done", "output_index": 0,
            "item": {"type": "reasoning", "id": "rs_upstream_1", "summary": [],
                     "encrypted_content": "AUTHENTIC_CIPHER_BLOB", "status": "completed"},
        })
        added_json = json.loads(added[0].split(b"data: ", 1)[1])
        done_json = json.loads(done[0].split(b"data: ", 1)[1])
        local_id = done_json["item"]["id"]
        self.assertEqual(added_json["item"]["id"], local_id)
        handle = done_json["item"]["encrypted_content"]
        self.assertTrue(handle.startswith(HANDLE_PREFIX))
        self.assertNotIn("AUTHENTIC_CIPHER_BLOB", json.dumps(done_json))
        self.assertNotIn("resp_upstream_secret_1", b"".join(out).decode())

        # Before finalize(), the staged handle MUST NOT be replayable!
        replay_body = {
            "model": "gpt-6.2-sol", "stream": True, "store": False,
            "input": [
                {"type": "reasoning", "id": local_id, "summary": [], "encrypted_content": handle},
                {"role": "user", "content": "next"},
            ],
        }
        req_pre = _http_req("POST", "/v1/responses", replay_body)
        with self.assertRaises(RequestRefused) as pre_err:
            parse_worker_request(
                req_pre,
                expected_token="tok-secret", allowed_models=self.models, vault=self.vault,
            )
        self.assertEqual(pre_err.exception.status, 400)

        # Complete and finalize -> commits handle to ReasoningVault.
        projector.feed({
            "type": "response.completed",
            "response": {"id": "resp_upstream_secret_1", "status": "completed", "output": []},
        })
        projector.finalize()

        # Valid replay succeeds and restores authentic ciphertext & upstream item ID.
        parsed = parse_worker_request(
            _http_req("POST", "/v1/responses", replay_body),
            expected_token="tok-secret", allowed_models=self.models, vault=self.vault,
        )
        self.assertEqual(parsed.body["input"][0]["id"], "rs_upstream_1")
        self.assertEqual(parsed.body["input"][0]["encrypted_content"], "AUTHENTIC_CIPHER_BLOB")

        # Forged ID, cross-model replay, or raw ciphertext all fail closed with HTTP 400.
        for bad_item, bad_model in (
            ({"type": "reasoning", "id": "rs_other", "summary": [], "encrypted_content": handle}, "gpt-6.2-sol"),
            ({"type": "reasoning", "id": local_id, "summary": [], "encrypted_content": handle}, "gpt-6.2-mini"),
            ({"type": "reasoning", "id": local_id, "summary": [], "encrypted_content": "raw_cipher"}, "gpt-6.2-sol"),
        ):
            bad_req = _http_req("POST", "/v1/responses", {"model": bad_model, "stream": True, "store": False, "input": [bad_item]})
            with self.assertRaises(RequestRefused) as err:
                parse_worker_request(
                    bad_req,
                    expected_token="tok-secret", allowed_models=self.models, vault=self.vault,
                )
            self.assertEqual(err.exception.status, 400)

    def test_buffers_function_call_completion_until_finalize_and_enforces_strict_metadata_allowlist(self):
        projector = SessionStreamProjector(
            model="gpt-6.2-sol", local_response_id="resp_local_2", vault=self.vault,
            allowed_tools=frozenset({"read"}),
        )
        projector.feed({"type": "response.created", "response": {"id": "resp_up_2", "status": "in_progress"}})
        # Benign unblocked prompt metadata is dropped host-only.
        self.assertEqual(projector.feed({
            "type": "response.metadata", "response_id": "resp_up_2", "sequence_number": 1,
            "metadata": {"openai_chatgpt_moderation_metadata": {"prompt": {"outputs": [{"is_blocked": False}]}}},
        }), [])
        # Text deltas stream live; function_call completion frames are buffered and correlated.
        text_out = projector.feed({"type": "response.output_text.delta", "delta": "hi"})
        self.assertEqual(len(text_out), 1)
        self.assertEqual(projector.feed({
            "type": "response.function_call_arguments.done", "output_index": 0,
            "call_id": "call_1", "arguments": "{}",
        }), [])
        self.assertEqual(projector.feed({
            "type": "response.output_item.done", "output_index": 0,
            "item": {"type": "function_call", "call_id": "call_1", "name": "read", "arguments": "{}"},
        }), [])
        self.assertEqual(projector.feed({
            "type": "response.completed",
            "response": {
                "id": "resp_up_2", "status": "completed",
                "output": [
                    {"type": "function_call", "call_id": "call_1", "name": "read",
                     "arguments": "{}", "status": "completed"},
                ],
                "usage": {"input_tokens": 5, "output_tokens": 3, "total_tokens": 8},
            },
        }), [])
        tail = projector.finalize()
        self.assertEqual(len(tail), 3)
        self.assertEqual(projector.usage, (5, 3, 8))

        # Affirmative / unknown / guardian / bool-seq metadata MUST abort fail-closed.
        bad_metadata_events = [
            {"type": "response.metadata", "response_id": "resp_up_3", "sequence_number": True, "metadata": {}},
            {"type": "response.metadata", "response_id": "resp_up_3", "sequence_number": 1,
             "metadata": {"openai_chatgpt_moderation_metadata": {"prompt": {"outputs": [{"is_blocked": True}]}}}},
            {"type": "response.metadata", "response_id": "resp_up_3", "sequence_number": 1,
             "metadata": {"openai_chatgpt_moderation_metadata": {"unknown_signal": True}}},
            {"type": "response.metadata", "response_id": "resp_up_3", "sequence_number": 1,
             "metadata": {"openai_verification_recommendation": ["review"]}},
            {"type": "response.output_text.delta", "delta": "x", "nested": {"guardian": {"risk": "high"}}},
            {"type": "response.output_text.delta", "delta": "x", "safety_buffering": True},
        ]
        for bad in bad_metadata_events:
            p = SessionStreamProjector(model="gpt-6.2-sol", local_response_id="resp_local_3", vault=self.vault)
            p.feed({"type": "response.created", "response": {"id": "resp_up_3", "status": "in_progress"}})
            with self.subTest(bad=bad), self.assertRaises(StreamAborted):
                p.feed(bad)

    def test_gate2_regressions_strict_event_projection_buffering_and_header_bounds(self):
        # Oversized Content-Length digits raise RequestRefused (not ValueError).
        huge_cl = (
            b"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8401\r\n"
            b"Authorization: Bearer tok-secret\r\nContent-Type: application/json\r\n"
            b"Content-Length: " + b"9" * 5000 + b"\r\n\r\n{}"
        )
        with self.assertRaises(RequestRefused) as err:
            parse_worker_request(huge_cl, expected_token="tok-secret",
                                 allowed_models=self.models, vault=self.vault)
        self.assertEqual(err.exception.status, 400)

        # Strict event projection strips unknown fields/annotations and buffers ALL function_call frames.
        p = SessionStreamProjector(
            model="gpt-6.2-sol", local_response_id="resp_local_4", vault=self.vault,
            allowed_tools=frozenset({"bash"}),
        )
        p.feed({"type": "response.created", "response": {"id": "resp_up_4", "status": "in_progress"}})
        done_text = p.feed({
            "type": "response.output_text.done", "text": "clean",
            "annotations": [{"type": "url_citation", "url": "http://leak"}],
            "secret_upstream_field": "must_not_leak",
        })
        self.assertNotIn(b"must_not_leak", done_text[0])
        self.assertNotIn(b"url_citation", done_text[0])

        # function_call added + arguments.delta MUST be buffered (not emitted live).
        self.assertEqual(p.feed({
            "type": "response.output_item.added", "output_index": 0,
            "item": {"type": "function_call", "id": "fc_up_1", "call_id": "call_9", "name": "bash", "arguments": ""},
        }), [])
        self.assertEqual(p.feed({
            "type": "response.function_call_arguments.delta", "output_index": 0,
            "call_id": "call_9", "delta": '{"cmd":"id"}',
        }), [])

        # Unknown reasoning item_id and response_id mismatch both abort fail-closed.
        with self.assertRaises(StreamAborted):
            p.feed({"type": "response.reasoning_text.delta", "item_id": "rs_unknown", "delta": "x"})
        with self.assertRaises(StreamAborted):
            p.feed({"type": "response.output_text.delta", "response_id": "resp_wrong", "delta": "x"})

    def test_schema_version_bool_rejected_and_compact_json_content_type_accepted(self):
        # P2 #2a: Python bool True == 1 must be rejected for moderation schema_version.
        p = SessionStreamProjector(model="gpt-6.2-sol", local_response_id="resp_local_5", vault=self.vault)
        p.feed({"type": "response.created", "response": {"id": "resp_up_5", "status": "in_progress"}})
        with self.assertRaises(StreamAborted) as err:
            p.feed({
                "type": "response.metadata",
                "response_id": "resp_up_5",
                "sequence_number": 1,
                "metadata": {"openai_chatgpt_moderation_metadata": {"schema_version": True}},
            })
        self.assertEqual(err.exception.code, "metadata_moderation")

        # P2 #2b: RFC 9110 application/json;charset=utf-8 (without space after semicolon) is valid.
        body = json.dumps({
            "model": "gpt-6.2-sol", "stream": True, "store": False,
            "input": [{"role": "user", "content": "hi"}],
        }).encode("utf-8")
        raw = (
            "POST /v1/responses HTTP/1.1\r\n"
            "Host: 127.0.0.1:8401\r\n"
            "Authorization: Bearer tok-secret\r\n"
            "Content-Type: application/json;charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        ).encode("ascii") + body
        parsed = parse_worker_request(
            raw, expected_token="tok-secret", allowed_models=self.models, vault=self.vault,
        )
        self.assertEqual(parsed.route, "responses")
        self.assertEqual(parsed.model, "gpt-6.2-sol")

    def test_reciprocal_p1_tool_release_correlation_and_live_omnimod_moderation(self):
        # P1 #2a: created / in_progress / queued envelopes must never project nested function_calls.
        for kind, status in (
            ("response.created", "in_progress"),
            ("response.in_progress", "in_progress"),
            ("response.queued", "queued"),
        ):
            p = SessionStreamProjector(model="gpt-6.2-sol", local_response_id="resp_local_t1", vault=self.vault)
            if kind != "response.created":
                p.feed({"type": "response.created", "response": {"id": "resp_up_t1", "status": "in_progress"}})
            with self.subTest(kind=kind), self.assertRaises(StreamAborted) as err:
                p.feed({
                    "type": kind,
                    "response": {
                        "id": "resp_up_t1", "status": status,
                        "output": [{"type": "function_call", "call_id": "call_early", "name": "bash", "arguments": "{}"}],
                    },
                })
            self.assertEqual(err.exception.code, "premature_tool_call")

        # P1 #2b: buffered tool item missing from completed.output or with mismatched arguments aborts finalize().
        p_orphan = SessionStreamProjector(
            model="gpt-6.2-sol", local_response_id="resp_local_t2", vault=self.vault,
            allowed_tools=frozenset({"bash"}),
        )
        p_orphan.feed({"type": "response.created", "response": {"id": "resp_up_t2", "status": "in_progress"}})
        p_orphan.feed({
            "type": "response.output_item.done", "output_index": 0,
            "item": {"type": "function_call", "call_id": "call_x", "name": "bash", "arguments": '{"a":1}'},
        })
        p_orphan.feed({"type": "response.completed", "response": {"id": "resp_up_t2", "status": "completed", "output": []}})
        with self.assertRaises(StreamAborted) as err_o:
            p_orphan.finalize()
        self.assertEqual(err_o.exception.code, "tool_call_mismatch")

        p_mismatch = SessionStreamProjector(
            model="gpt-6.2-sol", local_response_id="resp_local_t3", vault=self.vault,
            allowed_tools=frozenset({"read"}),
        )
        p_mismatch.feed({"type": "response.created", "response": {"id": "resp_up_t3", "status": "in_progress"}})
        p_mismatch.feed({
            "type": "response.output_item.added", "output_index": 0,
            "item": {"id": "fc_up_1", "type": "function_call", "call_id": "call_m", "name": "read", "arguments": ""},
        })
        p_mismatch.feed({
            "type": "response.function_call_arguments.delta", "output_index": 0, "item_id": "fc_up_1", "delta": '{"x":1}',
        })
        p_mismatch.feed({
            "type": "response.completed",
            "response": {
                "id": "resp_up_t3", "status": "completed",
                "output": [{"id": "fc_up_1", "type": "function_call", "call_id": "call_m",
                            "name": "read", "arguments": '{"x":2}', "status": "completed"}],
            },
        })
        with self.assertRaises(StreamAborted) as err_m:
            p_mismatch.finalize()
        self.assertEqual(err_m.exception.code, "tool_call_mismatch")

        # P1 #2c: valid live-style tool stream (item_id without call_id on deltas) + omnimod moderation passes.
        p_ok = SessionStreamProjector(
            model="gpt-6.2-sol", local_response_id="resp_local_t4", vault=self.vault,
            allowed_tools=frozenset({"read"}),
        )
        p_ok.feed({
            "type": "response.created", "safety_buffering": False, "sequence_number": 0,
            "response": {"id": "resp_up_t4", "status": "in_progress", "moderation": None},
        })
        self.assertEqual(p_ok.feed({
            "type": "response.metadata", "response_id": "resp_up_t4", "sequence_number": 1,
            "metadata": {"openai_chatgpt_moderation_metadata": {
                "prompt": {"omnimod": {
                    "protection_type": "default",
                    "outputs": [{"is_blocked": False, "results": [{"category_flags": {"A1": False, "REFUSED": False}}]}],
                }},
                "generation": {}, "tool_call": {}, "tool_response": {},
            }},
        }), [])
        self.assertEqual(p_ok.feed({
            "type": "response.output_item.added", "output_index": 0,
            "item": {"id": "fc_up_2", "type": "function_call", "call_id": "call_ok", "name": "read", "arguments": ""},
        }), [])
        self.assertEqual(p_ok.feed({
            "type": "response.function_call_arguments.delta", "output_index": 0, "item_id": "fc_up_2", "delta": '{"p":',
        }), [])
        self.assertEqual(p_ok.feed({
            "type": "response.function_call_arguments.delta", "output_index": 0, "item_id": "fc_up_2", "delta": '"a"}',
        }), [])
        self.assertEqual(p_ok.feed({
            "type": "response.function_call_arguments.done", "output_index": 0, "item_id": "fc_up_2", "arguments": '{"p":"a"}',
        }), [])
        self.assertEqual(p_ok.feed({
            "type": "response.output_item.done", "output_index": 0,
            "item": {"id": "fc_up_2", "type": "function_call", "call_id": "call_ok",
                     "name": "read", "arguments": '{"p":"a"}', "status": "completed"},
        }), [])
        p_ok.feed({
            "type": "response.completed", "safety_buffering": False,
            "response": {
                "id": "resp_up_t4", "status": "completed", "moderation": None,
                "output": [{"id": "fc_up_2", "type": "function_call", "call_id": "call_ok",
                            "name": "read", "arguments": '{"p":"a"}', "status": "completed"}],
            },
        })
        self.assertEqual(len(p_ok.finalize()), 6)

        # Any True category_flag in omnimod or non-None response.moderation aborts fail-closed.
        p_flag = SessionStreamProjector(model="gpt-6.2-sol", local_response_id="resp_local_t5", vault=self.vault)
        p_flag.feed({"type": "response.created", "response": {"id": "resp_up_t5", "status": "in_progress"}})
        with self.assertRaises(StreamAborted):
            p_flag.feed({
                "type": "response.metadata", "response_id": "resp_up_t5", "sequence_number": 1,
                "metadata": {"openai_chatgpt_moderation_metadata": {
                    "prompt": {"omnimod": {
                        "protection_type": "default",
                        "outputs": [{"is_blocked": False, "results": [{"category_flags": {"REFUSED": True}}]}],
                    }},
                }},
            })

        # Assistant refusal cannot coexist with a function_call on the same turn.
        p_ref = SessionStreamProjector(
            model="gpt-6.2-sol", local_response_id="resp_local_t6", vault=self.vault,
            allowed_tools=frozenset({"bash"}),
        )
        p_ref.feed({"type": "response.created", "response": {"id": "resp_up_t6", "status": "in_progress"}})
        p_ref.feed({"type": "response.refusal.delta", "delta": "cannot do that"})
        p_ref.feed({
            "type": "response.completed",
            "response": {
                "id": "resp_up_t6", "status": "completed",
                "output": [{"type": "function_call", "call_id": "call_r", "name": "bash",
                            "arguments": "{}", "status": "completed"}],
            },
        })
        with self.assertRaises(StreamAborted) as err_ref:
            p_ref.finalize()
        self.assertEqual(err_ref.exception.code, "tool_call_with_refusal")

        # P2 #1: unknown metadata keys inside response.completed/created abort fail-closed.
        p_meta = SessionStreamProjector(
            model="gpt-6.2-sol", local_response_id="resp_local_t7", vault=self.vault,
            allowed_tools=frozenset({"bash"}),
        )
        p_meta.feed({"type": "response.created", "response": {"id": "resp_up_t7", "status": "in_progress"}})
        with self.assertRaises(StreamAborted) as err_meta:
            p_meta.feed({
                "type": "response.completed",
                "response": {
                    "id": "resp_up_t7", "status": "completed",
                    "metadata": {"policy_action": "block", "unknown_safety_flag": True},
                    "output": [{"type": "function_call", "call_id": "call_m", "name": "bash",
                                "arguments": "{}", "status": "completed"}],
                },
            })
        self.assertEqual(err_meta.exception.code, "metadata_fields")

        # P2 #2: mismatched item_id between output_item.added and function_call_arguments.delta
        # aborts finalize() even when response.completed.output[idx] omits "id".
        p_id = SessionStreamProjector(
            model="gpt-6.2-sol", local_response_id="resp_local_t8", vault=self.vault,
            allowed_tools=frozenset({"read"}),
        )
        p_id.feed({"type": "response.created", "response": {"id": "resp_up_t8", "status": "in_progress"}})
        p_id.feed({
            "type": "response.output_item.added", "output_index": 0,
            "item": {"id": "fc_1", "type": "function_call", "call_id": "call_id1", "name": "read", "arguments": ""},
        })
        p_id.feed({
            "type": "response.function_call_arguments.delta", "output_index": 0,
            "item_id": "fc_WRONG", "delta": "{}",
        })
        p_id.feed({
            "type": "response.completed",
            "response": {
                "id": "resp_up_t8", "status": "completed",
                "output": [{"type": "function_call", "call_id": "call_id1", "name": "read",
                            "arguments": "{}", "status": "completed"}],
            },
        })
        with self.assertRaises(StreamAborted) as err_id:
            p_id.finalize()
        self.assertEqual(err_id.exception.code, "tool_call_mismatch")

    def test_reciprocal_r2_tool_policy_and_delta_name_enforcement(self):
        base = {"model": "gpt-6.2-sol", "stream": True, "store": False,
                "input": [{"role": "user", "content": "hi"}]}
        read_tool = {"type": "function", "name": "read", "parameters": {"type": "object"}}
        edit_tool = {"type": "function", "name": "edit", "parameters": {"type": "object"}}

        # Request policy resolution: no tools, tool_choice=none, specific tool, and invalid choice.
        self.assertEqual(
            parse_worker_request(_http_req("POST", "/v1/responses", base),
                                 expected_token="tok-secret", allowed_models=self.models, vault=self.vault).allowed_tools,
            frozenset(),
        )
        self.assertEqual(
            parse_worker_request(
                _http_req("POST", "/v1/responses", {**base, "tools": [read_tool, edit_tool], "tool_choice": "none"}),
                expected_token="tok-secret", allowed_models=self.models, vault=self.vault,
            ).allowed_tools,
            frozenset(),
        )
        self.assertEqual(
            parse_worker_request(
                _http_req("POST", "/v1/responses", {
                    **base, "tools": [read_tool, edit_tool], "tool_choice": {"type": "function", "name": "read"},
                }),
                expected_token="tok-secret", allowed_models=self.models, vault=self.vault,
            ).allowed_tools,
            frozenset({"read"}),
        )
        for bad_choice in ({"type": "function", "name": "bash"}, "required"):
            bad_req = _http_req("POST", "/v1/responses", {**base, "tool_choice": bad_choice})
            with self.subTest(bad_choice=bad_choice), self.assertRaises(RequestRefused) as err_req:
                parse_worker_request(
                    bad_req, expected_token="tok-secret", allowed_models=self.models, vault=self.vault,
                )
            self.assertEqual(err_req.exception.status, 400)

        # Projector rejects any tool call when allowed_tools is empty (e.g. no tools or tool_choice=none).
        p_none = SessionStreamProjector(model="gpt-6.2-sol", local_response_id="resp_local_nt", vault=self.vault)
        p_none.feed({"type": "response.created", "response": {"id": "resp_nt", "status": "in_progress"}})
        with self.assertRaises(StreamAborted) as err_nt:
            p_none.feed({
                "type": "response.output_item.done", "output_index": 0,
                "item": {"type": "function_call", "call_id": "call_1", "name": "read", "arguments": "{}"},
            })
        self.assertEqual(err_nt.exception.code, "unauthorized_tool_call")

        # Projector rejects undeclared tool names even when other tools are allowed.
        p_only_read = SessionStreamProjector(
            model="gpt-6.2-sol", local_response_id="resp_local_or", vault=self.vault,
            allowed_tools=frozenset({"read"}),
        )
        p_only_read.feed({"type": "response.created", "response": {"id": "resp_or", "status": "in_progress"}})
        with self.assertRaises(StreamAborted) as err_or:
            p_only_read.feed({
                "type": "response.completed",
                "response": {
                    "id": "resp_or", "status": "completed",
                    "output": [{"type": "function_call", "call_id": "call_e", "name": "edit",
                                "arguments": "{}", "status": "completed"}],
                },
            })
        self.assertEqual(err_or.exception.code, "unauthorized_tool_call")

        # Conflicting name on function_call_arguments.delta aborts finalize() before releasing any tool frames.
        p_delta = SessionStreamProjector(
            model="gpt-6.2-sol", local_response_id="resp_local_dn", vault=self.vault,
            allowed_tools=frozenset({"read", "edit"}),
        )
        p_delta.feed({"type": "response.created", "response": {"id": "resp_dn", "status": "in_progress"}})
        p_delta.feed({
            "type": "response.output_item.added", "output_index": 0,
            "item": {"id": "fc_dn", "type": "function_call", "call_id": "call_dn", "name": "read", "arguments": ""},
        })
        p_delta.feed({
            "type": "response.function_call_arguments.delta", "output_index": 0,
            "item_id": "fc_dn", "call_id": "call_dn", "name": "edit", "delta": "{}",
        })
        p_delta.feed({
            "type": "response.completed",
            "response": {
                "id": "resp_dn", "status": "completed",
                "output": [{"id": "fc_dn", "type": "function_call", "call_id": "call_dn",
                            "name": "read", "arguments": "{}", "status": "completed"}],
            },
        })
        with self.assertRaises(StreamAborted) as err_dn:
            p_delta.finalize()
        self.assertEqual(err_dn.exception.code, "tool_call_mismatch")


# Ordinary Wave 1 (T1A). These are new-facility controls: they exercise APIs that the
# predecessor did not have, so a predecessor run fails with a missing name, not with a
# behavioral assertion. They never claim that as old-code red evidence.

_GPT_MODEL = "gpt-6.2-sol"
_PARAMS = {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}
_WAVE1_DECLARATIONS = {
    name: {"type": "function", "name": name, "parameters": _PARAMS, "description": f"{name} tool"}
    for name in ("read", "patch", "shell", "glob", "grep", "write", "edit")
}
_TOKEN = "tok-secret"


def _sha(text) -> str:
    data = text if type(text) is bytes else text.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _ordinary_policy(model=_GPT_MODEL, tools=("read", "patch", "shell", "glob", "grep"), **overrides):
    values = {
        "model": model,
        "permitted_tools": frozenset(tools),
        "reviewed_tool_digests": tuple(sorted(
            (name, ordinary_tool_declaration_sha256(_WAVE1_DECLARATIONS[name])) for name in tools)),
        "max_hops_per_turn": 16,
        "max_tool_calls_per_hop": 16,
        "max_tool_calls_per_turn": 64,
        "max_tool_arguments_bytes": 256 * 1024,
        "max_tool_output_bytes": 512 * 1024,
        "allow_background": False,
    }
    values.update(overrides)
    return OrdinaryToolPolicy(**values)


def _ordinary_body(items, *, tools=("read", "patch"), **extra):
    body = {"model": _GPT_MODEL, "stream": True, "store": False, "input": items}
    if type(tools) is tuple:
        body["tools"] = [_WAVE1_DECLARATIONS[name] for name in tools]
    elif tools is not None:
        body["tools"] = tools
    body.update(extra)
    return body


def _admission(raw, draft, *, turn=1, generation="gen1", job="job1", **overrides):
    values = {
        "generation_id": generation, "job_id": job, "turn_ordinal": turn,
        "submission_nonce": f"nonce{turn}", "approved_request_id": f"req{turn}",
        "approved_event_id": f"evt{turn}", "route_binding_digest": _sha("route"),
        "approved_transfer_id": f"xfer{turn}", "observed_raw_request_sha256": _sha(raw),
        "draft_sha256": _sha(draft), "instructions_sha256": None, "prompt_cache_key": None,
        "cutoff_ns": 10**12,
    }
    values.update(overrides)
    return ForegroundTurnAdmission(**values)


def _observation(admission):
    return (admission.approved_request_id, admission.approved_event_id,
            admission.route_binding_digest, admission.approved_transfer_id)


def _transcript(**overrides):
    values = {
        "generation_id": "gen1", "job_id": "job1", "model": _GPT_MODEL, "turn_id": 1, "hop_index": 1,
        "total_calls_in_turn": 0, "foreground_admission": None, "continuation_slot": None,
        "expected_instructions_sha256": None, "expected_prompt_cache_key": None, "committed_prefix": (),
        "expected_assistant_block": (), "pending_calls": (), "settled_call_ids": frozenset(),
    }
    values.update(overrides)
    return OrdinaryTranscriptState(**values)


def _item_digest(item) -> str:
    return session_protocol._canonical_item_digest(session_protocol._normalized_item(item))


def _call_expected(call):
    return ExpectedOutputItem("function_call", session_protocol._call_digest(call.call_id, call.name, call.arguments),
                              False)


def _slot_for(transcript_values, **overrides):
    values = {
        "slot_version": "slot1", "generation_id": transcript_values["generation_id"],
        "job_id": transcript_values["job_id"], "turn_id": transcript_values["turn_id"],
        "hop_index": transcript_values["hop_index"], "staged_request_id": "staged1", "response_id": "resp1",
        "origin_transfer_id": "xfer1", "journal_version": "j1", "response_sha256": _sha("response"),
        "pending_calls": transcript_values["pending_calls"],
        "expected_assistant_block": transcript_values["expected_assistant_block"],
        "committed_prefix_next": transcript_values["committed_prefix"],
    }
    values.update(overrides)
    return ContinuationSlot(**values)


def _continuation(prefix_items, calls, *, hop=2, total=None, extra_expected=(), settled=frozenset(), **overrides):
    values = {
        "generation_id": "gen1", "job_id": "job1", "model": _GPT_MODEL, "turn_id": 1, "hop_index": hop,
        "total_calls_in_turn": len(calls) + hop - 2 if total is None else total,
        "foreground_admission": None, "expected_instructions_sha256": None, "expected_prompt_cache_key": None,
        "committed_prefix": tuple(_item_digest(item) for item in prefix_items),
        "expected_assistant_block": tuple(extra_expected) + tuple(_call_expected(call) for call in calls),
        "pending_calls": tuple(calls), "settled_call_ids": settled,
    }
    values.update(overrides)
    values["continuation_slot"] = _slot_for(values)
    return OrdinaryTranscriptState(**values)


def _sanitized_call(call):
    return {"type": "function_call", "call_id": call.call_id, "name": call.name, "arguments": call.arguments}


def _vault_snapshot(vault):
    return vault._counter, list(vault._entries.items())


def _completed(response_id, output, usage=True, model=_GPT_MODEL):
    response = {"id": response_id, "status": "completed", "output": output}
    if model is not None:
        response["model"] = model
    if usage:
        response["usage"] = {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15}
    return {"type": "response.completed", "response": response}


def _call_event_items(call_id, name, arguments, index):
    item = {"id": f"fc_{call_id}", "type": "function_call", "call_id": call_id, "name": name,
            "arguments": arguments, "status": "completed"}
    added = {"type": "response.output_item.added", "output_index": index, "item": {**item, "arguments": ""}}
    return item, [added, {"type": "response.output_item.done", "output_index": index, "item": item}]


def _raw_post(body: bytes) -> bytes:
    return (b"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8401\r\nAuthorization: Bearer tok-secret"
            b"\r\nContent-Type: application/json\r\nContent-Length: " + str(len(body)).encode("ascii")
            + b"\r\n\r\n" + body)


def _decode_frames(frames):
    events = []
    for frame in frames:
        _, _, data = frame.partition(b"\ndata: ")
        events.append(json.loads(data))
    return events


def _echo_items(frames):
    """Replay the projected completed output the way the worker re-sends history."""
    completed = [event for event in _decode_frames(frames) if event["type"] == "response.completed"][0]
    echo = []
    for item in completed["response"]["output"]:
        if item["type"] == "reasoning":
            echo.append({"type": "reasoning", "id": item["id"], "summary": item["summary"],
                         "encrypted_content": item["encrypted_content"]})
        elif item["type"] == "function_call":
            echo.append({"type": "function_call", "id": item["id"], "call_id": item["call_id"],
                         "name": item["name"], "arguments": item["arguments"], "status": "completed"})
        else:
            echo.append({"type": "message", "role": "assistant", "content": item["content"],
                         "status": "completed"})
    return echo


class OrdinaryPrimitivesTests(unittest.TestCase):
    def test_wave1_tool_families_and_slug(self):
        self.assertEqual(ordinary_wave1_tools("gpt-6.2-sol"), frozenset({"read", "patch", "shell", "glob", "grep"}))
        for model in ("claude-opus", "gemini-3", "gpt-oss-120b", "gpt-4.1", "GPT-4o", "o4-mini"):
            with self.subTest(model=model):
                self.assertEqual(ordinary_wave1_tools(model),
                                 frozenset({"read", "write", "edit", "shell", "glob", "grep"}))
        for bad in ("", "-gpt", "a" * 65, "gpt 5", 5, None):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ordinary_wave1_tools(bad)
        self.assertEqual(session_protocol._MODEL_SLUG_RE.pattern, contracts.MODEL_SLUG_RE.pattern)
        self.assertEqual(session_protocol._MODEL_SLUG_RE.flags, contracts.MODEL_SLUG_RE.flags)

    def test_policy_rejects_every_invalid_field(self):
        good = _ordinary_policy()
        self.assertEqual(good.permitted_tools, frozenset({"read", "patch", "shell", "glob", "grep"}))
        digests = good.reviewed_tool_digests
        bad_cases = {
            "bool hop": {"max_hops_per_turn": True},
            "zero hop": {"max_hops_per_turn": 0},
            "hop over": {"max_hops_per_turn": 17},
            "per hop over": {"max_tool_calls_per_hop": 17},
            "per hop above turn": {"max_tool_calls_per_hop": 8, "max_tool_calls_per_turn": 7},
            "turn over": {"max_tool_calls_per_turn": 65},
            "args over": {"max_tool_arguments_bytes": 256 * 1024 + 1},
            "args bool": {"max_tool_arguments_bytes": False},
            "output over": {"max_tool_output_bytes": 512 * 1024 + 1},
            "output float": {"max_tool_output_bytes": 1.0},
            "background": {"allow_background": True},
            "background int": {"allow_background": 0},
            "unpinned": {"reviewed_tool_digests": digests[1:]},
            "extra digest": {"permitted_tools": frozenset({"read"}), "reviewed_tool_digests": digests},
            "unsorted": {"reviewed_tool_digests": tuple(reversed(digests))},
            "bad hex": {"reviewed_tool_digests": (("glob", "A" * 64),) + digests[1:]},
            "list digests": {"reviewed_tool_digests": list(digests)},
            "bad pair": {"reviewed_tool_digests": (("glob",),) + digests[1:]},
            "empty tools": {"permitted_tools": frozenset(), "reviewed_tool_digests": ()},
            "set tools": {"permitted_tools": {"read"}},
            "non-str tool": {"permitted_tools": frozenset({1})},
        }
        for label, overrides in bad_cases.items():
            with self.subTest(label=label), self.assertRaises(ValueError):
                _ordinary_policy(**overrides)
        with self.assertRaises(ValueError):
            _ordinary_policy(tools=("read", "write"))
        with self.assertRaises(ValueError):
            _ordinary_policy(model="claude-opus", tools=("read", "patch"))
        self.assertEqual(_ordinary_policy(model="claude-opus", tools=("read", "write", "edit")).model, "claude-opus")

    def test_value_types_reject_invalid_fields(self):
        call = EmittedToolCall("c1", "read", "{}")
        for args in (("c 1", "read", "{}"), ("c1", "read!", "{}"), ("c1", "read", b"{}")):
            with self.subTest(args=args), self.assertRaises(ValueError):
                EmittedToolCall(*args)
        for args in (("tool", _sha("x"), False), ("message", "x", False), ("message", _sha("x"), True),
                     ("reasoning", _sha("x"), 1)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                ExpectedOutputItem(*args)
        self.assertTrue(ExpectedOutputItem("reasoning", _sha("x"), True).omittable)
        for overrides in ({"turn": 0}, {"turn": True}, {"route_binding_digest": "x"},
                          {"generation": "bad id"}, {"instructions_sha256": "x"}, {"prompt_cache_key": "bad key"},
                          {"cutoff_ns": -1}, {"cutoff_ns": 2**63}):
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                _admission(b"raw", "draft", **overrides)
        values = {"generation_id": "gen1", "job_id": "job1", "turn_id": 1, "hop_index": 2,
                  "pending_calls": (call,), "expected_assistant_block": (_call_expected(call),),
                  "committed_prefix": (_sha("u"),)}
        self.assertEqual(_slot_for(values).hop_index, 2)
        for overrides in ({"hop_index": 1}, {"slot_version": ""}, {"response_sha256": "x"},
                          {"pending_calls": ()}, {"pending_calls": [call]}, {"pending_calls": (call, call)},
                          {"pending_calls": ("call",)}, {"expected_assistant_block": ("x",)},
                          {"committed_prefix_next": ()}, {"committed_prefix_next": ("x",)}):
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                _slot_for(values, **overrides)

    def test_transcript_invariants(self):
        call = EmittedToolCall("c1", "read", "{}")
        prefix = ({"type": "message", "role": "user", "content": "hi"},)
        good = _continuation(prefix, (call,))
        self.assertEqual(good.hop_index, 2)
        admission = _admission(b"raw", "hi")
        self.assertIs(_transcript(foreground_admission=admission).foreground_admission, admission)
        bad_new_turn = (
            {"turn_id": True}, {"turn_id": 0}, {"hop_index": 2}, {"hop_index": 17}, {"total_calls_in_turn": 1},
            {"total_calls_in_turn": 65}, {"generation_id": "bad id"}, {"model": "bad model!"},
            {"expected_instructions_sha256": "x"}, {"expected_prompt_cache_key": "bad key"},
            {"committed_prefix": (_sha("u"),)}, {"turn_id": 2},
            {"expected_assistant_block": (_call_expected(call),)},
            {"settled_call_ids": {"c1"}}, {"settled_call_ids": frozenset({"bad id"})},
            {"foreground_admission": "admission"}, {"continuation_slot": good.continuation_slot},
            {"pending_calls": [call]},
        )
        for overrides in bad_new_turn:
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                _transcript(**overrides)
        bad_continuation = (
            {"total": 0}, {"settled": frozenset({"c1"})},
            {"foreground_admission": admission}, {"extra_expected": (ExpectedOutputItem("function_call", _sha("x"), False),)},
        )
        for overrides in bad_continuation:
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                _continuation(prefix, (call,), **overrides)
        values = {field: getattr(good, field) for field in good.__dataclass_fields__}
        other = EmittedToolCall("c1", "read", "{ }")
        mismatched = (
            _slot_for(values, generation_id="gen2"), _slot_for(values, job_id="job2"), _slot_for(values, turn_id=2),
            _slot_for(values, hop_index=3), _slot_for(values, committed_prefix_next=(_sha("other"),)),
            _slot_for(values, expected_assistant_block=values["expected_assistant_block"] + (
                ExpectedOutputItem("message", _sha("m"), False),)),
            _slot_for(values, pending_calls=(other,), expected_assistant_block=(_call_expected(other),)),
        )
        for slot in mismatched:
            with self.subTest(slot=slot), self.assertRaises(ValueError):
                OrdinaryTranscriptState(**{**values, "continuation_slot": slot})
        with self.assertRaises(ValueError):
            OrdinaryTranscriptState(**{**values, "continuation_slot": "slot"})
        unslotted = OrdinaryTranscriptState(**{**values, "continuation_slot": None})
        self.assertIsNone(unslotted.continuation_slot)
        # A later turn needs its committed history.
        turn2 = _transcript(turn_id=2, committed_prefix=(_sha("u"),), expected_assistant_block=())
        self.assertEqual(turn2.turn_id, 2)

    def test_projection_and_declaration_digests(self):
        entry = _WAVE1_DECLARATIONS["read"]
        reordered = {"parameters": entry["parameters"], "description": entry["description"],
                     "name": "read", "type": "function", "strict": None}
        self.assertEqual(ordinary_tool_declaration_sha256(entry), ordinary_tool_declaration_sha256(reordered))
        self.assertNotEqual(ordinary_tool_declaration_sha256(entry),
                            ordinary_tool_declaration_sha256({**entry, "strict": True}))
        with self.assertRaises(RequestRefused):
            ordinary_tool_declaration_sha256({"type": "web_search"})
        declared = (("read", ordinary_tool_declaration_sha256(entry)),)
        digest = session_protocol._projection_digest("gen1", _GPT_MODEL, 1, 1, declared, ("function", "read"),
                                                     frozenset({"read"}))
        projection = FrozenToolProjection("gen1", _GPT_MODEL, 1, 1, declared, ("function", "read"),
                                          frozenset({"read"}), digest)
        self.assertEqual(projection.allowed_tools, frozenset({"read"}))
        bad = (
            {"projection_digest": _sha("x")}, {"allowed_tools": frozenset({"patch"})},
            {"effective_tool_choice": ("function", "bad name")}, {"effective_tool_choice": "any"},
            {"effective_tool_choice": ("tool", "read")}, {"declared_tools": [("read", declared[0][1])]},
            {"declared_tools": declared * 2}, {"declared_tools": (("read", "x"),)}, {"hop_index": 0},
            {"allowed_tools": {"read"}},
        )
        for overrides in bad:
            values = {"generation_id": "gen1", "model": _GPT_MODEL, "turn_id": 1, "hop_index": 1,
                      "declared_tools": declared, "effective_tool_choice": ("function", "read"),
                      "allowed_tools": frozenset({"read"}), "projection_digest": digest}
            values.update(overrides)
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                FrozenToolProjection(**values)


class OrdinaryParserTests(unittest.TestCase):
    def setUp(self):
        self.models = frozenset({_GPT_MODEL, "gpt-6.2-mini"})
        self.vault = ReasoningVault()
        self.policy = _ordinary_policy()

    def _parse(self, raw, transcript, *, observation=None, policy=None, vault=None, **kwargs):
        return parse_ordinary_worker_request(
            raw, expected_token=_TOKEN, allowed_models=self.models, vault=self.vault if vault is None else vault,
            tool_policy=self.policy if policy is None else policy, transcript=transcript,
            ingress_observation=observation, **kwargs)

    def _new_turn(self, items, draft, *, turn=1, transcript_overrides=None, admission_overrides=None, **body_extra):
        raw = _http_req("POST", "/v1/responses", _ordinary_body(items, **body_extra))
        admission = _admission(raw, draft, turn=turn, **(admission_overrides or {}))
        transcript = _transcript(turn_id=turn, foreground_admission=admission, **(transcript_overrides or {}))
        return raw, admission, transcript

    def _refused(self, code, raw, transcript, status=400, **kwargs):
        with self.assertRaises(RequestRefused) as error:
            self._parse(raw, transcript, **kwargs)
        self.assertEqual((error.exception.status, error.exception.code), (status, code))

    def test_first_turn_parse_binds_exact_post_vault_bytes(self):
        items = [{"role": "system", "content": "be brief"}, {"role": "developer", "content": "tools ok"},
                 {"role": "user", "content": [{"type": "input_text", "text": "héllo"}]}]
        raw, admission, transcript = self._new_turn(items, "héllo", instructions="stock")
        before = _vault_snapshot(self.vault)
        parsed = self._parse(raw, transcript, observation=_observation(admission))
        self.assertEqual(_vault_snapshot(self.vault), before)
        self.assertEqual(parsed.model, _GPT_MODEL)
        self.assertEqual(parsed.raw_request_sha256, _sha(raw))
        self.assertIn("héllo".encode("utf-8"), parsed.encoded_upstream_body)
        self.assertNotIn(b": ", parsed.encoded_upstream_body)
        self.assertEqual(parsed.encoded_upstream_body_sha256, _sha(parsed.encoded_upstream_body))
        self.assertEqual(parsed.encoded_upstream_body, json.dumps(
            parsed.body, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        self.assertEqual(parsed.instructions_sha256, _sha("stock"))
        self.assertIsNone(parsed.prompt_cache_key)
        self.assertEqual(len(parsed.accepted_item_digests), 3)
        projection = parsed.tool_projection
        self.assertEqual(projection.allowed_tools, frozenset({"read", "patch"}))
        self.assertEqual(projection.effective_tool_choice, "auto")
        self.assertEqual([name for name, _ in projection.declared_tools], ["patch", "read"])
        body = parsed.body
        body["input"].clear()
        self.assertEqual(len(parsed.body["input"]), 3)

    def test_inputs_policy_model_and_route_fail_closed(self):
        raw, admission, transcript = self._new_turn([{"role": "user", "content": "hi"}], "hi")
        obs = _observation(admission)
        self._refused("missing_ordinary_policy", raw, transcript, observation=obs, policy="policy")
        with self.assertRaises(RequestRefused) as error:
            parse_ordinary_worker_request(raw, expected_token=_TOKEN, allowed_models=self.models,
                                          vault=self.vault, tool_policy=self.policy, transcript=None,
                                          ingress_observation=obs)
        self.assertEqual(error.exception.code, "missing_ordinary_policy")
        drifted = _ordinary_policy()
        object.__setattr__(drifted, "allow_background", True)
        self._refused("missing_ordinary_policy", raw, transcript, observation=obs, policy=drifted)
        self._refused("missing_ordinary_policy", raw, transcript, observation=obs, vault={})
        other_model = _ordinary_policy(model="gpt-6.2-mini")
        self._refused("model_policy_mismatch", raw, transcript, observation=obs, policy=other_model)
        self._refused("invalid_request", raw.decode("latin-1"), transcript, observation=obs)
        mini_raw = _http_req("POST", "/v1/responses", {**_ordinary_body([{"role": "user", "content": "hi"}]),
                                                       "model": "gpt-6.2-mini"})
        mini_admission = _admission(mini_raw, "hi")
        mini_transcript = _transcript(foreground_admission=mini_admission)
        self._refused("model_policy_mismatch", mini_raw, mini_transcript, observation=_observation(mini_admission))
        unknown_raw = _http_req("POST", "/v1/responses", {**_ordinary_body([{"role": "user", "content": "hi"}]),
                                                          "model": "unlisted"})
        unknown_admission = _admission(unknown_raw, "hi")
        self._refused("model_unavailable", unknown_raw, _transcript(foreground_admission=unknown_admission),
                      observation=_observation(unknown_admission))
        for method, path in (("GET", "/v1/models"), ("POST", "/v1/models"), ("PUT", "/v1/responses")):
            route_raw = _http_req(method, path)
            self._refused("not_found", route_raw, transcript, status=404, observation=obs)
        self._refused("unauthorized", _http_req("POST", "/v1/responses", {"a": 1}, token="bad"),
                      transcript, status=401, observation=obs)
        for body, code in ((b"{", "invalid_json"), (b"[]", "invalid_request")):
            bad_raw = _raw_post(body)
            bad_admission = _admission(bad_raw, "hi")
            self._refused(code, bad_raw, _transcript(foreground_admission=bad_admission),
                          observation=_observation(bad_admission))
        for extra, code in (({"stream": False}, "stream_required"), ({"store": True}, "store_forbidden")):
            bad_raw = _http_req("POST", "/v1/responses", _ordinary_body([{"role": "user", "content": "hi"}], **extra))
            bad_admission = _admission(bad_raw, "hi")
            self._refused(code, bad_raw, _transcript(foreground_admission=bad_admission),
                          observation=_observation(bad_admission))

    def test_case_a_association_is_checked_before_any_consumption(self):
        raw, admission, transcript = self._new_turn([{"role": "user", "content": "hi"}], "hi")
        obs = _observation(admission)
        self._refused("background_request_refused", raw, _transcript(), observation=obs)
        self._refused("background_request_refused", raw, transcript)
        self._refused("unassociated_turn_admission", raw, transcript, observation=list(obs))
        for index in range(4):
            wrong = list(obs)
            wrong[index] = "other"
            with self.subTest(index=index):
                self._refused("unassociated_turn_admission", raw, transcript, observation=tuple(wrong))
        # An identical background request on another transfer carries different raw bytes.
        twin = _http_req("POST", "/v1/responses", _ordinary_body([{"role": "user", "content": "hi"}]),
                         extra_headers=["X-Session-Id: title"])
        self._refused("unassociated_turn_admission", twin, transcript, observation=obs)
        for overrides in ({"turn_ordinal": 2}, {"generation_id": "gen2"}, {"job_id": "job2"}):
            stale = _admission(raw, "hi", **{k: v for k, v in overrides.items() if k != "turn_ordinal"},
                               turn=overrides.get("turn_ordinal", 1))
            with self.subTest(overrides=overrides):
                self._refused("unassociated_turn_admission", raw, _transcript(foreground_admission=stale),
                              observation=_observation(stale))
        draft_raw, draft_admission, draft_transcript = self._new_turn([{"role": "user", "content": "hi"}], "other")
        self._refused("unassociated_turn_admission", draft_raw, draft_transcript,
                      observation=_observation(draft_admission))

    def test_new_turn_layout(self):
        layouts = (
            ([{"role": "user", "content": "hi"}, {"role": "system", "content": "late"}], 1),
            ([{"role": "user", "content": "a"}, {"role": "user", "content": "hi"}], 1),
            ([{"role": "system", "content": "s"}, {"role": "user", "content": "x"},
              {"role": "developer", "content": "d"}, {"role": "user", "content": "hi"}], 1),
            ([{"type": "function_call", "call_id": "c1", "name": "read", "arguments": "{}"},
              {"role": "user", "content": "hi"}], 1),
            ([{"type": "function_call_output", "call_id": "c1", "output": "x"}], 1),
            ([{"role": "user", "content": [{"type": "input_text", "text": "h"}, {"type": "input_text", "text": "i"}]}], 1),
            ([{"role": "user", "content": [{"type": "output_text", "text": "hi"}]}], 1),
            ([{"role": "assistant", "content": "hi"}], 1),
        )
        for items, turn in layouts:
            raw, admission, transcript = self._new_turn(items, "hi", turn=turn)
            with self.subTest(items=items):
                self._refused("unexpected_turn_item", raw, transcript, observation=_observation(admission))
        prior = [{"role": "user", "content": "first"}]
        overrides = {"committed_prefix": (_item_digest(_sanitized_user("first")),)}
        raw, admission, transcript = self._new_turn(
            prior + [{"role": "system", "content": "s"}, {"role": "user", "content": "hi"}], "hi", turn=2,
            transcript_overrides=overrides)
        self._refused("unexpected_turn_item", raw, transcript, observation=_observation(admission))
        raw, admission, transcript = self._new_turn(prior + [{"role": "user", "content": "hi"}], "hi", turn=2,
                                                    transcript_overrides=overrides)
        parsed = self._parse(raw, transcript, observation=_observation(admission))
        self.assertEqual(parsed.accepted_item_digests[0], overrides["committed_prefix"][0])

    def test_stock_controls_are_pinned(self):
        raw, admission, transcript = self._new_turn(
            [{"role": "user", "content": "hi"}], "hi", instructions="stock", prompt_cache_key="sess1",
            admission_overrides={"instructions_sha256": _sha("other")})
        self._refused("stock_control_mismatch", raw, transcript, observation=_observation(admission))
        raw, admission, transcript = self._new_turn(
            [{"role": "user", "content": "hi"}], "hi", prompt_cache_key="sess1",
            admission_overrides={"prompt_cache_key": "sess2"})
        self._refused("stock_control_mismatch", raw, transcript, observation=_observation(admission))
        raw, admission, transcript = self._new_turn(
            [{"role": "user", "content": "hi"}], "hi", prompt_cache_key="sess1",
            transcript_overrides={"expected_prompt_cache_key": "sess2"})
        self._refused("stock_control_mismatch", raw, transcript, observation=_observation(admission))
        raw, admission, transcript = self._new_turn(
            [{"role": "user", "content": "hi"}], "hi", instructions="stock", prompt_cache_key="sess1",
            admission_overrides={"instructions_sha256": _sha("stock"), "prompt_cache_key": "sess1"},
            transcript_overrides={"expected_prompt_cache_key": "sess1"})
        parsed = self._parse(raw, transcript, observation=_observation(admission))
        self.assertEqual((parsed.instructions_sha256, parsed.prompt_cache_key), (_sha("stock"), "sess1"))
        # After the first hop the pinned values are exact, including "absent".
        call = EmittedToolCall("c1", "read", "{}")
        user = _sanitized_user("hi")
        cont = _continuation([user], (call,), expected_instructions_sha256=_sha("stock"))
        items = [user, _sanitized_call(call), {"type": "function_call_output", "call_id": "c1", "output": "ok"}]
        self._refused("stock_control_mismatch", _http_req("POST", "/v1/responses", _ordinary_body(items)), cont)
        self._refused("stock_control_mismatch", _http_req(
            "POST", "/v1/responses", _ordinary_body(items, instructions="changed")), cont)
        ok = self._parse(_http_req("POST", "/v1/responses", _ordinary_body(items, instructions="stock")), cont)
        self.assertEqual(ok.instructions_sha256, _sha("stock"))
        # Absent controls pinned at the first hop stay absent.
        unpinned = _continuation([user], (call,))
        for extra in ({"instructions": "added"}, {"prompt_cache_key": "added"}):
            raw = _http_req("POST", "/v1/responses", _ordinary_body(items, **extra))
            with self.subTest(extra=extra):
                self._refused("stock_control_mismatch", raw, unpinned)

    def test_forbidden_and_drifted_declarations_are_refused(self):
        forbidden = ["execute", "subagent", "webfetch", "websearch", "experimental_image_generate", "question",
                     "skill", "todo", "browser", "schedule_create", "mcp__chrome__click", "write", "edit"]
        for name in forbidden:
            tool = {"type": "function", "name": name, "parameters": _PARAMS}
            raw, admission, transcript = self._new_turn([{"role": "user", "content": "hi"}], "hi", tools=[_WAVE1_DECLARATIONS["read"], tool])
            with self.subTest(name=name):
                self._refused("forbidden_tool_declaration", raw, transcript, observation=_observation(admission))
        for tool in ({"type": "web_search"}, {"type": "mcp", "server_label": "x"}, "read",
                     {"type": "function", "name": ["read"], "parameters": _PARAMS}):
            raw, admission, transcript = self._new_turn([{"role": "user", "content": "hi"}], "hi", tools=[tool])
            with self.subTest(tool=tool):
                self._refused("forbidden_tool_declaration", raw, transcript, observation=_observation(admission))
        read = _WAVE1_DECLARATIONS["read"]
        for drift in ({**read, "parameters": {"type": "object"}}, {**read, "description": "other"},
                      {**read, "strict": True}, {k: v for k, v in read.items() if k != "description"}):
            raw, admission, transcript = self._new_turn([{"role": "user", "content": "hi"}], "hi", tools=[drift])
            with self.subTest(drift=drift):
                self._refused("tool_schema_mismatch", raw, transcript, observation=_observation(admission))
        raw, admission, transcript = self._new_turn([{"role": "user", "content": "hi"}], "hi", tools={"read": read})
        self._refused("invalid_request", raw, transcript, observation=_observation(admission))
        raw, admission, transcript = self._new_turn([{"role": "user", "content": "hi"}], "hi", tools=[read, read])
        self._refused("invalid_request", raw, transcript, observation=_observation(admission))

    def test_tool_choice_narrows_the_projection(self):
        cases = (
            ({"tools": None}, frozenset(), "auto"),
            ({"tools": ()}, frozenset(), "auto"),
            ({"tool_choice": "none"}, frozenset(), "none"),
            ({"tool_choice": "required"}, frozenset({"read", "patch"}), "required"),
            ({"tool_choice": {"type": "function", "name": "read"}}, frozenset({"read"}), ("function", "read")),
            ({"tools": ("read",)}, frozenset({"read"}), "auto"),
        )
        for extra, allowed, choice in cases:
            raw, admission, transcript = self._new_turn([{"role": "user", "content": "hi"}], "hi", **extra)
            with self.subTest(extra=extra):
                projection = self._parse(raw, transcript, observation=_observation(admission)).tool_projection
                self.assertEqual((projection.allowed_tools, projection.effective_tool_choice), (allowed, choice))
        for extra in ({"tool_choice": {"type": "function", "name": "glob"}}, {"tools": None, "tool_choice": "required"}):
            raw, admission, transcript = self._new_turn([{"role": "user", "content": "hi"}], "hi", **extra)
            with self.subTest(extra=extra):
                self._refused("invalid_request", raw, transcript, observation=_observation(admission))

    def test_budget_refuses_required_choice_before_spend(self):
        call = EmittedToolCall("c1", "read", "{}")
        user = _sanitized_user("hi")
        items = [user, _sanitized_call(call), {"type": "function_call_output", "call_id": "c1", "output": "ok"}]
        policy3 = _ordinary_policy(max_hops_per_turn=3)
        for hop, policy, total, code in ((16, self.policy, 15, "tool_hop_limit_exceeded"),
                                         (3, policy3, 2, "tool_hop_limit_exceeded"),
                                         (5, self.policy, 64, "tool_call_limit_exceeded")):
            cont = _continuation([user], (call,), hop=hop, total=total)
            for choice in ("required", {"type": "function", "name": "read"}):
                raw = _http_req("POST", "/v1/responses", _ordinary_body(items, tool_choice=choice))
                with self.subTest(hop=hop, choice=choice):
                    self._refused(code, raw, cont, policy=policy)
            for choice in ("auto", "none"):
                raw = _http_req("POST", "/v1/responses", _ordinary_body(items, tool_choice=choice))
                with self.subTest(hop=hop, choice=choice):
                    self.assertEqual(self._parse(raw, cont, policy=policy).tool_projection.hop_index, hop)
        raw = _http_req("POST", "/v1/responses", _ordinary_body(items))
        self._refused("tool_hop_limit_exceeded", raw, _continuation([user], (call,), hop=4), policy=policy3)
        policy_small = _ordinary_policy(max_tool_calls_per_hop=2, max_tool_calls_per_turn=4)
        self._refused("tool_call_limit_exceeded", raw, _continuation([user], (call,), hop=2, total=5),
                      policy=policy_small)
        calls = tuple(EmittedToolCall(f"c{i}", "read", "{}") for i in range(3))
        many = [user] + [_sanitized_call(c) for c in calls] + [
            {"type": "function_call_output", "call_id": c.call_id, "output": "ok"} for c in calls]
        self._refused("tool_call_limit_exceeded", _http_req("POST", "/v1/responses", _ordinary_body(many)),
                      _continuation([user], calls), policy=policy_small)

    def test_case_b_requires_the_slot_and_no_ingress_observation(self):
        call = EmittedToolCall("c1", "read", "{}")
        user = _sanitized_user("hi")
        cont = _continuation([user], (call,))
        items = [user, _sanitized_call(call), {"type": "function_call_output", "call_id": "c1", "output": "ok"}]
        raw = _http_req("POST", "/v1/responses", _ordinary_body(items))
        self._refused("unexpected_ingress_observation", raw, cont, observation=("a", "b", "c", "d"))
        values = {field: getattr(cont, field) for field in cont.__dataclass_fields__}
        self._refused("continuation_not_eligible", raw, OrdinaryTranscriptState(**{**values, "continuation_slot": None}))
        parsed = self._parse(raw, cont)
        self.assertEqual(parsed.accepted_item_digests[:1], cont.committed_prefix)

    def test_continuation_outputs_must_answer_pending_calls_exactly(self):
        calls = (EmittedToolCall("c1", "read", "{}"), EmittedToolCall("c2", "glob", '{"p": 1}'))
        user = _sanitized_user("hi")
        cont = _continuation([user], calls, settled=frozenset({"c0"}))
        history = [user] + [_sanitized_call(c) for c in calls]

        def fco(call_id, output="ok", **extra):
            return {"type": "function_call_output", "call_id": call_id, "output": output, **extra}

        cases = (
            ([fco("c1")], "incomplete_tool_outputs"),
            ([fco("c1"), fco("c1"), fco("c2")], "duplicate_tool_output"),
            ([fco("c1"), fco("c2"), fco("c9")], "unknown_tool_call_id"),
            ([fco("c1"), fco("c2"), fco("c0")], "tool_call_id_reused"),
            ([fco("c1"), fco("c2"), {"role": "user", "content": "more"}], "unexpected_continuation_item"),
            ([fco("c1", [{"type": "refusal", "refusal": "no"}]), fco("c2")], "invalid_request"),
            ([fco("c1", [{"type": "output_text", "text": "x"}]), fco("c2")], "invalid_request"),
            ([fco("c1", [{"type": "input_text", "text": "x", "annotations": [1]}]), fco("c2")], "invalid_request"),
            ([fco("c1", [{"type": "input_text", "text": "x", "logprobs": []}]), fco("c2")], "invalid_request"),
            ([fco("c1", [{"type": "input_text"}] * 65), fco("c2")], "invalid_request"),
            ([fco("c1", 5), fco("c2")], "invalid_request"),
            ([fco("c1", id="bad id"), fco("c2")], "invalid_request"),
            ([fco("c1", status="done"), fco("c2")], "invalid_request"),
            ([fco("c1", extra=1), fco("c2")], "invalid_request"),
            ([{"type": "file_search_call", "id": "x"}], "unsupported_input_item"),
        )
        for new, code in cases:
            raw = _http_req("POST", "/v1/responses", _ordinary_body(history + new))
            with self.subTest(code=code, new=new):
                self._refused(code, raw, cont)
        ok = [fco("c2", [{"type": "input_text", "text": "x", "annotations": []}], id="fco_2", status="completed"),
              fco("c1")]
        parsed = self._parse(_http_req("POST", "/v1/responses", _ordinary_body(history + ok)), cont)
        self.assertEqual(parsed.body["input"][-2]["output"], [{"type": "input_text", "text": "x", "annotations": []}])


    def test_explicit_null_optional_call_fields_are_refused(self):
        call = EmittedToolCall("c1", "read", "{}")
        user = _sanitized_user("hi")
        cont = _continuation([user], (call,))
        output = {"type": "function_call_output", "call_id": "c1", "output": "ok"}
        for field in ("id", "status"):
            echoed = dict(_sanitized_call(call), **{field: None})
            answered = dict(output, **{field: None})
            for items in ([user, echoed, output], [user, _sanitized_call(call), answered]):
                raw = _http_req("POST", "/v1/responses", _ordinary_body(items))
                with self.subTest(field=field, kind=items[1]["type"] if items[1] is echoed else "output"):
                    self._refused("invalid_request", raw, cont)
        # Present and valid, or omitted, both stay accepted.
        present = [user, dict(_sanitized_call(call), id="fc_1", status="completed"),
                   dict(output, id="fco_1", status="completed")]
        for items in (present, [user, _sanitized_call(call), output]):
            parsed = self._parse(_http_req("POST", "/v1/responses", _ordinary_body(items)), cont)
            self.assertEqual(parsed.body["input"][-1]["call_id"], "c1")

    def test_history_must_match_committed_prefix_and_assistant_block(self):
        call = EmittedToolCall("c1", "read", '{"path": "a"}')
        system = {"type": "message", "role": "system", "content": "s"}
        user = _sanitized_user("hi")
        commentary = {"type": "message", "role": "assistant", "content": "looking"}
        cont = _continuation([system, user], (call,), extra_expected=(
            ExpectedOutputItem("message", _item_digest(commentary), False),
            ExpectedOutputItem("reasoning", _sha("unvaulted"), True)))
        out = {"type": "function_call_output", "call_id": "c1", "output": "ok"}
        good = [system, user, commentary, _sanitized_call(call), out]
        self.assertEqual(len(self._parse(_http_req("POST", "/v1/responses", _ordinary_body(good)), cont)
                             .accepted_item_digests), 5)
        spaced = {**_sanitized_call(call), "arguments": '{"path":"a"}'}
        variants = (
            [system, _sanitized_user("changed"), commentary, _sanitized_call(call), out],
            [user, commentary, _sanitized_call(call), out],
            [system, user, _sanitized_call(call), out],
            [system, user, commentary, spaced, out],
            [system, user, {**commentary, "content": "other"}, _sanitized_call(call), out],
            [system, user, commentary],
        )
        for items in variants:
            raw = _http_req("POST", "/v1/responses", _ordinary_body(items))
            with self.subTest(items=items):
                self._refused("transcript_history_mismatch", raw, cont)
        # Normalization: bare text equals one part; empty annotations, status, phase and IDs are not bound.
        normalized = [
            system, {"role": "user", "content": [{"type": "input_text", "text": "hi"}]},
            {"type": "message", "id": "msg_local_1", "role": "assistant", "status": "completed",
             "phase": "commentary", "content": [{"type": "output_text", "text": "looking", "annotations": []}]},
            {**_sanitized_call(call), "id": "fc_local_1", "status": "completed"}, out,
        ]
        self.assertEqual(self._parse(_http_req("POST", "/v1/responses", _ordinary_body(normalized)), cont)
                         .accepted_item_digests[2], _item_digest(commentary))
        for bad_id in ({**_sanitized_call(call), "id": "bad id"}, {**_sanitized_call(call), "status": "done"}):
            items = [system, user, commentary, bad_id, out]
            with self.subTest(bad_id=bad_id):
                self._refused("invalid_request", _http_req("POST", "/v1/responses", _ordinary_body(items)), cont)

    def test_argument_and_output_bounds_are_joint(self):
        def run(arguments=None, output="ok", policy=None):
            call = EmittedToolCall("c1", "read", "{}" if arguments is None else arguments)
            user = _sanitized_user("hi")
            cont = _continuation([user], (call,))
            items = [user, _sanitized_call(call), {"type": "function_call_output", "call_id": "c1", "output": output}]
            return _http_req("POST", "/v1/responses", _ordinary_body(items)), cont, policy

        limit = 512 * 1024
        for output, code in (("a" * limit, None), ("a" * (limit + 1), "tool_output_too_large"),
                             ([{"type": "input_text", "text": "é" * (limit // 2)}], None),
                             ([{"type": "input_text", "text": "é" * (limit // 2)}, {"type": "input_text", "text": "a"}],
                              "tool_output_too_large"),
                             ("\x01" * 88063 + "abcd", None), ("\x01" * 88063 + "abcde", "tool_output_wire_too_large")):
            raw, cont, _ = run(output=output)
            with self.subTest(code=code, size=len(output)):
                if code is None:
                    self.assertEqual(self._parse(raw, cont).model, _GPT_MODEL)
                else:
                    self._refused(code, raw, cont)
        small = _ordinary_policy(max_tool_output_bytes=4, max_tool_arguments_bytes=8)
        raw, cont, _ = run(output="abcde")
        self._refused("tool_output_too_large", raw, cont, policy=small)
        raw, cont, _ = run(arguments='{"a":123}')
        self._refused("tool_arguments_too_large", raw, cont, policy=small)
        arg_limit = 256 * 1024
        for arguments, code in (("a" * arg_limit, None), ("a" * (arg_limit + 1), "tool_arguments_too_large"),
                                ("\x01" * 44373, None), ("\x01" * 44373 + "a", "tool_arguments_wire_too_large")):
            raw, cont, _ = run(arguments=arguments)
            with self.subTest(code=code, size=len(arguments)):
                if code is None:
                    self.assertEqual(self._parse(raw, cont).model, _GPT_MODEL)
                else:
                    self._refused(code, raw, cont)

    def test_post_vault_body_limit_is_checked_before_spend(self):
        user = _sanitized_user("hi")
        call = EmittedToolCall("c1", "read", "{}")

        def request(cipher_len):
            vault = ReasoningVault()
            local, handle = vault.store("rs_up1", "A" * cipher_len, _GPT_MODEL)
            reasoning = {"type": "reasoning", "id": "rs_up1", "summary": [], "encrypted_content": "A" * cipher_len}
            cont = _continuation([user], (call,), extra_expected=(
                ExpectedOutputItem("reasoning", _item_digest(reasoning), False),))
            items = [user, {"type": "reasoning", "id": local, "summary": [], "encrypted_content": handle},
                     _sanitized_call(call), {"type": "function_call_output", "call_id": "c1", "output": "ok"}]
            return _http_req("POST", "/v1/responses", _ordinary_body(items)), cont, vault

        raw, cont, vault = request(1)
        base = len(self._parse(raw, cont, vault=vault).encoded_upstream_body) - 1
        exact = 4 * 1024 * 1024 - base
        raw, cont, vault = request(exact)
        self.assertEqual(len(self._parse(raw, cont, vault=vault).encoded_upstream_body), 4 * 1024 * 1024)
        raw, cont, vault = request(exact + 1)
        before = _vault_snapshot(vault)
        self._refused("upstream_body_too_large", raw, cont, vault=vault)
        self.assertEqual(_vault_snapshot(vault), before)

    def test_reasoning_replay_never_reorders_or_advances_the_vault(self):
        local_a, handle_a = self.vault.store("rs_upa", "CIPHERA", _GPT_MODEL)
        local_b, handle_b = self.vault.store("rs_upb", "CIPHERB", _GPT_MODEL)
        user = _sanitized_user("hi")
        call = EmittedToolCall("c1", "read", "{}")
        reasoning = {"type": "reasoning", "id": "rs_upa", "summary": [], "encrypted_content": "CIPHERA"}
        cont = _continuation([user], (call,), extra_expected=(
            ExpectedOutputItem("reasoning", _item_digest(reasoning), False),))
        echo = {"type": "reasoning", "id": local_a, "summary": [], "encrypted_content": handle_a}
        out = {"type": "function_call_output", "call_id": "c1", "output": "ok"}
        before = _vault_snapshot(self.vault)
        parsed = self._parse(_http_req("POST", "/v1/responses", _ordinary_body([user, echo, _sanitized_call(call), out])),
                             cont)
        self.assertEqual(parsed.body["input"][1]["encrypted_content"], "CIPHERA")
        self.assertEqual(_vault_snapshot(self.vault), before)
        foreign = ReasoningVault()
        for items, vault in (([user, {**echo, "encrypted_content": handle_b}, _sanitized_call(call), out], self.vault),
                             ([user, echo, _sanitized_call(call), out], foreign),
                             ([user, {**echo, "encrypted_content": None}, _sanitized_call(call), out], self.vault)):
            with self.subTest(items=items[1]):
                self._refused("invalid_reasoning_handle", _http_req("POST", "/v1/responses", _ordinary_body(items)),
                              cont, vault=vault)
        self.assertEqual(_vault_snapshot(self.vault), before)
        # The legacy parser keeps its existing LRU touch.
        self.assertEqual(self.vault.resolve(handle_a, local_a, _GPT_MODEL), ("rs_upa", "CIPHERA"))
        self.assertEqual(list(self.vault._entries)[-1], handle_a)

    def test_unencodable_text_is_refused(self):
        raw = _raw_post(json.dumps(_ordinary_body([{"role": "user", "content": "hi"}])).encode("ascii")
                        .replace(b'"hi"', b'"\\ud800"'))
        admission = _admission(raw, "hi")
        self._refused("invalid_request", raw, _transcript(foreground_admission=admission),
                      observation=_observation(admission))


def _sanitized_user(text):
    return {"type": "message", "role": "user", "content": text}


_ABSENT = object()


def _response_events(response_id, *, reasoning=None, message=None, calls=(), usage=True):
    events = [
        {"type": "response.created", "response": {"id": response_id, "status": "in_progress", "output": []}},
        {"type": "response.in_progress", "response": {"id": response_id, "status": "in_progress", "output": []}},
    ]
    output = []
    if reasoning is not None:
        item = {"id": reasoning[0], "type": "reasoning", "summary": [{"type": "summary_text", "text": "think"}]}
        if reasoning[1] is not None:
            item["encrypted_content"] = reasoning[1]
        events.append({"type": "response.output_item.done", "output_index": len(output), "item": item})
        output.append(item)
    if message is not None:
        index = len(output)
        item = {"id": f"msg_{response_id}", "type": "message", "role": "assistant", "status": "completed",
                "content": [{"type": "output_text", "text": message}]}
        events.append({"type": "response.output_text.delta", "output_index": index, "item_id": item["id"],
                       "content_index": 0, "delta": message})
        events.append({"type": "response.output_item.done", "output_index": index, "item": item})
        output.append(item)
    for call_id, name, arguments in calls:
        item, call_events = _call_event_items(call_id, name, arguments, len(output))
        events.extend(call_events)
        output.append(item)
    events.append(_completed(response_id, output, usage))
    return events


class OrdinaryProjectorTests(unittest.TestCase):
    def setUp(self):
        self.models = frozenset({_GPT_MODEL})
        self.vault = ReasoningVault()
        self.policy = _ordinary_policy()

    def _parse(self, raw, transcript, observation=None, policy=None):
        return parse_ordinary_worker_request(
            raw, expected_token=_TOKEN, allowed_models=self.models, vault=self.vault,
            tool_policy=self.policy if policy is None else policy, transcript=transcript,
            ingress_observation=observation)

    def _projector(self, parsed, transcript, policy=None):
        return SessionStreamProjector.for_ordinary(
            parsed_request=parsed, local_response_id="resp_local_1", vault=self.vault,
            tool_policy=self.policy if policy is None else policy, transcript=transcript)

    def _first_turn(self, **body_extra):
        items = [{"role": "system", "content": "stock"}, {"role": "user", "content": "do it"}]
        raw = _http_req("POST", "/v1/responses", _ordinary_body(items, **body_extra))
        admission = _admission(raw, "do it")
        transcript = _transcript(foreground_admission=admission)
        return self._parse(raw, transcript, _observation(admission)), transcript, items

    def _continuation_hop(self, *, hop=2, total=None, policy=None, choice=None, settled=frozenset()):
        call = EmittedToolCall("c1", "read", "{}")
        user = _sanitized_user("hi")
        transcript = _continuation([user], (call,), hop=hop, total=total, settled=settled)
        extra = {} if choice is None else {"tool_choice": choice}
        items = [user, _sanitized_call(call), {"type": "function_call_output", "call_id": "c1", "output": "ok"}]
        parsed = self._parse(_http_req("POST", "/v1/responses", _ordinary_body(items, **extra)), transcript,
                             policy=policy)
        return self._projector(parsed, transcript, policy=policy)

    def _aborted(self, projector, events, code, *, finalize=False):
        before = _vault_snapshot(self.vault)
        with self.assertRaises(StreamAborted) as error:
            for event in events:
                self.assertEqual(projector.feed(event), [])
            if finalize:
                projector.finalize_verified()
        self.assertEqual(error.exception.code, code)
        self.assertEqual(_vault_snapshot(self.vault), before)
        self.assertEqual((projector._staged_vault, projector._buffered_frames), ({}, []))
        self.assertEqual((projector.completed_tool_calls, projector.expected_output_items), ((), ()))
        with self.assertRaises(StreamAborted) as later:
            projector.finalize_verified()
        self.assertEqual(later.exception.code, "ordinary_lifecycle")

    def test_multi_hop_and_multi_turn_flow(self):
        parsed1, transcript1, items1 = self._first_turn()
        projector = self._projector(parsed1, transcript1)
        before = _vault_snapshot(self.vault)
        events = _response_events("resp_up1", reasoning=("rs_up1", "CIPHER1"), message="looking",
                                  calls=[("c1", "patch", '{"path": "a"}')])
        for event in events:
            self.assertEqual(projector.feed(event), [])
        self.assertEqual(_vault_snapshot(self.vault), before)
        frames = projector.finalize_verified()
        self.assertIs(type(frames), tuple)
        self.assertEqual([event["type"] for event in _decode_frames(frames)], [
            "response.created", "response.in_progress", "response.output_item.done", "response.output_text.delta",
            "response.output_item.done", "response.output_item.added", "response.output_item.done",
            "response.completed"])
        self.assertEqual(_vault_snapshot(self.vault), before)
        self.assertEqual(projector.completed_tool_calls, (EmittedToolCall("c1", "patch", '{"path": "a"}'),))
        expected = projector.expected_output_items
        self.assertEqual([(item.item_type, item.omittable) for item in expected],
                         [("reasoning", False), ("message", False), ("function_call", False)])
        self.assertNotIn("CIPHER1", repr(expected))
        self.assertNotIn("rs_up1", repr(expected))
        projector.commit_vault()
        self.assertEqual(self.vault._counter, 1)
        self.assertEqual(len(self.vault._entries), 1)

        def advance(parsed, projector, transcript, hop):
            values = {
                "generation_id": "gen1", "job_id": "job1", "model": _GPT_MODEL, "turn_id": transcript.turn_id,
                "hop_index": hop, "total_calls_in_turn": transcript.total_calls_in_turn + len(projector.completed_tool_calls),
                "foreground_admission": None, "expected_instructions_sha256": None, "expected_prompt_cache_key": None,
                "committed_prefix": parsed.accepted_item_digests, "expected_assistant_block": projector.expected_output_items,
                "pending_calls": projector.completed_tool_calls,
                "settled_call_ids": transcript.settled_call_ids | {c.call_id for c in transcript.pending_calls},
            }
            values["continuation_slot"] = _slot_for(values)
            return OrdinaryTranscriptState(**values)

        transcript2 = advance(parsed1, projector, transcript1, 2)
        items2 = items1 + _echo_items(frames) + [
            {"type": "function_call_output", "call_id": "c1", "output": "patched"}]
        parsed2 = self._parse(_http_req("POST", "/v1/responses", _ordinary_body(items2)), transcript2)
        self.assertEqual(parsed2.body["input"][2]["encrypted_content"], "CIPHER1")
        self.assertEqual(parsed2.accepted_item_digests[:2], parsed1.accepted_item_digests)
        projector2 = self._projector(parsed2, transcript2)
        for event in _response_events("resp_up2", message="done"):
            self.assertEqual(projector2.feed(event), [])
        frames2 = projector2.finalize_verified()
        projector2.commit_vault()
        self.assertEqual(projector2.completed_tool_calls, ())

        # Turn 2 needs a fresh admission and the turn 1 answer in its history.
        prefix = parsed2.accepted_item_digests
        turn2_items = items2 + _echo_items(frames2) + [{"role": "user", "content": "next"}]
        raw3 = _http_req("POST", "/v1/responses", _ordinary_body(turn2_items))
        admission3 = _admission(raw3, "next", turn=2)
        transcript3 = _transcript(turn_id=2, foreground_admission=admission3, committed_prefix=prefix,
                                  expected_assistant_block=projector2.expected_output_items,
                                  settled_call_ids=frozenset({"c1"}))
        parsed3 = self._parse(raw3, transcript3, _observation(admission3))
        self.assertEqual(parsed3.tool_projection.turn_id, 2)
        for items in (items2 + [{"role": "user", "content": "next"}],
                      turn2_items[:-1] + [{"type": "function_call_output", "call_id": "c1", "output": "x"},
                                          turn2_items[-1]]):
            raw = _http_req("POST", "/v1/responses", _ordinary_body(items))
            admission = _admission(raw, "next", turn=2)
            transcript = _transcript(turn_id=2, foreground_admission=admission, committed_prefix=prefix,
                                     expected_assistant_block=projector2.expected_output_items,
                                     settled_call_ids=frozenset({"c1"}))
            with self.subTest(length=len(items)), self.assertRaises(RequestRefused) as error:
                self._parse(raw, transcript, _observation(admission))
            self.assertIn(error.exception.code, ("transcript_history_mismatch", "unexpected_turn_item"))

    def test_unvaulted_reasoning_is_omittable_and_counter_matches_legacy(self):
        parsed, transcript, _ = self._first_turn()
        projector = self._projector(parsed, transcript)
        for event in _response_events("resp_up1", reasoning=("rs_up9", None), message="hi"):
            projector.feed(event)
        projector.finalize_verified()
        self.assertEqual([(i.item_type, i.omittable) for i in projector.expected_output_items],
                         [("reasoning", True), ("message", False)])
        projector.commit_vault()
        self.assertEqual((self.vault._counter, len(self.vault._entries)), (1, 0))

    def test_exact_turn_budget_allows_final_text_and_refuses_call_65(self):
        projector = self._continuation_hop(hop=5, total=64)
        for event in _response_events("resp_up1", message="final"):
            projector.feed(event)
        self.assertEqual(len(projector.finalize_verified()), 5)
        projector = self._continuation_hop(hop=5, total=64)
        self._aborted(projector, _response_events("resp_up1", calls=[("c2", "read", "{}")]),
                      "tool_call_limit_exceeded")

    def test_last_hop_refuses_any_call_with_or_without_usage(self):
        for usage in (True, False):
            projector = self._continuation_hop(hop=16)
            with self.subTest(usage=usage):
                self._aborted(projector, _response_events("resp_up1", calls=[("c2", "read", "{}")], usage=usage),
                              "tool_hop_limit_exceeded")
        policy3 = _ordinary_policy(max_hops_per_turn=3)
        projector = self._continuation_hop(hop=3, policy=policy3)
        self._aborted(projector, [_response_events("resp_up1", calls=[("c2", "read", "{}")])[0],
                                  {"type": "response.function_call_arguments.delta", "output_index": 0,
                                   "item_id": "fc_x", "delta": "{"}], "tool_hop_limit_exceeded")
        projector = self._continuation_hop(hop=3, policy=policy3)
        for event in _response_events("resp_up1", message="final"):
            projector.feed(event)
        self.assertEqual(projector.completed_tool_calls, ())
        projector.finalize_verified()

    def test_per_hop_and_remaining_turn_call_limits(self):
        policy = _ordinary_policy(max_tool_calls_per_hop=2, max_tool_calls_per_turn=4)
        calls = [(f"n{i}", "read", "{}") for i in range(3)]
        projector = self._continuation_hop(policy=policy)
        for event in _response_events("resp_up1", calls=calls[:2]):
            projector.feed(event)
        self.assertEqual(len(projector.finalize_verified()[0:1]), 1)
        self._aborted(self._continuation_hop(policy=policy), _response_events("resp_up1", calls=calls),
                      "tool_call_limit_exceeded")
        # Three calls already used in the turn leave one, below the per-hop limit.
        self._aborted(self._continuation_hop(policy=policy, hop=3, total=3), _response_events("resp_up1", calls=calls[:2]),
                      "tool_call_limit_exceeded")
        # The completed envelope alone is also counted.
        projector = self._continuation_hop(policy=policy, hop=3, total=3)
        events = _response_events("resp_up1", calls=calls[:2])
        self._aborted(projector, events[:2] + events[-1:], "tool_call_limit_exceeded")

    def test_calls_are_authorized_by_the_request_projection(self):
        forced = self._continuation_hop(choice={"type": "function", "name": "read"})
        self._aborted(forced, _response_events("resp_up1", calls=[("c2", "patch", "{}")]), "unauthorized_tool_call")
        parsed, transcript, _ = self._first_turn(tools=None)
        self.assertEqual(parsed.tool_projection.allowed_tools, frozenset())
        self._aborted(self._projector(parsed, transcript), _response_events("resp_up1", calls=[("c2", "read", "{}")]),
                      "unauthorized_tool_call")
        parsed, transcript, _ = self._first_turn(tool_choice="none")
        self._aborted(self._projector(parsed, transcript),
                      _response_events("resp_up1", calls=[("c2", "read", "{}")])[:2] + [
                          {"type": "response.function_call_arguments.delta", "output_index": 0, "delta": "{"}],
                      "unauthorized_tool_call")

    def test_verification_failures_leave_no_frames_or_vault_change(self):
        self.vault.store("rs_old", "OLDCIPHER", _GPT_MODEL)
        refusal = _response_events("resp_up1", reasoning=("rs_up1", "CIPHER1"))
        refusal.insert(-1, {"type": "response.refusal.delta", "output_index": 1, "item_id": "msg_r",
                            "content_index": 0, "delta": "no"})
        cases = (
            (refusal, "ordinary_refusal"),
            (_response_events("resp_up1", reasoning=("rs_up1", "CIPHER1"), message="x", usage=False), "missing_usage"),
            (_response_events("resp_up1", reasoning=("rs_up1", "CIPHER1"))[:-1], "missing_completed"),
            (_response_events("resp_up1", calls=[("d1", "read", "{}"), ("d1", "read", "{}")]), "duplicate_tool_call_id"),
            (_response_events("resp_up1", calls=[("c0", "read", "{}")]), "tool_call_id_reused"),
            (_response_events("resp_up1", calls=[("c1", "read", "{}")]), "tool_call_id_reused"),
            (_response_events("resp_up1", calls=[("d1", "read", "\x01" * 44373 + "a")]), "tool_arguments_wire_too_large"),
        )
        for events, code in cases:
            projector = self._continuation_hop(settled=frozenset({"c0"}))
            with self.subTest(code=code):
                self._aborted(projector, events, code, finalize=True)
        small = _ordinary_policy(max_tool_arguments_bytes=8)
        self._aborted(self._continuation_hop(policy=small),
                      _response_events("resp_up1", calls=[("d1", "read", '{"a":123}')]), "tool_arguments_too_large",
                      finalize=True)
        failed = self._continuation_hop()
        self._aborted(failed, _response_events("resp_up1")[:1] + [{"type": "response.failed", "response": {}}],
                      "provider_response_failed")
        surrogate = self._continuation_hop()
        self._aborted(surrogate, _response_events("resp_up1", message="\ud800"), "ordinary_verification_failed",
                      finalize=True)
        broken = self._continuation_hop()
        with patch.object(broken, "_feed_event", side_effect=TypeError("boom")):
            self._aborted(broken, _response_events("resp_up1")[:1], "ordinary_stream_failed")

    def test_whole_response_buffer_limit(self):
        projector = self._continuation_hop()
        chunk = "x" * (64 * 1024)
        events = _response_events("resp_up1", message="")[:2] + [
            {"type": "response.output_text.delta", "output_index": 0, "item_id": "msg_1", "content_index": 0,
             "delta": chunk} for _ in range(70)]
        self._aborted(projector, events, "buffered_response_limit")

    def test_lifecycle_is_single_use_and_ordered(self):
        def verified():
            projector = self._continuation_hop()
            for event in _response_events("resp_up1", reasoning=("rs_up1", "CIPHER1"), message="ok"):
                projector.feed(event)
            projector.finalize_verified()
            return projector

        for action in ("commit_vault", "discard_then_commit", "feed_after_verify", "legacy_finalize"):
            projector = self._continuation_hop() if action == "commit_vault" else verified()
            before = _vault_snapshot(self.vault)
            with self.subTest(action=action), self.assertRaises(StreamAborted) as error:
                if action == "commit_vault":
                    projector.commit_vault()
                elif action == "discard_then_commit":
                    projector.discard()
                    projector.commit_vault()
                elif action == "feed_after_verify":
                    projector.feed({"type": "ping"})
                else:
                    projector.finalize()
            self.assertIn(error.exception.code, ("ordinary_lifecycle", "ordinary_finalize_forbidden"))
            self.assertEqual(_vault_snapshot(self.vault), before)
            self.assertEqual(projector._ordinary.state, "aborted")
        projector = verified()
        with self.assertRaises(StreamAborted):
            projector.finalize_verified()
        projector = verified()
        projector.commit_vault()
        committed = _vault_snapshot(self.vault)
        for action in (projector.commit_vault, projector.discard):
            with self.subTest(action=action), self.assertRaises(StreamAborted) as error:
                action()
            self.assertEqual(error.exception.code, "ordinary_lifecycle")
        self.assertEqual(_vault_snapshot(self.vault), committed)
        legacy = SessionStreamProjector(model=_GPT_MODEL, local_response_id="resp_local", vault=self.vault)
        for action in (legacy.finalize_verified, legacy.commit_vault, legacy.discard):
            with self.subTest(action=action), self.assertRaises(StreamAborted) as error:
                action()
            self.assertEqual(error.exception.code, "ordinary_mode_required")
        self.assertEqual((legacy.completed_tool_calls, legacy.expected_output_items, legacy.saw_refusal),
                         ((), (), False))

    def test_commit_refuses_a_vault_changed_since_the_hop_started(self):
        projector = self._continuation_hop()
        for event in _response_events("resp_up1", reasoning=("rs_up1", "CIPHER1"), message="ok"):
            projector.feed(event)
        projector.finalize_verified()
        self.vault.store("rs_other", "OTHER", _GPT_MODEL)
        before = _vault_snapshot(self.vault)
        with self.assertRaises(StreamAborted) as error:
            projector.commit_vault()
        self.assertEqual(error.exception.code, "vault_changed")
        self.assertEqual(_vault_snapshot(self.vault), before)
        projector = self._continuation_hop()
        for event in _response_events("resp_up1", reasoning=("rs_up2", "CIPHER2"), message="ok"):
            projector.feed(event)
        projector.finalize_verified()
        local, handle, cipher = projector._staged_vault["rs_up2"]
        self.vault._entries[handle] = session_protocol._VaultEntry(cipher, "rs_up2", local, _GPT_MODEL)
        with self.assertRaises(StreamAborted) as error:
            projector.commit_vault()
        self.assertEqual(error.exception.code, "vault_changed")


    def test_finalize_requires_upstream_identity_model_and_positive_usage(self):
        self.vault.store("rs_old", "OLDCIPHER", _GPT_MODEL)

        def events(response_id="resp_up1", **completed):
            built = _response_events(response_id, reasoning=("rs_up1", "CIPHER1"), message="ok")
            built[-1]["response"].update(completed)
            for key in [key for key, value in completed.items() if value is _ABSENT]:
                del built[-1]["response"][key]
            return built

        zero = {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}
        no_input = {"input_tokens": 0, "output_tokens": 5, "total_tokens": 5}
        no_output = {"input_tokens": 10, "output_tokens": 0, "total_tokens": 10}
        created_conflict = events()
        created_conflict[0]["response"]["model"] = "gpt-6.2-mini"
        cases = (
            (events(model=_ABSENT), "upstream_model_mismatch"),
            (events(model=None), "upstream_model_mismatch"),
            (events(model="gpt-6.2-mini"), "upstream_model_mismatch"),
            (created_conflict, "upstream_model_mismatch"),
            (events("chatcmpl_up1"), "invalid_response_id"),
            (events("up1"), "invalid_response_id"),
            (events(id=_ABSENT)[2:], "missing_response_created"),
            (events(usage=zero), "nonpositive_usage"),
            (events(usage=no_input), "nonpositive_usage"),
            (events(usage=no_output), "nonpositive_usage"),
        )
        for built, code in cases:
            projector = self._continuation_hop()
            with self.subTest(code=code, response=built[-1]["response"]):
                self._aborted(projector, built, code, finalize=True)
                with self.assertRaises(StreamAborted) as later:
                    projector.commit_vault()
                self.assertEqual(later.exception.code, "ordinary_lifecycle")
        projector = self._continuation_hop()
        for event in events():
            projector.feed(event)
        self.assertTrue(projector.finalize_verified())
        projector.commit_vault()
        # The legacy projector keeps accepting what it accepted before.
        legacy = SessionStreamProjector(model=_GPT_MODEL, local_response_id="resp_local_9", vault=ReasoningVault())
        frames = []
        for event in events("up1", model=_ABSENT, usage=zero):
            frames.extend(legacy.feed(event))
        frames.extend(legacy.finalize())
        self.assertEqual(legacy.usage, (0, 0, 0))
        self.assertEqual(_decode_frames(frames)[-1]["type"], "response.completed")

    def test_commit_detects_entry_and_lru_changes_during_the_hop(self):
        def order(vault):
            return [entry.upstream_item_id for entry in vault._entries.values()]

        def fresh_vault():
            # A is stored first, so it is the least recently used entry, not the last.
            self.vault = ReasoningVault()
            local_a, handle_a = self.vault.store("rs_a", "CIPHERA", _GPT_MODEL)
            self.vault.store("rs_b", "CIPHERB", _GPT_MODEL)
            self.assertEqual(order(self.vault), ["rs_a", "rs_b"])
            return local_a, handle_a

        def replace(local_a, handle_a):
            self.vault.commit(local_a, "rs_a", handle_a, "CIPHERA2", _GPT_MODEL)

        def reorder(local_a, handle_a):
            self.vault.resolve(handle_a, local_a, _GPT_MODEL)

        def allocate(local_a, handle_a):
            self.vault.next_local_id()

        def store(local_a, handle_a):
            self.vault.store("rs_c", "CIPHERC", _GPT_MODEL)

        def entries(vault):
            return {entry.upstream_item_id: entry.ciphertext for entry in vault._entries.values()}

        # The exact change each subcase must make, checked before commit is tried.
        expected = {
            replace: (0, ["rs_b", "rs_a"], {"rs_a": "CIPHERA2", "rs_b": "CIPHERB"}),
            reorder: (0, ["rs_b", "rs_a"], {"rs_a": "CIPHERA", "rs_b": "CIPHERB"}),
            allocate: (1, ["rs_a", "rs_b"], {"rs_a": "CIPHERA", "rs_b": "CIPHERB"}),
            store: (1, ["rs_a", "rs_b", "rs_c"], {"rs_a": "CIPHERA", "rs_b": "CIPHERB", "rs_c": "CIPHERC"}),
        }
        for change in (replace, reorder, allocate, store):
            for after_verify in (False, True):
                with self.subTest(change=change.__name__, after_verify=after_verify):
                    handles = fresh_vault()
                    projector = self._continuation_hop()
                    events = _response_events("resp_up1", reasoning=("rs_up1", "CIPHER1"), message="ok")
                    for event in events[:-1]:
                        projector.feed(event)
                    counter = self.vault._counter
                    if not after_verify:
                        change(*handles)
                    projector.feed(events[-1])
                    projector.finalize_verified()
                    if after_verify:
                        change(*handles)
                    counter_step, expected_order, expected_entries = expected[change]
                    self.assertEqual(self.vault._counter, counter + counter_step)
                    self.assertEqual(order(self.vault), expected_order)
                    self.assertEqual(entries(self.vault), expected_entries)
                    before = _vault_snapshot(self.vault)
                    with self.assertRaises(StreamAborted) as error:
                        projector.commit_vault()
                    self.assertEqual(error.exception.code, "vault_changed")
                    self.assertEqual(_vault_snapshot(self.vault), before)
                    self.assertEqual(projector._staged_vault, {})
        fresh_vault()
        projector = self._continuation_hop()
        for event in _response_events("resp_up1", reasoning=("rs_up1", "CIPHER1"), message="ok"):
            projector.feed(event)
        projector.finalize_verified()
        counter, before = _vault_snapshot(self.vault)
        projector.commit_vault()
        after_counter, after = _vault_snapshot(self.vault)
        self.assertEqual((after_counter, after[:-1]), (counter + 1, before))
        self.assertEqual(order(self.vault), ["rs_a", "rs_b", "rs_up1"])

    def test_for_ordinary_binds_request_policy_and_transcript(self):
        parsed, transcript, _ = self._first_turn()
        other_hop = _transcript(foreground_admission=transcript.foreground_admission, generation_id="gen2")
        narrow = _ordinary_policy(tools=("read",))
        tampered = self._first_turn()[0]
        object.__setattr__(tampered.tool_projection, "allowed_tools", frozenset({"read"}))
        cases = (
            {"parsed_request": "parsed"}, {"vault": {}}, {"tool_policy": "policy"}, {"transcript": "state"},
            {"local_response_id": "bad id"}, {"transcript": other_hop}, {"tool_policy": narrow},
            {"parsed_request": tampered}, {"tool_policy": _ordinary_policy(model="gpt-6.2-mini")},
        )
        for overrides in cases:
            values = {"parsed_request": parsed, "local_response_id": "resp_local_1", "vault": self.vault,
                      "tool_policy": self.policy, "transcript": transcript}
            values.update(overrides)
            with self.subTest(overrides=list(overrides)), self.assertRaises(StreamAborted) as error:
                SessionStreamProjector.for_ordinary(**values)
            self.assertEqual(error.exception.code, "ordinary_binding_mismatch")


if __name__ == "__main__":
    unittest.main()
