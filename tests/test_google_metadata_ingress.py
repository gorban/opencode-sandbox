"""Exercise native enrollment request framing with synthetic read-only peers."""

import base64
from collections import deque
from dataclasses import FrozenInstanceError
import pickle
import time
import unittest

from oc_google.auth_offer import CLIENT_ID
from oc_google.metadata_destination import MetadataRoute
from oc_google.metadata_ingress import MetadataIngressError, read_cold_refresh_request, read_enrollment_request
from test_google_oauth_exchange import refresh_form


ACCESS = b"Bearer fixture-native-access"
CLIENT = b"Basic " + base64.b64encode(CLIENT_ID.encode("ascii") + b":fixture-native-secret")
CODE_FORM = (
    b"grant_type=authorization_code&code=fixture-code&code_verifier=fixture-verifier&"
    b"redirect_uri=http%3A%2F%2F127.0.0.1%3A48081%2F"
)
LOAD = b'{"metadata":{"fixture":true}}'


def packet(route, *, body=None, changes=None, request_line=None, extra=()):
    host, method, target, media, _, _ = route.value
    if body is None:
        body = CODE_FORM if route is MetadataRoute.TOKEN else LOAD
    if request_line is None:
        request_line = method + b" " + target + b" HTTP/1.1"
    fields = {
        b"Host": host.encode("ascii"),
        b"Content-Type": media,
        b"Content-Length": str(len(body)).encode("ascii"),
        b"Authorization": CLIENT if route is MetadataRoute.TOKEN else ACCESS,
        b"Accept-Encoding": b"gzip, deflate",
        b"User-Agent": b"Standalone fixture",
        b"Connection": b"keep-alive" if route is MetadataRoute.TOKEN else b"close",
    }
    if route is MetadataRoute.TOKEN:
        fields[b"Accept"] = b"application/json"
    if changes:
        fields.update(changes)
    lines = [name + b": " + value for name, value in fields.items() if value is not None]
    return b"\r\n".join((request_line, *lines, *extra)) + b"\r\n\r\n" + body


class FakePeer:
    def __init__(self, *chunks):
        self.chunks = deque(chunks)
        self.reads = []
        self.timeouts = []

    def settimeout(self, timeout):
        self.timeouts.append(timeout)

    def recv(self, size):
        self.reads.append(size)
        chunk = self.chunks.popleft() if self.chunks else b""
        if isinstance(chunk, Exception):
            raise chunk
        if len(chunk) > size:
            self.chunks.appendleft(chunk[size:])
        return chunk[:size]


class NativeMetadataIngressTest(unittest.TestCase):
    def read(self, *chunks, route=MetadataRoute.TOKEN, deadline=None):
        peer = FakePeer(*chunks)
        return read_enrollment_request(peer, route=route, deadline=time.monotonic() + 1 if deadline is None else deadline)

    def test_cold_refresh_framing_is_separate_from_initial_code_exchange(self):
        wire = packet(MetadataRoute.TOKEN, body=refresh_form(), changes={
            b"Authorization": None, b"X-Goog-Api-Client": b"synthetic-google-client",
        })
        cold = read_cold_refresh_request(FakePeer(wire), deadline=time.monotonic() + 1)
        self.assertIs(cold.route, MetadataRoute.TOKEN)
        self.assertIsNone(cold.authorization)
        self.assertEqual(cold.body, refresh_form())
        with self.assertRaises(MetadataIngressError):
            self.read(wire)
        peer = FakePeer(packet(MetadataRoute.TOKEN))
        deadline = time.monotonic() + 1
        with self.assertRaises(MetadataIngressError):
            read_cold_refresh_request(peer, deadline=deadline)

    def test_measured_token_request_yields_immutable_redacted_application_data(self):
        enrollment = self.read(packet(MetadataRoute.TOKEN), TimeoutError())
        self.assertIs(enrollment.route, MetadataRoute.TOKEN)
        self.assertEqual(enrollment.authorization, CLIENT)
        self.assertEqual(enrollment.body, CODE_FORM)
        self.assertNotIn(CLIENT.decode(), repr(enrollment))
        self.assertNotIn("fixture-code", repr(enrollment))
        with self.assertRaises(FrozenInstanceError):
            enrollment.body = b"other"
        with self.assertRaisesRegex(TypeError, "must remain in memory"):
            pickle.dumps(enrollment)

    def test_measured_load_code_assist_across_fragmented_headers_and_body(self):
        wire = packet(MetadataRoute.LOAD_CODE_ASSIST)
        enrollment = self.read(*(wire[index:index + 3] for index in range(0, len(wire), 3)),
                               route=MetadataRoute.LOAD_CODE_ASSIST)
        self.assertEqual((enrollment.route, enrollment.authorization, enrollment.body),
                         (MetadataRoute.LOAD_CODE_ASSIST, ACCESS, LOAD))

    def test_unavailable_routes_cannot_read_a_native_connection(self):
        for route in (MetadataRoute.USERINFO, MetadataRoute.FETCH_AVAILABLE_MODELS,
                      "streamGenerateContent", ("POST", "/token")):
            peer = FakePeer(packet(MetadataRoute.TOKEN))
            with self.subTest(route=route):
                deadline = time.monotonic() + 1
                with self.assertRaisesRegex(MetadataIngressError, "route is unavailable"):
                    read_enrollment_request(peer, route=route, deadline=deadline)
            self.assertEqual(peer.reads, [])

    def test_rejects_cross_phase_nonliteral_and_non_http11_request_lines(self):
        for request_line in (
            b"POST /v1internal:loadCodeAssist HTTP/1.1",
            b"POST /v1internal:streamGenerateContent?alt=sse HTTP/1.1",
            b"POST /v1internal:fetchAvailableModels HTTP/1.1",
            b"GET /oauth2/v2/userinfo?fields=id HTTP/1.1",
            b"GET /token HTTP/1.1", b"POST /token HTTP/1.0", b"POST /token HTTP/2",
            b"POST /token?extra=1 HTTP/1.1", b"POST /%74oken HTTP/1.1",
            b"POST https://oauth2.googleapis.com/token HTTP/1.1",
        ):
            with self.subTest(request_line=request_line):
                wire = packet(MetadataRoute.TOKEN, request_line=request_line)
                with self.assertRaisesRegex(MetadataIngressError, "request route"):
                    self.read(wire)

    def test_rejects_wrong_host_media_authorization_or_hop_values(self):
        for key, value in (
            (b"Host", b"oauth2.googleapis.com:443"), (b"Host", b"cloudcode-pa.googleapis.com"),
            (b"Host", b"oauth2.googleapis.com.synthetic.invalid"),
            (b"Content-Type", b"application/json"),
            (b"Content-Type", b"application/x-www-form-urlencoded; charset=utf-8"),
            (b"Connection", b"upgrade"), (b"Authorization", ACCESS),
            (b"Authorization", b"Basic malformed"), (b"Authorization", b"Basic " + base64.b64encode(b"other:fixture")),
        ):
            with self.subTest(key=key):
                wire = packet(MetadataRoute.TOKEN, changes={key: value})
                with self.assertRaises(MetadataIngressError):
                    self.read(wire)
        for value in (CLIENT, b"Bearer bad token", b"Bearer"):
            with self.subTest(value=value):
                wire = packet(MetadataRoute.LOAD_CODE_ASSIST, changes={b"Authorization": value})
                with self.assertRaises(MetadataIngressError):
                    self.read(wire, route=MetadataRoute.LOAD_CODE_ASSIST)

    def test_rejects_duplicate_extra_missing_and_unclean_headers(self):
        for changes, extra in (
            ({}, (b"Transfer-Encoding: chunked",)),
            ({}, (b"Content-Encoding: identity",)),
            ({}, (b"Expect: 100-continue",)),
            ({}, (b"X-Extra: fixture",)),
            ({b"Accept": None}, (b"accept-encoding: fixture",)),
            ({b"Accept": None}, (b"content-length: 100",)),
            ({b"Accept": None}, ()),
            ({b"Accept": None}, (b"Accept : application/json",)),
            ({b"Accept": None}, (b" Accept: application/json",)),
            ({b"Accept": None}, (b"Accept:\tapplication/json",)),
            ({b"Accept": b"application/json "}, ()),
            ({b"Accept": b"application/\x00json"}, ()),
            ({b"Accept": b"application/\x80json"}, ()),
            ({b"Accept": b"x" * 4097}, ()),
        ):
            with self.subTest(changes=changes, extra=extra):
                wire = packet(MetadataRoute.TOKEN, changes=changes, extra=extra)
                with self.assertRaises(MetadataIngressError):
                    self.read(wire)
        wire = packet(MetadataRoute.LOAD_CODE_ASSIST, extra=(b"Accept: application/json",))
        with self.assertRaises(MetadataIngressError):
            self.read(wire, route=MetadataRoute.LOAD_CODE_ASSIST)

    def test_rejects_noncanonical_oversized_or_partial_length(self):
        wire = packet(MetadataRoute.TOKEN)
        for value in (None, b"0", b"00", b"+5", b"5,5", b"8193", b"9" * 30, b" 5"):
            with self.subTest(value=value):
                bad_length = packet(MetadataRoute.TOKEN, changes={b"Content-Length": value})
                with self.assertRaises(MetadataIngressError):
                    self.read(bad_length)
        for partial in (wire[:-1], wire.split(b"\r\n\r\n", 1)[0], b"x" * 8193):
            with self.assertRaises(MetadataIngressError):
                self.read(partial)
        oversized = packet(MetadataRoute.LOAD_CODE_ASSIST, body=b"x" * 32769)
        with self.assertRaises(MetadataIngressError):
            self.read(oversized, route=MetadataRoute.LOAD_CODE_ASSIST)

    def test_detects_body_overrun_at_head_body_boundary_and_socket_lookahead(self):
        wire = packet(MetadataRoute.TOKEN)
        head, tail = wire.split(b"\r\n\r\n")
        for chunks in ((wire + b"x",), (head + b"\r\n\r\n", tail + b"x"), (wire, wire)):
            with self.subTest(chunks=len(chunks)), self.assertRaisesRegex(MetadataIngressError, "Unexpected bytes"):
                self.read(*chunks)

    def test_deadline_and_transport_errors_are_bounded_and_redacted(self):
        wire = packet(MetadataRoute.TOKEN)
        peer = FakePeer(wire, TimeoutError())
        read_enrollment_request(peer, route=MetadataRoute.TOKEN, deadline=time.monotonic() + 25)
        self.assertTrue(all(0 < timeout <= 2.5 for timeout in peer.timeouts))
        peer = FakePeer(wire)
        deadline = time.monotonic() - 1
        with self.assertRaises(MetadataIngressError):
            read_enrollment_request(peer, route=MetadataRoute.TOKEN, deadline=deadline)
        self.assertEqual(peer.reads, [])
        error = OSError("synthetic-not-for-repr")
        with self.assertRaises(MetadataIngressError) as denied:
            self.read(error)
        self.assertNotIn("synthetic-not-for-repr", str(denied.exception))
        self.assertIsNone(denied.exception.__context__)


class GoogleInferenceForwarderTest(unittest.TestCase):
    def _valid_inference_payload(self, **overrides):
        req = {
            "contents": [{"role": "user", "parts": [{"text": "hello gemini"}]}],
            "generationConfig": {"maxOutputTokens": 4096},
            "sessionId": "sess-123",
            "systemInstruction": {"role": "user", "parts": [{"text": "system line"}]},
            "toolConfig": {"functionCallingConfig": {"mode": "AUTO"}},
        }
        req.update(overrides.pop("request_overrides", {}))
        payload = {"model": "gemini-2.5-pro", "project": "proj-1", "request": req}
        payload.update(overrides)
        return payload

    def test_stream_generate_content_widens_body_cap_only_for_inference_route(self):
        from oc_google.metadata_ingress import read_inference_request

        big_body = b'{"x":"' + (b"a" * 40000) + b'"}'
        self.assertGreater(len(big_body), 32768)
        self.assertLess(len(big_body), 524288)
        raw = packet(MetadataRoute.STREAM_GENERATE_CONTENT, body=big_body)
        parsed = read_inference_request(
            FakePeer(raw, TimeoutError()),
            route=MetadataRoute.STREAM_GENERATE_CONTENT,
            deadline=time.monotonic() + 10,
        )
        self.assertEqual(parsed.route, MetadataRoute.STREAM_GENERATE_CONTENT)
        self.assertEqual(parsed.body, big_body)

        # Metadata routes remain strictly capped at 32 KiB.
        oversized_meta = packet(MetadataRoute.LOAD_CODE_ASSIST, body=b"x" * 32769)
        with self.assertRaises(MetadataIngressError):
            read_inference_request(
                FakePeer(oversized_meta, TimeoutError()),
                route=MetadataRoute.LOAD_CODE_ASSIST,
                deadline=time.monotonic() + 10,
            )

        # Inference route rejects > 512 KiB.
        oversized_inf = packet(MetadataRoute.STREAM_GENERATE_CONTENT, body=b"x" * 524289)
        with self.assertRaises(MetadataIngressError):
            read_inference_request(
                FakePeer(oversized_inf, TimeoutError()),
                route=MetadataRoute.STREAM_GENERATE_CONTENT,
                deadline=time.monotonic() + 10,
            )

    def test_strict_measured_allowlist_clamps_max_output_tokens_and_rejects_unmeasured_keys(self):
        import json
        from oc_google.metadata_ingress import validate_inference_request_body

        base = self._valid_inference_payload()
        reencoded, wc_in = validate_inference_request_body(
            json.dumps(base).encode("utf-8"),
            expected_model="gemini-2.5-pro",
            secret_canaries=(b"refresh-CANARY-1", b"access-CANARY-2"),
        )
        decoded = json.loads(reencoded.decode("utf-8"))
        self.assertEqual(decoded["request"]["generationConfig"], {"maxOutputTokens": 4096})
        self.assertEqual(wc_in, len(reencoded) + 16_384)

        # Omitted generationConfig gets explicit 65535; > 65535 gets clamped to 65535.
        no_gen = self._valid_inference_payload()
        del no_gen["request"]["generationConfig"]
        reenc_default, _ = validate_inference_request_body(
            json.dumps(no_gen).encode("utf-8"), expected_model="gemini-2.5-pro",
        )
        self.assertEqual(json.loads(reenc_default)["request"]["generationConfig"], {"maxOutputTokens": 65535})

        huge_gen = self._valid_inference_payload(request_overrides={"generationConfig": {"maxOutputTokens": 120000}})
        reenc_clamp, _ = validate_inference_request_body(
            json.dumps(huge_gen).encode("utf-8"), expected_model="gemini-2.5-pro",
        )
        self.assertEqual(json.loads(reenc_clamp)["request"]["generationConfig"], {"maxOutputTokens": 65535})

        # Reject duplicate JSON keys, wrong model, unmeasured generationConfig keys, tools, non-text parts, canaries.
        dup_json = b'{"model":"gemini-2.5-pro","model":"gemini-2.5-pro","project":"p","request":{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}}'
        with self.assertRaises(MetadataIngressError):
            validate_inference_request_body(dup_json, expected_model="gemini-2.5-pro")

        bad_cases = [
            self._valid_inference_payload(model="gemini-2.5-flash"),
            self._valid_inference_payload(extra="nope"),
            self._valid_inference_payload(request_overrides={"tools": [{"functionDeclarations": []}]}),
            self._valid_inference_payload(request_overrides={"generationConfig": {"maxOutputTokens": True}}),
            self._valid_inference_payload(request_overrides={"generationConfig": {"maxOutputTokens": 0}}),
            self._valid_inference_payload(request_overrides={"generationConfig": {"maxOutputTokens": 100, "temperature": 0.5}}),
            self._valid_inference_payload(request_overrides={"generationConfig": {"candidateCount": 2}}),
            self._valid_inference_payload(request_overrides={"generationConfig": {"thinkingConfig": {"thinkingBudget": 1024}}}),
            self._valid_inference_payload(request_overrides={"toolConfig": {"functionCallingConfig": {"mode": "ANY"}}}),
            self._valid_inference_payload(request_overrides={"contents": [{"role": "user", "parts": [{"functionCall": {"name": "x"}}]}]}),
            self._valid_inference_payload(request_overrides={"contents": [{"role": "user", "parts": [{"inlineData": {"data": "AA=="}}]}]}),
            self._valid_inference_payload(request_overrides={"contents": [{"role": "user", "parts": [{"text": "leak refresh-CANARY-1"}]}]}),
            self._valid_inference_payload(request_overrides={"contents": [{"role": "user", "parts": [{"text": "leak access-CANARY-2"}]}]}),
        ]
        for idx, bad in enumerate(bad_cases):
            with self.subTest(case=idx), self.assertRaises(MetadataIngressError):
                validate_inference_request_body(
                    json.dumps(bad).encode("utf-8"),
                    expected_model="gemini-2.5-pro",
                    secret_canaries=(b"refresh-CANARY-1", b"access-CANARY-2"),
                )

    def test_sse_receipt_parser_counts_candidates_plus_thoughts_and_detects_function_call(self):
        from oc_google.metadata_destination import parse_inference_sse_receipt

        sse_ok = (
            b'data: {"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"Hi"}]}}]}}\r\n\r\n'
            b'data: {"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"!"}]},"finishReason":"STOP"}],'
            b'"usageMetadata":{"promptTokenCount":120,"candidatesTokenCount":40,"thoughtsTokenCount":15,"totalTokenCount":175}}}\r\n\r\n'
        )
        receipt = parse_inference_sse_receipt(200, sse_ok)
        self.assertTrue(receipt.complete_200_sse)
        self.assertEqual(receipt.finish_reason, "STOP")
        self.assertEqual(receipt.prompt_tokens, 120)
        self.assertEqual(receipt.candidates_tokens, 40)
        self.assertEqual(receipt.thoughts_tokens, 15)
        self.assertEqual(receipt.output_tokens, 55)
        self.assertFalse(receipt.saw_function_call)

        # Function call emitted in SSE candidate parts is detected by host forwarder!
        sse_tool = (
            b'data: {"response":{"candidates":[{"content":{"role":"model","parts":[{"functionCall":{"name":"run_command","args":{}}}]},'
            b'"finishReason":"STOP"}]}}\r\n\r\n'
        )
        tool_receipt = parse_inference_sse_receipt(200, sse_tool)
        self.assertTrue(tool_receipt.saw_function_call)

        # Missing usageMetadata is explicitly reported as None counts.
        sse_no_usage = (
            b'data: {"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"ok"}]},"finishReason":"STOP"}]}}\r\n\r\n'
        )
        no_usage = parse_inference_sse_receipt(200, sse_no_usage)
        self.assertTrue(no_usage.complete_200_sse)
        self.assertIsNone(no_usage.prompt_tokens)
        self.assertIsNone(no_usage.output_tokens)

    def test_turn_permit_enforces_single_inference_403_exit_gate_and_metadata_bounds(self):
        import json
        from oc_google.metadata_ingress import InferenceGateState, TurnPermit

        gate = InferenceGateState(secret_canaries=(b"ref-canary",))
        # Startup metadata bounds: 1 loadCodeAssist, 1 fetchAvailableModels, 0 retrieveUserQuotaSummary.
        self.assertTrue(gate.admit_metadata(MetadataRoute.TOKEN, now=100.0))
        self.assertTrue(gate.admit_metadata(MetadataRoute.LOAD_CODE_ASSIST, now=100.1))
        self.assertFalse(gate.admit_metadata(MetadataRoute.LOAD_CODE_ASSIST, now=100.2))
        self.assertTrue(gate.admit_metadata(MetadataRoute.FETCH_AVAILABLE_MODELS, now=100.3))
        self.assertFalse(gate.admit_metadata(MetadataRoute.FETCH_AVAILABLE_MODELS, now=100.4))
        gate.enter_session_phase()
        # Mid-session refresh bounded to 1 / 60s.
        self.assertFalse(gate.admit_metadata(MetadataRoute.TOKEN, now=110.0))
        self.assertTrue(gate.admit_metadata(MetadataRoute.TOKEN, now=161.0))

        # Per-turn permit admits exactly 1 inference call; 2nd returns HTTP 403 and marks refused_extra_call.
        permit = TurnPermit(expected_model="gemini-2.5-pro")
        self.assertTrue(permit.claim_call())
        self.assertFalse(permit.claim_call())
        self.assertTrue(permit.refused_extra_call)
        resp_403 = gate.forbidden_response()
        self.assertTrue(resp_403.startswith(b"HTTP/1.1 403 Forbidden\r\n"))
        _, _, body = resp_403.partition(b"\r\n\r\n")
        self.assertEqual(json.loads(body.decode("ascii"))["error"]["code"], 403)

    def test_exchange_inference_sse_handles_384kib_partial_writes_want_write_large_cl_zero_cl_and_nospace_ct(self):
        import ssl
        from unittest.mock import patch
        from oc_google import metadata_destination as dest

        big_req = b'{"x":"' + (b"a" * (384 * 1024)) + b'"}'
        sse_1mb = (
            b'data: {"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"'
            + (b"b" * 1_000_000)
            + b'"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":10,'
            b'"candidatesTokenCount":20,"thoughtsTokenCount":5,"totalTokenCount":35}}}\r\n\r\n'
        )
        self.assertGreater(len(sse_1mb), 1_000_000)
        resp_200 = (
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream;charset=utf-8\r\n"
            + f"Content-Length: {len(sse_1mb)}\r\nConnection: close\r\n\r\n".encode("ascii")
            + sse_1mb
        )

        class _PartialTlsSocket:
            def __init__(self, response_bytes):
                self.sent = bytearray()
                self._want_once = True
                self._resp = memoryview(response_bytes)
                self._pos = 0
                self._timeout = None

            def fileno(self):
                return 0

            def settimeout(self, t):
                self._timeout = t

            def send(self, data):
                if self._want_once and len(self.sent) > 0:
                    self._want_once = False
                    raise ssl.SSLWantWriteError()
                chunk = bytes(data[:16384])
                self.sent.extend(chunk)
                return len(chunk)

            def recv(self, n):
                if self._pos >= len(self._resp):
                    return b""
                out = bytes(self._resp[self._pos:self._pos + n])
                self._pos += len(out)
                return out

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        sock_200 = _PartialTlsSocket(resp_200)
        with patch.object(dest, "_metadata_connection", return_value=sock_200), \
                patch.object(dest.select, "select", return_value=([], [sock_200], [])):
            receipt = dest.exchange_inference_sse(
                authorization=b"Bearer valid-token-1234567890",
                body=big_req,
                deadline=time.monotonic() + 30.0,
                deliver=lambda send: send(),
            )
        self.assertTrue(receipt.complete_200_sse)
        self.assertEqual(receipt.output_tokens, 25)
        self.assertIn(big_req, bytes(sock_200.sent))

        # Content-Length: 0 on non-200 error response (e.g. 503) must succeed cleanly!
        resp_503 = b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        sock_503 = _PartialTlsSocket(resp_503)
        with patch.object(dest, "_metadata_connection", return_value=sock_503), \
                patch.object(dest.select, "select", return_value=([], [sock_503], [])):
            rec_503 = dest.exchange_inference_sse(
                authorization=b"Bearer valid-token-1234567890",
                body=b'{"ok":1}',
                deadline=time.monotonic() + 30.0,
                deliver=lambda send: send(),
            )
        self.assertEqual(rec_503.status, 503)
        self.assertFalse(rec_503.complete_200_sse)


class InferenceIngressBoundaryCoverageTests(unittest.TestCase):
    def test_read_inference_request_rejects_disallowed_route(self):
        from oc_google import metadata_ingress as ingress

        with self.assertRaisesRegex(MetadataIngressError, "Native inference route is unavailable"):
            ingress.read_inference_request(None, route=MetadataRoute.USERINFO, deadline=time.monotonic() + 5.0)
        with self.assertRaisesRegex(MetadataIngressError, "Native inference route is unavailable"):
            ingress.read_inference_request(None, route="not-a-route", deadline=time.monotonic() + 5.0)

    def test_inference_schema_validators_cover_every_rejection_and_optional_branch(self):
        from oc_google import metadata_ingress as ingress

        # Empty / non-list parts and contents, invalid roles, invalid systemInstruction & optional role omission.
        with self.assertRaisesRegex(MetadataIngressError, "Invalid inference message parts"):
            ingress._validate_text_parts([])
        with self.assertRaisesRegex(MetadataIngressError, "Invalid inference contents"):
            ingress._validate_contents([])
        with self.assertRaisesRegex(MetadataIngressError, "Invalid inference content item"):
            ingress._validate_contents([{"role": "system", "parts": [{"text": "hi"}]}])
        with self.assertRaisesRegex(MetadataIngressError, "Invalid inference systemInstruction"):
            ingress._validate_system_instruction("not-a-dict")
        self.assertEqual(
            ingress._validate_system_instruction({"parts": [{"text": "be concise"}]}),
            {"parts": [{"text": "be concise"}]},
        )
        with self.assertRaisesRegex(MetadataIngressError, "Invalid inference systemInstruction role"):
            ingress._validate_system_instruction({"role": "model", "parts": [{"text": "hi"}]})

        # Empty generationConfig dict defaults maxOutputTokens to _MAX_OUTPUT_TOKENS.
        self.assertEqual(ingress._validate_generation_config({}), {"maxOutputTokens": ingress._MAX_OUTPUT_TOKENS})

        # Invalid sessionId in request object.
        with self.assertRaisesRegex(MetadataIngressError, "Invalid inference sessionId"):
            ingress._validate_inference_request_object(
                {"contents": [{"role": "user", "parts": [{"text": "hi"}]}], "sessionId": ""}
            )

        # Invalid body size (empty / non-bytes).
        with self.assertRaisesRegex(MetadataIngressError, "Invalid inference body size"):
            ingress.validate_inference_request_body(b"", expected_model="gemini-2.5-pro")

        # Re-encoded body exceeding 512 KiB because default generationConfig is injected.
        prefix = '{"model":"gemini-2.5-pro","project":"proj","request":{"contents":[{"role":"user","parts":[{"text":"'
        suffix = '"}]}]}}'
        pad_len = ingress._MAX_INFERENCE_BODY - len(prefix) - len(suffix)
        raw_near_limit = (prefix + ("a" * pad_len) + suffix).encode("utf-8")
        self.assertEqual(len(raw_near_limit), ingress._MAX_INFERENCE_BODY)
        with self.assertRaisesRegex(MetadataIngressError, "exceeded 512 KiB"):
            ingress.validate_inference_request_body(raw_near_limit, expected_model="gemini-2.5-pro")

    def test_inference_gate_state_canaries_startup_short_ttl_caps_and_session_phase(self):
        from oc_google import metadata_ingress as ingress

        gate = ingress.InferenceGateState()
        gate.add_canary(b"")
        self.assertEqual(gate.canaries(), ())
        gate.add_canary(b"secret-canary-123")
        self.assertEqual(gate.canaries(), (b"secret-canary-123",))

        # Startup token cap: default 1, raised to 2 via mark_startup_short_ttl, refused on 3rd.
        self.assertTrue(gate.admit_metadata(MetadataRoute.TOKEN, now=100.0))
        self.assertFalse(gate.admit_metadata(MetadataRoute.TOKEN, now=101.0))
        gate.mark_startup_short_ttl()
        self.assertTrue(gate.admit_metadata(MetadataRoute.TOKEN, now=102.0))
        self.assertFalse(gate.admit_metadata(MetadataRoute.TOKEN, now=103.0))

        # Session phase blocks non-TOKEN metadata routes and enforces _MAX_REFRESH_PER_PROCESS.
        gate.enter_session_phase()
        self.assertFalse(gate.admit_metadata(MetadataRoute.LOAD_CODE_ASSIST, now=200.0))
        ts = 1000.0
        for _ in range(ingress._MAX_REFRESH_PER_PROCESS - 2):
            self.assertTrue(gate.admit_metadata(MetadataRoute.TOKEN, now=ts))
            ts += ingress._MIN_REFRESH_INTERVAL_S + 1.0
        self.assertFalse(gate.admit_metadata(MetadataRoute.TOKEN, now=ts))


class ToolsInferenceIngressTests(unittest.TestCase):
    def _tools_payload(self, *, contents=None, tools=None, model="gemini-2.5-pro"):
        if contents is None:
            contents = [{"role": "user", "parts": [{"text": "list files"}]}]
        if tools is None:
            tools = [{
                "functionDeclarations": [
                    {
                        "name": "mcp_oc_read",
                        "description": "Read a workspace file",
                        "parametersJsonSchema": {
                            "type": "object",
                            "properties": {"path": {"type": "string"}},
                            "required": ["path"],
                        },
                    },
                    {"name": "list_resources"},
                    {"name": "read_resource"},
                ]
            }]
        return {
            "model": model,
            "project": "proj-tools-1",
            "request": {
                "contents": contents,
                "generationConfig": {"maxOutputTokens": 4096},
                "sessionId": "sess-tools-1",
                "systemInstruction": {"role": "user", "parts": [{"text": "system"}]},
                "toolConfig": {"functionCallingConfig": {"mode": "AUTO"}},
                "tools": tools,
            },
        }

    def test_read_inference_request_per_turn_512kib_vs_768kib_cap(self):
        from oc_google import metadata_ingress as ingress

        body_600k = b'{"x":"' + (b"a" * 600_000) + b'"}'
        raw_600k = packet(MetadataRoute.STREAM_GENERATE_CONTENT, body=body_600k)
        # Text-only (allow_tools=False) refuses > 512 KiB.
        with self.assertRaises(MetadataIngressError):
            ingress.read_inference_request(
                FakePeer(raw_600k, TimeoutError()),
                route=MetadataRoute.STREAM_GENERATE_CONTENT,
                deadline=time.monotonic() + 10.0,
            )
        # Tools-enabled (allow_tools=True) accepts up to 768 KiB.
        parsed = ingress.read_inference_request(
            FakePeer(raw_600k, TimeoutError()),
            route=MetadataRoute.STREAM_GENERATE_CONTENT,
            deadline=time.monotonic() + 10.0,
            allow_tools=True,
        )
        self.assertEqual(parsed.body, body_600k)
        # Tools-enabled still refuses 768 KiB + 1.
        raw_over = packet(MetadataRoute.STREAM_GENERATE_CONTENT, body=b"x" * (ingress._MAX_TOOLS_INFERENCE_BODY + 1))
        with self.assertRaises(MetadataIngressError):
            ingress.read_inference_request(
                FakePeer(raw_over, TimeoutError()),
                route=MetadataRoute.STREAM_GENERATE_CONTENT,
                deadline=time.monotonic() + 10.0,
                allow_tools=True,
            )

    def test_tools_enabled_validation_accepts_closed_declarations_calls_responses_and_observed_signatures(self):
        import json
        from oc_google import metadata_ingress as ingress

        declared = frozenset({"mcp_oc_read", "list_resources", "read_resource"})
        callable_tools = frozenset({"mcp_oc_read"})
        sigs = frozenset({"sig-observed-abc"})
        denied = frozenset({("list_resources", "fc-lr"), ("view_file", None)})

        contents = [
            {"role": "user", "parts": [{"text": "inspect README.md"}]},
            {
                "role": "model",
                "parts": [
                    {"text": "Checking README.md"},
                    {
                        "functionCall": {"id": "fc-1", "name": "mcp_oc_read", "args": {"path": "README.md", "limit": 50.5, "ok": True, "extra": None, "tags": ["a"]}},
                        "thoughtSignature": "sig-observed-abc",
                    },
                    {"functionCall": {"id": "fc-lr", "name": "list_resources", "args": {"server": "oc"}}},
                    {"functionCall": {"name": "view_file", "args": {"AbsolutePath": "/etc/hosts"}}},
                ],
            },
            {
                "role": "model",
                "parts": [
                    {"functionResponse": {"id": "fc-1", "name": "mcp_oc_read", "response": {"output": "README contents"}}},
                    {"functionResponse": {"id": "fc-lr", "name": "list_resources", "response": {"error": "Denied by user"}}},
                    {"functionResponse": {"name": "view_file", "response": {"output": "unknown_tool"}}},
                ],
            },
        ]
        payload = self._tools_payload(contents=contents)
        reencoded, wc_in = ingress.validate_inference_request_body(
            json.dumps(payload).encode("utf-8"),
            expected_model="gemini-2.5-pro",
            secret_canaries=(b"secret-tok-xyz",),
            allowed_declared_tools=declared,
            allowed_callable_tools=callable_tools,
            allowed_thought_signatures=sigs,
            observed_denied_or_unknown_calls=denied,
        )
        decoded = json.loads(reencoded.decode("utf-8"))
        self.assertEqual(len(decoded["request"]["tools"][0]["functionDeclarations"]), 3)
        self.assertEqual(wc_in, len(reencoded) + ingress._SERVER_OVERHEAD_TOKENS)

        # Tools-enabled accepts > 512 KiB up to 768 KiB.
        big_payload = self._tools_payload(contents=[{"role": "user", "parts": [{"text": "a" * 600_000}]}])
        big_reenc, _ = ingress.validate_inference_request_body(
            json.dumps(big_payload).encode("utf-8"),
            expected_model="gemini-2.5-pro",
            allowed_declared_tools=declared,
            allowed_callable_tools=callable_tools,
        )
        self.assertGreater(len(big_reenc), 524_288)
        self.assertLessEqual(len(big_reenc), ingress._MAX_TOOLS_INFERENCE_BODY)

    def test_tools_enabled_validation_refuses_duplicates_smuggling_multimodal_and_unobserved_parts(self):
        import json
        from oc_google import metadata_ingress as ingress

        declared = frozenset({"mcp_oc_read", "list_resources", "read_resource"})
        callable_tools = frozenset({"mcp_oc_read"})
        sigs = frozenset({"sig-observed-abc"})
        denied = frozenset({("list_resources", "fc-lr")})

        def check_bad(payload_dict):
            with self.assertRaises(MetadataIngressError):
                ingress.validate_inference_request_body(
                    json.dumps(payload_dict).encode("utf-8"),
                    expected_model="gemini-2.5-pro",
                    secret_canaries=(b"canary-secret",),
                    allowed_declared_tools=declared,
                    allowed_callable_tools=callable_tools,
                    allowed_thought_signatures=sigs,
                    observed_denied_or_unknown_calls=denied,
                )

        # Missing tools key when allow_tools=True.
        no_tools = self._tools_payload()
        del no_tools["request"]["tools"]
        check_bad(no_tools)

        # Bad tools container shapes: googleSearch, empty list, non-list functionDeclarations, wrong count, duplicate name.
        check_bad(self._tools_payload(tools=[{"googleSearch": {}}]))
        check_bad(self._tools_payload(tools=[]))
        check_bad(self._tools_payload(tools=[{"functionDeclarations": "bad"}]))
        check_bad(self._tools_payload(tools=[{"functionDeclarations": [{"name": "mcp_oc_read"}]}]))
        check_bad(self._tools_payload(tools=[{"functionDeclarations": [
            {"name": "mcp_oc_read"}, {"name": "mcp_oc_read"}, {"name": "list_resources"},
        ]}]))
        check_bad(self._tools_payload(tools=[{"functionDeclarations": [
            {"name": "mcp_oc_read", "extra": 1}, {"name": "list_resources"}, {"name": "read_resource"},
        ]}]))
        check_bad(self._tools_payload(tools=[{"functionDeclarations": [
            {"name": "mcp_oc_read", "description": "x" * 8193}, {"name": "list_resources"}, {"name": "read_resource"},
        ]}]))
        check_bad(self._tools_payload(tools=[{"functionDeclarations": [
            {"name": "mcp_oc_read", "parametersJsonSchema": "not-a-dict"}, {"name": "list_resources"}, {"name": "read_resource"},
        ]}]))

        # Bad model tool parts: empty/non-list, non-dict, unknown part, bad functionCall, bad thoughtSignature,
        # functionResponse.parts multimodal smuggling, unlisted tool in functionResponse, bad denied response shape.
        bad_contents_cases = [
            [{"role": "model", "parts": []}],
            [{"role": "model", "parts": ["not-a-dict"]}],
            [{"role": "model", "parts": [{"inlineData": {"data": "AA=="}}]}],
            [{"role": "model", "parts": [{"text": 123}]}],
            [{"role": "user", "parts": [{"functionResponse": {"name": "mcp_oc_read", "response": {"output": "x"}}}]}],
            [{"role": "model", "parts": [{"functionCall": {"name": "mcp_oc_read", "args": {}}, "extra": 1}]}],
            [{"role": "model", "parts": [{"functionCall": "not-a-dict"}]}],
            [{"role": "model", "parts": [{"functionCall": {"name": "", "args": {}}}]}],
            [{"role": "model", "parts": [{"functionCall": {"id": "", "name": "mcp_oc_read", "args": {}}}]}],
            [{"role": "model", "parts": [{"functionCall": {"name": "unlisted_tool", "args": {}}}]}],
            [{"role": "model", "parts": [{"functionCall": {"name": "mcp_oc_read", "args": "not-a-dict"}}]}],
            [{"role": "model", "parts": [{"functionCall": {"name": "mcp_oc_read", "args": {}}, "thoughtSignature": "unobserved"}]}],
            [{"role": "model", "parts": [{"functionResponse": {"name": "mcp_oc_read", "response": {}}, "extra": 1}]}],
            [{"role": "model", "parts": [{"functionResponse": {"name": "mcp_oc_read", "response": {}, "parts": [{"inlineData": {}}]}}]}],
            [{"role": "model", "parts": [{"functionResponse": {"name": "unlisted_tool", "response": {"output": "x"}}}]}],
            [{"role": "model", "parts": [{"functionResponse": {"name": "mcp_oc_read", "response": "not-a-dict"}}]}],
            [{"role": "model", "parts": [{"functionResponse": {"id": "fc-lr", "name": "list_resources", "response": {}}}]}],
            [{"role": "model", "parts": [{"functionResponse": {"id": "fc-lr", "name": "list_resources", "response": {"output": 1}}}]}],
            [{"role": "model", "parts": [{"functionResponse": {"id": "fc-lr", "name": "list_resources", "response": {"other": "x"}}}]}],
            [{"role": "model", "parts": [{"functionResponse": {"name": "mcp_oc_read", "response": {"output": "leak canary-secret"}}}]}],
        ]
        for idx, bad_contents in enumerate(bad_contents_cases):
            with self.subTest(bad_contents_case=idx):
                check_bad(self._tools_payload(contents=bad_contents))

        # Direct _validate_json_tree boundary tests: depth, nodes, non-str dict key, non-finite float, bad object.
        with self.assertRaises(MetadataIngressError):
            ingress._validate_json_tree({"a": {"b": 1}}, max_depth=1, max_nodes=10, error_msg="bad")
        with self.assertRaises(MetadataIngressError):
            ingress._validate_json_tree([1, 2, 3], max_depth=5, max_nodes=2, error_msg="bad")
        with self.assertRaises(MetadataIngressError):
            ingress._validate_json_tree({1: "a"}, max_depth=5, max_nodes=10, error_msg="bad")
        with self.assertRaises(MetadataIngressError):
            ingress._validate_json_tree(float("nan"), max_depth=5, max_nodes=10, error_msg="bad")
        with self.assertRaises(MetadataIngressError):
            ingress._validate_json_tree(object(), max_depth=5, max_nodes=10, error_msg="bad")

    def test_contains_secret_canary_variants_and_turn_permit_close(self):
        import json
        from urllib.parse import quote_from_bytes
        from oc_google import metadata_ingress as ingress

        secret = b"tok+secret/123="
        self.assertFalse(ingress.contains_secret_canary(b"clean", ()))
        self.assertFalse(ingress.contains_secret_canary(b"clean", (b"",)))
        self.assertFalse(ingress.contains_secret_canary(b"clean", (secret,)))
        self.assertTrue(ingress.contains_secret_canary(b"x " + secret, (secret,)))
        self.assertTrue(ingress.contains_secret_canary(base64.b64encode(secret).rstrip(b"="), (secret,)))
        self.assertTrue(ingress.contains_secret_canary(quote_from_bytes(secret, safe=b"").encode("ascii"), (secret,)))
        # Decoded string catches \uXXXX escaped JSON payload.
        self.assertTrue(ingress.contains_secret_canary(b"safe-raw", (secret,), decoded_strings=("prefix " + secret.decode(),)))
        # Security P2-1: embedded base64 for non-multiple-of-3 secret length AND URL-safe base64 (+ -> -, / -> _).
        s31 = b"ya29.secret_token_with_31_bytes"
        self.assertEqual(len(s31), 31)
        self.assertTrue(ingress.contains_secret_canary(base64.b64encode(s31 + b"trailing"), (s31,)))
        s_url = b"\xfb\xff\xfe\xfb\xff\xfe\xfb\xff\xfe"  # produces '+' and '/' in standard b64, '-' and '_' in urlsafe b64
        self.assertNotEqual(base64.b64encode(s_url), base64.urlsafe_b64encode(s_url))
        self.assertTrue(ingress.contains_secret_canary(base64.urlsafe_b64encode(s_url), (s_url,)))
        self.assertTrue(ingress.contains_secret_canary(b"alnum123456789", (b"alnum123456789",)))

        # Security P2-3: TurnPermit & validate_inference_request_body enforce callable <= declared subset,
        # and read_inference_request enforces strict bool allow_tools.
        with self.assertRaisesRegex(ValueError, "subset"):
            ingress.TurnPermit(
                expected_model="gemini-2.5-pro",
                allowed_declared_tools=frozenset({"mcp_oc_read"}),
                allowed_callable_tools=frozenset({"view_file"}),
            )
        with self.assertRaisesRegex(MetadataIngressError, "tool policy"):
            ingress.validate_inference_request_body(
                b"{}",
                expected_model="gemini-2.5-pro",
                allowed_declared_tools=frozenset({"mcp_oc_read"}),
                allowed_callable_tools=frozenset({"view_file"}),
            )
        for bad_flag in ("yes", 1, ["x"]):
            with self.assertRaisesRegex(MetadataIngressError, "allow_tools"):
                ingress.read_inference_request(
                    None, route=MetadataRoute.STREAM_GENERATE_CONTENT, deadline=time.monotonic() + 5.0, allow_tools=bad_flag,  # type: ignore[arg-type]
                )

        # Request-side lone UTF-16 surrogates (e.g. JS truncated half-emoji "\ud83d"):
        # - in user prompt text and tool result string values -> replaced with U+FFFD (no crash, no refusal)
        # - valid surrogate pair "\ud83d\ude00" -> preserved as U+1F600
        # - in object key or identifier -> refused cleanly with MetadataIngressError (no crash)
        declared = frozenset({"mcp_oc_read", "list_resources", "read_resource"})
        callable_tools = frozenset({"mcp_oc_read"})
        raw_half_emoji = (
            b'{"model":"gemini-2.5-pro","project":"proj-1","request":{'
            b'"tools":[{"functionDeclarations":[{"name":"mcp_oc_read"},{"name":"list_resources"},{"name":"read_resource"}]}],'
            b'"contents":['
            b'{"role":"user","parts":[{"text":"cut \\ud83d ok \\ud83d\\ude00"}]},'
            b'{"role":"model","parts":[{"functionResponse":{"id":"fc-1","name":"mcp_oc_read","response":{"output":"out \\ud83d"}}}]}'
            b']}}'
        )
        reenc_sur, _ = ingress.validate_inference_request_body(
            raw_half_emoji,
            expected_model="gemini-2.5-pro",
            allowed_declared_tools=declared,
            allowed_callable_tools=callable_tools,
        )
        dec_sur = json.loads(reenc_sur.decode("utf-8"))
        self.assertEqual(dec_sur["request"]["contents"][0]["parts"][0]["text"], "cut \ufffd ok \U0001f600")
        self.assertEqual(
            dec_sur["request"]["contents"][1]["parts"][0]["functionResponse"]["response"]["output"],
            "out \ufffd",
        )
        bad_key_sur = (
            b'{"model":"gemini-2.5-pro","project":"proj-1","request":{"contents":['
            b'{"role":"user","parts":[{"text":"hi","bad\\ud800key":"v"}]}]}}'
        )
        with self.assertRaisesRegex(MetadataIngressError, "surrogate"):
            ingress.validate_inference_request_body(bad_key_sur, expected_model="gemini-2.5-pro")
        bad_id_sur = (
            b'{"model":"gemini-2.5-pro","project":"proj-1","request":{'
            b'"tools":[{"functionDeclarations":[{"name":"mcp_oc_read"},{"name":"list_resources"},{"name":"read_resource"}]}],'
            b'"contents":[{"role":"model","parts":[{"functionCall":{"id":"fc\\ud800","name":"mcp_oc_read","args":{}}}]}]}}'
        )
        with self.assertRaises(MetadataIngressError):
            ingress.validate_inference_request_body(
                bad_id_sur,
                expected_model="gemini-2.5-pro",
                allowed_declared_tools=declared,
                allowed_callable_tools=callable_tools,
            )

        # Security r2 P2-1: contains_secret_canary with lone-surrogate decoded_strings never raises UnicodeEncodeError.
        from oc_google.metadata_destination import extract_sse_decoded_strings
        raw_surr_sse = (
            b'data: {"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"\\ud800"}]}}]}}\r\n\r\n'
        )
        self.assertFalse(
            ingress.contains_secret_canary(
                raw_surr_sse, (b"secret-tok",), decoded_strings=extract_sse_decoded_strings(raw_surr_sse),
            )
        )
        raw_surr_plus_canary = raw_surr_sse + b'data: {"traceId":"\\u0073ecret-tok"}\r\n\r\n'
        self.assertTrue(
            ingress.contains_secret_canary(
                raw_surr_plus_canary, (b"secret-tok",), decoded_strings=extract_sse_decoded_strings(raw_surr_plus_canary),
            )
        )

        # Security & General r2 P2-2: deeply nested JSON dicts and lists (depth 1000) raise MetadataIngressError.
        deep_dict = (b'{"a":' * 1000) + b"1" + (b"}" * 1000)
        deep_list = (b"[" * 1000) + b"1" + (b"]" * 1000)
        for deep_json in (deep_dict, deep_list):
            with self.assertRaisesRegex(MetadataIngressError, "nesting depth"):
                ingress.validate_inference_request_body(deep_json, expected_model="gemini-2.5-pro")
        # Direct edge checks on _sanitize_request_surrogates for scalar & string roots and lists with scalars/strings.
        self.assertEqual(ingress._sanitize_request_surrogates("a\ud800b"), "a\ufffdb")
        self.assertEqual(ingress._sanitize_request_surrogates(42), 42)
        self.assertEqual(ingress._sanitize_request_surrogates(["x\ud83d", 1, {"k": [2, "y"]}]), ["x\ufffd", 1, {"k": [2, "y"]}])

        # TurnPermit allow_tools, max_request_bytes, and close().
        p_text = ingress.TurnPermit(expected_model="gemini-2.5-pro")
        self.assertFalse(p_text.allow_tools)
        self.assertEqual(p_text.max_request_bytes, ingress._MAX_INFERENCE_BODY)
        p_text.close()
        self.assertTrue(p_text.closed)
        self.assertFalse(p_text.claim_call())
        self.assertTrue(p_text.refused_extra_call)

        p_tools = ingress.TurnPermit(
            expected_model="gemini-2.5-pro",
            allowed_declared_tools=frozenset({"mcp_oc_read", "list_resources", "read_resource"}),
            allowed_callable_tools=frozenset({"mcp_oc_read"}),
            max_output_tokens=8192,
        )
        self.assertTrue(p_tools.allow_tools)
        self.assertEqual(p_tools.max_output_tokens, 8192)
        self.assertEqual(p_tools.max_request_bytes, ingress._MAX_TOOLS_INFERENCE_BODY)
        self.assertTrue(p_tools.claim_call())
        self.assertFalse(p_tools.claim_call())

        # Per-model max_output_tokens clamping and bound validation (P3-2).
        for bad_max in (0, -1, 65536, True, "8192"):
            with self.assertRaises(ValueError):
                ingress.TurnPermit(expected_model="gemini-2.5-pro", max_output_tokens=bad_max)
            with self.assertRaisesRegex(MetadataIngressError, "max_output_tokens"):
                ingress.validate_inference_request_body(
                    b'{"model":"gemini-2.5-pro","project":"proj-1","request":{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}}',
                    expected_model="gemini-2.5-pro",
                    max_output_tokens=bad_max,
                )
        base_body_no_gen = b'{"model":"gemini-2.5-pro","project":"proj-1","request":{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}}'
        reenc_default, _ = ingress.validate_inference_request_body(
            base_body_no_gen, expected_model="gemini-2.5-pro", max_output_tokens=8192,
        )
        self.assertEqual(json.loads(reenc_default)["request"]["generationConfig"]["maxOutputTokens"], 8192)
        high_gen = (
            b'{"model":"gemini-2.5-pro","project":"proj-1","request":{"contents":[{"role":"user","parts":[{"text":"hi"}]}],'
            b'"generationConfig":{"maxOutputTokens":32768}}}'
        )
        reenc_clamped, _ = ingress.validate_inference_request_body(
            high_gen, expected_model="gemini-2.5-pro", max_output_tokens=8192,
        )
        self.assertEqual(json.loads(reenc_clamped)["request"]["generationConfig"]["maxOutputTokens"], 8192)
        low_gen = (
            b'{"model":"gemini-2.5-pro","project":"proj-1","request":{"contents":[{"role":"user","parts":[{"text":"hi"}]}],'
            b'"generationConfig":{"maxOutputTokens":2048}}}'
        )
        reenc_kept, _ = ingress.validate_inference_request_body(
            low_gen, expected_model="gemini-2.5-pro", max_output_tokens=8192,
        )
        self.assertEqual(json.loads(reenc_kept)["request"]["generationConfig"]["maxOutputTokens"], 2048)


if __name__ == "__main__":
    unittest.main()
