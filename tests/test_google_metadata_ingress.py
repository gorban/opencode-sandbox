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


if __name__ == "__main__":
    unittest.main()
