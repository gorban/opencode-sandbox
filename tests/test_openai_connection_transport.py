"""Test production HTTP framing on an in-process socket pair."""

import contextlib
import http.client
from datetime import datetime, timedelta, timezone
import importlib.util
import json
import os
from pathlib import Path
import pwd
import socket
import ssl
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from oc_openai.connection import IDTokenVerifier, ISSUER
from oc_openai.responses import API_HOST, AUTH_HOST, TOKEN
from oc_openai.responses import Cancellation, ConnectionError, OpenAITransport
from oc_openai.responses import _StrictResponse


BODY = {"model": "gpt-6.2-sol", "store": False, "stream": True, "input": []}


def _sse_chunks(parts, suffix=b"0\r\nX-Fixture: trailer\r\n\r\n"):
    return (b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n"
            + b"".join(f"{len(part):x}\r\n".encode("ascii") + part + b"\r\n" for part in parts) + suffix)


class WireTests(unittest.TestCase):
    @contextlib.contextmanager
    def response(self, wire, expected_host=API_HOST, *, hold=None):
        local, peer = socket.socketpair()
        local.settimeout(2)
        peer.settimeout(2)
        request = []

        def serve():
            with peer, peer.makefile("rb") as incoming:
                headers = {}
                request.append(incoming.readline())
                while True:
                    line = incoming.readline()
                    if line in (b"", b"\r\n"):
                        break
                    key, val = line.split(b":", 1)
                    headers[key.lower()] = val.strip()
                request.append(headers)
                request.append(incoming.read(int(headers[b"content-length"])))
                peer.sendall(wire)
                if hold is not None:
                    hold.wait(3)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()

        def connect(host, cancellation):
            self.assertEqual(host, expected_host)
            cancellation.attach(local)
            return local

        try:
            with patch("oc_openai.responses._connect", connect):
                yield request
        finally:
            if hold is not None:
                hold.set()
            local.close()
            thread.join(3)
            self.assertFalse(thread.is_alive())

    def streams(self):
        return OpenAITransport().responses(
            BODY, "synthetic-workstation-access", Cancellation(time.monotonic() + 2),
            lambda write: write(),
        )

    def _first_event(self):
        with self.streams() as events:
            return next(events)

    def _all_events(self):
        with self.streams() as events:
            return list(events)

    def test_http_rejections_are_not_reported_as_stream_or_plan_limit_failures(self):
        from oc_openai.acceptance import run_attended
        from oc_openai.exposure import ExposureLedger
        from oc_openai.live import WorkstationBackend
        from test_openai_live import FakeConnection, Terminal, SELECTION_EPOCH

        canary = "must-not-appear-in-terminal"
        for status, content_type, body, expected in (
            (429, "application/json", json.dumps({"error": {"code": canary, "message": canary}}),
             "OpenAI rejected the request."),
            (503, "text/plain", canary, "OpenAI rejected the request."),
            (429, "application/json", json.dumps({"error": {"code": "subscription_sharing_usage_limit_exceeded"}}),
             "OpenAI reported a ChatGPT plan usage limit."),
        ):
            with self.subTest(status=status, body_type=content_type, expected=expected), tempfile.TemporaryDirectory() as scratch:
                state = Path(scratch)
                connection = FakeConnection(state)
                backend = WorkstationBackend(connection, ExposureLedger(state), label="personal",
                                             selection_epoch=SELECTION_EPOCH, worker=object(),
                                             placement_qualified=True)

                def route(binding, request_body, before_send, **options):
                    def dispatch(write):
                        before_send()
                        return write()
                    return OpenAITransport().responses(
                        request_body, "synthetic-workstation-access", Cancellation(time.monotonic() + 2), dispatch,
                    )

                response = (f"HTTP/1.1 {status} Fixture\r\nContent-Type: {content_type}\r\n"
                            f"X-Request-ID: {canary}\r\nContent-Length: {len(body)}\r\n\r\n{body}").encode("ascii")
                terminal = Terminal(True)
                with self.response(response) as request, patch.object(connection, "responses", route):
                    self.assertEqual(run_attended(terminal, backend_factory=lambda: backend), 1)
                self.assertEqual(request[0], b"POST /v1/responses HTTP/1.1\r\n")
                self.assertEqual(terminal.output[-1], f"Workstation proposal: {expected}")
                self.assertNotIn(canary, "\n".join(terminal.output))
                rows = json.loads((state / "exposure.json").read_text())
                self.assertEqual([(row["phase"], row["actual"]) for row in rows], [("orchestrator", None)])

    def test_catalog_failure_precedes_inference_and_reports_response_data(self):
        from oc_openai.acceptance import run_attended
        from oc_openai.connection import Connection
        from oc_openai.exposure import ExposureLedger
        from oc_openai.live import WorkstationBackend
        from oc_openai.responses import MAX_JSON
        from test_openai_connection import FixtureBrowser, FixtureTransport, FixtureVerifier
        from test_openai_live import Terminal, SELECTION_EPOCH

        canary = b"must-not-appear-in-terminal"
        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
        for length in (len(canary), MAX_JSON + 1):
            with self.subTest(length=length), tempfile.TemporaryDirectory(dir=home) as scratch:
                state = Path(scratch)
                connection = Connection(state / "profile", transport=FixtureTransport(),
                                        browser=FixtureBrowser(), verifier=FixtureVerifier())
                connection.connect()
                connection._transport = OpenAITransport()
                backend = WorkstationBackend(connection, ExposureLedger(state), label="personal",
                                             selection_epoch=SELECTION_EPOCH, worker=object(),
                                             placement_qualified=True)
                response = (b"HTTP/1.1 503 Fixture\r\nContent-Type: text/plain\r\n"
                            + f"Content-Length: {length}\r\n\r\n".encode("ascii") + canary)
                terminal = Terminal(True)
                ledger = state / "exposure.json"
                self.assertFalse(ledger.exists())
                with self.response(response) as request:
                    self.assertEqual(run_attended(terminal, backend_factory=lambda: backend), 1)
                self.assertEqual(len(request), 3)
                self.assertEqual(request[0], b"GET /v1/models HTTP/1.1\r\n")
                self.assertEqual(terminal.output[-1],
                                 "Workstation proposal: OpenAI returned invalid or oversized response data.")
                self.assertNotIn(canary.decode(), "\n".join(terminal.output))
                self.assertFalse(ledger.exists())

    @unittest.skipUnless(importlib.util.find_spec("cryptography"), "synthetic TLS certificate dependency unavailable")
    def test_close_delimited_response_requires_clean_tls_shutdown(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, API_HOST)])
        now = datetime.now(timezone.utc)
        certificate = (
            x509.CertificateBuilder()
            .subject_name(name).issuer_name(name).public_key(private.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(minutes=5))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(API_HOST)]), critical=False)
            .sign(private, hashes.SHA256())
        )
        pem = certificate.public_bytes(serialization.Encoding.PEM)
        client_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client_context.load_verify_locations(cadata=pem.decode("ascii"))
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        with tempfile.TemporaryDirectory() as directory:
            cert_path = Path(directory) / "fixture-cert.pem"
            key_path = Path(directory) / "fixture-key.pem"
            cert_path.write_bytes(pem)
            key_path.write_bytes(private.private_bytes(serialization.Encoding.PEM,
                                                       serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()))
            server_context.load_cert_chain(cert_path, key_path)

        response = (b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n"
                    b'data: {"type":"response.completed"}\n\ndata: [DONE]\n\n')
        for clean in (False, True):
            with self.subTest(clean=clean), socket.socket() as listener:
                listener.settimeout(2)
                listener.bind(("127.0.0.1", 0))
                listener.listen()
                addresses = [(socket.AF_INET, socket.SOCK_STREAM, 0, "", listener.getsockname())]
                errors = []

                def serve():
                    try:
                        raw, _ = listener.accept()
                        with raw:
                            raw.settimeout(2)
                            with server_context.wrap_socket(raw, server_side=True) as peer:
                                with peer.makefile("rb") as incoming:
                                    size = 0
                                    while (line := incoming.readline()) not in (b"", b"\r\n"):
                                        if line.lower().startswith(b"content-length:"):
                                            size = int(line.split(b":", 1)[-1])
                                    incoming.read(size)
                                peer.sendall(response)
                                if clean:
                                    # The fixture has sent close_notify even if the
                                    # client closes before sending one in return.
                                    with contextlib.suppress(ssl.SSLEOFError):
                                        peer.unwrap().close()
                    except Exception as error:
                        errors.append(error)

                thread = threading.Thread(target=serve, daemon=True)
                thread.start()
                try:
                    with (patch("oc_openai.responses._address_list", return_value=addresses),
                          patch("oc_openai.responses.ssl.create_default_context", return_value=client_context)):
                        if clean:
                            with self.streams() as events:
                                self.assertEqual(list(events), [{"type": "response.completed"}])
                        else:
                            with self.assertRaises(ConnectionError) as error:
                                self._first_event()
                            self.assertEqual(error.exception.code, "provider_network_error")
                finally:
                    thread.join(3)
                    self.assertFalse(thread.is_alive())
                    self.assertEqual(errors, [])

    def test_only_fixed_http_request_and_complete_sse_frames(self):
        event = b'event: response.completed\r\ndata: {"type":"response.completed"}\r\n\r\n'
        wire = (b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                b"Transfer-Encoding: chunked\r\n\r\n"
                + f"{len(event):X}\r\n".encode("ascii") + event + b"\r\n0\r\n\r\n")
        with self.response(wire) as request, self.streams() as events:
            self.assertEqual(list(events), [{"type": "response.completed"}])
        self.assertEqual(request[0], b"POST /v1/responses HTTP/1.1\r\n")
        self.assertEqual(request[1][b"authorization"], b"Bearer synthetic-workstation-access")
        self.assertEqual(request[1][b"host"], b"api.openai.com")
        self.assertNotIn(b"max_output_tokens", request[2])

    def test_malformed_event_and_premature_http_eof_fail(self):
        for event, extra in (
            (b'event: response.failed\ndata: {"type":"response.completed"}\n\n', 0),
            (b'data: {"type":"response.completed","type":"response.failed"}\n\n', 0),
            (b'data: {"type":"response.completed"}\n', 0),
            (b'data: {"type":"response.completed"}\n\n', 1),
        ):
            with self.subTest(event=event, extra=extra):
                length = str(len(event) + extra).encode("ascii")
                wire = (b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                        b"Content-Length: " + length + b"\r\n\r\n" + event)
                with self.response(wire), self.streams() as events, self.assertRaises(ConnectionError):
                    list(events)

    def test_completion_unavailable_until_done_and_http_framing_finish(self):
        completed = b'data: {"type":"response.completed"}\n\ndata: [DONE]\n\n'
        size = f"{len(completed):x}\r\n".encode("ascii")
        header = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
        chunk_header = header + b"Transfer-Encoding: chunked\r\n\r\n"
        cases = (
            header + b"Content-Length: " + str(len(completed) + 1).encode("ascii") + b"\r\n\r\n" + completed,
            chunk_header + size + completed + b"\r\n0\r\n",
            chunk_header + size + completed + b"\x00\x000\r\n\r\n",
            header + b"\r\n" + completed + b'data: {"type":"response.failed"}\n\n',
        )
        for wire in cases:
            with self.subTest(wire=wire), self.response(wire), self.assertRaises(ConnectionError):
                self._first_event()
        with self.response(chunk_header + size + completed + b"\r\n0\r\n\r\n"), self.streams() as events:
            self.assertEqual(list(events), [{"type": "response.completed"}])

    def test_sse_standard_lines_count_bom_and_delimiters_at_exact_caps(self):
        bom = b"\xef\xbb\xbf"
        created = b'data: {"type":"response.created"}'
        completed = b'data: {"type":"response.completed"}'
        for ending in (b"\r", b"\n", b"\r\n"):
            with self.subTest(ending=ending):
                longest = bom + b": " + b"x" * 100 + ending
                body = longest + ending.join((created, b"", completed, b"", b"data: [DONE]", b"", b""))
                wire = _sse_chunks([body[index:index + 1] for index in range(len(body))])
                with (patch.multiple("oc_openai.responses", MAX_LINE=len(longest), MAX_STREAM=len(body)),
                      self.response(wire), self.streams() as events):
                    self.assertEqual([event["type"] for event in events], ["response.created", "response.completed"])
                for limits in ({"MAX_LINE": len(longest) - 1}, {"MAX_STREAM": len(body) - 1}):
                    with (patch.multiple("oc_openai.responses", **limits), self.response(wire),
                          self.streams() as events, self.assertRaisesRegex(ConnectionError, "provider_stream_limit")):
                        for event in events:
                            self.assertNotEqual(event["type"], "response.completed")

        body = bom + created + b"\r\n\r\n" + completed + b"\r\n\r\n"
        wire = _sse_chunks([body[index:index + 1] for index in range(len(body))])
        with self.response(wire), self.streams() as events:
            self.assertEqual([event["type"] for event in events], ["response.created", "response.completed"])

    def test_named_done_requires_completed_response_and_clean_framing(self):
        completed = b'data: {"type":"response.completed"}\n\n'
        for name in (b"done", b"message"):
            sentinel = b"event: " + name + b"\ndata: [DONE]\n\n"
            parts = [completed, sentinel, b": keepalive\r\n\r\n"]
            with self.subTest(name=name), self.response(_sse_chunks(parts)), self.streams() as events:
                self.assertEqual(list(events), [{"type": "response.completed"}])
            for wire, reason in (
                (_sse_chunks([sentinel, completed]), "provider_stream_named_done"),
                (_sse_chunks([completed, b"event:  " + name + b"\ndata: [DONE]\n\n"]),
                 "provider_stream_named_done"),
                (_sse_chunks([*parts, completed]), "provider_stream_after_terminal"),
                (_sse_chunks(parts, b"0\r\nX-Fixture: trailer\r\n"), "provider_network_error"),
            ):
                with (self.subTest(name=name, reason=reason), self.response(wire),
                      self.assertRaisesRegex(ConnectionError, reason), self.streams() as events):
                    for event in events:
                        self.assertNotEqual(event["type"], "response.completed")
        other = b"event: response.failed\ndata: [DONE]\n\n"
        with (self.response(_sse_chunks([completed, other])), self.streams() as events,
              self.assertRaisesRegex(ConnectionError, "provider_stream_named_done")):
            for event in events:
                self.assertNotEqual(event["type"], "response.completed")

    def test_sse_cancellation_after_http_body_withholds_completion(self):
        completed = b'data: {"type":"response.completed"}\n\n'
        cancellation = Cancellation(time.monotonic() + 2)
        read1 = _StrictResponse.read1

        def cancel_at_end(response, count):
            block = read1(response, count)
            if not block:
                cancellation.event.set()
            return block

        with (
            self.response(_sse_chunks([completed, b"event: done\ndata: [DONE]\n\n"])),
            patch.object(_StrictResponse, "read1", cancel_at_end),
            OpenAITransport().responses(BODY, "synthetic-access", cancellation, lambda write: write()) as events,
            self.assertRaisesRegex(ConnectionError, "connection_retired"),
        ):
            for event in events:
                self.assertNotEqual(event["type"], "response.completed")

    def test_generic_sse_names_use_the_json_type_without_weakening_named_checks(self):
        created = b'data: {"type":"response.created"}\n\n'
        completed = b'data: {"type":"response.completed"}\n\n'
        for generic in (b"event:\n", b"event: message\n"):
            parts = [generic + created, generic + completed]
            with self.subTest(generic=generic), self.response(_sse_chunks(parts)), self.streams() as events:
                self.assertEqual([event["type"] for event in events], ["response.created", "response.completed"])
        for frame, reason in (
            (b"event:\nevent: message\n" + created, "provider_stream_event_type"),
            (b"event: message\ndata: {}\n\n", "provider_stream_event_type"),
            (b"event: response.failed\n" + completed, "provider_stream_event_type"),
            (completed + b"event:\ndata: [DONE]\n\n", "provider_stream_named_done"),
        ):
            with (self.subTest(frame=frame), self.response(_sse_chunks([frame])),
                  self.assertRaisesRegex(ConnectionError, reason), self.streams() as events):
                for event in events:
                    self.assertNotEqual(event["type"], "response.completed")

    def test_stream_evidence_is_structural_and_only_shown_in_the_final_mode(self):
        from oc_openai.acceptance import run_attended
        from oc_openai.exposure import ExposureLedger, Phase, RecoveryMode, Slot, binding_digest
        from oc_openai.live import WorkstationBackend
        from test_openai_live import FakeConnection, Terminal, REGISTRATION, GENERATION, SELECTION_EPOCH, proposal_events

        canary = b"opaque-canary-must-not-appear"
        created, completed = [b"data: " + json.dumps(event).encode("ascii") + b"\n\n"
                              for event in proposal_events()]
        extra_event = b'event: ' + canary + b'\ndata: {"type":"' + canary + b'"}\n\n'
        cases = (
            (None, b"text/event-stream", extra_event, ""),
            (RecoveryMode.FIRST, b"text/event-stream", extra_event, ""),
            (RecoveryMode.STREAM, b"text/event-stream", extra_event,
             "provider_stream_after_terminal {bytes} lines=7 events=3 last_line=separator "
             "sse=other json_type=other completed_seen=1 done_seen=0"
             " media_fields=one prefix=not-read prefix_bytes=0"),
            (RecoveryMode.STREAM, b"text/" + canary, extra_event,
             "provider_stream_content_type media=other raw_bytes={probe} lines=0 events=0 last_line=none "
             "sse=none json_type=none completed_seen=0 done_seen=0"
             " media_fields=one prefix=sse-like prefix_bytes={probe}"),
            (RecoveryMode.STREAM, b"text / event-stream", extra_event,
             "provider_stream_content_type media=ambiguous raw_bytes={probe} lines=0 events=0 last_line=none "
             "sse=none json_type=none completed_seen=0 done_seen=0"
             " media_fields=one prefix=sse-like prefix_bytes={probe}"),
            (RecoveryMode.STREAM, b"text/event-stream", b"event\ndata: [DONE]\n\n",
             "provider_stream_named_done {bytes} lines=7 events=3 last_line=separator "
             "sse=empty json_type=none completed_seen=1 done_seen=1"
             " media_fields=one prefix=not-read prefix_bytes=0"),
            (RecoveryMode.STREAM, b"text/event-stream", b"data\ndata: [DONE]\n\n",
             "provider_stream_json {bytes} lines=7 events=3 last_line=separator "
             "sse=none json_type=none completed_seen=1 done_seen=0"
             " media_fields=one prefix=not-read prefix_bytes=0"),
        )
        for mode, media, suffix, summary in cases:
            with self.subTest(mode=mode, summary=summary), tempfile.TemporaryDirectory() as scratch:
                state = Path(scratch)
                ledger = ExposureLedger(state)
                binding = binding_digest(REGISTRATION, GENERATION, SELECTION_EPOCH)
                if mode is not None:
                    ledger.reserve(Slot("1" * 32, binding, Phase.ORCHESTRATOR))
                if mode is RecoveryMode.STREAM:
                    ledger.reserve_diagnostic(ledger.prepare_diagnostic(Slot("2" * 32, binding, Phase.ORCHESTRATOR)))
                connection = FakeConnection(state)
                backend = WorkstationBackend(connection, ledger, label="fixture", selection_epoch=SELECTION_EPOCH,
                                             worker=object(), placement_qualified=True)
                delivered = []

                @contextlib.contextmanager
                def route(binding, request_body, before_send, **options):
                    def dispatch(write):
                        before_send()
                        return write()

                    def observe(events):
                        for event in events:
                            delivered.append(event["type"])
                            yield event

                    with OpenAITransport().responses(
                        request_body, "synthetic-access", Cancellation(time.monotonic() + 2), dispatch,
                        inspect_media=options.get("inspect_media", False),
                    ) as events:
                        yield observe(events)

                body = created + completed + suffix
                wire = (b"HTTP/1.1 200 OK\r\nContent-Type: " + media
                        + f"\r\nContent-Length: {len(body)}\r\n\r\n".encode("ascii") + body)
                terminal = Terminal(True)
                with self.response(wire), patch.object(connection, "responses", route):
                    self.assertEqual(run_attended(terminal, backend_factory=lambda: backend, recovery=mode), 1)
                self.assertNotIn(canary.decode(), "\n".join(terminal.output))
                self.assertNotIn("response.completed", delivered)
                structure = [line for line in terminal.output if line.startswith("Stream structure")]
                if mode is RecoveryMode.STREAM:
                    code, facts = summary.split(" ", 1)
                    facts = facts.format(bytes=f"media=sse raw_bytes={len(body)}", probe=min(len(body), 512))
                    self.assertEqual(structure, [f"Stream structure ({code}) {facts}"])
                    held = json.loads((state / "diagnostic-stream.json").read_text())
                elif mode is RecoveryMode.FIRST:
                    self.assertEqual(structure, [])
                    held = json.loads((state / "diagnostic.json").read_text())
                else:
                    self.assertEqual(structure, [])
                    held = json.loads((state / "exposure.json").read_text())[-1]
                self.assertIsNone(held["actual"])

    def test_unexpected_media_probe_is_bounded_and_opt_in(self):
        from oc_openai.responses import StreamFailure

        canary = b"never-report-this-value"
        tests = (
            (b"", [b"d", b"a", b"ta: " + canary], b"0\r\n\r\n", "none", "missing",
             "sse-like", len(b"data: " + canary)),
            (b"Content-Type: malformed-" + canary + b"\r\n", [b"{" + canary], b"0\r\n\r\n",
             "one", "ambiguous", "json-like", 1 + len(canary)),
            (b"Content-Type: text/html\r\nContent-Type: application/json\r\n", [b"<" + canary],
             b"0\r\n\r\n", "multiple", "ambiguous", "markup-like", 1 + len(canary)),
            (b"Content-Type: text/plain\r\n", [b" " * 900], b"0\r\n\r\n",
             "one", "plain", "inconclusive", 512),
            (b"Content-Type: application/x-ndjson\r\n", [], b"0\r\n\r\n",
             "one", "ndjson", "empty", 0),
            (b"Content-Type: text/plain\r\n", [b"d"], b"0\r\n",
             "one", "plain", "inconclusive", 1),
        )
        for fields, parts, end, count, media, shape, size in tests:
            with self.subTest(count=count, media=media, shape=shape):
                wire = (b"HTTP/1.1 200 OK\r\n" + fields + b"Transfer-Encoding: chunked\r\n\r\n"
                        + b"".join(f"{len(part):x}\r\n".encode("ascii") + part + b"\r\n" for part in parts) + end)
                with (self.response(wire) as request, self.assertRaises(StreamFailure) as failure,
                      OpenAITransport().responses(
                          BODY, "synthetic-access", Cancellation(time.monotonic() + 2), lambda write: write(),
                          inspect_media=True,
                      ) as events):
                    self.assertEqual(list(events), [])
                self.assertEqual(failure.exception.code, "provider_stream_content_type")
                facts = failure.exception.evidence
                self.assertEqual(
                    (facts.media_fields, facts.media, facts.prefix_shape, facts.raw_bytes, facts.prefix_bytes),
                    (count, media, shape, size, size),
                )
                self.assertNotIn(canary.decode(), failure.exception.describe())
                self.assertEqual(request[1][b"accept"], b"text/event-stream")
                self.assertIs(json.loads(request[2])["stream"], True)

        wire = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\ndata")
        with self.response(wire), patch.object(_StrictResponse, "read1") as read:
            with self.assertRaises(StreamFailure):
                self._all_events()
            read.assert_not_called()

    def test_stalled_media_probe_keeps_header_evidence_at_expiry(self):
        from oc_openai.connection import Connection
        from oc_openai.responses import StreamFailure

        wire = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\n"
        hold = threading.Event()
        home = str(Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True))
        with tempfile.TemporaryDirectory(dir=home) as scratch, self.response(wire, hold=hold):
            connection = Connection(Path(scratch))
            started = time.monotonic()
            with (connection._operation("fixture", lambda record: None, timeout=0.6) as cancellation,
                  self.assertRaises(StreamFailure) as failure,
                  OpenAITransport().responses(
                      BODY, "synthetic-access", cancellation, lambda write: write(), inspect_media=True,
                  ) as events):
                self.assertEqual(list(events), [])
            self.assertLess(time.monotonic() - started, 2)
        self.assertEqual(
            failure.exception.describe(),
            "Stream structure (provider_stream_content_type) media=plain raw_bytes=0 lines=0 events=0 "
            "last_line=none sse=none json_type=none completed_seen=0 done_seen=0 "
            "media_fields=one prefix=inconclusive prefix_bytes=0",
        )

    def test_media_probe_propagates_cancel_and_retirement(self):
        wire = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\ndata"
        read1 = _StrictResponse.read1
        for code in ("openai_operation_cancelled", "connection_retired"):
            stopped = threading.Event()
            cancellation = Cancellation(time.monotonic() + 2, stopped)
            interrupt = stopped.set if code == "openai_operation_cancelled" else cancellation.cancel

            def read_then_interrupt(response, count):
                block = read1(response, count)
                interrupt()
                return block

            with (self.subTest(code=code), self.response(wire),
                  patch.object(_StrictResponse, "read1", read_then_interrupt),
                  self.assertRaisesRegex(ConnectionError, code),
                  OpenAITransport().responses(
                      BODY, "synthetic-access", cancellation, lambda write: write(), inspect_media=True,
                  ) as events):
                self.assertEqual(list(events), [])

    def test_recovery_media_replays_only_eligible_strict_sse(self):
        from oc_openai.responses import StreamFailure

        prefix = b": progress\n\n"
        created = b'data: {"type":"response.created"}\n\n'
        completed = b'data: {"type":"response.completed"}\n\n'
        standard = b"Content-Type: text/event-stream\r\n"
        plain = b"Content-Type: text/plain\r\n"
        for headers, media in (
            (standard, None), (plain, "plain"), (b"", "missing"),
            (b'Content-Type: text/plain; charset="utf-8"\r\n', "plain"),
            (b"Content-Type: application/octet-stream\r\n", "octet-stream"),
        ):
            parts = [prefix[:1], prefix[1:], created[:3], created[3:], completed]
            wire = _sse_chunks(parts).replace(standard, headers, 1)
            categories = []
            with (self.subTest(media=media), self.response(wire),
                  OpenAITransport().responses(
                      BODY, "synthetic-access", Cancellation(time.monotonic() + 2), lambda write: write(),
                      inspect_media=True, observe_media=categories.append,
                  ) as events):
                self.assertEqual([event["type"] for event in events], ["response.created", "response.completed"])
            self.assertEqual(categories, [] if media is None else [media])
        for headers, parts, suffix, failure_code in (
            (standard + plain, [created, completed], b"0\r\n\r\n", "provider_stream_content_type"),
            (b"Content-Type: text/plain; charset=(comment)utf-8\r\n", [created, completed], b"0\r\n\r\n",
             "provider_stream_content_type"),
            (b"Content-Type: application/json\r\n", [created, completed], b"0\r\n\r\n",
             "provider_stream_content_type"),
            (plain, [b'{"type":"response.created"}\n'], b"0\r\n\r\n", "provider_stream_content_type"),
            (plain, [b"<html>\n"], b"0\r\n\r\n", "provider_stream_content_type"),
            (plain, [prefix, b"<sensitive canary>\n", created, completed], b"0\r\n\r\n",
             "provider_stream_event_type"),
            (plain, [created, completed], b"0\r\n", "provider_network_error"),
        ):
            wire = _sse_chunks(parts, suffix).replace(standard, headers, 1)
            with (self.subTest(headers=headers, failure=failure_code), self.response(wire),
                  self.assertRaises(StreamFailure) as failure, OpenAITransport().responses(
                      BODY, "synthetic-access", Cancellation(time.monotonic() + 2), lambda write: write(),
                      inspect_media=True, observe_media=lambda category: None,
                  ) as events):
                for event in events:
                    self.assertNotEqual(event["type"], "response.completed")
            self.assertEqual(failure.exception.code, failure_code)
            self.assertNotIn("sensitive canary", failure.exception.describe())
            if failure_code == "provider_network_error":
                self.assertEqual(failure.exception.evidence.raw_bytes, len(created) + len(completed))

    def test_worker_response_keeps_media_probe_disabled(self):
        from oc_openai.cli import Approval, Reason, RouteUnavailable, Stage
        from oc_openai.exposure import ExposureLedger, Phase
        from oc_openai.live import WorkstationBackend, _slot
        from test_openai_live import FakeConnection, SELECTION_EPOCH, fake_worker

        wire = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\ndata"
        with tempfile.TemporaryDirectory() as scratch:
            state = Path(scratch)
            connection = FakeConnection(state)
            ledger = ExposureLedger(state)
            backend = WorkstationBackend(connection, ledger, label="fixture", selection_epoch=SELECTION_EPOCH,
                                         worker=fake_worker, placement_qualified=True)
            approval = Approval("1" * 32, backend.connection(), Stage.WORKER)
            proposal = _slot(approval, Phase.ORCHESTRATOR)
            ledger.reserve(proposal)
            ledger.settle(proposal, 3, 7)

            def route(binding, request_body, before_send, **options):
                self.assertNotIn("inspect_media", options)

                def dispatch(write):
                    before_send()
                    return write()
                return OpenAITransport().responses(
                    request_body, "synthetic-access", Cancellation(time.monotonic() + 2), dispatch,
                )

            with (self.response(wire), patch.object(connection, "responses", route),
                  patch.object(_StrictResponse, "read1") as read, self.assertRaises(RouteUnavailable) as failure):
                backend.prove(approval)
            self.assertIs(failure.exception.reason, Reason.PROVIDER_STREAM_CONTENT_TYPE)
            read.assert_not_called()

    def test_stream_diagnostics_are_specific_and_never_release_failed_completion(self):
        from oc_openai.acceptance import run_attended
        from oc_openai.exposure import ExposureLedger
        from oc_openai.live import WorkstationBackend
        from test_openai_live import FakeConnection, Terminal, SELECTION_EPOCH, proposal_events

        canary = b"must-not-appear-in-terminal"
        created, completed = [b"data: " + json.dumps(event).encode("ascii") + b"\n\n"
                              for event in proposal_events()]
        done = b"data: [DONE]\n\n"
        stream = created + completed
        cases = [
            ("control", stream + done, "", {}, 0),
            ("content type", stream, "unexpected event-stream content type.", {}, 0),
            ("short line", stream + b"data: " + canary, "ended before a line, event, or HTTP body was complete.", {}, 0),
            ("open event", stream + b"data: " + canary + b"\n",
             "ended before a line, event, or HTTP body was complete.", {}, 0),
            ("short body", stream, "ended before a line, event, or HTTP body was complete.", {}, 1),
            ("bytes", stream, "exceeded its byte, line, or event limit.", {"MAX_STREAM": len(stream) - 1}, 0),
            ("line", stream, "exceeded its byte, line, or event limit.", {"MAX_LINE": len(completed) - 3}, 0),
            ("events", stream, "exceeded its byte, line, or event limit.", {"MAX_EVENTS": 1}, 0),
            ("invalid JSON", created + b"data: " + canary + b"\n\n", "contained invalid JSON.", {}, 0),
            ("missing type", created + b"data: {}\n\n", "had a missing, repeated, or conflicting event type.", {}, 0),
            ("conflicting type", created + b"event: " + canary + b"\n" + completed,
             "had a missing, repeated, or conflicting event type.", {}, 0),
            ("named terminator", stream + b"event: " + canary + b"\n" + done, "sent a named [DONE] terminator.", {}, 0),
            ("extra event", stream + created, "sent additional data after a terminal event.", {}, 0),
            ("open named event", stream + b"event: response.failed\n",
             "sent additional data after a terminal event.", {}, 0),
            ("named event without data", stream + b"event: response.failed\n\n",
             "sent additional data after a terminal event.", {}, 0),
            ("suffix", stream + done + b"retry: " + canary + b"\n", "sent additional data after a terminal event.", {}, 0),
        ]
        for name, body, message, limits, extra in cases:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as scratch:
                state = Path(scratch)
                connection = FakeConnection(state)
                backend = WorkstationBackend(connection, ExposureLedger(state), label="fixture",
                                             selection_epoch=SELECTION_EPOCH, worker=object(),
                                             placement_qualified=True)
                terminal = Terminal(True, False)
                delivered = []

                @contextlib.contextmanager
                def route(binding, request_body, before_send, **options):
                    def dispatch(write):
                        before_send()
                        return write()

                    def observe(events):
                        for event in events:
                            delivered.append(event["type"])
                            yield event

                    with OpenAITransport().responses(
                        request_body, "synthetic-workstation-access", Cancellation(time.monotonic() + 2), dispatch,
                    ) as events:
                        yield observe(events)

                media_type = canary if name == "content type" else b"text/event-stream"
                wire = (b"HTTP/1.1 200 OK\r\nContent-Type: " + media_type
                        + f"\r\nContent-Length: {len(body) + extra}\r\n\r\n".encode("ascii") + body)
                with (self.response(wire), patch.object(connection, "responses", route),
                      patch.multiple("oc_openai.responses", **limits) if limits else contextlib.nullcontext()):
                    self.assertEqual(run_attended(terminal, backend_factory=lambda: backend), 1)
                self.assertNotIn(canary.decode(), "\n".join(terminal.output))
                rows = json.loads((state / "exposure.json").read_text())
                self.assertEqual(len(rows), 1)
                if message:
                    self.assertNotIn("response.completed", delivered)
                    self.assertTrue(terminal.output[-1].startswith("Workstation proposal: "))
                    self.assertTrue(terminal.output[-1].endswith(message), terminal.output)
                    self.assertIsNone(rows[0]["actual"])
                else:
                    self.assertEqual(delivered, ["response.created", "response.completed"])
                    self.assertEqual(rows[0]["actual"], [3, 7])
                    self.assertIn("Start one local worker and authorize up to two requests?", terminal.output)

    def test_empty_revoke_requires_complete_headers_and_body_framing(self):
        def revoke():
            return OpenAITransport().json(
                AUTH_HOST, "/api/accounts/oauth/revoke", body=b"token=inert", revocation=True,
                cancellation=Cancellation(time.monotonic() + 2), dispatch=lambda write: write())

        header = b"HTTP/1.1 200 OK\r\n"
        for body in (b"Content-Length: 1\r\n\r\n",
                     b"Content-Length: 0\r\n",
                     b"Transfer-Encoding: chunked\r\n\r\n0\r\n"):
            with self.subTest(body=body), self.response(header + body, AUTH_HOST):
                with self.assertRaises(ConnectionError):
                    revoke()
        for body in (b"Content-Length: 0\r\n\r\n",
                     b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"):
            with self.subTest(body=body), self.response(header + body, AUTH_HOST):
                self.assertEqual(revoke(), (200, {}))

    def test_redirect_never_followed_and_opaque_error_is_redacted(self):
        values = (
            (b"HTTP/1.1 307 Temporary Redirect\r\nLocation: https://other.invalid/\r\n\r\n",
             "invalid_provider_http"),
            (b'HTTP/1.1 403 Forbidden\r\n\r\n{"detail":"private-account-marker"}',
             "chatgpt_access_refused"),
        )
        for wire, expected in values:
            with self.subTest(expected=expected), self.response(wire):
                with self.assertRaises(ConnectionError) as error, self.streams():
                    self.fail("unauthorized response opened")
                self.assertEqual(error.exception.code, expected)

    def test_no_generic_destination_or_bearer_on_auth_origin(self):
        transport = OpenAITransport()
        with patch("oc_openai.responses._connect") as connect:
            for host, path in (("fixture.invalid", TOKEN), (AUTH_HOST, TOKEN)):
                cancel = Cancellation(time.monotonic() + 2)
                with self.subTest(host=host), self.assertRaises(ConnectionError):
                    transport.json(host, path, bearer="secret", body=b"grant_type=refresh_token",
                                   cancellation=cancel,
                                   dispatch=lambda write: write())
            connect.assert_not_called()


class IdentityTests(unittest.TestCase):
    @unittest.skipUnless(importlib.util.find_spec("jwt"), "reviewed PyJWT prerequisite unavailable")
    def test_verify_canonical_signature_and_reject_wrong_claims_and_algorithm(self):
        import jwt
        from cryptography.hazmat.primitives.asymmetric import rsa
        from jwt.algorithms import RSAAlgorithm

        import json
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        key = json.loads(RSAAlgorithm.to_jwk(private.public_key()))
        key.update(kid="test-key", alg="RS256", use="sig")
        keys = {"keys": [key]}
        now = int(time.time())
        claims = {"iss": ISSUER, "sub": "fixture-only-subject", "aud": ["oaiapp_test"],
                  "exp": now + 120, "iat": now, "nonce": "test-nonce"}
        verifier = IDTokenVerifier()

        def token(value, signing=private, algorithm="RS256"):
            return jwt.encode(value, signing, algorithm=algorithm, headers={"kid": "test-key"})

        self.assertEqual(verifier.verify(token(claims), keys, "oaiapp_test", "test-nonce"),
                         "fixture-only-subject")
        invalid = [
            token({**claims, "aud": ["oaiapp_other"]}),
            token({**claims, "iss": "https://fixture.invalid"}),
            token({**claims, "nonce": "wrong"}),
            token({**claims, "exp": now - 60}),
            token(claims, signing=b"x" * 32, algorithm="HS256"),
            token(claims, signing=rsa.generate_private_key(public_exponent=65537, key_size=2048)),
        ]
        for index, encoded in enumerate(invalid):
            with self.subTest(index=index), self.assertRaises(ConnectionError):
                verifier.verify(encoded, keys, "oaiapp_test", "test-nonce")

    def test_missing_verifier_dependency_fails_closed(self):
        with patch.dict("sys.modules", {"jwt": None}), self.assertRaises(ConnectionError) as caught:
            IDTokenVerifier().preflight()
        self.assertEqual(caught.exception.code, "openai_jose_prerequisite_missing")


class _Loopback:
    """A listening loopback socket that accepts one connection and closes it."""

    def __init__(self, test):
        self.server = socket.create_server(("127.0.0.1", 0))
        test.addCleanup(self.server.close)
        self.address = self.server.getsockname()
        self.thread = threading.Thread(target=self._accept, daemon=True)
        self.thread.start()
        test.addCleanup(self.thread.join, 3)

    def _accept(self):
        self.server.settimeout(3)
        with contextlib.suppress(OSError):
            peer, _ = self.server.accept()
            peer.close()


class TransportEdgeTests(unittest.TestCase):
    """Network and framing refusals reached without any connection beyond loopback."""

    def cancellation(self, seconds=5):
        return Cancellation(time.monotonic() + seconds)

    def test_limits_and_request_bodies_are_bounded(self):
        from oc_openai.responses import MAX_JSON, StreamLimits, encode_responses_body

        for values in ((0, 1, 1, 1, 1), (1, 1, 1, 1, True), (1, 1, 1, 1.0, 1)):
            with self.subTest(values=values), self.assertRaises(ValueError):
                StreamLimits(*values)
        for body in ({"x": float("nan")}, {"x": object()}):
            with self.subTest(body=body), self.assertRaisesRegex(ConnectionError, "invalid_responses_body"):
                encode_responses_body(body)
        with patch("oc_openai.responses._connect") as connect:
            with self.assertRaisesRegex(ConnectionError, "provider_request_too_large"):
                OpenAITransport().json(AUTH_HOST, TOKEN, cancellation=self.cancellation(),
                                       dispatch=lambda write: write(), body=b"x" * (MAX_JSON + 1))
        connect.assert_not_called()

    def test_resolution_returns_at_most_eight_addresses_or_fails_closed(self):
        from oc_openai import responses

        address = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 9))
        with patch.object(responses.socket, "getaddrinfo", return_value=[address] * 10):
            self.assertEqual(len(responses._address_list("api.invalid", self.cancellation())), 8)
        for outcome in ([], OSError("no such host")):
            with self.subTest(outcome=outcome), patch.object(responses.socket, "getaddrinfo", side_effect=[outcome]
                                                              if isinstance(outcome, list) else outcome):
                with self.assertRaisesRegex(ConnectionError, "provider_network_error"):
                    responses._address_list("api.invalid", self.cancellation())
        release = threading.Event()
        self.addCleanup(release.set)

        def stalled(*args, **kwargs):
            release.wait(5)
            return [address]

        with patch.object(responses.socket, "getaddrinfo", side_effect=stalled), \
                patch.object(responses, "IO_TIMEOUT", 1):
            with self.assertRaisesRegex(ConnectionError, "provider_network_error"):
                responses._address_list("api.invalid", self.cancellation())
        with patch.object(responses.socket, "getaddrinfo", side_effect=stalled):
            with self.assertRaisesRegex(ConnectionError, "openai_operation_timed_out"):
                responses._address_list("api.invalid", self.cancellation(0.15))

    def test_connect_tries_each_address_and_returns_only_a_completed_handshake(self):
        from oc_openai import responses

        closed = socket.create_server(("127.0.0.1", 0))
        refused = closed.getsockname()
        closed.close()
        loopback = _Loopback(self)
        handshakes = []

        class Wrapped:
            def __init__(self, plain, fail):
                self.plain, self.fail, self.closed = plain, fail, False

            def do_handshake(self):
                handshakes.append(self.fail)
                if self.fail:
                    raise ssl.SSLError("handshake failed")

            def close(self):
                self.closed = True

        class Context:
            minimum_version = None

            def __init__(self, fail):
                self.fail = fail

            def wrap_socket(self, plain, **options):
                self.options = options
                return Wrapped(plain, self.fail)

        entry = lambda address: (socket.AF_INET, socket.SOCK_STREAM, 6, "", address)
        with patch.object(responses, "_address_list", return_value=[entry(refused), entry(loopback.address)]), \
                patch.object(responses.ssl, "create_default_context", return_value=Context(False)) as context:
            sock = responses._connect("api.openai.com", self.cancellation())
        self.assertIsInstance(sock, Wrapped)
        self.assertEqual(context.return_value.options["server_hostname"], "api.openai.com")
        self.assertIs(context.return_value.minimum_version, ssl.TLSVersion.TLSv1_2)
        loopback = _Loopback(self)
        with patch.object(responses, "_address_list", return_value=[entry(loopback.address)]), \
                patch.object(responses.ssl, "create_default_context", return_value=Context(True)):
            with self.assertRaisesRegex(ConnectionError, "provider_network_error"):
                responses._connect("api.openai.com", self.cancellation())
        self.assertEqual(handshakes, [False, True])

    def test_json_bodies_must_be_bounded_complete_objects(self):
        from types import SimpleNamespace
        from oc_openai.responses import _read_json

        cases = (
            (SimpleNamespace(length=None, read=lambda size: b"{" * size), "provider_response_too_large"),
            (SimpleNamespace(length=7, read=lambda size: b"{}"), "invalid_provider_http"),
            (SimpleNamespace(length=None, read=lambda size: b"[]"), "invalid_provider_json"),
        )
        for response, code in cases:
            with self.subTest(code=code), self.assertRaisesRegex(ConnectionError, code):
                _read_json(response, max_json=16)

    def test_kept_response_reader_is_closed_with_the_response(self):
        import io
        from oc_openai.responses import _HeaderReader

        stream = io.BytesIO(b"")
        _HeaderReader(stream).close()
        self.assertTrue(stream.closed)

        class Sock:
            def __init__(self):
                self.stream = io.BytesIO(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")

            def makefile(self, mode):
                return self.stream

        sock = Sock()
        response = _StrictResponse(sock, method="POST", keep_fp=True)
        response.begin()
        self.assertEqual(response.read(), b"")
        self.assertIsNone(response.fp)
        self.assertFalse(sock.stream.closed)
        response.close()
        self.assertTrue(sock.stream.closed)

    def test_media_type_and_prefix_classification_are_exact(self):
        import io
        from oc_openai.responses import _StreamEvidence, _classify_prefix, _fallback_media_allowed, _media_shape

        def headers(value):
            return http.client.parse_headers(io.BytesIO(f"Content-Type: {value}\r\n\r\n".encode("ascii")))

        self.assertEqual(_media_shape(headers("text/event-stream; charset=utf-8")), ("one", "sse"))
        for value in ("text/event-stream x", "text/event-stream; charset=utf-8; Charset=utf-8"):
            with self.subTest(value=value):
                self.assertEqual(_media_shape(headers(value)), ("one", "ambiguous"))
        self.assertEqual(_classify_prefix(b"hello"), "other")
        evidence = _StreamEvidence(prefix_shape="sse-like", media_fields="none", media="missing")
        self.assertTrue(_fallback_media_allowed(evidence, allow_missing_media=True, observe_media=None))
        evidence.media = "plain"
        self.assertFalse(_fallback_media_allowed(evidence, allow_missing_media=True, observe_media=None))

    def test_sse_lines_and_frames_outside_the_strict_grammar_are_refused(self):
        from oc_openai.responses import (
            INTERACTIVE_STREAM_LIMITS, _SseParser, _StreamEvidence, _decode_sse_frame, _split_sse_block,
        )

        with self.assertRaisesRegex(ConnectionError, "provider_stream_limit"):
            _split_sse_block(b"x" * 10, bytearray(), False, 5)
        with self.assertRaisesRegex(ConnectionError, "provider_stream_event_type"):
            _decode_sse_frame(b'{"type": "\\ud800"}', b"other", _StreamEvidence())

        def parser():
            return _SseParser(_StreamEvidence(), INTERACTIVE_STREAM_LIMITS, b"", self.cancellation(),
                              strict_terminal=True)

        early_done = parser()
        early_done.feed(b"data: [DONE]")
        with self.assertRaisesRegex(ConnectionError, "provider_stream_incomplete"):
            early_done.feed(b"")
        for line in (b"id: 7", b"event: response.created"):
            with self.subTest(line=line):
                finished = parser()
                for part in (b'data: {"type": "response.completed", "response": {}}', b""):
                    finished.feed(part)
                self.assertIsNotNone(finished.completed)
                with self.assertRaisesRegex(ConnectionError, "provider_stream_after_terminal"):
                    finished.feed(line)

    def test_tls_close_must_be_a_clean_empty_shutdown(self):
        from types import SimpleNamespace
        from oc_openai.responses import INTERACTIVE_STREAM_LIMITS, _StreamEvidence, _verify_tls_close

        # The socket is never connected; it only has to be a real SSLSocket.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.check_hostname = False
        plain, other = socket.socketpair()
        self.addCleanup(other.close)
        tls = context.wrap_socket(plain, do_handshake_on_connect=False)
        self.addCleanup(tls.close)

        def reader(outcome):
            def read(size):
                if isinstance(outcome, BaseException):
                    raise outcome
                return outcome
            return SimpleNamespace(read=read)

        cases = (
            (SimpleNamespace(_oc_sock=plain, fp=reader(b"")), "error", "provider_network_error"),
            (SimpleNamespace(_oc_sock=tls, fp=None), "error", "provider_network_error"),
            (SimpleNamespace(_oc_sock=tls, _oc_fp=reader(TimeoutError())), "timeout", "provider_tls_close_timeout"),
            (SimpleNamespace(_oc_sock=tls, _oc_fp=reader(ssl.SSLEOFError())), "abrupt_eof", "provider_network_error"),
            (SimpleNamespace(_oc_sock=tls, _oc_fp=reader(OSError())), "error", "provider_network_error"),
            (SimpleNamespace(_oc_sock=tls, _oc_fp=reader(b"x")), "trailing_bytes", "provider_stream_after_terminal"),
        )
        for response, close, code in cases:
            with self.subTest(close=close, code=code):
                evidence = _StreamEvidence()
                with self.assertRaisesRegex(ConnectionError, code):
                    _verify_tls_close(response, INTERACTIVE_STREAM_LIMITS, evidence)
                self.assertEqual(evidence.tls_close, close)
        evidence = _StreamEvidence()
        _verify_tls_close(SimpleNamespace(_oc_sock=tls, fp=reader(b"")), INTERACTIVE_STREAM_LIMITS, evidence)
        self.assertEqual(evidence.tls_close, "clean")

    def test_stream_end_requires_done_and_a_framed_or_closed_body(self):
        from types import SimpleNamespace
        from oc_openai.responses import (
            INTERACTIVE_STREAM_LIMITS, _SseParser, _StreamEvidence, _events, _finalize_stream,
        )

        parser = _SseParser(_StreamEvidence(), INTERACTIVE_STREAM_LIMITS, b"", self.cancellation())
        with self.assertRaisesRegex(ConnectionError, "provider_stream_incomplete"):
            _finalize_stream(None, parser, _StreamEvidence(), INTERACTIVE_STREAM_LIMITS,
                             require_done=True, require_tls_close=False, strict_terminal=False)
        with self.assertRaisesRegex(ConnectionError, "provider_network_error"):
            _finalize_stream(SimpleNamespace(), parser, _StreamEvidence(), INTERACTIVE_STREAM_LIMITS,
                             require_done=False, require_tls_close=True, strict_terminal=False)
        evidence = _StreamEvidence()
        unframed = SimpleNamespace(chunked=False, length=None)
        with self.assertRaisesRegex(ConnectionError, "provider_stream_incomplete"):
            next(_events(unframed, self.cancellation(), evidence, require_tls_close=True))
        self.assertEqual(evidence.tls_close, "not_reached")

    def test_an_unsent_request_is_uncertain_and_an_error_body_failure_is_kept(self):
        from oc_openai import responses

        local, peer = socket.socketpair()
        self.addCleanup(peer.close)

        def connect(host, cancellation):
            cancellation.attach(local)
            return local

        with patch.object(responses, "_connect", connect):
            with self.assertRaisesRegex(ConnectionError, "provider_send_uncertain"):
                with OpenAITransport().responses(BODY, "token", self.cancellation(), lambda write: 0):
                    self.fail("a response was read without a send")
        wire = b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 10\r\n\r\nabc"
        with WireTests.response(self, wire):
            with self.assertRaisesRegex(ConnectionError, "invalid_provider_http"):
                with OpenAITransport().responses(BODY, "token", self.cancellation(), lambda write: write()):
                    self.fail("an error status was accepted")

    def test_chunk_sizes_and_trailers_are_bounded(self):
        cases = (
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
            _sse_chunks([], suffix=b"0\r\n" + b"X-Trailer: x\r\n" * 101 + b"\r\n"),
        )
        for wire in cases:
            with self.subTest(wire=wire[-24:]), WireTests.response(self, wire):
                with self.assertRaisesRegex(ConnectionError, "provider_network_error"):
                    with OpenAITransport().responses(BODY, "token", self.cancellation(), lambda w: w()) as events:
                        list(events)


class StreamBranchTests(unittest.TestCase):
    """Stream paths that end without a completion, an observer or a clean framing."""

    def cancellation(self):
        return Cancellation(time.monotonic() + 5)

    def run_stream(self, wire, **options):
        with WireTests.response(self, wire):
            with OpenAITransport().responses(BODY, "token", self.cancellation(), lambda w: w(), **options) as events:
                return list(events)

    def test_a_stream_without_a_completion_yields_only_its_frames(self):
        frames = self.run_stream(_sse_chunks([b'data: {"type": "response.created"}\n\n']))
        self.assertEqual(frames, [{"type": "response.created"}])

    def test_a_chunk_longer_than_one_read_is_read_in_parts(self):
        padding = "x" * 20000
        event = b'data: {"type": "response.created", "padding": "' + padding.encode() + b'"}\n\n'
        frames = self.run_stream(_sse_chunks([event]))
        self.assertEqual(frames, [{"type": "response.created", "padding": padding}])

    def test_a_chunk_without_its_delimiter_is_refused(self):
        wire = (b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n"
                b"5\r\ndata:XX0\r\n\r\n")
        with self.assertRaisesRegex(ConnectionError, "provider_network_error"):
            self.run_stream(wire)

    def test_a_framed_stream_still_needs_a_clean_tls_close(self):
        wire = _sse_chunks([b'data: {"type": "response.created"}\n\n'])
        with self.assertRaises(ConnectionError) as caught:
            self.run_stream(wire, require_tls_close=True)
        self.assertEqual(caught.exception.code, "provider_network_error")

    def test_a_missing_media_type_with_an_sse_prefix_streams_without_an_observer(self):
        from types import SimpleNamespace
        import io
        from oc_openai.responses import _StreamEvidence, _resolve_stream_prefix

        blocks = [b'data: {"type": "response.created"}\n']
        response = SimpleNamespace(
            headers=http.client.parse_headers(io.BytesIO(b"\r\n")),
            read1=lambda size: blocks.pop(0) if blocks else b"", isclosed=lambda: False, length=None,
        )
        evidence = _StreamEvidence()
        prefix = _resolve_stream_prefix(response, self.cancellation(), evidence, inspect_media=False,
                                        observe_media=None, allow_missing_media=True)
        self.assertTrue(prefix.startswith(b"data:"))
        self.assertEqual((evidence.media_fields, evidence.media), ("none", "missing"))

    def test_an_ambiguous_prefix_cut_short_is_inconclusive(self):
        from types import SimpleNamespace
        from oc_openai.responses import _StreamEvidence, _inspect_prefix

        blocks = [b"da", b""]
        response = SimpleNamespace(read1=lambda size: blocks.pop(0), isclosed=lambda: True, length=None)
        evidence = _StreamEvidence()
        self.assertIsNone(_inspect_prefix(response, self.cancellation(), evidence))
        self.assertEqual((evidence.prefix_shape, evidence.prefix_bytes), ("inconclusive", 2))

    def test_a_reader_replaced_during_header_parsing_is_kept(self):
        import io

        class Sock:
            def makefile(self, mode):
                return io.BytesIO(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")

        def replacing_begin(response):
            response.fp = None

        response = _StrictResponse(Sock(), method="POST")
        with patch.object(http.client.HTTPResponse, "begin", replacing_begin):
            response.begin()
        self.assertIsNone(response.fp)

    def test_structured_reasoning_effort_refusal_classification(self):
        from oc_openai.responses import response_error

        for status in (400, 403):
            for code in (
                "subscription_sharing_unsupported_capability",
                "unsupported_value",
                "invalid_value",
            ):
                with self.subTest(status=status, code=code):
                    self.assertEqual(
                        response_error(
                            status,
                            {"error": {"code": code, "param": "reasoning.effort", "message": "raw secret"}},
                            requested_effort="max",
                        ),
                        "chatgpt_reasoning_effort_unsupported",
                    )
        # Missing param, wrong param, message-only text, or request without reasoning.effort keep existing behavior.
        self.assertEqual(
            response_error(
                400,
                {"error": {"code": "subscription_sharing_unsupported_capability", "message": "reasoning.effort max"}},
                requested_effort="max",
            ),
            "chatgpt_request_unsupported",
        )
        self.assertEqual(
            response_error(
                400,
                {"error": {"code": "unsupported_value", "param": "model", "message": "reasoning.effort"}},
                requested_effort="max",
            ),
            "provider_response_failed",
        )
        self.assertEqual(
            response_error(
                403,
                {"error": {"code": "unsupported_value", "param": "reasoning.effort"}},
                requested_effort=None,
            ),
            "chatgpt_access_refused",
        )

    def test_only_the_exact_code_for_a_too_long_conversation_has_its_own_error(self):
        from oc_openai.responses import response_error

        code = "context_length_exceeded"
        self.assertEqual(response_error(400, {"error": {"code": code, "message": "raw"}}), "chatgpt_context_too_long")
        for status, body, today in (
            (400, {"error": {"code": "other", "message": code}}, "provider_response_failed"),
            (400, {"error": {"code": [code]}}, "provider_response_failed"),
            (400, {"error": {"type": code, "param": code}}, "provider_response_failed"),
            (400, {"error": code}, "provider_response_failed"),
            (400, {"code": code}, "provider_response_failed"),
            (401, {"error": {"code": code}}, "chatgpt_auth_rejected"),
            (403, {"error": {"code": code}}, "chatgpt_access_refused"),
            (413, {"error": {"code": code}}, "provider_response_failed"),
            (500, {"error": {"code": code}}, "provider_response_failed"),
            (503, {"error": {"code": code}}, "chatgpt_unavailable"),
        ):
            with self.subTest(status=status, body=body):
                self.assertEqual(response_error(status, body), today)

    def test_interactive_silent_read_survives_slice_pause_and_cancels_under_one_second(self):
        from oc_openai import responses
        from oc_openai.responses import INTERACTIVE_STREAM_LIMITS, IO_TIMEOUT, StreamLimits

        self.assertEqual(IO_TIMEOUT, 10)
        self.assertEqual(INTERACTIVE_STREAM_LIMITS.io_timeout, 180)

        # 1) Silent pause exceeding the 0.25 s read slice completes cleanly under interactive limits.
        local, peer = socket.socketpair()
        self.addCleanup(peer.close)

        def delayed_server():
            peer.recv(4096)
            time.sleep(0.45)
            peer.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n"
            )
            time.sleep(0.45)
            chunk = b'data: {"type":"response.created"}\n\n'
            peer.sendall(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n0\r\n\r\n")
            peer.close()

        t = threading.Thread(target=delayed_server, daemon=True)
        t.start()
        with patch.object(responses, "_connect", lambda host, c: (c.attach(local), local)[1]):
            with OpenAITransport().responses(
                BODY, "token", Cancellation(time.monotonic() + 10), lambda w: w(),
                limits=INTERACTIVE_STREAM_LIMITS,
            ) as events:
                items = list(events)
        t.join(2)
        self.assertEqual(items, [{"type": "response.created"}])

        # 2) Stopped event and explicit cancel both unblock a 180 s silent read in < 1.0 s.
        for mode, expected_code in (("stopped", "openai_operation_cancelled"), ("cancel", "connection_retired")):
            with self.subTest(mode=mode):
                s_local, s_peer = socket.socketpair()
                self.addCleanup(s_peer.close)
                stopped = threading.Event()
                cancellation = Cancellation(time.monotonic() + 180, stopped=stopped)

                def trigger():
                    s_peer.recv(4096)
                    time.sleep(0.15)
                    if mode == "stopped":
                        stopped.set()
                    else:
                        cancellation.cancel()

                t_trig = threading.Thread(target=trigger, daemon=True)
                t_trig.start()
                started = time.monotonic()
                with patch.object(responses, "_connect", lambda host, c: (c.attach(s_local), s_local)[1]):
                    with self.assertRaises(ConnectionError) as caught:
                        with OpenAITransport().responses(
                            BODY, "token", cancellation, lambda w: w(),
                            limits=INTERACTIVE_STREAM_LIMITS,
                        ) as events:
                            list(events)
                elapsed = time.monotonic() - started
                t_trig.join(2)
                self.assertEqual(caught.exception.code, expected_code)
                self.assertLess(elapsed, 1.0)

        # 3) Turn deadline clamp aborts a 180 s silent read immediately at the turn deadline.
        d_local, d_peer = socket.socketpair()
        self.addCleanup(d_peer.close)
        t_drain = threading.Thread(target=lambda: d_peer.recv(4096), daemon=True)
        t_drain.start()
        started = time.monotonic()
        with patch.object(responses, "_connect", lambda host, c: (c.attach(d_local), d_local)[1]):
            with self.assertRaises(ConnectionError) as caught:
                with OpenAITransport().responses(
                    BODY, "token", Cancellation(time.monotonic() + 0.35), lambda w: w(),
                    limits=StreamLimits(1024 * 1024, 1024 * 1024, 65536, 64, 180),
                ) as events:
                    list(events)
        elapsed = time.monotonic() - started
        t_drain.join(2)
        self.assertEqual(caught.exception.code, "openai_operation_timed_out")
        self.assertLess(elapsed, 1.0)

    def test_expired_cancel_wakes_reader_without_retiring_and_cancellable_reader_edge_behaviors(self):
        from types import SimpleNamespace
        from oc_openai.responses import (
            INTERACTIVE_STREAM_LIMITS,
            Cancellation,
            _CancellableRawReader,
            _StreamEvidence,
            _inspect_prefix,
            _verify_tls_close,
        )

        # 1. Expiry cancellation (expired=True) shuts down the attached socket without setting
        #    cancellation.event, so a blocked reader reports timeout rather than connection_retired.
        s_local, s_peer = socket.socketpair()
        self.addCleanup(s_local.close)
        self.addCleanup(s_peer.close)
        c_exp = Cancellation(time.monotonic() + 10.0)
        c_exp.attach(s_local)
        c_exp.cancel(expired=True)
        self.assertFalse(c_exp.event.is_set())
        s_peer.settimeout(1.0)
        self.assertEqual(s_peer.recv(1), b"")

        # 2. _CancellableRawReader.readinto immediately raises TimeoutError when already cancelled
        #    before starting the next chunk read.
        stop_ev = threading.Event()
        stop_ev.set()
        c_stopped = Cancellation(time.monotonic() + 10.0, stop_ev)
        r_local, r_peer = socket.socketpair()
        self.addCleanup(r_local.close)
        self.addCleanup(r_peer.close)
        raw_r = _CancellableRawReader(r_local, c_stopped, 10.0)
        with self.assertRaises(TimeoutError):
            raw_r.readinto(bytearray(16))

        # 3. _inspect_prefix stops cleanly and returns None when the deadline passes while prefix bytes arrive.
        c_mid = Cancellation(time.monotonic() + 0.02)

        class _ExpiringPrefixResponse:
            length = None
            def read1(self, n):
                del n
                time.sleep(0.04)
                return b"event: "
            def isclosed(self):
                return False

        ev_prefix = _StreamEvidence()
        self.assertIsNone(_inspect_prefix(_ExpiringPrefixResponse(), c_mid, ev_prefix))
        self.assertEqual(ev_prefix.prefix_shape, "inconclusive")
        self.assertEqual(ev_prefix.prefix_bytes, len(b"event: "))

        # 4. _verify_tls_close clamps _CancellableRawReader.idle_timeout from 180 s down to close_timeout (5 s).
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname = False
        plain, other = socket.socketpair()
        self.addCleanup(other.close)
        tls = ctx.wrap_socket(plain, do_handshake_on_connect=False)
        self.addCleanup(tls.close)
        c_ok = Cancellation(time.monotonic() + 30.0)
        raw_tls = _CancellableRawReader(tls, c_ok, INTERACTIVE_STREAM_LIMITS.io_timeout)
        self.assertEqual(raw_tls.idle_timeout, 180.0)
        ev_tls = _StreamEvidence()
        _verify_tls_close(
            SimpleNamespace(_oc_sock=tls, _oc_fp=SimpleNamespace(read=lambda _n: b""), _oc_raw_reader=raw_tls),
            INTERACTIVE_STREAM_LIMITS,
            ev_tls,
        )
        self.assertEqual(ev_tls.tls_close, "clean")
        self.assertEqual(raw_tls.idle_timeout, 5.0)


if __name__ == "__main__":
    unittest.main()
