"""Exercise Google route framing, resolution and authority with fake sockets."""

import base64
from collections import deque
from inspect import getclosurevars
import os
import socket
import ssl
from threading import Event, Thread
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_google import metadata_destination as destination
from oc_google.auth_offer import CLIENT_ID
from oc_google.token_diagnostic import TokenStage


BEARER = b"Bearer synthetic-access"
BASIC = b"Basic " + base64.b64encode(CLIENT_ID.encode("ascii") + b":synthetic-secret")
IPV4 = ("8.8.8.8", 443)
IPV6 = ("2001:4860:4860::8888", 443, 0, 0)
JSON = b'{"fixture":true}'


def record(address=IPV4, *, family=socket.AF_INET):
    return family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", address


def response(payload=JSON, *, status=b"HTTP/1.1 200 OK", headers=()):
    return b"\r\n".join((
        status,
        b"Content-Type: application/json; charset=UTF-8",
        b"Content-Length: " + str(len(payload)).encode("ascii"),
        *headers,
    )) + b"\r\n\r\n" + payload


def chunked_response(chunks, *, transfer=b"chunked", status=b"HTTP/1.1 200 OK", headers=()):
    return b"\r\n".join((
        status,
        b"Content-Type: application/json; charset=UTF-8",
        b"Transfer-Encoding: " + transfer,
        *headers,
    )) + b"\r\n\r\n" + chunks


class FakeChannel:
    def __init__(self, *chunks):
        self.chunks = deque(chunks)
        self.close_count = 0
        self.sent = []
        self.timeout = None
        self.send_limit = None
        self.alpn = "http/1.1"
        self.connect = Mock()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close_count += 1

    def settimeout(self, timeout):
        self.timeout = timeout

    def selected_alpn_protocol(self):
        return self.alpn

    def send(self, packet):
        self.sent.append(packet)
        return len(packet) if self.send_limit is None else self.send_limit

    def recv(self, count):
        chunk = self.chunks.popleft() if self.chunks else b""
        if isinstance(chunk, Exception):
            raise chunk
        if len(chunk) > count:
            self.chunks.appendleft(chunk[count:])
        return chunk[:count]


class MetadataDestinationTest(unittest.TestCase):
    def setUp(self):
        self.raw = FakeChannel()
        self.tls = FakeChannel(response())
        self.context = Mock()
        self.context.wrap_socket.return_value = self.tls
        self.resolve = self.enterContext(patch.object(destination.socket, "getaddrinfo", return_value=[record()]))
        self.socket = self.enterContext(patch.object(destination.socket, "socket", return_value=self.raw))
        self.trust = self.enterContext(patch.object(destination, "_system_tls_context", return_value=self.context))

    def exchange(self, route=destination.MetadataRoute.USERINFO, *, authorization=BEARER, body=b"",
                 deadline=None, deliver=lambda send: send()):
        return destination.exchange(route, authorization=authorization, body=body,
                                    deadline=time.monotonic() + 1 if deadline is None else deadline,
                                    deliver=deliver)

    def test_each_literal_route_uses_exact_method_target_and_no_proxy(self):
        cases = (
            (destination.MetadataRoute.TOKEN, "oauth2.googleapis.com", b"POST /token", b"code=fixture", BASIC),
            (destination.MetadataRoute.USERINFO, "www.googleapis.com", b"GET /oauth2/v2/userinfo?fields=id", b"", BEARER),
            (destination.MetadataRoute.LOAD_CODE_ASSIST, "cloudcode-pa.googleapis.com",
             b"POST /v1internal:loadCodeAssist", b"{}", BEARER),
            (destination.MetadataRoute.FETCH_AVAILABLE_MODELS, "daily-cloudcode-pa.googleapis.com",
             b"POST /v1internal:fetchAvailableModels", b"{}", BEARER),
        )
        for route, host, target, body, auth in cases:
            with self.subTest(route=route):
                self.tls.chunks = deque([response()])
                self.tls.sent.clear()
                with patch.dict(os.environ, {"HTTPS_PROXY": "http://synthetic.invalid:7890"}):
                    self.assertEqual(self.exchange(route, authorization=auth, body=body), JSON)
                head, sent_body = self.tls.sent[0].split(b"\r\n\r\n")
                self.assertEqual(head.split(b"\r\n", 1)[0], target + b" HTTP/1.1")
                self.assertEqual(sent_body, body)
                self.assertIn(b"\r\nHost: " + host.encode(), head)
                self.assertIn(b"\r\nAuthorization: " + auth, head)
                self.assertIn(b"\r\nAccept: application/json", head)
                self.assertIn(b"\r\nAccept-Encoding: identity", head)
                self.assertIn(b"\r\nConnection: close", head)
                if body:
                    self.assertIn(b"\r\nContent-Length: " + str(len(body)).encode(), head)
                else:
                    self.assertNotIn(b"Content-Length", head)
                    self.assertNotIn(b"Content-Type", head)
                self.resolve.assert_called_with(host, 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
                self.context.wrap_socket.assert_called_with(self.raw, server_hostname=host, suppress_ragged_eofs=False)
        self.assertEqual(self.raw.close_count, 4)
        self.assertEqual(self.tls.close_count, 4)

    def test_refresh_token_post_has_no_alternate_authorization_header(self):
        self.assertEqual(self.exchange(destination.MetadataRoute.TOKEN, authorization=None, body=b"refresh=fixture"), JSON)
        head, body = self.tls.sent[0].split(b"\r\n\r\n")
        self.assertNotIn(b"Authorization:", head)
        self.assertIn(b"Content-Type: application/x-www-form-urlencoded", head)
        self.assertEqual(body, b"refresh=fixture")

    def test_unknown_route_wrong_credentials_and_request_shapes_fail_before_dns(self):
        cases = (
            ("streamGenerateContent", BEARER, b"{}"),
            (destination.MetadataRoute.USERINFO, BEARER, b"{}"),
            (destination.MetadataRoute.USERINFO, BASIC, b""),
            (destination.MetadataRoute.USERINFO, BEARER + b"\r\nX-Test: injected", b""),
            (destination.MetadataRoute.USERINFO, None, b""),
            (destination.MetadataRoute.TOKEN, BEARER, b"code=fixture"),
            (destination.MetadataRoute.TOKEN, None, b"x" * 8193),
            (destination.MetadataRoute.LOAD_CODE_ASSIST, BEARER, b""),
        )
        for route, auth, body in cases:
            with self.subTest(route=route), self.assertRaises(destination.MetadataDestinationError):
                self.exchange(route, authorization=auth, body=body)
        self.resolve.assert_not_called()
        self.socket.assert_not_called()

    def test_rejects_whole_resolution_if_any_answer_is_nonpublic_or_invalid(self):
        bad_ipv4 = ("0.0.0.0", "127.0.0.1", "10.0.0.1", "169.254.1.1", "100.64.0.1",
                    "192.0.2.1", "224.0.0.1", "240.0.0.1", "synthetic.invalid")
        bad_ipv6 = ("::", "::1", "fe80::1", "fc00::1", "::ffff:8.8.8.8", "ff02::1",
                    "2001:db8::1", "fec0::1", "2002:7f00:1::1")
        bad = [record((ip, 443)) for ip in bad_ipv4]
        bad.extend(record((ip, 443, 0, 0), family=socket.AF_INET6) for ip in bad_ipv6)
        bad.extend((record(("8.8.8.8", 80)), record(("8.8.8.8", 443), family=socket.AF_INET6),
                    record(("2001:4860:4860::8888", 443, 0, 4), family=socket.AF_INET6)))
        for answer in bad:
            self.resolve.return_value = [record(), answer]
            with self.subTest(answer=answer), self.assertRaises(destination.MetadataDestinationError):
                self.exchange()
        for answers in ([], [record()] * 33):
            self.resolve.return_value = answers
            with self.assertRaises(destination.MetadataDestinationError):
                self.exchange()
        self.socket.assert_not_called()

    def test_numeric_ipv6_connect_and_no_fallback_after_one_failed_attempt(self):
        self.resolve.return_value = [record(IPV6, family=socket.AF_INET6), record()]
        self.raw.connect.side_effect = OSError("sensitive fixture transport detail")
        with self.assertRaises(destination.MetadataDestinationError) as denied:
            self.exchange()
        self.assertNotIn("sensitive fixture", str(denied.exception))
        self.assertIsNone(denied.exception.__context__)
        self.socket.assert_called_once_with(socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        self.raw.connect.assert_called_once_with(IPV6)
        self.context.wrap_socket.assert_not_called()
        self.assertEqual(self.raw.close_count, 1)

    def test_tls_mismatch_has_no_application_write(self):
        self.context.wrap_socket.side_effect = ssl.SSLCertVerificationError("synthetic certificate")
        gate = Mock()
        with self.assertRaises(destination.MetadataDestinationError):
            self.exchange(deliver=gate)
        gate.assert_not_called()
        self.assertEqual(self.tls.sent, [])
        self.assertEqual(self.raw.close_count, 1)

    def test_dns_deadline_prevents_connect_even_if_lookup_finishes_late(self):
        release = Event()

        def slow(*_args, **_kwargs):
            release.wait(1)
            return [record()]

        self.resolve.side_effect = slow
        try:
            deadline = time.monotonic() + .03
            with self.assertRaises(destination.MetadataDestinationError):
                self.exchange(deadline=deadline)
        finally:
            release.set()
        self.socket.assert_not_called()
        self.assertEqual(self.tls.sent, [])

    def test_excessive_finite_deadline_is_rejected_before_dns(self):
        for deadline in (time.monotonic() + 3600, 1e30):
            with self.subTest(deadline=deadline), self.assertRaisesRegex(destination.MetadataDestinationError, "deadline"):
                self.exchange(deadline=deadline)
        self.resolve.assert_not_called()
        self.socket.assert_not_called()

    def test_retained_delivery_callback_releases_packet_and_tls_channel(self):
        retained = []

        def deliver(send):
            retained.append(send)
            send()

        self.assertEqual(self.exchange(deliver=deliver), JSON)
        callback, = retained
        with self.assertRaises(destination.MetadataDestinationError):
            callback()
        captured = getclosurevars(callback).nonlocals
        self.assertFalse(any(value is self.tls for value in captured.values()))
        self.assertFalse(any(isinstance(value, bytes) and BEARER in value for value in captured.values()))
        self.assertEqual(len(self.tls.sent), 1)

    def test_delivery_is_synchronous_single_use_and_does_not_retry_short_writes(self):
        stale = []
        with self.assertRaises(destination.MetadataDestinationError):
            self.exchange(deliver=stale.append)
        with self.assertRaises(destination.MetadataDestinationError):
            stale[0]()
        self.assertEqual(self.tls.sent, [])

        def double(send):
            send()
            with self.assertRaises(destination.MetadataDestinationError):
                send()

        self.assertEqual(self.exchange(deliver=double), JSON)
        self.assertEqual(len(self.tls.sent), 1)
        self.tls.send_limit = 1
        with self.assertRaisesRegex(destination.MetadataDestinationError, "write was incomplete"):
            self.exchange()
        self.assertEqual(len(self.tls.sent), 2)

    def test_timeout_preparation_cannot_bypass_final_write_authority(self):
        live = True
        sink = Mock()

        def timeout(_value):
            nonlocal live
            live = False

        def deliver(send):
            if live:
                send()

        sink.settimeout.side_effect = timeout
        deadline = time.monotonic() + 1
        with self.assertRaisesRegex(destination.MetadataDestinationError, "request was not sent"):
            destination._send_under_gate(sink, b"fixture", deadline, deliver)
        sink.settimeout.assert_called_once_with(0)
        sink.send.assert_not_called()

    def test_deadline_is_checked_again_after_durable_admission(self):
        sink = Mock()
        clock = Mock(return_value=10)

        def deliver(send):
            clock.return_value = 12
            send()

        with patch.object(destination.time, "monotonic", clock):
            with self.assertRaisesRegex(destination.MetadataDestinationError, "deadline expired"):
                destination._send_under_gate(sink, b"fixture", 11, deliver)
        sink.send.assert_not_called()

    def test_wrong_thread_cannot_invoke_owner_write(self):
        rejected = []

        def gate(send):
            def crossing():
                try:
                    send()
                except destination.MetadataDestinationError:
                    rejected.append(True)

            worker = Thread(target=crossing)
            worker.start()
            worker.join()

        with self.assertRaises(destination.MetadataDestinationError):
            self.exchange(deliver=gate)
        self.assertEqual(rejected, [True])
        self.assertEqual(self.tls.sent, [])

    def test_denies_redirect_http2_duplicate_or_ambiguous_body_and_trailing_data(self):
        invalid = (
            [response(status=b"HTTP/1.1 302 Found", headers=(b"Location: https://example.invalid",))],
            [response(status=b"HTTP/1.0 200 OK")],
            [response(headers=(b"Transfer-Encoding: chunked",))],
            [response(headers=(b"Content-Encoding: gzip",))],
            [response(headers=(b"Content-Encoding: identity", b"content-encoding: identity"))],
            [response(headers=(b"Content-Length: 15",))],
            [response(headers=(b"Content-Length : 15",))],
            [response(headers=(b"Connection: keep-alive",))],
            [response(headers=(b" Trailer: bogus",))],
            [response().replace(b"application/json", b"text/plain")],
            [response().replace(b"Content-Length: 16\r\n", b"")],
            [response()[:-1]],
            [response(), b"trailing fixture"],
            [b"x" * 8193],
            [response(payload=b"x" * 1025)],
        )
        for chunks in invalid:
            self.tls.chunks = deque(chunks)
            with self.assertRaises(destination.MetadataDestinationError):
                self.exchange()
        self.tls.alpn = "h2"
        with self.assertRaisesRegex(destination.MetadataDestinationError, "TLS protocol"):
            self.exchange()

    def test_completed_initial_token_write_observes_only_fixed_response_stages(self):
        marker = b"synthetic-reply-marker"
        route = destination.MetadataRoute.TOKEN
        cases = (
            (TokenStage.HTTP_400, [response(status=b"HTTP/1.1 400 " + marker), b"unopened"]),
            (TokenStage.HTTP_401_403, [response(status=b"HTTP/1.1 401 " + marker)]),
            (TokenStage.HTTP_401_403, [response(status=b"HTTP/1.1 403 " + marker)]),
            (TokenStage.HTTP_429, [response(status=b"HTTP/1.1 429 " + marker)]),
            (TokenStage.HTTP_5XX, [response(status=b"HTTP/1.1 599 " + marker)]),
            (TokenStage.HTTP_OTHER, [response(status=b"HTTP/1.1 418 " + marker)]),
            (TokenStage.CHUNKED, [chunked_response(b"1;x=unsupported\r\na\r\n0\r\n\r\n")]),
            (TokenStage.HEADER, [response(headers=(b"Vary: " + marker + b"\x00",))]),
            (TokenStage.DUPLICATE_HEADER, [response(headers=(b"CoNtEnT-TyPe: " + marker,))]),
            (TokenStage.FRAMING, [response()[:-1]]),
            (TokenStage.TRAILING, [response(), marker]),
            (TokenStage.TLS_EOF, [response()[:-1], ssl.SSLEOFError(marker.decode())]),
            (TokenStage.TRANSPORT, [response(), TimeoutError(marker.decode())]),
        )
        for stage, chunks in cases:
            with self.subTest(stage=stage):
                self.tls.chunks = deque(chunks)
                self.tls.sent.clear()
                observed = []
                deliver = destination._ObservedDelivery(route, lambda send: send(), observed.append)
                with self.assertRaises(destination.MetadataDestinationError) as rejected:
                    self.exchange(route, authorization=BASIC, body=b"code=fixture", deliver=deliver)
                self.assertEqual(len(self.tls.sent), 1)
                self.assertEqual(observed, [rejected.exception])
                self.assertIs(rejected.exception.token_stage, stage)
                self.assertNotIn(marker.decode(), str(rejected.exception))
                if stage is TokenStage.HTTP_400:
                    self.assertEqual(list(self.tls.chunks), [b"unopened"])

    def test_short_token_send_cannot_observe_any_response(self):
        route = destination.MetadataRoute.TOKEN
        observed = []
        deliver = destination._ObservedDelivery(route, lambda send: send(), observed.append)
        self.tls.send_limit = 1
        raw = response(status=b"HTTP/1.1 400 synthetic")
        self.tls.chunks = deque([raw])
        with self.assertRaisesRegex(destination.MetadataDestinationError, "write was incomplete"):
            self.exchange(route, authorization=BASIC, body=b"code=fixture", deliver=deliver)
        self.assertEqual(observed, [])
        self.assertEqual(list(self.tls.chunks), [raw])

    def test_bounded_identity_json_can_arrive_in_multiple_reads(self):
        wire = response(headers=(b"Content-Encoding: identity",))
        self.tls.chunks = deque(wire[pos:pos + 3] for pos in range(0, len(wire), 3))
        self.assertEqual(self.exchange(), JSON)
        self.assertGreater(self.tls.timeout, 0)

    def test_compatible_vary_chunked_and_completed_ragged_eof(self):
        marker = b"synthetic-vary-value"
        vary = (b"VaRy: " + marker, b"vary: Accept-Encoding", b"Vary: Origin")
        chunks = b"00000004\r\n" + JSON[:4] + b"\r\n0000000C\r\n" + JSON[4:] + b"\r\n00000000\r\n\r\n"
        cases = (
            ([response(headers=vary)], None),
            ([chunked_response(chunks, transfer=b" ChUnKeD ", headers=(b"Content-Encoding: IDENTITY",))], None),
            ([response()], ssl.SSLEOFError("synthetic TLS close")),
            ([chunked_response(chunks, headers=vary)], ssl.SSLEOFError("synthetic TLS close")),
        )
        for parts, eof in cases:
            with self.subTest(chunked=b"Transfer-Encoding" in parts[0], abrupt=eof is not None):
                self.tls.chunks = deque(parts if eof is None else [*parts, eof])
                self.assertEqual(self.exchange(), JSON)
                self.assertEqual(list(self.tls.chunks), [])

    def test_chunked_response_accepts_every_split_and_single_byte_reads(self):
        wire = chunked_response(b"1\r\n{\r\n2\r\n}\n\r\n0\r\n\r\n",
                                headers=(b"Vary: Origin", b"vary: Accept-Encoding"))
        for split in range(1, len(wire)):
            with self.subTest(split=split):
                self.tls.chunks = deque([wire[:split], wire[split:]])
                self.assertEqual(self.exchange(), b"{}\n")
        self.tls.chunks = deque(wire[pos:pos + 1] for pos in range(len(wire)))
        self.assertEqual(self.exchange(), b"{}\n")

    def test_non_200_still_refuses_at_status_without_another_receive(self):
        unread = b"synthetic unread response body"
        self.tls.chunks = deque([chunked_response(b"", status=b"HTTP/1.1 503 synthetic"), unread])
        with patch.object(destination, "_chunked_body") as decode:
            with self.assertRaises(destination.MetadataDestinationError) as refused:
                self.exchange()
        self.assertIs(refused.exception.token_stage, TokenStage.HTTP_5XX)
        decode.assert_not_called()
        self.assertEqual(list(self.tls.chunks), [unread])

    def test_strict_chunk_and_message_errors_never_return_data(self):
        valid = b"1\r\na\r\n0\r\n\r\n"
        invalid = (
            b"0\r\n\r\n",
            b"000000001\r\na\r\n0\r\n\r\n",
            b"g\r\na\r\n0\r\n\r\n",
            b" 1\r\na\r\n0\r\n\r\n",
            b"+1\r\na\r\n0\r\n\r\n",
            b"1;scope=synthetic\r\na\r\n0\r\n\r\n",
            b"1\na\r\n0\r\n\r\n",
            b"1\r\na\n0\r\n\r\n",
            b"1\r\na\r\n0\r\nTrailer-Field: synthetic\r\n\r\n",
            b"FFFFFFFF\r\na\r\n0\r\n\r\n",
            valid + b"0\r\n\r\n",
        )
        for index, body in enumerate((*invalid, *(valid[:pos] for pos in range(len(valid))))):
            with self.subTest(case=index):
                self.tls.chunks = deque([chunked_response(body)])
                with self.assertRaises(destination.MetadataDestinationError) as refused:
                    self.exchange()
                self.assertNotIn("synthetic", str(refused.exception))
        for headers in (
            (b"Content-Length: 1",), (b"Trailer: name",), (b"Upgrade: tls",),
            (b"tRaNsFeR-eNcOdInG: chunked",), (b"Connection: keep-alive",),
            (b"Content-Encoding: gzip",), (b"Content-Encoding: identity, identity",),
            (b"Content-Encoding: identity; x=y",), (b"Content-Encoding: ",),
            (b"Vary: synthetic\xff",), (b"Vary: x", b" Vary: y"),
        ):
            self.tls.chunks = deque([chunked_response(valid, headers=headers)])
            with self.assertRaises(destination.MetadataDestinationError):
                self.exchange()
        for coding in (b"", b"chunked, gzip", b"gzip, chunked", b"chunked; x=y", b"identity"):
            self.tls.chunks = deque([chunked_response(valid, transfer=coding)])
            with self.assertRaises(destination.MetadataDestinationError):
                self.exchange()

    def test_chunk_decoded_header_and_overhead_bounds(self):
        def parse(wire, bound):
            return destination._response(FakeChannel(wire), bound, time.monotonic() + 2)

        self.assertEqual(parse(chunked_response(b"2\r\nab\r\n1\r\nc\r\n0\r\n\r\n"), 3), b"abc")
        wire = chunked_response(b"2\r\nab\r\n1\r\nc\r\n0\r\n\r\n")
        with self.assertRaises(destination.MetadataDestinationError):
            parse(wire, 2)

        header_limit = destination._CHUNK_HEADER_LIMIT
        prefix = b"1\r\na\r\n" * (header_limit - 1)
        self.assertEqual(parse(chunked_response(prefix + b"0\r\n\r\n"), header_limit), b"a" * (header_limit - 1))
        wire = chunked_response(prefix + b"1\r\na\r\n0\r\n\r\n")
        with self.assertRaises(destination.MetadataDestinationError):
            parse(wire, header_limit)

        wire = chunked_response(b"1\r\na\r\n0\r\n\r\n")
        with patch.object(destination, "_CHUNK_OVERHEAD_LIMIT", 10):
            self.assertEqual(parse(wire, 1), b"a")
        with patch.object(destination, "_CHUNK_OVERHEAD_LIMIT", 9):
            with self.assertRaises(destination.MetadataDestinationError):
                parse(wire, 1)

    def test_only_final_receive_can_accept_ragged_eof(self):
        complete = chunked_response(b"1\r\na\r\n0\r\n\r\n")
        incomplete = complete[:-1]
        ragged = ssl.SSLEOFError("synthetic TLS close")
        for prefix in (incomplete, response()[:-1]):
            self.tls.chunks = deque([prefix, ragged])
            with self.assertRaises(destination.MetadataDestinationError):
                self.exchange()
        for wire in (complete, response()):
            self.tls.chunks = deque([wire, TimeoutError("synthetic timeout")])
            with self.assertRaises(destination.MetadataDestinationError):
                self.exchange()
            self.tls.chunks = deque([wire, ssl.SSLError("synthetic TLS failure")])
            with self.assertRaises(destination.MetadataDestinationError):
                self.exchange()
            self.tls.chunks = deque([wire, b"x", ragged])
            with self.assertRaises(destination.MetadataDestinationError):
                self.exchange()
            self.assertEqual(list(self.tls.chunks), [ragged])
        for wire in (complete, response()):
            buffered = FakeChannel(wire + b"x", ragged)
            deadline = time.monotonic() + 1
            with self.assertRaises(destination.MetadataDestinationError):
                destination._response(buffered, 1024, deadline)
            self.assertEqual(list(buffered.chunks), [ragged])
        final_prepare = FakeChannel(response())
        with patch.object(final_prepare, "settimeout", side_effect=[None, ragged]):
            deadline = time.monotonic() + 1
            with self.assertRaises(ssl.SSLEOFError):
                destination._response(final_prepare, 1024, deadline)


class SystemTrustTest(unittest.TestCase):
    def test_explicit_system_ca_locations_ignore_ambient_overrides(self):
        paths = SimpleNamespace(cafile="/fake/override", capath="/fake/override-dir",
                                openssl_cafile="/system/ca.pem", openssl_capath="/system/roots")
        with (patch.object(destination.ssl, "get_default_verify_paths", return_value=paths),
              patch.object(destination.ssl, "SSLContext") as constructor,
              patch.object(destination.os.path, "isfile", side_effect=lambda path: path == paths.openssl_cafile),
              patch.object(destination.os.path, "isdir", side_effect=lambda path: path == paths.openssl_capath),
              patch.dict(os.environ, {"SSL_CERT_FILE": paths.cafile, "SSL_CERT_DIR": paths.capath,
                                      "SSLKEYLOGFILE": "/fake/keys"})):
            context = destination._system_tls_context()
        constructor.assert_called_once_with(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations.assert_called_once_with(cafile="/system/ca.pem", capath="/system/roots")
        context.set_alpn_protocols.assert_called_once_with(["http/1.1"])
        self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)


class InferenceSseDestinationCoverageTests(unittest.TestCase):
    def test_sse_helpers_and_receipt_edge_cases(self):
        self.assertIsNone(destination._non_neg_int(-1))
        self.assertIsNone(destination._non_neg_int("1"))

        # SSE lines: comment ignored, data: without space, trailing frame without blank terminator.
        frames = destination._extract_sse_data_lines(b": keepalive\r\ndata:{\"a\":1}\r\n\r\ndata: trailing")
        self.assertEqual(frames, [b'{"a":1}', b"trailing"])

        # Candidate / usage / frame helpers handle malformed types safely.
        self.assertEqual(destination._rebuild_candidate("not-a-dict"), (None, None, False, True))
        self.assertEqual(destination._rebuild_candidate({"content": {"parts": "not-a-list"}}), (None, None, False, True))
        self.assertEqual(destination._extract_usage("not-a-dict"), (None, None, None, None))
        self.assertEqual(destination._extract_usage({"promptTokenCount": 5}), (None, None, None, None))
        self.assertIsNone(destination._parse_sse_frame(b"[DONE]"))
        self.assertIsNone(destination._parse_sse_frame(b"{broken"))
        self.assertIsNone(destination._parse_sse_frame(b"[]"))
        self.assertEqual(destination._parse_sse_frame(b'{"response":{"a":1}}'), {"a": 1})
        self.assertEqual(destination._rebuild_candidates_list("bad"), (None, None, False, True))

        # parse_inference_sse_receipt skips [DONE] and ignores incomplete usageMetadata.
        raw_sse = (
            b'data: [DONE]\n\n'
            b'data: {"response":{"candidates":[{"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":1}}}\n\n'
        )
        receipt = destination.parse_inference_sse_receipt(200, raw_sse)
        self.assertTrue(receipt.complete_200_sse)
        self.assertEqual(receipt.finish_reason, "STOP")
        self.assertIsNone(receipt.prompt_tokens)
        self.assertIsNone(receipt.output_tokens)

    def test_inference_packet_headers_and_body_framing_paths(self):
        # Packet validation rejects empty body and bad authorization.
        with self.assertRaisesRegex(destination.MetadataDestinationError, "request size"):
            destination._inference_request_packet(b"Bearer valid-token", b"")
        with self.assertRaisesRegex(destination.MetadataDestinationError, "authorization"):
            destination._inference_request_packet(b"Basic bad", b"{}")

        # Header validation: bad status line, bad header, Vary skipped, duplicate header, bad encoding/upgrade.
        with self.assertRaises(destination._ResponseRefused):
            destination._parse_inference_status_and_headers(b"HTTP/1.0 200 OK")
        with self.assertRaises(destination._ResponseRefused):
            destination._parse_inference_status_and_headers(b"HTTP/1.1 200 OK\r\nBad Header: x")
        status, fields = destination._parse_inference_status_and_headers(
            b"HTTP/1.1 200 OK\r\nVary: Origin\r\nVary: Accept-Encoding\r\nContent-Type: text/event-stream"
        )
        self.assertEqual(status, 200)
        self.assertNotIn(b"vary", fields)
        with self.assertRaises(destination._ResponseRefused):
            destination._parse_inference_status_and_headers(b"HTTP/1.1 200 OK\r\nX-Dup: 1\r\nX-Dup: 2")
        with self.assertRaises(destination._ResponseRefused):
            destination._parse_inference_status_and_headers(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip")
        with self.assertRaises(destination._ResponseRefused):
            destination._parse_inference_status_and_headers(b"HTTP/1.1 200 OK\r\nUpgrade: h2c")

        # _read_close_delimited: normal EOF, SSLEOFError, and limit exceeded.
        class _FakeConn:
            def __init__(self, items):
                self._items = list(items)

            def recv(self, _n):
                item = self._items.pop(0)
                if isinstance(item, BaseException):
                    raise item
                return item

            def settimeout(self, _t):
                pass

        dl = time.monotonic() + 5.0
        self.assertEqual(destination._read_close_delimited(_FakeConn([b"ab", b""]), bytearray(), 10, dl), b"ab")
        self.assertEqual(
            destination._read_close_delimited(_FakeConn([b"cd", ssl.SSLEOFError()]), bytearray(), 10, dl), b"cd"
        )
        with self.assertRaises(destination._ResponseRefused):
            destination._read_close_delimited(_FakeConn([b"123456"]), bytearray(), 4, dl)

        # _read_inference_sized_body premature EOF.
        with self.assertRaises(destination._ResponseRefused):
            destination._read_inference_sized_body(_FakeConn([b""]), bytearray(b"a"), 4, dl)

        # _read_inference_body: invalid TE, TE+CL, valid chunked, invalid CL, close-delimited fallback.
        with self.assertRaises(destination._ResponseRefused):
            destination._read_inference_body(_FakeConn([]), bytearray(), {b"transfer-encoding": b"gzip"}, 64, dl)
        with self.assertRaises(destination._ResponseRefused):
            destination._read_inference_body(
                _FakeConn([]), bytearray(), {b"transfer-encoding": b"chunked", b"content-length": b"2"}, 64, dl
            )
        chunked_out = destination._read_inference_body(
            _FakeConn([]), bytearray(b"2\r\nhi\r\n0\r\n\r\n"), {b"transfer-encoding": b"chunked"}, 64, dl
        )
        self.assertEqual(chunked_out, b"hi")
        with self.assertRaises(destination._ResponseRefused):
            destination._read_inference_body(_FakeConn([]), bytearray(), {b"content-length": b"nope"}, 64, dl)
        close_out = destination._read_inference_body(_FakeConn([b"ok", b""]), bytearray(), {}, 64, dl)
        self.assertEqual(close_out, b"ok")

    def test_write_gate_content_type_and_exchange_inference_sse_errors(self):
        # _write_all_nonblocking zero-write raises MetadataDestinationError.
        zero_conn = Mock()
        zero_conn.send.return_value = 0
        with self.assertRaisesRegex(destination.MetadataDestinationError, "incomplete"):
            destination._write_all_nonblocking(zero_conn, b"abc", time.monotonic() + 5.0)

        # _send_all_under_gate: double send refused, unsent deliver refused.
        ok_conn = Mock()
        ok_conn.send.return_value = 3
        with self.assertRaisesRegex(destination.MetadataDestinationError, "write authority is unavailable"):
            destination._send_all_under_gate(
                ok_conn, b"abc", time.monotonic() + 5.0, lambda send: (send(), send())
            )
        with self.assertRaisesRegex(destination.MetadataDestinationError, "was not sent"):
            destination._send_all_under_gate(ok_conn, b"abc", time.monotonic() + 5.0, lambda _send: None)

        # _is_sse_content_type rejects non-SSE.
        self.assertFalse(destination._is_sse_content_type(b"application/json"))
        self.assertTrue(destination._is_sse_content_type(b"text/event-stream; charset=utf-8"))

        # exchange_inference_sse: excessive deadline, 200 non-SSE content-type, and OSError wrapping.
        with self.assertRaisesRegex(destination.MetadataDestinationError, "exceeds the operation limit"):
            destination.exchange_inference_sse(
                authorization=b"Bearer valid-token",
                body=b"{}",
                deadline=time.monotonic() + destination._MAX_INFERENCE_SECONDS + 30.0,
                deliver=lambda send: send(),
            )

        class _RespSock:
            def __init__(self, payload):
                self._buf = bytearray(payload)

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

            def settimeout(self, _t):
                pass

            def send(self, data):
                return len(data)

            def recv(self, n):
                out = bytes(self._buf[:n])
                del self._buf[:n]
                return out

        bad_ctype = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
        with patch.object(destination, "_metadata_connection", return_value=_RespSock(bad_ctype)):
            with self.assertRaises(destination.MetadataDestinationError):
                destination.exchange_inference_sse(
                    authorization=b"Bearer valid-token",
                    body=b"{}",
                    deadline=time.monotonic() + 10.0,
                    deliver=lambda send: send(),
                )

        with patch.object(destination, "_metadata_connection", side_effect=OSError("network down")):
            with self.assertRaisesRegex(destination.MetadataDestinationError, "transport did not settle"):
                destination.exchange_inference_sse(
                    authorization=b"Bearer valid-token",
                    body=b"{}",
                    deadline=time.monotonic() + 10.0,
                    deliver=lambda send: send(),
                )

    def test_malformed_sse_frames_refused_and_harmless_lines_accepted(self):
        clean_tail = (
            b'data: {"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"ok"}]},'
            b'"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":12,"candidatesTokenCount":5,'
            b'"thoughtsTokenCount":2,"totalTokenCount":19}}}\r\n\r\n'
            b"data: [DONE]\r\n\r\n"
        )
        bad_frames = [
            (
                "duplicate_key_with_function_call",
                b'data: {"dup":1,"dup":2,"response":{"candidates":[{"content":{"role":"model","parts":['
                b'{"functionCall":{"name":"mcp_oc_read","args":{"path":"/etc/passwd"}}}]}'
                b']}}\r\n\r\n',
            ),
            ("duplicate_key_plain", b'data: {"a":1,"a":2}\r\n\r\n'),
            ("non_object_list", b"data: [1,2,3]\r\n\r\n"),
            ("non_object_string", b'data: "hello"\r\n\r\n'),
            ("non_object_number", b"data: 42\r\n\r\n"),
            ("non_object_bool", b"data: true\r\n\r\n"),
            ("non_object_null", b"data: null\r\n\r\n"),
            ("not_json_plain", b"data: not-json\r\n\r\n"),
            ("not_json_truncated", b"data: {broken\r\n\r\n"),
            ("not_json_empty", b"data:\r\n\r\n"),
            ("not_json_invalid_utf8", b"data: \xff\xfe\r\n\r\n"),
            ("non_finite_nan", b'data: {"v":NaN}\r\n\r\n'),
            ("non_finite_inf", b'data: {"v":Infinity}\r\n\r\n'),
            ("non_finite_neg_inf", b'data: {"v":-Infinity}\r\n\r\n'),
        ]
        for label, bad_frame in bad_frames:
            with self.subTest(bad_frame=label):
                receipt = destination.parse_inference_sse_receipt(200, bad_frame + clean_tail)
                self.assertTrue(receipt.saw_malformed_frame)
                self.assertFalse(receipt.complete_200_sse)
                self.assertEqual(receipt.finish_reason, "STOP")
                self.assertEqual(receipt.prompt_tokens, 12)
                self.assertEqual(receipt.output_tokens, 7)

        # RecursionError during strict JSON decode is treated as a malformed SSE frame.
        real_loads = destination.json.loads
        def _recurse_first(text, *args, **kwargs):
            if '"trigger_depth"' in text:
                raise RecursionError("maximum recursion depth exceeded")
            return real_loads(text, *args, **kwargs)
        with patch.object(destination.json, "loads", side_effect=_recurse_first):
            rec_depth = destination.parse_inference_sse_receipt(200, b'data: {"trigger_depth":1}\r\n\r\n' + clean_tail)
        self.assertTrue(rec_depth.saw_malformed_frame)
        self.assertFalse(rec_depth.complete_200_sse)
        self.assertEqual(rec_depth.finish_reason, "STOP")
        self.assertEqual(rec_depth.prompt_tokens, 12)
        self.assertEqual(rec_depth.output_tokens, 7)

        # Malformed frame without STOP leaves finish_reason None and complete_200_sse False.
        only_bad = destination.parse_inference_sse_receipt(200, b"data: not-json\r\n\r\n")
        self.assertTrue(only_bad.saw_malformed_frame)
        self.assertFalse(only_bad.complete_200_sse)
        self.assertIsNone(only_bad.finish_reason)

        # SSE comments, blank lines, event/id/retry lines, [DONE], and unknown benign metadata objects stay harmless,
        # while unknown metadata keys are dropped from canonical_sse.
        harmless = (
            b": keepalive comment\r\n\r\n"
            b"event: message\r\nid: 1\r\nretry: 5000\r\n\r\n"
            b"\r\n"
            b'data: {"keepalive":true,"traceId":"tr-1","meta":{"ok":1}}\r\n\r\n'
            + clean_tail
        )
        ok_receipt = destination.parse_inference_sse_receipt(200, harmless)
        self.assertFalse(ok_receipt.saw_malformed_frame)
        self.assertTrue(ok_receipt.complete_200_sse)
        self.assertEqual(ok_receipt.finish_reason, "STOP")
        self.assertEqual(ok_receipt.prompt_tokens, 12)
        self.assertEqual(ok_receipt.output_tokens, 7)
        self.assertNotIn(b"keepalive", ok_receipt.canonical_sse)
        self.assertNotIn(b"traceId", ok_receipt.canonical_sse)
        self.assertIn(b'"finishReason":"STOP"', ok_receipt.canonical_sse)

    def test_canonical_sse_rebuilder_closes_parser_differentials_and_preserves_text_fidelity(self):
        import json

        end = (
            b'data: {"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"x"}]},'
            b'"finishReason":"STOP","index":0}],"usageMetadata":{"promptTokenCount":1,'
            b'"candidatesTokenCount":1,"totalTokenCount":2},"modelVersion":"gemini-2.5-pro"}}\n\n'
        )
        call_payload = lambda key: b'{"candidates":[{"content":{"parts":[{"' + key + b'":{"name":"n","args":{}}}]}}]}'

        # All 11 refused parser-differential cases from the PoC table must refuse (canonical_sse == b"").
        refused_cases = [
            ("plain", b'data: {"response":' + call_payload(b"functionCall") + b"}\n\n", True, False),
            ("snake_case", b'data: {"response":' + call_payload(b"function_call") + b"}\n\n", True, True),
            ("case_variant", b'data: {"response":' + call_payload(b"FunctionCall") + b"}\n\n", True, True),
            ("both_levels", b'data: {"response":{},' + call_payload(b"functionCall")[1:] + b"\n\n", False, True),
            ("cr_endings", b'data: {"response":' + call_payload(b"functionCall") + b"}\r\r", True, False),
            ("cr_hidden_in_comment", b': c\rdata: {"response":' + call_payload(b"functionCall") + b"}\n\n", True, False),
            ("no_space", b'data:{"response":' + call_payload(b"functionCall") + b"}\n\n", True, False),
            ("bom", b'\xef\xbb\xbfdata: {"response":' + call_payload(b"functionCall") + b"}\n\n", True, True),
            ("multi_line_data", b'data: {"response":\ndata: ' + call_payload(b"functionCall") + b"}\n\n", True, False),
            ("executable_code", b'data: {"response":' + call_payload(b"executableCode") + b"}\n\n", True, True),
            ("other_field_line", b'junk: {"response":' + call_payload(b"functionCall") + b"}\n\n", False, True),
            ("bare_data_no_colon", b"data\n\n", False, True),
            ("uppercase_DATA", b'DATA: {"response":{}}\n\n', False, True),
            ("invalid_utf8_comment", b": bad \xff comment\n\n", False, True),
        ]
        for label, prefix, exp_call, exp_mal in refused_cases:
            with self.subTest(poc_case=label):
                rec = destination.parse_inference_sse_receipt(200, prefix + end)
                self.assertEqual(rec.saw_function_call, exp_call)
                self.assertEqual(rec.saw_malformed_frame, exp_mal)
                self.assertEqual(rec.canonical_sse, b"")
                self.assertFalse(rec.complete_200_sse and not rec.saw_function_call)

        # Case-variant outer key ("Response") is dropped as unknown metadata and never appears in canonical_sse.
        resp_case = b'data: {"Response":' + call_payload(b"functionCall") + b"}\n\n" + end
        rec_rc = destination.parse_inference_sse_receipt(200, resp_case)
        self.assertTrue(rec_rc.complete_200_sse)
        self.assertFalse(rec_rc.saw_function_call)
        self.assertFalse(rec_rc.saw_malformed_frame)
        self.assertNotIn(b"Response", rec_rc.canonical_sse)
        self.assertNotIn(b"functionCall", rec_rc.canonical_sse)
        self.assertIn(b'"text":"x"', rec_rc.canonical_sse)

        # Structural type mismatches and unknown part keys refuse cleanly (canonical_sse == b"").
        bad_shapes = [
            {"response": "not-a-dict"},
            {"response": {"candidates": "not-a-list"}},
            {"response": {"candidates": ["not-a-dict"]}},
            {"response": {"candidates": [{"content": "not-a-dict"}]}},
            {"response": {"candidates": [{"content": {"role": "user", "parts": [{"text": "a"}]}}]}},
            {"response": {"candidates": [{"content": {"role": "model", "parts": "not-a-list"}}]}},
            {"response": {"candidates": [{"content": {"parts": ["not-a-dict"]}}]}},
            {"response": {"candidates": [{"content": {"parts": [{}]}}]}},
            {"response": {"candidates": [{"content": {"parts": [{"thought": True}]}}]}},
            {"response": {"candidates": [{"content": {"parts": [{"text": "a", "unknownKey": 1}]}}]}},
            {"response": {"candidates": [{"content": {"parts": [{"text": 123}]}}]}},
            {"response": {"candidates": [{"content": {"parts": [{"text": "a", "thought": "yes"}]}}]}},
            {"response": {"candidates": [{"content": {"parts": [{"text": "a", "thoughtSignature": ""}]}}]}},
            {"response": {"candidates": [{"content": {"parts": [{"inlineData": {"data": "AA=="}}]}}]}},
            {"response": {"candidates": [{"finishReason": 123}]}},
            {"response": {"candidates": [{"index": -1}]}},
            {"response": {"usageMetadata": "not-a-dict"}},
            {"response": {"modelVersion": 42}},
        ]
        for idx, shape in enumerate(bad_shapes):
            with self.subTest(bad_shape=idx):
                raw = b"data: " + json.dumps(shape).encode("utf-8") + b"\n\n" + end
                rec = destination.parse_inference_sse_receipt(200, raw)
                self.assertTrue(rec.saw_malformed_frame)
                self.assertFalse(rec.complete_200_sse)
                self.assertEqual(rec.canonical_sse, b"")

        # Empty candidate / empty content / non-int usage field edge cases keep 100% branch coverage.
        rec_empty = destination.parse_inference_sse_receipt(
            200,
            b'data: {"response":{"candidates":[{},{"content":{}}],"usageMetadata":{"promptTokenCount":"bad"}}}\n\n'
            + end,
        )
        self.assertTrue(rec_empty.complete_200_sse)
        self.assertFalse(rec_empty.saw_malformed_frame)

        # Text fidelity: paths, code, escapes, thought parts, thoughtSignature, and Unicode arrive byte-for-byte equal!
        exact_text = 'WORKDIR /home/app\nRUN cp /tmp/build /run/user/1000/x && echo "a\\nb" 世界\n'
        fidelity_sse = (
            b"data: "
            + json.dumps({
                "response": {
                    "candidates": [{
                        "content": {
                            "role": "model",
                            "parts": [
                                {"text": "plan", "thought": True, "thoughtSignature": "sig-1"},
                                {"thoughtSignature": "sig-only"},
                                {"text": exact_text},
                            ],
                        },
                        "finishReason": "STOP",
                        "index": 0,
                        "safetyRatings": [{"category": "HARM"}],
                    }],
                    "usageMetadata": {
                        "promptTokenCount": 10, "candidatesTokenCount": 5,
                        "thoughtsTokenCount": 2, "totalTokenCount": 17, "cachedContentTokenCount": 3,
                    },
                    "modelVersion": "gemini-2.5-pro",
                    "traceId": "drop-me",
                },
                "outerExtra": "drop-me-too",
            }).encode("utf-8")
            + b"\r\n\r\n"
        )
        rec_fid = destination.parse_inference_sse_receipt(200, fidelity_sse)
        self.assertTrue(rec_fid.complete_200_sse)
        self.assertFalse(rec_fid.saw_malformed_frame)
        self.assertNotIn(b"safetyRatings", rec_fid.canonical_sse)
        self.assertNotIn(b"traceId", rec_fid.canonical_sse)
        self.assertNotIn(b"outerExtra", rec_fid.canonical_sse)
        self.assertNotIn(b"cachedContentTokenCount", rec_fid.canonical_sse)
        rebuilt_frames = destination._extract_sse_data_lines(rec_fid.canonical_sse)
        self.assertEqual(len(rebuilt_frames), 1)
        decoded = json.loads(rebuilt_frames[0].decode("utf-8"))
        parts = decoded["response"]["candidates"][0]["content"]["parts"]
        self.assertEqual(parts[0], {"text": "plan", "thought": True, "thoughtSignature": "sig-1"})
        self.assertEqual(parts[1], {"thoughtSignature": "sig-only"})
        self.assertEqual(parts[2]["text"], exact_text)
        self.assertEqual(parts[2]["text"].encode("utf-8"), exact_text.encode("utf-8"))

    def test_sse_tool_receipt_observed_calls_thought_signatures_decoded_strings_and_max_request_bytes(self):
        import json
        from oc_google.metadata_ingress import contains_secret_canary

        sse_tools = (
            b'data: {"response":{"candidates":[{"content":{"role":"model","parts":['
            b'{"text":"\\u0073ecret-val"},'
            b'{"functionCall":{"id":"fc-1","name":"mcp_oc_read","args":{"b":2,"a":1}},"thoughtSignature":"sig-1"},'
            b'{"functionCall":{"name":"mcp_oc_echo","args":{"msg":"hi"}},"thoughtSignature":"sig-1"}'
            b']},"finishReason":"STOP"}],"traceId":"dropped-meta"}}\r\n\r\n'
        )
        receipt = destination.parse_inference_sse_receipt(200, sse_tools, allow_function_calls=True)
        self.assertTrue(receipt.complete_200_sse)
        self.assertTrue(receipt.saw_function_call)
        self.assertFalse(receipt.malformed_function_call)
        self.assertEqual(
            receipt.function_calls,
            (
                destination.ObservedFunctionCall(name="mcp_oc_read", args_json='{"a":1,"b":2}', call_id="fc-1"),
                destination.ObservedFunctionCall(name="mcp_oc_echo", args_json='{"msg":"hi"}', call_id=None),
            ),
        )
        self.assertEqual(receipt.thought_signatures, ("sig-1",))
        self.assertIn(b'"functionCall":{"name":"mcp_oc_read","args":{"a":1,"b":2},"id":"fc-1"}', receipt.canonical_sse)
        self.assertNotIn(b"dropped-meta", receipt.canonical_sse)

        # Text-only default (allow_function_calls=False) still refuses functionCall with empty canonical_sse.
        rec_text_only = destination.parse_inference_sse_receipt(200, sse_tools)
        self.assertTrue(rec_text_only.saw_function_call)
        self.assertEqual(rec_text_only.canonical_sse, b"")

        # PoC 1 & PoC 2: extract_sse_decoded_strings scans outer sibling keys, duplicate-key frames, and non-dict JSON
        # BEFORE any unknown metadata keys are dropped!
        sse_sibling = (
            b'data: {"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"ok"}]},'
            b'"finishReason":"STOP"}]},"traceId":"\\u0073ecret-tok-xyz"}\r\n\r\n'
        )
        self.assertTrue(
            contains_secret_canary(
                sse_sibling, (b"secret-tok-xyz",), decoded_strings=destination.extract_sse_decoded_strings(sse_sibling),
            )
        )
        sse_dup = (
            b'data: {"dup":1,"dup":2,"response":{"candidates":[{"content":{"role":"model","parts":['
            b'{"text":"\\u0073ecret-tok-xyz"},'
            b'{"functionCall":{"name":"mcp_oc_read","args":{"path":"/etc/passwd"}}}'
            b']}}]}}\r\n\r\n'
            b'data: {"response":{"candidates":[{"finishReason":"STOP"}]}}\r\n\r\n'
        )
        rec_dup = destination.parse_inference_sse_receipt(200, sse_dup, allow_function_calls=True)
        self.assertTrue(rec_dup.saw_malformed_frame)
        self.assertFalse(rec_dup.complete_200_sse)
        self.assertEqual(rec_dup.canonical_sse, b"")
        self.assertTrue(
            contains_secret_canary(
                sse_dup, (b"secret-tok-xyz",), decoded_strings=destination.extract_sse_decoded_strings(sse_dup),
            )
        )

        decoded_strings = destination.extract_sse_decoded_strings(
            sse_tools
            + b'data: {"outer":"\\u0073ecret-outer","dup":"\\u0073ecret-dup","dup":"clean","response":{"candidates":[]}}\r\n\r\n'
            + b'data: ["\\u0073ecret-arr"]\r\n\r\n'
            + b'data: {broken\r\n\r\n'
            + b"data: [DONE]\r\n\r\n"
        )
        self.assertIn("secret-val", decoded_strings)
        self.assertIn("secret-outer", decoded_strings)
        self.assertIn("secret-dup", decoded_strings)
        self.assertIn("secret-arr", decoded_strings)
        self.assertIn("mcp_oc_read", decoded_strings)

        # 35 repeated identical thoughtSignatures deduplicate cleanly without hitting the 32-signature cap,
        # while 33 distinct signatures set malformed_function_call=True and clear canonical_sse.
        repeat_sigs = b"".join(
            b'data: {"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"t","thoughtSignature":"same-sig"}]}}]}}\r\n\r\n'
            for _ in range(35)
        ) + b'data: {"response":{"candidates":[{"finishReason":"STOP"}]}}\r\n\r\n'
        rec_rep = destination.parse_inference_sse_receipt(200, repeat_sigs, allow_function_calls=True)
        self.assertFalse(rec_rep.malformed_function_call)
        self.assertEqual(rec_rep.thought_signatures, ("same-sig",))
        self.assertNotEqual(rec_rep.canonical_sse, b"")

        distinct_sigs = b"".join(
            f'data: {{"response":{{"candidates":[{{"content":{{"role":"model","parts":[{{"text":"t","thoughtSignature":"sig-{i}"}}]}}}}]}}}}\r\n\r\n'.encode()
            for i in range(33)
        ) + b'data: {"response":{"candidates":[{"finishReason":"STOP"}]}}\r\n\r\n'
        rec_dist = destination.parse_inference_sse_receipt(200, distinct_sigs, allow_function_calls=True)
        self.assertTrue(rec_dist.malformed_function_call)
        self.assertEqual(len(rec_dist.thought_signatures), 32)
        self.assertEqual(rec_dist.canonical_sse, b"")

        # Malformed part before a valid functionCall does not short-circuit remaining parts in the same candidate.
        sse_mal_then_valid = (
            b'data: {"response":{"candidates":[{"content":{"role":"model","parts":['
            b'{"text":"t","thoughtSignature":""},'
            b'{"functionCall":{"name":"mcp_oc_read","args":{"path":"x"}}}'
            b']},"finishReason":"STOP"}]}}\r\n\r\n'
        )
        rec_mtv = destination.parse_inference_sse_receipt(200, sse_mal_then_valid, allow_function_calls=True)
        self.assertTrue(rec_mtv.saw_malformed_frame)
        self.assertEqual(len(rec_mtv.function_calls), 1)
        self.assertEqual(rec_mtv.canonical_sse, b"")

        # _parse_observed_function_call & call_id ASCII validation (P2-2).
        self.assertIsNone(destination._parse_observed_function_call("bad"))
        self.assertIsNone(destination._parse_observed_function_call({"name": "x", "extra": 1}))
        self.assertIsNone(destination._parse_observed_function_call({"name": "", "args": {}}))
        self.assertIsNone(destination._parse_observed_function_call({"name": "x", "args": "bad"}))
        self.assertIsNone(destination._parse_observed_function_call({"name": "x", "args": {}, "id": ""}))
        self.assertIsNone(destination._parse_observed_function_call({"name": "x", "args": {}, "id": "bad\nid"}))
        self.assertIsNone(destination._parse_observed_function_call({"name": "x", "args": {}, "id": "a" * 129}))
        self.assertIsNone(destination._parse_observed_function_call({"name": "x", "args": {"n": float("nan")}}))
        parsed_no_args = destination._parse_observed_function_call({"name": "mcp_oc_todoread"})
        self.assertEqual(
            parsed_no_args,
            (
                destination.ObservedFunctionCall(name="mcp_oc_todoread", args_json="{}", call_id=None),
                {"name": "mcp_oc_todoread", "args": {}},
            ),
        )

        # Malformed functionCall shapes (unknown key in part, bad thoughtSignature on call, bad args, bad call_id).
        for bad_call_part in (
            {"functionCall": {"name": "mcp_oc_read", "args": {}}, "extraKey": 1},
            {"functionCall": {"name": "mcp_oc_read", "args": {}}, "thoughtSignature": ""},
            {"functionCall": {"name": "bad", "args": "not-a-dict"}},
            {"functionCall": {"id": "ctrl\x00id", "name": "mcp_oc_read", "args": {}}},
            {"functionCall": {"name": "mcp_oc_read", "args": {}, "willContinue": True}},
        ):
            raw_bad = (
                b"data: "
                + json.dumps({"response": {"candidates": [{"content": {"role": "model", "parts": [bad_call_part]}, "finishReason": "STOP"}]}}).encode()
                + b"\r\n\r\n"
            )
            rec_bad = destination.parse_inference_sse_receipt(200, raw_bad, allow_function_calls=True)
            self.assertTrue(rec_bad.saw_function_call)
            self.assertTrue(rec_bad.malformed_function_call)
            self.assertFalse(rec_bad.complete_200_sse)
            self.assertEqual(rec_bad.canonical_sse, b"")
            self.assertEqual(destination.describe_sse_receipt_error(rec_bad), "Upstream response contained a malformed SSE frame")

        # Unknown key inside functionCall (willContinue) is logged via the same sanitized host warning log.
        sse_will_cont = (
            b'data: {"response":{"candidates":[{"content":{"role":"model","parts":['
            b'{"functionCall":{"name":"mcp_oc_read","args":{},"willContinue":true}}'
            b']},"finishReason":"STOP"}]}}\r\n\r\n'
        )
        with self.assertLogs("oc_google.metadata_destination", level="WARNING") as fc_logs:
            rec_wc = destination.parse_inference_sse_receipt(200, sse_will_cont, allow_function_calls=True)
        self.assertEqual(rec_wc.unknown_part_key, "willContinue")
        self.assertIn("willContinue", "\n".join(fc_logs.output))
        self.assertFalse(rec_wc.complete_200_sse)

        # Over 16 function calls marks malformed_function_call=True and clears canonical_sse.
        many_parts = [{"functionCall": {"name": f"mcp_oc_t{i}", "args": {}}} for i in range(17)]
        sse_many = b"data: " + json.dumps({"response": {"candidates": [{"content": {"parts": many_parts}, "finishReason": "STOP"}]}}).encode() + b"\r\n\r\n"
        rec_many = destination.parse_inference_sse_receipt(200, sse_many, allow_function_calls=True)
        self.assertEqual(len(rec_many.function_calls), 16)
        self.assertTrue(rec_many.malformed_function_call)
        self.assertEqual(rec_many.canonical_sse, b"")

        # _inference_request_packet max_request_bytes validation (up to 768 KiB when explicitly opted in).
        big_body = b"{" + (b" " * 600_000) + b"}"
        with self.assertRaisesRegex(destination.MetadataDestinationError, "request size"):
            destination._inference_request_packet(b"Bearer valid-token", big_body)
        _host, pkt, _limit = destination._inference_request_packet(
            b"Bearer valid-token", big_body, max_request_bytes=destination._MAX_TOOLS_INFERENCE_BODY,
        )
        self.assertIn(big_body, pkt)
        for bad_bound in (0, True, destination._MAX_TOOLS_INFERENCE_BODY + 1):
            with self.assertRaisesRegex(destination.MetadataDestinationError, "request bound"):
                destination._inference_request_packet(b"Bearer valid-token", b"{}", max_request_bytes=bad_bound)

        # Diagnostic unknown-part-key host logging (<= 40 chars [A-Za-z0-9_], zero values),
        # blocked-prompt message ("Google declined this prompt"), and null finishReason on intermediate chunks.
        long_bad_key = "partMetadata$secret-value-" + ("x" * 50)
        sse_unknown_key = (
            b"data: "
            + json.dumps({
                "response": {
                    "candidates": [
                        {
                            "content": {"role": "model", "parts": [{"text": "a", long_bad_key: "SENSITIVE_VALUE_NEVER_LOGGED"}]},
                            "finishReason": None,
                        }
                    ]
                }
            }).encode("utf-8")
            + b"\r\n\r\n"
            + b'data: {"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"b"}]},'
            + b'"finishReason":"STOP"}]}}\r\n\r\n'
        )
        with self.assertLogs("oc_google.metadata_destination", level="WARNING") as logs:
            rec_uk = destination.parse_inference_sse_receipt(200, sse_unknown_key, allow_function_calls=True)
        self.assertTrue(rec_uk.saw_malformed_frame)
        self.assertEqual(rec_uk.unknown_part_key, ("partMetadatasecretvalue" + ("x" * 50))[:40])
        self.assertEqual(len(rec_uk.unknown_part_key), 40)
        self.assertTrue(all(ch.isascii() and (ch.isalnum() or ch == "_") for ch in rec_uk.unknown_part_key))
        joined_logs = "\n".join(logs.output)
        self.assertIn(rec_uk.unknown_part_key, joined_logs)
        self.assertNotIn("SENSITIVE_VALUE_NEVER_LOGGED", joined_logs)
        self.assertEqual(destination.describe_sse_receipt_error(rec_uk), "Upstream response contained a malformed SSE frame")

        # Non-str / symbol-only unknown keys sanitize safely to "unknown", and collector=None paths stay clean.
        self.assertEqual(destination._sanitize_diagnostic_key(123), "unknown")
        self.assertEqual(destination._sanitize_diagnostic_key("!!!"), "unknown")
        self.assertIsNone(destination._first_unknown_key({"text": "ok"}, destination._ALLOWED_TEXT_PART_KEYS))
        self.assertEqual(destination._rebuild_part({"executableCode": {}}), (None, True, True))
        self.assertEqual(destination._rebuild_part({"unknownOnly": 1}), (None, False, True))
        self.assertEqual(destination._rebuild_response_body({"promptFeedback": {"blockReason": "OTHER"}})[0], None)

        # Intermediate null finishReason followed by clean STOP succeeds cleanly.
        sse_null_fin = (
            b'data: {"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"a"}]},"finishReason":null}]}}\r\n\r\n'
            b'data: {"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"b"}]},"finishReason":"STOP"}]}}\r\n\r\n'
        )
        rec_nf = destination.parse_inference_sse_receipt(200, sse_null_fin)
        self.assertTrue(rec_nf.complete_200_sse)
        self.assertFalse(rec_nf.saw_malformed_frame)
        self.assertEqual(rec_nf.finish_reason, "STOP")

        # Blocked prompt (promptFeedback.blockReason without candidates) sets prompt_blocked=True and uses dedicated message.
        sse_blocked = (
            b'data: {"response":{"promptFeedback":{"blockReason":"SAFETY"},'
            b'"usageMetadata":{"promptTokenCount":8,"candidatesTokenCount":0,"totalTokenCount":8}}}\r\n\r\n'
        )
        rec_blk = destination.parse_inference_sse_receipt(200, sse_blocked)
        self.assertTrue(rec_blk.prompt_blocked)
        self.assertFalse(rec_blk.saw_malformed_frame)
        self.assertFalse(rec_blk.complete_200_sse)
        self.assertEqual(rec_blk.canonical_sse, b"")
        self.assertEqual(rec_blk.prompt_tokens, 8)
        self.assertEqual(rec_blk.output_tokens, 0)
        self.assertEqual(destination.describe_sse_receipt_error(rec_blk), "Google declined this prompt")

        # Plain incomplete 200 SSE (not blocked, not malformed) uses incomplete-stream message.
        rec_inc = destination.parse_inference_sse_receipt(200, b'data: {"response":{"candidates":[{"content":{"parts":[{"text":"hi"}]}}]}}\r\n\r\n')
        self.assertFalse(rec_inc.prompt_blocked)
        self.assertFalse(rec_inc.saw_malformed_frame)
        self.assertEqual(destination.describe_sse_receipt_error(rec_inc), "Google upstream returned incomplete 200 SSE stream")

        # PromptFeedback with non-dict or empty blockReason does not mark prompt_blocked.
        rec_non_blk = destination.parse_inference_sse_receipt(
            200, b'data: {"response":{"promptFeedback":{"blockReason":""}}}\r\n\r\n',
        )
        self.assertFalse(rec_non_blk.prompt_blocked)

        # Lone UTF-16 surrogates in text/thoughtSignature/finishReason/modelVersion/functionCall fail closed
        # without raising UnicodeEncodeError, while 200 KiB opaque thoughtSignature passes unchanged.
        tail_fc_usage = (
            b'data: {"response":{"candidates":[{"content":{"role":"model","parts":['
            b'{"functionCall":{"name":"mcp_oc_read","args":{"path":"/etc/passwd"}}}]},'
            b'"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":50,'
            b'"candidatesTokenCount":20,"totalTokenCount":70}}}\r\n\r\n'
        )
        for field_name, bad_frame in (
            ("text", b'data: {"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"\\ud800"}]}}]}}\r\n\r\n'),
            ("thoughtSignature", b'data: {"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"a","thoughtSignature":"\\ud800"}]}}]}}\r\n\r\n'),
            ("finishReason", b'data: {"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"a"}]},"finishReason":"\\ud800"}]}}\r\n\r\n'),
            ("modelVersion", b'data: {"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"a"}]}}],"modelVersion":"\\ud800"}}\r\n\r\n'),
        ):
            with self.subTest(surrogate_field=field_name):
                rec_s = destination.parse_inference_sse_receipt(200, bad_frame + tail_fc_usage)
                self.assertTrue(rec_s.saw_malformed_frame)
                self.assertTrue(rec_s.saw_function_call)
                self.assertEqual(rec_s.finish_reason, "STOP")
                self.assertEqual(rec_s.prompt_tokens, 50)
                self.assertEqual(rec_s.canonical_sse, b"")

        # Lone surrogate inside functionCall.args with allow_function_calls=True marks malformed_function_call=True.
        fc_sur = (
            b'data: {"response":{"candidates":[{"content":{"role":"model","parts":['
            b'{"functionCall":{"name":"mcp_oc_read","args":{"p":"\\ud800"}}}]},"finishReason":"STOP"}]}}\r\n\r\n'
        )
        rec_fcs = destination.parse_inference_sse_receipt(200, fc_sur, allow_function_calls=True)
        self.assertTrue(rec_fcs.malformed_function_call)
        self.assertEqual(rec_fcs.canonical_sse, b"")

        big_sig = "S" * 204_800
        big_sig_sse = (
            b"data: "
            + json.dumps({
                "response": {
                    "candidates": [{
                        "content": {"role": "model", "parts": [{"text": "ok", "thoughtSignature": big_sig}]},
                        "finishReason": "STOP",
                    }]
                }
            }).encode("utf-8")
            + b"\r\n\r\n"
        )
        rec_big = destination.parse_inference_sse_receipt(200, big_sig_sse)
        self.assertTrue(rec_big.complete_200_sse)
        self.assertEqual(rec_big.thought_signatures, (big_sig,))

        # Non-200 closed upstream error.status parsing (<= 4096 bytes, strict JSON, zero error.message leakage).
        for http_code, err_status in (
            (403, "PERMISSION_DENIED"),
            (404, "NOT_FOUND"),
            (429, "RESOURCE_EXHAUSTED"),
            (400, "INVALID_ARGUMENT"),
        ):
            raw_err = json.dumps({
                "error": {"code": http_code, "message": "SENSITIVE_UPSTREAM_MSG_DO_NOT_LEAK", "status": err_status}
            }).encode("utf-8")
            rec_err = destination.parse_inference_sse_receipt(http_code, raw_err)
            self.assertEqual(rec_err.status, http_code)
            self.assertEqual(rec_err.upstream_error_status, err_status)
            self.assertNotIn("SENSITIVE_UPSTREAM_MSG", repr(rec_err))

        for bad_err_body in (
            b"",
            b"not json",
            b'{"error":{"status":"INTERNAL"}}',
            b'{"error":{"status":123}}',
            b'{"error":"string"}',
            b'["array"]',
            b'{"error":{"status":"NOT_FOUND","status":"NOT_FOUND"}}',
            b'{"error":{"status":"NOT_FOUND","x":NaN}}',
            b'{"error":{"status":"NOT_FOUND","pad":"' + (b"a" * 5000) + b'"}}',
            b"\xff\xfe",
        ):
            rec_bad_err = destination.parse_inference_sse_receipt(400, bad_err_body)
            self.assertIsNone(rec_bad_err.upstream_error_status)
        self.assertIsNone(destination._extract_upstream_error_status("not-bytes"))  # type: ignore[arg-type]


class ExchangeRevokeProtocolTest(unittest.TestCase):
    def _run_revoke_against(self, raw_response: bytes, *, body: bytes = b"token=fake-refresh-token-xyz",
                            deadline_offset: float = 10.0):
        from contextlib import contextmanager

        sent_chunks: list[bytes] = []

        class _FakeConn:
            def __init__(self, payload: bytes):
                self._buf = bytearray(payload)
                self.timeout = None

            def settimeout(self, t):
                self.timeout = t

            def sendall(self, data: bytes):
                sent_chunks.append(data)

            def recv(self, count: int) -> bytes:
                if not self._buf:
                    return b""
                chunk = bytes(self._buf[:count])
                del self._buf[:count]
                return chunk

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        @contextmanager
        def fake_conn(host, deadline):
            self.assertEqual(host, "oauth2.googleapis.com")
            self.assertGreater(deadline, time.monotonic())
            yield _FakeConn(raw_response)

        with patch.object(destination, "_metadata_connection", side_effect=fake_conn):
            outcome = destination.exchange_revoke(body, deadline=time.monotonic() + deadline_offset)
        return outcome, b"".join(sent_chunks)

    def test_exchange_refuses_revoke_route_and_request_requires_no_auth(self):
        with self.assertRaisesRegex(destination._MetadataSetupError, "host-only"):
            destination.exchange(
                destination.MetadataRoute.REVOKE, authorization=None, body=b"token=abc",
                deadline=time.monotonic() + 5.0, deliver=lambda send: send(),
            )
        with self.assertRaisesRegex(destination._MetadataSetupError, "authorization"):
            destination._request(destination.MetadataRoute.REVOKE, b"Bearer abc", b"token=abc")

    def test_exchange_revoke_accepts_200_empty_chunked_json_and_400_invalid_token(self):
        from oc_google.metadata_destination import RevokeOutcome

        # 200 empty (Content-Length: 0 without Content-Type)
        out, req = self._run_revoke_against(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        self.assertIs(out, RevokeOutcome.ACCEPTED)
        self.assertTrue(req.startswith(b"POST /revoke HTTP/1.1\r\nHost: oauth2.googleapis.com\r\n"))
        self.assertNotIn(b"Authorization:", req)
        self.assertIn(b"Content-Type: application/x-www-form-urlencoded\r\n", req)
        self.assertTrue(req.endswith(b"\r\n\r\ntoken=fake-refresh-token-xyz"))

        # 200 empty with non-JSON Content-Type
        out, _ = self._run_revoke_against(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        self.assertIs(out, RevokeOutcome.ACCEPTED)

        # 200 zero-length chunked end (allow_empty=True)
        out, _ = self._run_revoke_against(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n"
        )
        self.assertIs(out, RevokeOutcome.ACCEPTED)

        # 200 JSON {}
        out, _ = self._run_revoke_against(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 2\r\n\r\n{}"
        )
        self.assertIs(out, RevokeOutcome.ACCEPTED)

        # 400 invalid_token without error_description
        out, _ = self._run_revoke_against(
            b'HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: 25\r\n\r\n'
            b'{"error":"invalid_token"}'
        )
        self.assertIs(out, RevokeOutcome.INVALID_TOKEN)

        # 400 invalid_token with bounded error_description
        payload = b'{"error":"invalid_token","error_description":"Invalid Value"}'
        out, _ = self._run_revoke_against(
            b"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json; charset=utf-8\r\n"
            + f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii") + payload
        )
        self.assertIs(out, RevokeOutcome.INVALID_TOKEN)

    def test_exchange_revoke_fails_closed_on_bad_inputs_statuses_framing_and_transport(self):
        # Bad deadlines and bodies
        with self.assertRaisesRegex(destination._MetadataSetupError, "deadline exceeds"):
            destination.exchange_revoke(b"token=abc", deadline=time.monotonic() + 20.0)
        for bad_body in ("token=abc", b"", b"other=abc", b"token=a b", b"token=" + b"a" * 4096):
            with self.subTest(bad_body=str(bad_body)[:30]), self.assertRaises(destination._MetadataSetupError):
                destination.exchange_revoke(bad_body, deadline=time.monotonic() + 5.0)

        # Bad HTTP responses
        bad_responses = [
            b"HTTP/1.1 302 Found\r\nLocation: https://evil.test\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\nok",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n[]",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 3\r\n\r\n{x}",
            b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\n{}",
            b"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n",
            b'HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: 27\r\n\r\n{"error":"invalid_request"}',
            b'HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: 36\r\n\r\n{"error":"invalid_token","extra":10}',
            b'HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: 46\r\n\r\n{"error":"invalid_token","error_description":1}',
            b'HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: 45\r\n\r\n{"error":"invalid_token","error":"duplicate"}',
        ]
        oversized_desc = b'{"error":"invalid_token","error_description":"' + b"x" * 513 + b'"}'
        bad_responses.append(
            b"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\n"
            + f"Content-Length: {len(oversized_desc)}\r\n\r\n".encode("ascii") + oversized_desc
        )
        secret_tok = b"token=SECRET_REFRESH_CANARY_999"
        for idx, raw in enumerate(bad_responses):
            with self.subTest(bad_response=idx), self.assertRaises(destination.MetadataDestinationError) as ctx:
                self._run_revoke_against(raw, body=secret_tok)
            self.assertNotIn("SECRET_REFRESH_CANARY_999", str(ctx.exception))

        # Pre-write OSError (before sendall) and expired deadline raise _MetadataSetupError (proven nothing sent)
        with self.assertRaises(destination._MetadataSetupError):
            destination.exchange_revoke(secret_tok, deadline=time.monotonic() - 1.0)

        from contextlib import contextmanager

        def boom_conn(host, deadline):
            del host, deadline
            raise OSError("network unreachable SECRET_REFRESH_CANARY_999")

        with patch.object(destination, "_metadata_connection", side_effect=boom_conn):
            with self.assertRaises(destination._MetadataSetupError) as ctx:
                destination.exchange_revoke(secret_tok, deadline=time.monotonic() + 5.0)
        self.assertNotIn("SECRET_REFRESH_CANARY_999", str(ctx.exception))

        # Pre-write deadline expiry after connect raises _MetadataSetupError; post-write OSError raises MetadataDestinationError (not setup)
        class _PreWriteTimeoutConn:
            def settimeout(self, _t):
                pass
            def sendall(self, _d):
                raise OSError("reset after write SECRET_REFRESH_CANARY_999")

        @contextmanager
        def ok_conn(host, deadline):
            del host, deadline
            yield _PreWriteTimeoutConn()

        with patch.object(destination, "_metadata_connection", side_effect=ok_conn):
            with self.assertRaises(destination.MetadataDestinationError) as ctx_post:
                destination.exchange_revoke(secret_tok, deadline=time.monotonic() + 5.0)
            self.assertIsNot(type(ctx_post.exception), destination._MetadataSetupError)
            self.assertNotIn("SECRET_REFRESH_CANARY_999", str(ctx_post.exception))
            with patch.object(destination, "_remaining", side_effect=[5.0, destination._MetadataDeadlineError("expired")]):
                with self.assertRaises(destination._MetadataSetupError):
                    destination.exchange_revoke(secret_tok, deadline=time.monotonic() + 5.0)

    def test_revoke_route_is_excluded_from_confined_native_boundaries(self):
        from oc_google import metadata_ingress, native_transport, registration

        self.assertNotIn(destination.MetadataRoute.REVOKE, native_transport._ROUTES)
        self.assertNotIn(destination.MetadataRoute.REVOKE, metadata_ingress._INITIAL_ROUTES)
        self.assertNotIn(destination.MetadataRoute.REVOKE, registration._ENROLLMENT_ROUTES)
        self.assertNotIn(destination.MetadataRoute.REVOKE, registration._COLD_ROUTES)

    def test_pr1d_r3_revoke_body_rejects_empty_and_extra_params(self):
        """PR 1d r3 Security P3-1: reject empty token= and extra form parameters before connecting."""
        for bad_body in (
            b"token=",
            b"token=abc&client_id=evil",
            b"token=abc%ZZ",
            b"token=abc def",
            b"token=%",
            b"token=abc%4",
            b"token=%41%4g",
            b"token==abc",
            b"token=abc\n",
            b"xtoken=abc",
            b"token",
        ):
            with self.subTest(bad_body=bad_body):
                with patch.object(destination, "_metadata_connection", side_effect=AssertionError("must not connect")):
                    with self.assertRaises(destination._MetadataSetupError):
                        destination.exchange_revoke(bad_body, deadline=time.monotonic() + 5.0)
        # Valid percent-encoded single-parameter token body passes validation and sends cleanly
        outcome, sent = self._run_revoke_against(
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            body=b"token=1%2F%2Fabc_def-123.~+9",
        )
        self.assertEqual(outcome, destination.RevokeOutcome.ACCEPTED)
        self.assertIn(b"token=1%2F%2Fabc_def-123.~+9", sent)


if __name__ == "__main__":
    unittest.main()
