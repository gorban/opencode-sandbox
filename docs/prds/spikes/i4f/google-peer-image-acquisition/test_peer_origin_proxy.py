"""Offline parser and transport tests for the acquisition-only CONNECT policy."""

from concurrent.futures import ThreadPoolExecutor
import operator
import selectors
import socket
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from peer_origin_proxy import (
    ProxyPolicyError, ProxyRequestDenied, ValidatedOrigins, connect_pinned, handle_one,
    parse_connect, read_connect,
    tunnel_opaque, validate_origins,
)


class OriginPolicyTests(unittest.TestCase):
    def setUp(self):
        self.origins = validate_origins({
            "registry-1.docker.io": ["8.8.8.8"],
            "auth.docker.io": ["1.1.1.1"],
        })

    def test_exact_allowlisted_connect_with_standard_header_case(self):
        # Go net/http CONNECT shape: the transport's request adds Host and
        # Request.Write supplies the default User-Agent.
        request = (b"CONNECT registry-1.docker.io:443 HTTP/1.1\r\n"
                   b"Host: registry-1.docker.io:443\r\n"
                   b"User-Agent: Go-http-client/1.1\r\n\r\n")
        self.assertEqual(parse_connect(request, self.origins), "registry-1.docker.io")

    def test_default_deny_for_authority_port_and_credentials(self):
        attempts = (
            b"CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n",
            b"CONNECT auth.docker.io:80 HTTP/1.1\r\nHost: auth.docker.io:80\r\n\r\n",
            b"CONNECT auth.docker.io:443 HTTP/1.1\r\nHost: auth.docker.io:443\r\n"
            b"Proxy-Authorization: Basic ZHVtbXk=\r\n\r\n",
            b"CONNECT auth.docker.io:443 HTTP/1.1\r\nHost: auth.docker.io:443\r\n"
            b"Host: auth.docker.io:443\r\n\r\n",
            b"CONNECT auth.docker.io:443 HTTP/1.1\r\nHost: auth.docker.io:443\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n",
            b"CONNECT auth.docker.io:443 HTTP/1.1\r\nHost: auth.docker.io:443\r\n"
            b"X-Unknown: opaque\r\n\r\n",
            b"CONNECT auth.docker.io:443 HTTP/1.1\r\nHost: registry-1.docker.io:443\r\n\r\n",
            b"CONNECT auth.docker.io:443 HTTP/1.1\r\nHost: auth.docker.io:443\r\n\r\nX",
            b"CONNECT AUTH.DOCKER.IO:443 HTTP/1.1\r\nHost: AUTH.DOCKER.IO:443\r\n\r\n",
            b"CONNECT 008.008.008.008:443 HTTP/1.1\r\nHost: 008.008.008.008:443\r\n\r\n",
            b"GET https://auth.docker.io/ HTTP/1.1\r\nHost: auth.docker.io\r\n\r\n",
        )
        for attempt in attempts:
            with self.subTest(attempt=attempt[:50]), self.assertRaises(ProxyRequestDenied):
                parse_connect(attempt, self.origins)

    def test_noncanonical_or_private_origin_map_is_refused(self):
        maps = (
            {"registry-1.docker.io": ["127.0.0.1"]},
            {"registry-1.docker.io": ["192.168.1.1"]},
            {"registry-1.docker.io": ["100.64.0.1"]},
            {"registry-1.docker.io": ["224.0.0.1"]},
            {"registry-1.docker.io": ["999.8.8.8"]},
            {"registry-1.docker.io": ["2001:4860::8888%fixture"]},
            {"registry-1.docker.io": ["::ffff:808:808"]},
            {"registry-1.docker.io": ["2002:808:808::"]},
            {"registry-1.docker.io": ["64:ff9b::808:808"]},
            {"8.8.8.8": ["1.1.1.1"]},
            {"127.1": ["1.1.1.1"]},
            {"0x7f0000.0x01": ["1.1.1.1"]},
            {"bad..example": ["1.1.1.1"]},
            {"-bad.example": ["1.1.1.1"]},
        )
        for origin in maps:
            with self.subTest(origin=origin), self.assertRaises(ProxyPolicyError):
                validate_origins(origin)

    def test_validated_mapping_is_detached_and_read_only(self):
        original = {"auth.docker.io": ["1.1.1.1"]}
        closed = validate_origins(original)
        self.assertIs(type(closed), ValidatedOrigins)
        original["auth.docker.io"].append("127.0.0.1")
        self.assertEqual(closed["auth.docker.io"], ("1.1.1.1",))
        with self.assertRaises(TypeError):
            operator.setitem(closed, "auth.docker.io", ("127.0.0.1",))
        with self.assertRaises(AttributeError):
            setattr(closed, "_addresses", original)

    def test_slow_connect_header_has_one_total_deadline(self):
        class SlowClient:
            def __init__(self):
                self.timeouts = []

            def settimeout(self, seconds):
                self.timeouts.append(seconds)

            def recv(self, _count):
                return b"C"

        client = SlowClient()
        with patch("peer_origin_proxy.time.monotonic", side_effect=(0, 1, 6)), \
                self.assertRaises(ProxyPolicyError):
            read_connect(client)
        self.assertEqual(len(client.timeouts), 1)

    def test_complete_connect_header_after_deadline_is_denied(self):
        client = Mock()
        client.recv.return_value = (
            b"CONNECT auth.docker.io:443 HTTP/1.1\r\nHost: auth.docker.io:443\r\n\r\n"
        )
        with (
            patch("peer_origin_proxy.time.monotonic", side_effect=(0, 1, 5)),
            self.assertRaisesRegex(ProxyPolicyError, "total deadline"),
        ):
            read_connect(client)

    def test_connect_header_reader_rejects_coalesced_payload(self):
        client = Mock()
        client.recv.return_value = (
            b"CONNECT auth.docker.io:443 HTTP/1.1\r\nHost: auth.docker.io:443\r\n\r\nbytes"
        )
        with self.assertRaisesRegex(ProxyRequestDenied, "pipelined"):
            read_connect(client)

    def test_connect_header_limits_apply_before_dial(self):
        request = b"CONNECT auth.docker.io:443 HTTP/1.1\r\nHost: auth.docker.io:443\r\n"
        too_long = request + b"User-Agent: " + b"x" * 1024 + b"\r\n\r\n"
        too_many_lines = request + b"User-Agent: x\r\n" * 31 + b"\r\n"
        oversized = request + b"User-Agent: " + b"x" * 8192 + b"\r\n\r\n"
        for raw in (too_long, too_many_lines, oversized):
            with self.subTest(size=len(raw)), self.assertRaises(ProxyPolicyError):
                parse_connect(raw, self.origins)

    def test_multi_address_connect_has_one_total_deadline(self):
        class FailedSocket:
            def settimeout(self, _seconds):
                # The fake raises on connect and does not wait.
                pass

            def connect(self, _address):
                raise OSError(111, "synthetic refusal")

            def close(self):
                # This fake owns no socket descriptor.
                pass

        origins = validate_origins({"registry-1.docker.io": ["8.8.8.8", "1.1.1.1"]})
        with patch("peer_origin_proxy.time.monotonic", side_effect=(0, 1, 6)), \
                patch("peer_origin_proxy.socket.socket", return_value=FailedSocket()) as constructor, \
                self.assertRaises(ProxyPolicyError):
            connect_pinned("registry-1.docker.io", origins)
        constructor.assert_called_once()

    def test_connect_only_dials_exact_numeric_ipv6_and_ipv4_pins(self):
        origins = validate_origins({"auth.docker.io": ["2001:4860::8888", "1.1.1.1"]})
        ipv6, ipv4 = Mock(), Mock()
        ipv6.connect.side_effect = OSError("synthetic refusal")
        with patch("peer_origin_proxy.socket.socket", side_effect=(ipv6, ipv4)) as constructor:
            self.assertIs(connect_pinned("auth.docker.io", origins), ipv4)
        self.assertEqual([call.args for call in constructor.call_args_list],
                         [(socket.AF_INET6, socket.SOCK_STREAM),
                          (socket.AF_INET, socket.SOCK_STREAM)])
        ipv6.connect.assert_called_once_with(("2001:4860::8888", 443, 0, 0))
        ipv4.connect.assert_called_once_with(("1.1.1.1", 443))
        ipv6.close.assert_called_once()
        ipv4.close.assert_not_called()

    def test_unvalidated_pins_are_refused_before_any_socket(self):
        origins = {"auth.docker.io": ("1.1.1.1", "127.0.0.1")}
        with (
            patch("peer_origin_proxy.socket.socket") as constructor,
            self.assertRaises(ProxyPolicyError),
        ):
            connect_pinned("auth.docker.io", origins)
        constructor.assert_not_called()

    def test_connect_closes_socket_on_interruption_and_late_success(self):
        with patch("peer_origin_proxy.socket.socket") as constructor:
            upstream = constructor.return_value
            upstream.connect.side_effect = KeyboardInterrupt
            with self.assertRaises(KeyboardInterrupt):
                connect_pinned("auth.docker.io", self.origins)
            upstream.close.assert_called_once()
            upstream.reset_mock()
            upstream.connect.side_effect = None
            with (
                patch("peer_origin_proxy.time.monotonic", side_effect=(0, 1, 5)),
                self.assertRaisesRegex(ProxyPolicyError, "total deadline"),
            ):
                connect_pinned("auth.docker.io", self.origins)
            upstream.close.assert_called_once()

    def test_one_opaque_tunnel_passes_bytes_and_half_closes(self):
        caller, proxy_client = socket.socketpair()
        proxy_upstream, remote = socket.socketpair()
        try:
            with ThreadPoolExecutor(max_workers=1) as workers:
                finished = workers.submit(handle_one, proxy_client, self.origins,
                                          upstream_factory=lambda _host, _map: proxy_upstream)
                caller.settimeout(3)
                remote.settimeout(3)
                caller.sendall(b"CONNECT auth.docker.io:443 HTTP/1.1\r\n"
                               b"Host: auth.docker.io:443\r\n\r\n")
                self.assertEqual(caller.recv(128), b"HTTP/1.1 200 Connection Established\r\n\r\n")
                caller.sendall(b"synthetic opaque client bytes")
                caller.shutdown(socket.SHUT_WR)
                self.assertEqual(remote.recv(128), b"synthetic opaque client bytes")
                self.assertEqual(remote.recv(1), b"")
                remote.sendall(b"synthetic opaque reply")
                remote.shutdown(socket.SHUT_WR)
                self.assertEqual(caller.recv(128), b"synthetic opaque reply")
                self.assertEqual(caller.recv(1), b"")
                self.assertEqual(finished.result(timeout=3), (29, 22))
                self.assertEqual(proxy_client.fileno(), -1)
                self.assertEqual(proxy_upstream.fileno(), -1)
        finally:
            caller.close()
            remote.close()

    def test_disallowed_connect_never_opens_an_upstream(self):
        caller, proxy_client = socket.socketpair()
        try:
            with ThreadPoolExecutor(max_workers=1) as workers:
                upstream = lambda _host, _map: self.fail("upstream was contacted")
                finished = workers.submit(handle_one, proxy_client, self.origins,
                                          upstream_factory=upstream)
                caller.sendall(b"CONNECT evil.example:443 HTTP/1.1\r\n"
                               b"Host: evil.example:443\r\n\r\n")
                with self.assertRaises(ProxyPolicyError):
                    finished.result(timeout=3)
                self.assertEqual(proxy_client.fileno(), -1)
        finally:
            caller.close()

    def test_idle_opaque_tunnel_stops_before_total_deadline(self):
        caller, proxy_client = socket.socketpair()
        proxy_upstream, remote = socket.socketpair()
        try:
            with self.assertRaisesRegex(ProxyPolicyError, "idle deadline"):
                tunnel_opaque(proxy_client, proxy_upstream, total_seconds=5,
                              idle_seconds=0.01)
        finally:
            caller.close()
            proxy_client.close()
            proxy_upstream.close()
            remote.close()

    def test_tunnel_total_deadline_precedes_idle_deadline(self):
        caller, proxy_client = socket.socketpair()
        proxy_upstream, remote = socket.socketpair()
        with (
            caller,
            proxy_client,
            proxy_upstream,
            remote,
            self.assertRaisesRegex(ProxyPolicyError, "total deadline"),
        ):
            tunnel_opaque(proxy_client, proxy_upstream, total_seconds=0.01, idle_seconds=5)

    def test_ready_payload_cannot_extend_total_deadline(self):
        caller, proxy_client = socket.socketpair()
        proxy_upstream, remote = socket.socketpair()
        with caller, proxy_client, proxy_upstream, remote:
            caller.sendall(b"bytes already ready")
            with (
                patch("peer_origin_proxy.time.monotonic", side_effect=(0, 0, 0, 1)),
                self.assertRaisesRegex(ProxyPolicyError, "total deadline"),
            ):
                tunnel_opaque(proxy_client, proxy_upstream, total_seconds=1)
            remote.setblocking(False)
            with self.assertRaises(BlockingIOError):
                remote.recv(1)

    def test_tunnel_rejects_unbounded_parameters(self):
        for options in ({"idle_seconds": float("nan")}, {"total_seconds": float("inf")},
                        {"max_bytes": True}, {"max_bytes": 1024**3 + 1}):
            with self.subTest(options=options), self.assertRaises(ProxyPolicyError):
                tunnel_opaque(Mock(), Mock(), **options)

    def test_tunnel_enforces_per_direction_byte_bound(self):
        caller, proxy_client = socket.socketpair()
        proxy_upstream, remote = socket.socketpair()
        with caller, proxy_client, proxy_upstream, remote:
            caller.sendall(b"1234")
            with self.assertRaisesRegex(ProxyPolicyError, "bytes exceeded bound"):
                tunnel_opaque(proxy_client, proxy_upstream, max_bytes=3, total_seconds=1)

    def test_readiness_race_retains_buffer_and_other_direction(self):
        client, upstream = Mock(), Mock()
        client.recv.side_effect = (BlockingIOError, b"request", b"")
        upstream.recv.side_effect = (b"reply", b"")
        client_writes = []
        upstream_writes = []

        def write_reply(data):
            client_writes.append(bytes(data))
            return len(data)

        def write_request(data):
            upstream_writes.append(bytes(data))
            if len(upstream_writes) == 1:
                raise BlockingIOError
            return len(data)

        client.send.side_effect = write_reply
        upstream.send.side_effect = write_request
        client_key = SimpleNamespace(fileobj=client)
        upstream_key = SimpleNamespace(fileobj=upstream)
        read, write = selectors.EVENT_READ, selectors.EVENT_WRITE
        with patch("peer_origin_proxy.selectors.DefaultSelector") as selector:
            selector.return_value.__enter__.return_value.select.side_effect = (
                [(upstream_key, read)],
                [(client_key, read | write)],
                [(client_key, read)],
                [(upstream_key, read | write)],
                [(client_key, read), (upstream_key, write)],
            )
            self.assertEqual(tunnel_opaque(client, upstream), (7, 5))
        self.assertEqual(client_writes, [b"reply"])
        self.assertEqual(upstream_writes, [b"request", b"request"])
        client.shutdown.assert_called_once_with(socket.SHUT_WR)
        upstream.shutdown.assert_called_once_with(socket.SHUT_WR)

    def test_would_block_does_not_extend_idle_deadline(self):
        for operation in (selectors.EVENT_READ, selectors.EVENT_WRITE):
            with self.subTest(operation=operation):
                client, upstream = Mock(), Mock()
                client.recv.side_effect = (b"request",)
                upstream.recv.side_effect = BlockingIOError
                upstream.send.side_effect = BlockingIOError
                clock = Mock(return_value=0)
                events = iter((
                    (0, [(SimpleNamespace(fileobj=client), selectors.EVENT_READ)]),
                    (1, [(SimpleNamespace(fileobj=upstream), operation)]),
                    (2, [(SimpleNamespace(fileobj=upstream), operation)]),
                ))

                def select(_timeout, *, events=events, clock=clock):
                    clock.return_value, ready = next(events)
                    return ready

                with (
                    patch("peer_origin_proxy.time.monotonic", clock),
                    patch("peer_origin_proxy.selectors.DefaultSelector") as selector,
                ):
                    selector.return_value.__enter__.return_value.select.side_effect = select
                    with self.assertRaisesRegex(ProxyPolicyError, "idle deadline"):
                        tunnel_opaque(client, upstream, total_seconds=5, idle_seconds=2)

    def test_handle_one_closes_client_even_when_upstream_close_raises(self):
        client, upstream = Mock(), Mock()
        client.recv.side_effect = (
            b"CONNECT auth.docker.io:443 HTTP/1.1\r\nHost: auth.docker.io:443\r\n\r\n",
            BlockingIOError,
        )
        upstream.close.side_effect = OSError("synthetic close error")
        with (
            patch("peer_origin_proxy.tunnel_opaque", return_value=(0, 0)),
            self.assertRaisesRegex(OSError, "synthetic close error"),
        ):
            handle_one(client, self.origins, upstream_factory=lambda *_: upstream)
        upstream.close.assert_called_once()
        client.close.assert_called_once()

    def test_handle_one_refuses_later_payload_queued_before_response(self):
        caller, proxy_client = socket.socketpair()
        proxy_upstream, remote = socket.socketpair()

        def dial_stub(_host, _origins):
            caller.sendall(b"bytes queued during dial")
            return proxy_upstream

        with caller, proxy_client, proxy_upstream, remote:
            caller.sendall(b"CONNECT auth.docker.io:443 HTTP/1.1\r\n"
                           b"Host: auth.docker.io:443\r\n\r\n")
            with self.assertRaisesRegex(ProxyRequestDenied, "Pipelined bytes"):
                handle_one(proxy_client, self.origins, upstream_factory=dial_stub)
            remote.settimeout(1)
            self.assertEqual(remote.recv(1), b"")
            self.assertEqual(proxy_client.fileno(), -1)


if __name__ == "__main__":
    unittest.main()
