"""Verify metadata CONNECT and private TLS admission without network I/O."""

from collections import deque
from contextlib import contextmanager, nullcontext
import os
from pathlib import Path
import socket
import stat
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from oc_google.metadata_destination import MetadataRoute
from oc_google import auth_offer, native_peer, native_transport
from test_google_auth_offer import offer, request


_AUTHORITY = b"oauth2.googleapis.com:443"
_CONNECT = b"CONNECT " + _AUTHORITY + b" HTTP/1.1\r\nHost: " + _AUTHORITY + b"\r\n\r\n"


class Peer:
    def __init__(self, *chunks):
        self.chunks = deque(chunks)
        self.writes = []
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.closed = True

    def settimeout(self, timeout):
        if not 0 < timeout <= 2:
            raise AssertionError("unbounded metadata socket")

    def recv(self, amount):
        return self.chunks.popleft() if self.chunks else b""

    def sendall(self, packet):
        self.writes.append(packet)


@contextmanager
def admit_fixture_peer(_connection, *, expected_group, read_cgroup):
    # The read end is live until close, so the exact group checks are exercised
    # without requiring the test runner to support the SO_PEERPIDFD sockopt.
    read_fd, write_fd = os.pipe()
    peer = native_peer._NativePeer(os.getpid(), read_fd, expected_group, read_cgroup)
    try:
        if not peer.active():
            raise AssertionError("The synthetic peer did not authenticate")
        yield peer
    finally:
        peer.close()
        os.close(write_fd)


class NativeTransportTest(unittest.TestCase):
    def setUp(self):
        self.owner = Mock()
        self.owner.active.return_value = True
        self.peer_admission = self.enterContext(patch.object(
            native_transport, "admit_native_peer", return_value=nullcontext(self.owner),
        ))
        self.tls = Mock()
        self.tls.selected_alpn_protocol.return_value = "http/1.1"
        self.context = Mock()
        self.context.wrap_socket.return_value = nullcontext(self.tls)

    def test_tls_context_refuses_password_requests_without_terminal_input(self):
        def needs_password(*args, password):
            password()

        context = Mock()
        context.load_cert_chain.side_effect = needs_password
        with patch.object(native_transport.ssl, "SSLContext", return_value=context):
            with self.assertRaisesRegex(native_transport.NativeTransportError, "cannot require interactive credentials"):
                native_transport.native_server_context(MetadataRoute.TOKEN, certificate="fixture.pem", key="fixture.key")

    def open(self, peer, route=MetadataRoute.TOKEN):
        return native_transport.open_native_metadata_channel(
            peer, route=route, deadline=time.monotonic() + 1, expected_group=b"/fixture",
            read_cgroup=Mock(), context=self.context, authorized=lambda: True,
        )

    def test_fragmented_exact_connect_exposes_owned_tls_channel(self):
        peer = Peer(_CONNECT[:27], _CONNECT[27:])
        with self.open(peer) as channel:
            self.assertIs(channel.stream, self.tls)
            self.assertTrue(channel.active())
            self.owner.active.return_value = False
            self.assertFalse(channel.active())
        self.assertTrue(peer.closed)
        self.assertEqual(peer.writes, [b"HTTP/1.1 200 Connection established\r\n\r\n"])
        self.context.wrap_socket.assert_called_once_with(peer, server_side=True)

    def test_denies_wrong_host_pipelining_or_trailing_headers_before_reply(self):
        for wire in (_CONNECT.replace(_AUTHORITY, b"other.invalid:443"), _CONNECT + b"x",
                     _CONNECT[:-2] + b"Extra: yes\r\n\r\n", b"x" * 4096):
            peer = Peer(wire)
            channel = self.open(peer)
            with self.assertRaises(native_transport.NativeTransportError, msg="Unexpected CONNECT permitted"):
                self.enterContext(channel)
            self.assertEqual(peer.writes, [])
            self.assertTrue(peer.closed)
        self.context.wrap_socket.assert_not_called()

    def test_owner_loss_before_connect_reply_never_starts_tls(self):
        self.owner.active.side_effect = [True, False]
        peer = Peer(_CONNECT)
        channel = self.open(peer)
        with self.assertRaises(native_transport.NativeTransportError, msg="Retired owner permitted"):
            self.enterContext(channel)
        self.assertEqual(peer.writes, [])
        self.context.wrap_socket.assert_not_called()

    def test_owner_loss_during_final_cgroup_read_withholds_connect_reply(self):
        self.peer_admission.side_effect = admit_fixture_peer
        live = True
        reads = 0

        def read_group(pid):
            nonlocal live, reads
            self.assertEqual(pid, os.getpid())
            reads += 1
            if reads == 3:
                live = False
            return b"0::/fixture\n"

        server, connector = socket.socketpair()
        with server, connector:
            connector.settimeout(1)
            connector.sendall(_CONNECT)
            channel = native_transport.open_native_metadata_channel(
                server, route=MetadataRoute.TOKEN, deadline=time.monotonic() + 1,
                expected_group=b"/fixture", read_cgroup=read_group, context=self.context,
                authorized=lambda: live,
            )
            with self.assertRaisesRegex(native_transport.NativeTransportError, "owner retired",
                                        msg="Native TLS started after owner loss"):
                self.enterContext(channel)
            self.assertEqual(connector.recv(128), b"")
        self.assertEqual(reads, 3)
        self.context.wrap_socket.assert_not_called()

    def test_owner_loss_during_browser_cgroup_read_withholds_private_forward_or_success_ack(self):
        self.peer_admission.side_effect = admit_fixture_peer
        for during in ("forward", "acknowledge"):
            with self.subTest(during=during), tempfile.TemporaryDirectory() as directory:
                live = True
                cancel_during_read = False

                def read_group(pid):
                    nonlocal live
                    self.assertEqual(pid, os.getpid())
                    if cancel_during_read:
                        live = False
                    return b"0::/fixture\n"

                with native_transport.open_native_browser_listener(
                    Path(directory), expected_group=lambda: b"/fixture", read_cgroup=read_group,
                    authorized=lambda: live,
                ) as (path, receive), socket.socket(socket.AF_UNIX) as connector:
                    connector.connect(str(path))
                    with socket.socket(socket.AF_INET) as reserve:
                        reserve.bind((auth_offer.HOST, 0))
                        port = reserve.getsockname()[1]
                    connector.sendall((offer(port) + "\n").encode("ascii"))
                    with receive(time.monotonic() + 2) as (_, gate):
                        gate.activate()
                        consume = gate._consume

                        def cancel_at_ack(callback, address):
                            nonlocal cancel_during_read
                            accepted = consume(callback, address)
                            cancel_during_read = True
                            return accepted

                        with socket.create_connection((auth_offer.HOST, port), timeout=1) as browser:
                            browser.sendall(request(port))
                            browser.shutdown(socket.SHUT_WR)
                            if during == "forward":
                                cancel_during_read = True
                                gate.serve_one()
                                connector.setblocking(False)
                                with self.assertRaises(BlockingIOError):
                                    connector.recv(4096)
                            else:
                                with patch.object(gate, "_consume", side_effect=cancel_at_ack):
                                    gate.serve_one()
                                self.assertEqual(gate.outcome, auth_offer.Outcome.UNCERTAIN)
                                connector.settimeout(1)
                                self.assertTrue(connector.recv(4096).startswith(b"GET /?"))
                            self.assertEqual(browser.recv(4096), auth_offer.acknowledgement(False))
                        self.assertIsNone(gate.take_forwarded())
                        self.assertFalse(live)

    def test_userinfo_is_an_owner_only_route(self):
        peer = Peer(_CONNECT)
        channel = self.open(peer, MetadataRoute.USERINFO)
        with self.assertRaises(native_transport.NativeTransportError, msg="Unexpected native userinfo accepted"):
            self.enterContext(channel)
        self.peer_admission.assert_not_called()
        self.assertTrue(peer.closed)

    def test_private_unix_listener_admits_only_its_ordered_connector(self):
        with tempfile.TemporaryDirectory() as directory:
            with native_transport.open_native_metadata_listener(
                Path(directory), contexts={MetadataRoute.TOKEN: self.context},
                expected_group=lambda: b"/fixture", read_cgroup=Mock(), authorized=lambda: True,
            ) as (path, accept):
                self.assertEqual(stat.S_IMODE(path.lstat().st_mode), 0o600)
                with self.assertRaises(native_transport.NativeTransportError), accept(
                    MetadataRoute.USERINFO, time.monotonic() + 1,
                ):
                    self.fail("Unexpected native userinfo accepted")
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connector:
                    connector.settimeout(1)
                    connector.connect(str(path))
                    connector.sendall(_CONNECT)
                    with accept(MetadataRoute.TOKEN, time.monotonic() + 1) as channel:
                        self.assertTrue(channel.active())
                        self.assertEqual(connector.recv(128), b"HTTP/1.1 200 Connection established\r\n\r\n")
            self.assertFalse(path.exists())

    def test_failed_browser_admission_consumes_the_listener_offer(self):
        with tempfile.TemporaryDirectory() as directory:
            with native_transport.open_native_browser_listener(
                Path(directory), expected_group=lambda: b"/fixture", read_cgroup=Mock(), authorized=lambda: True,
            ) as (path, receive):
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connector:
                    connector.connect(str(path))
                    connector.sendall(b"invalid.example\n")
                    admission = receive(time.monotonic() + 1)
                    with self.assertRaisesRegex(native_transport.NativeTransportError, "Invalid Google native sign-in link",
                                                msg="Invalid browser offer passed"):
                        self.enterContext(admission)
                admission = receive(time.monotonic() + 1)
                with self.assertRaisesRegex(native_transport.NativeTransportError, "owner retired",
                                            msg="Consumed browser offer restarted"):
                    self.enterContext(admission)

    def test_waiting_for_ownership_ends_on_cancellation(self):
        listener = Mock()
        listener.accept.side_effect = TimeoutError
        owner = iter((True, True, False))
        deadline = time.monotonic() + 60
        with self.assertRaisesRegex(native_transport.NativeTransportError, "owner retired"):
            native_transport._accept_owned(listener, deadline, lambda: next(owner))
        self.assertEqual(listener.accept.call_count, 2)
        self.assertTrue(all(call.args[0] <= .1 for call in listener.settimeout.call_args_list))


    def directory(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        directory.chmod(0o700)
        return directory

    def test_listener_directory_must_be_private_and_its_socket_must_stay_in_place(self):
        directory = self.directory()
        directory.chmod(0o750)
        with self.assertRaisesRegex(native_transport.NativeTransportError, "private directory"), \
                native_transport._private_listener(directory, "metadata.sock"):
            pass
        directory.chmod(0o700)
        with self.assertRaisesRegex(native_transport.NativeTransportError, "path changed"), \
                native_transport._private_listener(directory, "metadata.sock") as (path, _listener):
            path.unlink()
            path.write_bytes(b"")
        (directory / "metadata.sock").unlink()
        with self.assertRaisesRegex(native_transport.NativeTransportError, "disappeared"), \
                native_transport._private_listener(directory, "metadata.sock") as (path, _listener):
            path.unlink()
        # A directory retired with its socket leaves nothing to clean up.
        retired = directory / "retired"
        retired.mkdir(mode=0o700)
        with native_transport._private_listener(retired, "metadata.sock") as (path, _listener):
            path.unlink()
            retired.rmdir()

    def test_a_connection_accepted_after_the_owner_retired_is_closed(self):
        with native_transport._private_listener(self.directory(), "metadata.sock") as (path, listener):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connector:
                connector.connect(str(path))
                owner = iter((True, False, False))
                with self.assertRaisesRegex(native_transport.NativeTransportError, "owner retired"):
                    native_transport._accept_owned(listener, time.monotonic() + 1, lambda: next(owner))
                connector.settimeout(1)
                self.assertEqual(connector.recv(1), b"")

    def test_a_route_without_a_certificate_is_refused(self):
        with native_transport.open_native_metadata_listener(
            self.directory(), contexts={}, expected_group=lambda: b"/fixture", read_cgroup=Mock(),
            authorized=lambda: True,
        ) as (_path, accept), self.assertRaisesRegex(native_transport.NativeTransportError, "No certificate"), \
                accept(MetadataRoute.TOKEN, time.monotonic() + 1):
            pass

    def test_a_sign_in_link_must_be_one_bounded_line(self):
        for chunks, message in (((b"x" * 8193,), "byte limit"), ((), "Incomplete"), ((b"a\nb",), "trailing")):
            with self.subTest(message=message), self.assertRaisesRegex(native_transport.NativeTransportError, message):
                native_transport._read_offer(Peer(*chunks), time.monotonic() + 1)

    def test_browser_offer_needs_a_current_owner_before_and_after_admission(self):
        for authorized, peer_active in ((lambda: False, True), (lambda: True, False)):
            self.owner.active.return_value = peer_active
            with self.subTest(peer_active=peer_active), native_transport.open_native_browser_listener(
                self.directory(), expected_group=lambda: b"/fixture", read_cgroup=Mock(), authorized=authorized,
            ) as (path, receive), socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connector:
                connector.connect(str(path))
                with self.assertRaisesRegex(native_transport.NativeTransportError, "owner retired"), \
                        receive(time.monotonic() + 1):
                    pass

    def test_server_context_answers_only_its_own_name_and_route(self):
        with self.assertRaisesRegex(native_transport.NativeTransportError, "route"):
            native_transport.native_server_context(MetadataRoute.USERINFO, certificate="c.pem", key="k.pem")
        context = Mock()
        with patch.object(native_transport.ssl, "SSLContext", return_value=context):
            self.assertIs(native_transport.native_server_context(MetadataRoute.TOKEN, certificate="c.pem",
                                                                 key="k.pem"), context)
        check = context.set_servername_callback.call_args.args[0]
        self.assertIsNone(check(None, "oauth2.googleapis.com", None))
        self.assertEqual(check(None, "other.invalid", None), native_transport.ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME)

    def test_tunnel_refuses_an_early_close_a_retired_owner_and_another_protocol(self):
        with self.assertRaisesRegex(native_transport.NativeTransportError, "Incomplete"):
            self.enterContext(self.open(Peer(_CONNECT[:10])))
        self.owner.active.return_value = False
        with self.assertRaisesRegex(native_transport.NativeTransportError, "owner retired"):
            self.enterContext(self.open(Peer(_CONNECT)))
        self.owner.active.return_value = True
        self.tls.selected_alpn_protocol.return_value = "h2"
        with self.assertRaisesRegex(native_transport.NativeTransportError, "TLS channel"):
            self.enterContext(self.open(Peer(_CONNECT)))
