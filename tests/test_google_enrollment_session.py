"""Join private native framing, the durable journal and a fake Google destination."""

import json
from dataclasses import replace
import fcntl
import os
from pathlib import Path
from contextlib import ExitStack, contextmanager, nullcontext
import ssl
from tempfile import TemporaryDirectory
from threading import RLock
from types import SimpleNamespace
from typing import cast
import time
import unittest
from unittest.mock import Mock, patch

from oc_google import connect, enrollment, metadata_destination, metadata_workflow, registration
from oc_google import enrollment_session as enrollment_session_module
from oc_google.account_binding import AccountBindingError
from oc_google.auth_offer import Callback
from oc_google.enrollment import EnrollmentMetadataError
from oc_google.enrollment_session import EnrollmentSessionError, serve_cold_metadata, serve_initial_metadata
from oc_google.oauth_exchange import OAuthExchangeError
from oc_google.metadata_destination import MetadataRoute
from oc_google.metadata_ingress import MetadataIngressError
from oc_google.native_enrollment_acp import NativeEnrollmentAcp
from oc_google.native_service import (
    NativeInvocation, NativeRetirementUnconfirmed, NativeService, open_cold_service, open_enrollment_service,
)
from oc_google.native_namespace import NativeNamespaceError
from oc_google.native_transport import NativeChannel
from oc_google.token_diagnostic import (
    CurrentTierDetail, LoadBodyReason, OriginalProjectDetail, PostTokenDiagnostic, PostTokenStage, TokenDiagnostic,
    TokenStage,
)
from google_registration_fixture import record_enrollment_retired
from test_google_enrollment import BEARER, LOAD_REPLY, LOAD_REQUEST, SUBJECT
from test_google_metadata_ingress import FakePeer, packet
from test_google_metadata_destination import FakeChannel, IPV4, chunked_response, response
from test_google_oauth_exchange import (
    AUTHORIZATION, CODE, ID_SENTINEL, OIDC_SCOPE, STATE, cold_credential, cold_grant,
    form, grant, native_json, offer, refresh_form,
)
from tests.fixtures.seccomp_profile import guard_real_accounts

setUpModule = guard_real_accounts


TOKEN = MetadataRoute.TOKEN
USERINFO = MetadataRoute.USERINFO
LOAD = MetadataRoute.LOAD_CODE_ASSIST
CATALOG = MetadataRoute.FETCH_AVAILABLE_MODELS
_NATIVE_CURRENT = registration._HeldProfile._native_current


class NativePeer(FakePeer):
    def __init__(self, wire):
        super().__init__(wire, TimeoutError())
        self.replies = []
        self.closed = False
        self.live = True

    def active(self):
        return self.live

    def sendall(self, reply):
        self.replies.append(reply)

    def close(self):
        self.closed = True

    @contextmanager
    def channel(self):
        try:
            yield NativeChannel(self, self.active)
        finally:
            self.close()


def assert_alias_denied(test, raw_grant):
    test.responses[TOKEN] = raw_grant
    destination = test.destination

    def observe(route, **request):
        if route is not TOKEN:
            test.fail("Token alias reached UserInfo or another metadata route")
        return destination(route, **request)

    with patch.object(test, "destination", side_effect=observe):
        with test.assertRaisesRegex(OAuthExchangeError, "^Google OAuth token roles overlap$"):
            test.session()
    test.assertEqual(test.sent, [TOKEN])
    test.assertTrue(test.peers[TOKEN].closed)
    test.assertEqual(test.peers[TOKEN].replies, [])


class EnrollmentSessionTest(unittest.TestCase):
    def setUp(self):
        self.native_gate = self.enterContext(patch.object(registration._HeldProfile, "_native_current"))
        scratch = self.enterContext(TemporaryDirectory())
        self.journal_file = Path(scratch) / ".local/state/oc-sandbox/google/registrations/fixture/registration.json"
        self.enterContext(patch.object(registration, "_account_home", return_value=Path(scratch)))
        journal = registration.RegistrationJournal("fixture")
        enrollment = journal.begin("e" * 64)
        self.profile = self.enterContext(journal.enrollment_profile(enrollment))
        self.callback_gate = Mock()
        self.callback_gate.take_forwarded.return_value = Callback(STATE, CODE)
        self.fence = RLock()
        self.active = True
        self.retire_on_response = None
        self.peer_retire_on_response = None
        self.accepted = []
        self.sent = []
        self.responses = {TOKEN: grant(), USERINFO: SUBJECT, LOAD: LOAD_REPLY}
        self.peers = {
            TOKEN: NativePeer(packet(TOKEN, body=form(), changes={b"Authorization": AUTHORIZATION})),
            LOAD: NativePeer(packet(LOAD, body=LOAD_REQUEST, changes={b"Authorization": BEARER})),
        }

    def accept(self, route, deadline):
        self.assertGreater(deadline, time.monotonic())
        self.accepted.append(route)
        return self.peers[route].channel()

    def destination(self, route, *, authorization, deadline, deliver, body=b""):
        self.assertEqual(authorization, AUTHORIZATION if route is TOKEN else BEARER)
        if route is LOAD:
            self.assertEqual(body, LOAD_REQUEST)
            self.assertTrue(self.peers[TOKEN].closed)
        deliver(lambda: self.sent.append(route))
        if route is self.retire_on_response:
            with self.fence:
                self.active = False
        if route is self.peer_retire_on_response:
            self.peers[TOKEN].live = False
        return self.responses[route]

    def session(self, *, diagnostic=None, post_diagnostic=None):
        return serve_initial_metadata(
            offer=offer(), callback_gate=self.callback_gate, profile=self.profile,
            deadline=time.monotonic() + 3, accept=self.accept, fence=self.fence,
            authorized=lambda: self.active, destination=self.destination, diagnostic=diagnostic,
            post_diagnostic=post_diagnostic,
        )

    def attended_exchange(self, *, token_reply=None, userinfo=None, load=None, route_override=None):
        token = FakeChannel(response(grant() if token_reply is None else token_reply))
        token_socket, userinfo_socket = FakeChannel(), FakeChannel()
        trust = Mock(wrap_socket=Mock(side_effect=[token, userinfo, load]))
        self.enterContext(patch.object(metadata_destination, "_resolve", return_value=(2, IPV4)))
        self.enterContext(patch.object(metadata_destination, "_system_tls_context", return_value=trust))
        self.enterContext(patch.object(metadata_destination.socket, "socket",
                                       side_effect=[token_socket, userinfo_socket, FakeChannel()]))

        def deliver(route, **request):
            actual = route_override if route is USERINFO and route_override is not None else route
            if actual is LOAD:
                request["body"] = b"{}"
            return metadata_destination.exchange(actual, **request)

        self.destination = deliver
        return token, userinfo_socket

    def assert_token_only_refusal(self, *, spent, pending):
        saved = json.loads(self.journal_file.read_text())
        self.assertEqual(saved["enrollment_metadata_spent"], spent)
        self.assertIs(saved["metadata_pending"], pending)
        self.assertIsNone(saved["subject_digest"])
        self.assertEqual(self.accepted, [TOKEN])
        self.assertEqual(self.peers[TOKEN].replies, [])

    def test_load_request_admission_records_the_exact_local_error(self):
        diagnostic = PostTokenDiagnostic()
        self.peers[LOAD] = NativePeer(packet(LOAD, body=b"{}", changes={b"Authorization": BEARER}))
        with self.assertRaises(EnrollmentMetadataError) as refusal:
            self.session(post_diagnostic=diagnostic)
        self.assertIs(diagnostic.stage(refusal.exception), PostTokenStage.LOAD_ADMISSION)
        self.assertEqual(self.sent, [TOKEN, USERINFO])

    def test_load_http_reply_records_only_the_exact_attested_transport_error(self):
        diagnostic = PostTokenDiagnostic()
        http = FakeChannel(response(status=b"HTTP/1.1 400 synthetic-load-marker"))
        self.attended_exchange(userinfo=FakeChannel(response(SUBJECT)), load=http)
        with self.assertRaises(metadata_destination.MetadataDestinationError) as refusal:
            self.session(post_diagnostic=diagnostic)
        self.assertIs(diagnostic.stage(refusal.exception), PostTokenStage.LOAD_HTTP_REPLY)
        self.assertIsNone(diagnostic.stage(metadata_destination.MetadataDestinationError(str(refusal.exception))))
        self.assertIsNone(PostTokenDiagnostic().stage(refusal.exception))
        self.assertEqual(len(http.sent), 1)
        self.assertNotIn("synthetic-load-marker", self.journal_file.read_text())

    def test_load_body_records_only_the_exact_protected_reply(self):
        diagnostic = PostTokenDiagnostic()
        loaded = FakeChannel(response(b'{"synthetic-load-marker":1}'))
        self.attended_exchange(userinfo=FakeChannel(response(SUBJECT)), load=loaded)
        with self.assertRaises(EnrollmentMetadataError) as refusal:
            self.session(post_diagnostic=diagnostic)
        self.assertIs(diagnostic.stage(refusal.exception), PostTokenStage.LOAD_BODY)
        self.assertEqual(diagnostic.load_body_reasons(refusal.exception), (
            LoadBodyReason.TOP_LEVEL_FIELDS, LoadBodyReason.CURRENT_TIER, LoadBodyReason.ORIGINAL_PROJECT,
        ))
        self.assertEqual(diagnostic.load_account_details(refusal.exception), (
            CurrentTierDetail.ABSENT, OriginalProjectDetail.ABSENT,
        ))
        self.assertEqual(len(loaded.sent), 1)
        self.assertNotIn("synthetic-load-marker", self.journal_file.read_text())

    def test_load_fake_response_cannot_inherit_the_protected_stage(self):
        diagnostic = PostTokenDiagnostic()
        loaded = FakeChannel(response(b'{"synthetic-load-marker":1}'))
        self.attended_exchange(userinfo=FakeChannel(response(SUBJECT)), load=loaded)
        original = self.destination

        def substitute(route, **request):
            received = original(route, **request)
            return bytes(bytearray(received)) if route is LOAD else received

        self.destination = substitute
        with self.assertRaises(EnrollmentMetadataError) as refusal:
            self.session(post_diagnostic=diagnostic)
        self.assertIsNone(diagnostic.stage(refusal.exception))
        self.assertEqual(len(loaded.sent), 1)

    def assert_load_read_loss_has_no_diagnostic(self, *, lose_peer=False, bad_http=False, lose_pin=False):
        diagnostic = PostTokenDiagnostic()
        wire = (response(status=b"HTTP/1.1 400 synthetic-load-transport") if bad_http
                else response(b'{"synthetic-load-body":1}'))
        loaded = FakeChannel(wire)
        self.attended_exchange(userinfo=FakeChannel(response(SUBJECT)), load=loaded)
        primary = []
        original_recv = loaded.recv
        original_response = metadata_destination._response
        original_load = enrollment.VerifiedTokenReply.load_code_assist

        def lose_during_read(count):
            if lose_pin:
                self.native_gate.side_effect = registration.RegistrationUnavailable("synthetic exact native pin loss")
            elif lose_peer:
                self.peers[LOAD].live = False
            else:
                self.active = False
            return original_recv(count)

        def capture_response(connection, *args):
            try:
                return original_response(connection, *args)
            except metadata_destination.MetadataDestinationError as error:
                if connection is loaded:
                    primary.append(error)
                raise

        def capture_load(verified, **request):
            try:
                return original_load(verified, **request)
            except EnrollmentMetadataError as error:
                primary.append(error)
                raise

        expected = metadata_destination.MetadataDestinationError if bad_http else EnrollmentMetadataError
        with patch.object(loaded, "recv", side_effect=lose_during_read) as receive, \
                patch.object(metadata_destination, "_response", side_effect=capture_response), \
                patch.object(enrollment.VerifiedTokenReply, "load_code_assist", new=capture_load):
            with self.assertRaises(expected) as refused:
                self.session(post_diagnostic=diagnostic)
        self.assertIsNone(diagnostic.stage(refused.exception))
        error, = primary
        self.assertIs(refused.exception, error)
        if lose_pin:
            self.assertTrue(self.active)
            self.assertTrue(self.peers[LOAD].live)
        receive.assert_called()
        self.assertEqual(len(loaded.sent), 1)
        self.assertEqual(self.accepted, [TOKEN, LOAD])
        self.assertEqual(self.peers[LOAD].replies, [])
        self.assertTrue(self.peers[LOAD].closed)

    def test_load_body_refusal_does_not_mark_after_phase_owner_loss_in_receive(self):
        self.assert_load_read_loss_has_no_diagnostic()

    def test_load_http_refusal_does_not_mark_after_exact_peer_loss_in_receive(self):
        self.assert_load_read_loss_has_no_diagnostic(lose_peer=True, bad_http=True)

    def test_load_body_refusal_does_not_mark_after_exact_native_pin_loss_in_receive(self):
        self.assert_load_read_loss_has_no_diagnostic(lose_pin=True)

    def assert_load_native_reply_failure(self, *, timeout_setup=False, owner_loss=False):
        post = PostTokenDiagnostic()
        peer = self.peers[LOAD]
        original_timeout = peer.settimeout

        def fail_send(packet):
            if owner_loss:
                self.active = False
            raise BrokenPipeError("synthetic LOAD publication failure")

        def fail_timeout(seconds):
            if LOAD in self.sent:
                raise OSError("synthetic LOAD publication timeout setup failure")
            original_timeout(seconds)

        with patch.object(peer, "settimeout", side_effect=fail_timeout if timeout_setup else original_timeout), \
                patch.object(peer, "sendall", side_effect=fail_send) as send:
            with self.assertRaisesRegex(EnrollmentSessionError, "native metadata reply did not settle") as refusal:
                self.session(post_diagnostic=post)

        stage = post.stage(refusal.exception)
        self.assertEqual(getattr(stage, "name", None), None if owner_loss else "LOAD_NATIVE_REPLY")
        self.assertEqual(self.sent, [TOKEN, USERINFO, LOAD])
        self.assertEqual(self.accepted, [TOKEN, LOAD])
        self.assertEqual(send.call_count, 0 if timeout_setup else 1)
        self.assertEqual(peer.replies, [])
        self.assertTrue(peer.closed)
        self.assertNotIn("synthetic LOAD", str(refusal.exception))

    def test_load_native_send_failure_records_only_the_translated_error(self):
        self.assert_load_native_reply_failure()

    def test_load_native_timeout_setup_failure_records_before_any_send(self):
        self.assert_load_native_reply_failure(timeout_setup=True)

    def test_load_native_send_failure_with_owner_loss_has_no_diagnostic(self):
        self.assert_load_native_reply_failure(owner_loss=True)

    def test_attended_initial_token_rejection_has_exact_grant_stage(self):
        diagnostic = TokenDiagnostic()
        token, _ = self.attended_exchange(token_reply=grant(scope="synthetic-invalid-scope"))
        with self.assertRaises(OAuthExchangeError) as refusal:
            self.session(diagnostic=diagnostic)
        self.assertIs(diagnostic.stage(refusal.exception), TokenStage.GRANT_SCOPE_UNKNOWN)
        self.assertEqual(len(token.sent), 1)
        self.assert_token_only_refusal(spent=1, pending=False)
        self.assertNotIn("synthetic-invalid-scope", self.journal_file.read_text())

    def test_valid_token_then_userinfo_setup_failure_has_distinct_stage(self):
        diagnostic = TokenDiagnostic()
        token, userinfo_socket = self.attended_exchange()
        userinfo_socket.connect.side_effect = OSError("synthetic-userinfo-network")
        with self.assertRaises(metadata_destination.MetadataDestinationError) as refusal:
            self.session(diagnostic=diagnostic)
        self.assertIs(diagnostic.stage(refusal.exception), TokenStage.USERINFO_PRE_WRITE)
        self.assertEqual(len(token.sent), 1)
        self.assertFalse(userinfo_socket.sent)
        self.assert_token_only_refusal(spent=1, pending=False)

    def test_complete_chunked_token_and_ignored_vary_reach_validation_without_persistence(self):
        diagnostic = TokenDiagnostic()
        token, userinfo_socket = self.attended_exchange()
        raw_grant = grant()
        marker = b"synthetic-ignored-vary-value"
        encoded = f"{len(raw_grant):x}\r\n".encode("ascii") + raw_grant + b"\r\n0\r\n\r\n"
        token.chunks.clear()
        token.chunks.extend((
            chunked_response(encoded, headers=(b"Vary: " + marker, b"vary: Origin")),
            ssl.SSLEOFError("synthetic TLS shutdown"),
        ))
        userinfo_socket.connect.side_effect = OSError("synthetic UserInfo setup refusal")
        with self.assertRaises(metadata_destination.MetadataDestinationError) as refusal:
            self.session(diagnostic=diagnostic)
        self.assertIs(diagnostic.stage(refusal.exception), TokenStage.USERINFO_PRE_WRITE)
        self.assert_token_only_refusal(spent=1, pending=False)
        saved = self.journal_file.read_bytes()
        self.assertNotIn(marker, saved)
        self.assertNotIn(raw_grant, saved)
        self.assertNotIn(marker.decode("ascii"), str(refusal.exception))

    def test_userinfo_reservation_refusal_before_send_remains_generic(self):
        diagnostic = TokenDiagnostic()
        userinfo = FakeChannel()
        token, _ = self.attended_exchange(userinfo=userinfo)
        original = registration._HeldProfile._save

        def save(held, record, **kwargs):
            original(held, record, **kwargs)
            if record.enrollment_metadata_spent == 2 and record.metadata_pending:
                raise metadata_destination._MetadataSetupError("synthetic reservation refusal")

        with patch.object(registration._HeldProfile, "_save", autospec=True, side_effect=save):
            with self.assertRaises(metadata_destination.MetadataDestinationError) as refusal:
                self.session(diagnostic=diagnostic)
        self.assertIsNone(diagnostic.stage(refusal.exception))
        self.assertEqual(len(token.sent), 1)
        self.assertEqual(userinfo.sent, [])
        self.assert_token_only_refusal(spent=2, pending=True)

    def test_partial_userinfo_write_remains_generic(self):
        diagnostic = TokenDiagnostic()
        userinfo = FakeChannel()
        userinfo.send_limit = 1
        token, _ = self.attended_exchange(userinfo=userinfo)
        with self.assertRaises(registration.RegistrationUnavailable) as refusal:
            self.session(diagnostic=diagnostic)
        self.assertIsNone(diagnostic.stage(refusal.exception))
        self.assertEqual(len(token.sent), 1)
        self.assertEqual(len(userinfo.sent), 1)
        self.assert_token_only_refusal(spent=2, pending=True)

    def test_userinfo_diagnostic_refuses_other_route(self):
        diagnostic = TokenDiagnostic()
        token, other_socket = self.attended_exchange(route_override=LOAD)
        other_socket.connect.side_effect = OSError("synthetic-foreign-route")
        with self.assertRaises(metadata_destination.MetadataDestinationError) as refusal:
            self.session(diagnostic=diagnostic)
        self.assertIsNone(diagnostic.stage(refusal.exception))
        self.assertEqual(len(token.sent), 1)
        self.assert_token_only_refusal(spent=1, pending=False)

    def test_fake_typed_refusal_cannot_reuse_foreign_observation(self):
        diagnostic = TokenDiagnostic()
        foreign = TokenDiagnostic()
        error = metadata_destination._ResponseRefused("synthetic foreign refusal", TokenStage.HTTP_400)
        foreign.mark(error)
        fake = self.destination

        def fail_after_fake_write(route, **request):
            fake(route, **request)
            raise error

        self.destination = fail_after_fake_write
        with self.assertRaises(metadata_destination.MetadataDestinationError) as refusal:
            self.session(diagnostic=diagnostic)
        self.assertIs(refusal.exception, error)
        self.assertIsNone(diagnostic.stage(error))
        self.assert_token_only_refusal(spent=1, pending=False)

    def test_exact_operations_use_separate_native_connections(self):
        observation = self.session()
        self.assertTrue(observation.load.tier_reported and observation.load.project_reported)
        self.assertEqual(self.accepted, [TOKEN, LOAD])
        self.assertEqual(self.sent, [TOKEN, USERINFO, LOAD])
        for route in self.accepted:
            peer = self.peers[route]
            self.assertTrue(peer.closed)
            reply, = peer.replies
            headers, body = reply.split(b"\r\n\r\n", 1)
            self.assertIn(b"Connection: close", headers)
            expected = self.responses[route]
            if route is TOKEN:
                expected = native_json(json.loads(expected))
            self.assertEqual(body, expected)
        self.callback_gate.take_forwarded.assert_called_once_with()

    def test_initial_oidc_reply_reaches_native_with_scope_and_without_identity_token(self):
        self.responses[TOKEN] = grant(scope=OIDC_SCOPE, id_token=ID_SENTINEL, refresh_token_expires_in=7200)
        self.session()
        self.assertEqual(self.sent, [TOKEN, USERINFO, LOAD])
        response, = self.peers[TOKEN].replies
        self.assertEqual(response.split(b"\r\n\r\n", 1)[1], native_json(json.loads(
            grant(scope=OIDC_SCOPE, refresh_token_expires_in=7200),
        )))
        self.assertNotIn(ID_SENTINEL.encode("ascii"), response)

    def test_invalid_initial_identity_stops_before_userinfo_or_native_reply(self):
        self.responses[TOKEN] = grant(id_token=ID_SENTINEL)
        with self.assertRaises(OAuthExchangeError):
            self.session()
        self.assertEqual(self.sent, [TOKEN])
        self.assertEqual(self.accepted, [TOKEN])
        self.assertTrue(self.peers[TOKEN].closed)
        self.assertEqual(self.peers[TOKEN].replies, [])

    def test_initial_identity_alias_as_access_never_leaves_token_exchange(self):
        assert_alias_denied(self, grant(scope=OIDC_SCOPE, id_token=ID_SENTINEL, access_token=ID_SENTINEL))

    def test_initial_identity_alias_as_refresh_never_leaves_token_exchange(self):
        assert_alias_denied(self, grant(scope=OIDC_SCOPE, id_token=ID_SENTINEL, refresh_token=ID_SENTINEL))

    def test_unverified_subject_withholds_token_and_closes_channel(self):
        self.responses[USERINFO] = b"{}"
        with self.assertRaises(AccountBindingError):
            self.session()
        self.assertEqual(self.sent, [TOKEN, USERINFO])
        self.assertEqual(self.accepted, [TOKEN])
        self.assertTrue(self.peers[TOKEN].closed)
        self.assertEqual(self.peers[TOKEN].replies, [])

    def test_revocation_before_reply_withholds_bytes_and_next_connection(self):
        self.retire_on_response = USERINFO
        with self.assertRaisesRegex(EnrollmentSessionError, "owner retired"):
            self.session()
        self.assertEqual(self.sent, [TOKEN, USERINFO])
        self.assertEqual(self.accepted, [TOKEN])
        self.assertTrue(self.peers[TOKEN].closed)
        self.assertEqual(self.peers[TOKEN].replies, [])
        self.assertIsNone(json.loads(self.journal_file.read_text())["subject_digest"])

    def test_generation_on_native_channel_is_closed_before_any_outbound_write(self):
        peer = NativePeer(packet(TOKEN, request_line=b"POST /v1internal:streamGenerateContent HTTP/1.1"))
        self.peers[TOKEN] = peer
        with self.assertRaises(MetadataIngressError):
            self.session()
        self.assertTrue(peer.closed)
        self.assertEqual(peer.replies, [])
        self.assertEqual(self.sent, [])
        self.callback_gate.take_forwarded.assert_not_called()

    def test_connector_loss_withholds_subject_and_reply_with_supervisor_still_active(self):
        self.peer_retire_on_response = USERINFO
        with self.assertRaisesRegex(EnrollmentSessionError, "owner retired"):
            self.session()
        self.assertTrue(self.active)
        self.assertEqual(self.sent, [TOKEN, USERINFO])
        self.assertEqual(self.peers[TOKEN].replies, [])
        self.assertIsNone(json.loads(self.journal_file.read_text())["subject_digest"])

    def test_live_peer_returning_after_owner_loss_cannot_spend_provider_write(self):
        checked_after_spend = False

        def verify_invocation():
            nonlocal checked_after_spend
            checked_after_spend |= json.loads(self.journal_file.read_text())["metadata_pending"]

        def peer_check():
            if checked_after_spend:
                self.active = False
            return True

        self.native_gate.side_effect = verify_invocation
        peer = self.peers[TOKEN]
        with patch.object(peer, "active", side_effect=peer_check):
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "authority"):
                self.session()
        self.assertEqual(self.sent, [])
        self.assertEqual(peer.replies, [])
        self.assertTrue(json.loads(self.journal_file.read_text())["metadata_pending"])

    def test_live_peer_returning_after_owner_loss_cannot_release_native_reply(self):
        peer = self.peers[TOKEN]
        reply_pending = False
        settimeout = peer.settimeout

        def note_reply_timeout(timeout):
            nonlocal reply_pending
            settimeout(timeout)
            reply_pending |= self.sent == [TOKEN, USERINFO]

        def peer_check():
            if reply_pending:
                self.active = False
            return True

        with patch.object(peer, "settimeout", side_effect=note_reply_timeout), \
                patch.object(peer, "active", side_effect=peer_check):
            with self.assertRaisesRegex(EnrollmentSessionError, "owner retired"):
                self.session()
        self.assertTrue(reply_pending)
        self.assertEqual(self.sent, [TOKEN, USERINFO])
        self.assertEqual(peer.replies, [])

    def test_invocation_loss_after_upstream_response_withholds_all_native_bytes(self):
        destination = self.destination

        def retire_after_userinfo(route, **request):
            result = destination(route, **request)
            if route is USERINFO:
                self.native_gate.side_effect = registration.RegistrationUnavailable("Exact invocation retired")
            return result

        self.destination = retire_after_userinfo
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "invocation retired"):
            self.session()
        self.assertEqual(self.sent, [TOKEN, USERINFO])
        self.assertTrue(self.active)
        self.assertTrue(self.peers[TOKEN].live)
        self.assertEqual(self.peers[TOKEN].replies, [])

    def test_enrollment_needs_the_bound_service_and_exact_drained_dialogue(self):
        unit = "oc-google-acp-" + "e" * 24 + ".service"
        identity = NativeInvocation(unit, "f" * 32, b"/fixture", 123)
        service = NativeService(unit, Mock(), "fixture", self.profile.phase_scope)
        other = NativeService(unit, service.process, "fixture", object())
        acp = object.__new__(NativeEnrollmentAcp)
        acp._process = service.process
        acp._drained_sign_in = False
        acp._drained_cold_session = True
        self.profile.reserve_enrollment_spawn(lambda: True)
        with self.assertRaises(registration.RegistrationUnavailable):
            self.profile.reserve_enrollment_spawn(lambda: True)
        object.__setattr__(service, "attested", identity)
        replacement = NativeInvocation(identity.unit, "f" * 32, identity.group, identity.pid + 1)
        with patch.object(NativeService, "invocation", return_value=replacement):
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "original attestation"):
                self.profile.bind_native_invocation(service, authorized=lambda: True)
        with patch.object(NativeService, "invocation", return_value=identity):
            with self.assertRaises(registration.RegistrationUnavailable):
                self.profile.bind_native_invocation(other, authorized=lambda: True)
            self.assertEqual(self.sent, [])
            self.profile.bind_native_invocation(service, authorized=lambda: True)
        result = self.session()
        native = self.profile.path / "antigravity-acp"
        native.mkdir(mode=0o700)
        token = native / "acp_token.json"
        token.touch(mode=0o600)
        token.write_bytes(cold_credential())
        object.__setattr__(service, "retired", identity)
        object.__setattr__(other, "retired", identity)
        with self.assertRaises(registration.RegistrationUnavailable):
            self.profile.complete_enrollment(service, acp, completion=result.completion, authorized=lambda: True)
        acp._drained_sign_in = True
        with self.assertRaises(registration.RegistrationUnavailable):
            self.profile.complete_enrollment(other, acp, completion=result.completion, authorized=lambda: True)
        status = self.profile.complete_enrollment(service, acp, completion=result.completion, authorized=lambda: True)
        self.assertIs(status.phase, registration.Phase.ENROLLMENT_RETIRED)


_CATALOG_REFUSAL = "historical catalog is unavailable"
_FLASH = "gemini-2.5-flash"


class ColdMetadataSessionTest(unittest.TestCase):
    def setUp(self):
        self.native_gate = self.enterContext(patch.object(registration._HeldProfile, "_native_current"))
        scratch = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.object(registration, "_account_home", return_value=Path(scratch)))
        journal = registration.RegistrationJournal("fixture")
        enrolled = journal.begin("e" * 64)
        with journal.enrollment_profile(enrolled) as initial:
            for route in (TOKEN, USERINFO, LOAD):
                initial.spend_metadata(route, lambda: None, authorized=lambda: True)
                if route is USERINFO:
                    initial.bind_subject(b"old-fixture-bearer", SUBJECT, authorized=lambda: True)
            native = initial.path / "antigravity-acp"
            native.mkdir(mode=0o700)
            self.credential = native / "acp_token.json"
            self.credential.touch(mode=0o600)
            self.credential.write_bytes(cold_credential())
        record_enrollment_retired(journal, enrolled)
        check = journal.begin_cold_check(enrolled)
        self.check = check
        self.profile_scope = self.enterContext(ExitStack())
        self.profile = self.profile_scope.enter_context(journal.cold_profile(check))
        self.journal = journal
        self.scratch = Path(scratch)
        self.fence = RLock()
        access = json.loads(grant())
        del access["refresh_token"]
        row = {"displayName": "Synthetic Gemini Pro", "model": "MODEL_FIXTURE",
               "modelProvider": "MODEL_PROVIDER_GOOGLE", "apiProvider": "API_PROVIDER_GOOGLE_GEMINI",
               "maxTokens": 4096, "maxOutputTokens": 512}
        self.responses = {
            TOKEN: json.dumps(access).encode(), USERINFO: SUBJECT, LOAD: LOAD_REPLY,
            CATALOG: json.dumps({
                "models": {"gemini-fixture": row, "other-fixture": row | {"apiProvider": "OTHER_FIXTURE"}},
                "defaultAgentModelId": "gemini-fixture", "agentModelSorts": [],
            }).encode(),
        }
        self.project = b'{"project":"oc-synthetic-stage-a"}'
        self.peers = {
            TOKEN: NativePeer(packet(TOKEN, body=refresh_form(), changes={
                b"Authorization": None, b"X-Goog-Api-Client": b"synthetic-client",
            })),
            LOAD: NativePeer(packet(LOAD, body=LOAD_REQUEST, changes={b"Authorization": BEARER})),
            CATALOG: self.catalog_peer(self.project),
        }
        self.sent = []

    def catalog_peer(self, body):
        return NativePeer(packet(CATALOG, body=body, changes={b"Authorization": BEARER, b"Connection": b"close"}))

    def destination(self, route, *, authorization, deadline, deliver, body=b""):
        self.assertGreater(deadline, time.monotonic())
        self.assertEqual(authorization, None if route is TOKEN else BEARER)
        if route is CATALOG:
            self.assertEqual(json.loads(body), json.loads(self.project))
        deliver(lambda: self.sent.append(route))
        return self.responses[route]

    def session(self, *, post_diagnostic=None):
        return serve_cold_metadata(
            profile=self.profile, deadline=time.monotonic() + 3, accept=lambda route, deadline: self.peers[route].channel(),
            fence=self.fence, authorized=lambda: True, destination=self.destination, post_diagnostic=post_diagnostic,
        )

    def test_cold_load_body_keeps_the_same_protected_fixed_reasons(self):
        diagnostic = PostTokenDiagnostic()
        channels = [FakeChannel(response(self.responses[TOKEN])), FakeChannel(response(SUBJECT)),
                    FakeChannel(response(b'{"synthetic-cold-load-marker":1}'))]
        trust = Mock(wrap_socket=Mock(side_effect=channels))
        with patch.object(metadata_destination, "_resolve", return_value=(2, IPV4)), \
                patch.object(metadata_destination, "_system_tls_context", return_value=trust), \
                patch.object(metadata_destination.socket, "socket", side_effect=[FakeChannel() for _ in channels]), \
                patch.object(self, "destination", metadata_destination.exchange):
            with self.assertRaises(EnrollmentMetadataError) as refusal:
                self.session(post_diagnostic=diagnostic)
        self.assertIs(diagnostic.stage(refusal.exception), PostTokenStage.LOAD_BODY)
        self.assertEqual(diagnostic.load_body_reasons(refusal.exception), (
            LoadBodyReason.TOP_LEVEL_FIELDS, LoadBodyReason.CURRENT_TIER, LoadBodyReason.ORIGINAL_PROJECT,
        ))
        self.assertEqual(diagnostic.load_account_details(refusal.exception), (
            CurrentTierDetail.ABSENT, OriginalProjectDetail.ABSENT,
        ))
        self.assertEqual([len(channel.sent) for channel in channels], [1, 1, 1])
        self.assertFalse(self.peers[CATALOG].closed)
        self.assertEqual(self.peers[LOAD].replies, [])
        self.assertNotIn("synthetic-cold-load-marker", str(refusal.exception))

    def test_cold_phase_observes_gemini_on_four_exact_metadata_routes(self):
        observation = self.session()
        self.assertEqual(observation.gemini_models, ("gemini-fixture",))
        self.assertEqual(self.sent, [TOKEN, USERINFO, LOAD, CATALOG])
        self.assertTrue(all(peer.closed and len(peer.replies) == 1 for peer in self.peers.values()))

    def test_cold_oidc_reply_reaches_native_with_scope_and_without_identity_token(self):
        self.responses[TOKEN] = cold_grant(scope=OIDC_SCOPE, id_token=ID_SENTINEL)
        self.session()
        self.assertEqual(self.sent, [TOKEN, USERINFO, LOAD, CATALOG])
        response, = self.peers[TOKEN].replies
        self.assertEqual(response.split(b"\r\n\r\n", 1)[1], native_json(json.loads(cold_grant(scope=OIDC_SCOPE))))
        self.assertNotIn(ID_SENTINEL.encode("ascii"), response)

    def test_invalid_cold_oidc_envelope_stops_before_userinfo_or_native_reply(self):
        self.responses[TOKEN] = cold_grant(scope=OIDC_SCOPE, id_token=ID_SENTINEL, refresh_token_expires_in=7200)
        with self.assertRaises(OAuthExchangeError):
            self.session()
        self.assertEqual(self.sent, [TOKEN])
        self.assertTrue(self.peers[TOKEN].closed)
        self.assertEqual(self.peers[TOKEN].replies, [])

    def test_cold_identity_alias_as_access_never_leaves_token_exchange(self):
        assert_alias_denied(self, cold_grant(scope=OIDC_SCOPE, id_token=ID_SENTINEL, access_token=ID_SENTINEL))

    def test_wrong_project_blocks_catalog_before_outbound_write(self):
        self.peers[CATALOG] = self.catalog_peer(b'{"project":"different-project"}')
        with self.assertRaises(EnrollmentMetadataError):
            self.session()
        self.assertEqual(self.sent, [TOKEN, USERINFO, LOAD])
        self.assertTrue(self.peers[CATALOG].closed)
        self.assertEqual(self.peers[CATALOG].replies, [])

    def test_invalid_catalog_is_withheld_from_native(self):
        self.responses[CATALOG] = b'{"models":{},"defaultAgentModelId":"missing","agentModelSorts":[]}'
        with self.assertRaises(EnrollmentMetadataError):
            self.session()
        self.assertEqual(self.sent, [TOKEN, USERINFO, LOAD, CATALOG])
        self.assertTrue(self.peers[CATALOG].closed)
        self.assertEqual(self.peers[CATALOG].replies, [])

    def test_missing_credential_cannot_use_an_available_catalog(self):
        self.credential.unlink()
        with self.assertRaises(registration.RegistrationUnavailable):
            self.session()
        self.assertEqual(self.sent, [])
        self.assertEqual(self.peers[TOKEN].replies, [])

    def test_in_place_change_after_refresh_write_stops_further_calls(self):
        inode = self.credential.stat().st_ino
        destination = self.destination

        def mutate_after_write(route, **request):
            reply = destination(route, **request)
            if route is TOKEN:
                self.credential.write_bytes(cold_credential(refresh_token="different-fixture-token"))
                self.assertEqual(self.credential.stat().st_ino, inode)
            return reply

        self.destination = mutate_after_write
        with self.assertRaises(registration.RegistrationUnavailable):
            self.session()
        self.assertEqual(self.sent, [TOKEN])
        self.assertTrue(self.peers[TOKEN].closed)
        self.assertEqual(self.peers[TOKEN].replies, [])

    def make_replica_root(self):
        runtime = self.scratch / "runtime"
        self.enterContext(patch.object(registration, "_RUNTIME_PARENT", runtime))
        root = runtime / str(os.geteuid()) / ("oc-g-" + "a" * 24)
        root.mkdir(mode=0o700, parents=True)
        root.parent.chmod(0o700)
        return root, "oc-google-acp-" + "b" * 24 + ".service"

    def cold_custody_settlement(self):
        self.native_gate.side_effect = lambda: _NATIVE_CURRENT(self.profile.spend_metadata.__self__)
        root, unit = self.make_replica_root()
        replica = self.profile.stage_cold_source(root, unit, authorized=lambda: True)
        copy = replica.mount_path() / "antigravity-acp" / "acp_token.json"
        self.assertEqual(copy.read_bytes(), self.credential.read_bytes())
        self.assertNotEqual(copy.stat().st_ino, self.credential.stat().st_ino)
        with self.assertRaises(registration.RegistrationUnavailable):
            self.profile.spend_metadata(TOKEN, lambda: self.fail("sent before invocation"), authorized=lambda: True)
        process = Mock()
        service = NativeService(unit, process, "fixture")
        identity = NativeInvocation(unit, "c" * 32, b"/fixture", 123)
        object.__setattr__(service, "attested", identity)
        self.enterContext(patch.object(NativeService, "invocation", return_value=identity))
        replica.reserve_spawn(lambda: True)
        self.profile.bind_native_invocation(service, authorized=lambda: True)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "live or uncertain service"):
            replica.remove()
        result = self.session()
        observation = registration.ColdObservation(self.check, True, 0, True)
        acp = object.__new__(NativeEnrollmentAcp)
        acp._process = process
        acp._drained_cold_session = False
        settlement = {"observed": result, "completion": result.completion, "service": service, "acp": acp}
        return replica, root, observation, settlement, identity

    def finish_native_retirement(self, settlement, identity):
        object.__setattr__(settlement["service"], "retired", identity)
        settlement["acp"]._drained_cold_session = True

    def read_historical_catalog(self):
        return self.journal.read_historical_catalog(expected_build_digest=self.check.enrollment.build_digest,
                                                    deadline=time.monotonic() + 1)

    def test_exact_custody_publication_waits_for_root_removal(self):
        replica, root, observation, settlement, identity = self.cold_custody_settlement()
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "phase retirement is incomplete"):
            self.profile.complete_cold_custody(observation, **settlement, authorized=lambda: True)
        self.finish_native_retirement(settlement, identity)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "retirement is incomplete"):
            self.profile.complete_cold_custody(observation, **settlement, authorized=lambda: True)
        moved = root.with_name(root.name + "-moved")
        root.rename(moved)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "retirement is incomplete"):
            self.profile.complete_cold_custody(observation, **settlement, authorized=lambda: True)
        moved.rename(root)
        replica.remove()
        quarantine = root.with_name("." + root.name + "-retire")
        quarantine.mkdir()
        try:
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "retirement is incomplete"):
                self.profile.complete_cold_custody(observation, **settlement, authorized=lambda: True)
        finally:
            quarantine.rmdir()
        with self.assertRaises(registration.RegistrationUnavailable):
            self.profile.complete_cold_custody(observation, **settlement, authorized=lambda: False)
        lock = self.profile.spend_metadata.__self__._slot.lock
        lock_identity = os.fstat(lock)
        real_sync, real_write, real_rename = os.fsync, os.pwrite, os.rename
        live = True

        def lose_at_publication_sync(fd):
            nonlocal live
            result = real_sync(fd)
            if (os.path.samestat(lock_identity, os.fstat(fd))
                    and os.pread(fd, 2, 0) in (b"", b"R")):
                live = False
            return result

        def lose_at_durable_ready_write(fd, data, offset):
            nonlocal live
            if not live and os.path.samestat(lock_identity, os.fstat(fd)) and data == b"!":
                raise OSError("synthetic relatch refusal")
            result = real_write(fd, data, offset)
            if (os.path.samestat(lock_identity, os.fstat(fd)) and data == b"R"
                    and fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_DSYNC):
                live = False
            return result

        def refuse_parking_after_publication(source, destination, *args, **kwargs):
            if not live and source == "registration.lock":
                raise OSError("synthetic parking refusal")
            return real_rename(source, destination, *args, **kwargs)

        with (patch.object(registration.os, "fsync", side_effect=lose_at_publication_sync),
              patch.object(registration.os, "pwrite", side_effect=lose_at_durable_ready_write),
              patch.object(registration.os, "rename", side_effect=refuse_parking_after_publication)):
            status = self.profile.complete_cold_custody(observation, **settlement, authorized=lambda: live)
        self.assertFalse(live)
        self.assertIs(status.phase, registration.Phase.COLD_RETIREMENT_OBSERVED)
        self.profile_scope.close()
        self.assertIs(self.journal.status().phase, registration.Phase.COLD_RETIREMENT_OBSERVED)
        self.assertEqual(self.read_historical_catalog().models, ("gemini-fixture",))

    def test_cold_retirement_publishes_only_observed_allowlisted_models(self):
        payload = json.loads(self.responses[CATALOG])
        payload["models"][_FLASH] = payload["models"]["gemini-fixture"]
        payload["models"]["claude-decoy"] = {
            "displayName": "Claude Decoy",
            "model": "claude-decoy",
            "modelProvider": "MODEL_PROVIDER_ANTHROPIC",
            "apiProvider": "API_PROVIDER_ANTHROPIC",
            "maxTokens": 65536,
            "maxOutputTokens": 8192,
        }
        payload["models"]["gemini-internal"] = {
            **payload["models"]["gemini-fixture"],
            "model": "gemini-internal",
            "isInternal": True,
        }
        self.responses[CATALOG] = json.dumps(payload).encode()
        replica, _, observation, settlement, identity = self.cold_custody_settlement()
        self.finish_native_retirement(settlement, identity)
        replica.remove()
        status = self.profile.complete_cold_custody(observation, **settlement, authorized=lambda: True)
        self.profile_scope.close()
        self.assertEqual(self.journal.status(), status)
        root = self.scratch / ".local/state/oc-sandbox/google/registrations/fixture"
        raw = (root / "registration.json").read_bytes()
        decoded = json.loads(raw)
        self.assertEqual(decoded.get("version"), 3)
        self.assertEqual(decoded.get("historical_catalog_models"), ["gemini-fixture", _FLASH])
        self.assertNotIn(b"claude-decoy", raw)
        self.assertNotIn(b"gemini-internal", raw)
        self.assertNotIn(b"Fixture Gemini", raw)
        self.assertEqual(self.read_historical_catalog().models, ("gemini-fixture", _FLASH))

    def test_cold_retirement_rejects_mismatched_completion_and_invalid_models(self):
        replica, _, observation, settlement, identity = self.cold_custody_settlement()
        self.finish_native_retirement(settlement, identity)
        replica.remove()
        observed = settlement["observed"]
        for bad_observation in (
            object(),
            replace(observed, completion=object()),
            replace(observed, gemini_models=cast(tuple[str, ...], [_FLASH])),
            replace(observed, gemini_models=(_FLASH,) * 2),
            replace(observed, gemini_models=("invalid model!",)),
            replace(observed, gemini_models=tuple(f"fixture-{index}" for index in range(129))),
        ):
            invalid = settlement | {"observed": bad_observation}
            with self.subTest(observation=bad_observation):
                with self.assertRaises(registration.RegistrationUnavailable):
                    self.profile.complete_cold_custody(observation, **invalid, authorized=lambda: True)
        self.profile_scope.close()
        self.assertIs(self.journal.status().phase, registration.Phase.COLD_CHECKING)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, _CATALOG_REFUSAL):
            self.read_historical_catalog()

    def test_cold_retirement_refuses_incomplete_enrollment_spend_before_publication(self):
        replica, _, observation, settlement, identity = self.cold_custody_settlement()
        self.finish_native_retirement(settlement, identity)
        replica.remove()
        held = self.profile.spend_metadata.__self__
        legacy = replace(held._record, enrollment_metadata_spent=0)
        held._slot.store(legacy)
        held._record = legacy
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "retirement is incomplete"):
            self.profile.complete_cold_custody(observation, **settlement, authorized=lambda: True)
        self.profile_scope.close()
        self.assertIs(self.journal.status().phase, registration.Phase.COLD_CHECKING)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, _CATALOG_REFUSAL):
            self.read_historical_catalog()

    def test_changed_cold_source_never_exposes_terminal_catalog(self):
        replica, _, observation, settlement, identity = self.cold_custody_settlement()
        self.finish_native_retirement(settlement, identity)
        replica.remove()
        self.credential.write_bytes(b"replacement fixture bytes")
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "credential content changed"):
            self.profile.complete_cold_custody(observation, **settlement, authorized=lambda: True)
        self.profile_scope.close()
        self.assertIs(self.journal.status().phase, registration.Phase.COLD_CHECKING)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, _CATALOG_REFUSAL):
            self.read_historical_catalog()

    def test_failed_ready_marker_never_exposes_terminal_catalog(self):
        replica, _, observation, settlement, identity = self.cold_custody_settlement()
        self.finish_native_retirement(settlement, identity)
        replica.remove()
        real_write = os.pwrite

        def interrupt_publication(fd, data, offset):
            if data == b"R":
                raise KeyboardInterrupt
            return real_write(fd, data, offset)

        with patch.object(registration.os, "pwrite", side_effect=interrupt_publication):
            with self.assertRaises(KeyboardInterrupt):
                self.profile.complete_cold_custody(observation, **settlement, authorized=lambda: True)
        self.profile_scope.close()
        with self.assertRaisesRegex(registration.RegistrationUnavailable, _CATALOG_REFUSAL):
            self.read_historical_catalog()

    def test_post_ready_runtime_failure_withholds_catalog_but_keeps_historical_receipt(self):
        payload = json.loads(self.responses[CATALOG])
        payload["models"][_FLASH] = payload["models"]["gemini-fixture"]
        self.responses[CATALOG] = json.dumps(payload).encode()
        root, unit = self.make_replica_root()
        held = self.profile.spend_metadata.__self__
        self.native_gate.side_effect = lambda: _NATIVE_CURRENT(held)
        process = Mock()
        process.poll.return_value = None
        service = NativeService(unit, process, "fixture")
        identity = NativeInvocation(unit, "c" * 32, b"/fixture", 123)
        object.__setattr__(service, "attested", identity)
        acp = object.__new__(NativeEnrollmentAcp)
        acp._process = process
        acp.initialize = Mock()
        acp.open_metadata_session = Mock()
        acp.finish_metadata_session = Mock()
        acp.drain_retired_metadata = Mock(side_effect=lambda: setattr(acp, "_drained_cold_session", True))

        @contextmanager
        def opened(*_, replica, authorized, after_stop, **_kwargs):
            replica.reserve_spawn(authorized)
            try:
                yield service
            finally:
                object.__setattr__(service, "retired", identity)
                after_stop()

        @contextmanager
        def custody(_check):
            try:
                yield self.profile
            finally:
                self.profile_scope.close()

        @contextmanager
        def runtime_scope():
            yield
            self.assertIs(self.journal.status().phase, registration.Phase.COLD_RETIREMENT_OBSERVED)
            raise RuntimeError("synthetic post-ready runtime failure")

        def accept(route, _deadline):
            return self.peers[route].channel()

        enrollment = self.check.enrollment
        runtime = SimpleNamespace(
            build=SimpleNamespace(digest=enrollment.build_digest), root=root, custody=None, certificate=Path("/fixture/ca"),
            listeners=Mock(return_value=nullcontext((Mock(), accept))),
        )
        with (patch.object(self.journal, "begin_cold_check", return_value=self.check),
              patch.object(self.journal, "cold_profile", side_effect=custody),
              patch.object(metadata_workflow, "open_cold_service", side_effect=opened),
              patch.object(metadata_workflow, "reserve_native_unit", return_value=unit),
              patch.object(metadata_workflow, "NativeEnrollmentAcp", return_value=acp),
              patch.object(metadata_workflow, "BoundGoogleCatalog") as published,
              patch.object(NativeService, "invocation", return_value=identity)):
            with self.assertRaisesRegex(RuntimeError, "synthetic post-ready runtime failure"):
                metadata_workflow.reopen_metadata(
                    self.journal, enrollment, runtime, runtime_scope=runtime_scope(), destination=self.destination,
                    authorized=lambda: True, fence=self.fence,
                )
        published.assert_not_called()
        receipt = self.read_historical_catalog()
        self.assertEqual(receipt.models, ("gemini-fixture", _FLASH))
        self.assertEqual(receipt.version, 3)

    def test_unstaged_cold_attempt_cannot_send_a_refresh(self):
        self.native_gate.side_effect = lambda: _NATIVE_CURRENT(self.profile.spend_metadata.__self__)
        with self.assertRaises(registration.RegistrationUnavailable):
            self.session()
        self.assertEqual(self.sent, [])

    def test_cold_profile_refused_before_enrollment_namespace_preparation(self):
        with patch("oc_google.native_service.prepare_enrollment_namespace") as prepare:
            with self.assertRaisesRegex(NativeNamespaceError, "pinned profile"):
                open_enrollment_service(self.scratch, None, profile=self.profile, connector=None, ca=None, browser=None,
                                        authorized=lambda: True, fence=self.fence)
        prepare.assert_not_called()

    def test_cold_spawn_refuses_lost_owner_or_changed_credential_after_staging(self):
        root, unit = self.make_replica_root()
        replica = self.profile.stage_cold_source(root, unit, authorized=lambda: True)
        active = True
        with patch("oc_google.native_service.check_private_directory"), \
                patch("oc_google.native_service.prepare_cold_namespace"), patch("oc_google.native_service._spawn") as spawn:
            first = open_cold_service(root, None, replica=replica, connector=None, ca=None,
                                      authorized=lambda: active, fence=self.fence)
            active = False
            with self.assertRaises(registration.RegistrationUnavailable), first:
                self.fail("spawned after cancellation")
            active = True
            second = open_cold_service(root, None, replica=replica, connector=None, ca=None,
                                       authorized=lambda: active, fence=self.fence)
            self.credential.write_bytes(cold_credential(refresh_token="changed-after-staging"))
            with self.assertRaises(registration.RegistrationUnavailable), second:
                self.fail("spawned after credential changed")
            spawn.assert_not_called()
        replica.abandon_unlaunched()
        self.assertFalse(root.exists())

    def exercise_prelaunch_owner_loss(self, when, failure=None):
        runtime = self.scratch / "runtime"
        parent = runtime / str(os.geteuid())
        parent.mkdir(mode=0o700, parents=True)
        self.enterContext(patch.object(registration, "_RUNTIME_PARENT", runtime))
        live = True
        authorized = lambda: live
        owner = Mock(authorized=authorized)
        unit = "oc-google-acp-" + "b" * 24 + ".service"
        slot = self.scratch / ".local/state/oc-sandbox/google/registrations/fixture"
        with (self.assertRaises(connect.CustodyUnconfirmed) if failure else nullcontext()):
            with connect._private_runtime(parent, "fixture", True, owner) as custody:
                root = custody.root
                replica = self.profile.stage_cold_source(root, unit, authorized=authorized)

                def record(event, value):
                    nonlocal live
                    if event == "no-spawn" and failure == "receipt":
                        raise OSError("fixture no-spawn sync failed")
                    self.profile.record_native_custody(event, value)
                    if event == "launch" and when == "after":
                        live = False

                custody.bind(record)
                before_spawn = custody.before_spawn

                def entered(reserved_unit):
                    nonlocal live
                    if when == "entry":
                        live = False
                    before_spawn(reserved_unit)

                mark = replica._failed_to_spawn

                def interrupted_marker(*args):
                    mark(*args)
                    raise OSError("fixture replica marker was interrupted")

                with ExitStack() as fixture:
                    fixture.enter_context(patch.object(custody, "before_spawn", side_effect=entered))
                    fixture.enter_context(patch("oc_google.native_service.check_private_directory"))
                    fixture.enter_context(patch("oc_google.native_service.prepare_cold_namespace",
                                                return_value=Mock(unit=unit)))
                    spawn = fixture.enter_context(patch("oc_google.native_service._spawn"))
                    if failure == "marker":
                        fixture.enter_context(patch.object(replica, "_failed_to_spawn", side_effect=interrupted_marker))
                    with self.assertRaisesRegex(RuntimeError, "owner retired before") as caught, open_cold_service(
                        root, None, replica=replica, connector=None, ca=None,
                        authorized=authorized, fence=self.fence, custody=custody,
                    ):
                        self.fail("a retired owner started the native service")
                    spawn.assert_not_called()

                replica.abandon_unlaunched()
                receipt = slot / "cold-native-no-spawn.json"
                if failure:
                    uncertainty, = caught.exception.cleanup_uncertainties
                    self.assertIsInstance(uncertainty, NativeRetirementUnconfirmed)
                    self.assertFalse(custody.cleanable)
                    self.assertFalse(replica.removed())
                    self.assertTrue((root / "profile").is_dir())
                    self.assertEqual(receipt.exists(), failure == "marker")
                else:
                    self.assertTrue(replica.removed())
                    self.assertFalse(root.exists())
                    self.assertEqual(json.loads(receipt.read_text())["unit"], unit)
        self.assertEqual(root.exists(), failure is not None)

    def test_owner_loss_at_custody_entry_keeps_replica_cleanup_with_the_replica(self):
        self.exercise_prelaunch_owner_loss("entry")

    def test_owner_loss_after_launch_receipt_keeps_replica_cleanup_with_the_replica(self):
        self.exercise_prelaunch_owner_loss("after")

    def test_failed_no_spawn_receipt_holds_the_cold_replica(self):
        self.exercise_prelaunch_owner_loss("after", failure="receipt")

    def test_unsettled_replica_marker_holds_the_cold_replica(self):
        self.exercise_prelaunch_owner_loss("after", failure="marker")

    def test_failed_launcher_exec_does_not_strand_a_credential_copy(self):
        root, unit = self.make_replica_root()
        replica = self.profile.stage_cold_source(root, unit, authorized=lambda: True)
        with patch("oc_google.native_service.check_private_directory"), \
                patch("oc_google.native_service.prepare_cold_namespace"), \
                patch("oc_google.native_service._spawn", side_effect=FileNotFoundError):
            with self.assertRaises(FileNotFoundError), open_cold_service(
                root, None, replica=replica, connector=None, ca=None, authorized=lambda: True, fence=self.fence,
            ):
                self.fail("a missing launcher started")
        replica.abandon_unlaunched()
        self.assertFalse(root.exists())

    def test_interruption_before_replica_handoff_removes_the_owned_copy(self):
        root, unit = self.make_replica_root()
        authorization = Mock(side_effect=[True, True, KeyboardInterrupt])
        with self.assertRaises(KeyboardInterrupt):
            self.profile.stage_cold_source(root, unit, authorized=authorization)
        self.assertFalse(root.exists())

    def test_failed_replica_cleanup_preserves_staging_interruption(self):
        root, unit = self.make_replica_root()
        held = self.profile.stage_cold_source.__self__
        interruption = KeyboardInterrupt("fixture staging interruption")
        cleanup = OSError("fixture replica cleanup failed")
        write_private = registration._write_private

        def interrupt_staging(directory, name, payload):
            if name == "settings.json":
                raise interruption
            return write_private(directory, name, payload)

        try:
            with patch.object(registration, "_write_private", side_effect=interrupt_staging), \
                    patch.object(registration.ColdReplica, "abandon_unlaunched", side_effect=cleanup):
                with self.assertRaises(KeyboardInterrupt) as caught:
                    self.profile.stage_cold_source(root, unit, authorized=lambda: True)
            self.assertIs(caught.exception, interruption)
            uncertainty, = interruption.cleanup_uncertainties
            self.assertIsInstance(uncertainty, registration.RegistrationUnavailable)
            self.assertIs(uncertainty.__cause__, cleanup)
            self.assertTrue(root.exists())
        finally:
            if held._replica is not None and not held._replica.removed():
                held._replica.abandon_unlaunched()
        self.assertFalse(root.exists())

    def test_profile_cleans_unlaunched_copy_if_staging_descriptor_release_is_interrupted(self):
        root, unit = self.make_replica_root()
        native = root / "profile" / "antigravity-acp"
        close = os.close

        def interrupted_close(fd):
            path = os.readlink(f"/proc/self/fd/{fd}")
            close(fd)
            if path == str(native):
                raise KeyboardInterrupt

        with patch("oc_google.registration.os.close", side_effect=interrupted_close):
            with self.assertRaises(KeyboardInterrupt):
                self.profile.stage_cold_source(root, unit, authorized=lambda: True)
        self.assertTrue((native / "acp_token.json").is_file())
        self.profile_scope.close()
        self.assertFalse(root.exists())

    def test_profile_cleanup_error_preserves_an_active_interruption(self):
        primary = KeyboardInterrupt("fixture staging interruption")
        cleanup = OSError("fixture quarantine failure")
        held = Mock()
        held.close.side_effect = cleanup
        with self.assertRaises(KeyboardInterrupt) as result, registration._held_profile_lifetime(held):
            raise primary
        self.assertIs(result.exception, primary)
        self.assertIs(result.exception.__cause__, cleanup)

    def test_profile_cleanup_exit_is_not_hidden_by_an_active_error(self):
        exit_request = SystemExit(17)
        held = Mock()
        held.close.side_effect = exit_request
        with self.assertRaises(SystemExit) as caught, registration._held_profile_lifetime(held):
            raise ValueError("fixture primary failure")
        self.assertIs(caught.exception, exit_request)
        uncertainty, = exit_request.cleanup_uncertainties
        self.assertIsInstance(uncertainty, registration.RegistrationUnavailable)

    def test_owner_loss_after_receipt_cannot_create_a_replica(self):
        root, unit = self.make_replica_root()
        current = iter((True, False))
        with self.assertRaises(registration.RegistrationUnavailable):
            self.profile.stage_cold_source(root, unit, authorized=lambda: next(current))
        self.assertFalse((root / "profile").exists())
        with self.assertRaises(registration.RegistrationUnavailable):
            self.profile.stage_cold_source(root, unit, authorized=lambda: True)

    def test_rotation_refuses_before_any_metadata_or_native_reply(self):
        self.responses[TOKEN] = grant(refresh_token="rotated-fixture-refresh")
        with self.assertRaises(OAuthExchangeError):
            self.session()
        self.assertEqual(self.sent, [TOKEN])
        self.assertEqual(self.peers[TOKEN].replies, [])
        self.profile_scope.close()
        self.assertIs(self.journal.status().phase, registration.Phase.COLD_CHECKING)
        with self.assertRaises(registration.RegistrationUnavailable):
            self.journal.begin_cold_check(self.check.enrollment)


class ColdHeldProfileRefusalTest(unittest.TestCase):
    """The cold profile's replica staging, native binding and custody receipt refusals."""

    setUp = ColdMetadataSessionTest.setUp
    make_replica_root = ColdMetadataSessionTest.make_replica_root
    catalog_peer = ColdMetadataSessionTest.catalog_peer
    destination = ColdMetadataSessionTest.destination
    session = ColdMetadataSessionTest.session

    @property
    def held(self):
        return self.profile.stage_cold_source.__self__

    def test_a_closed_profile_has_no_cold_source(self):
        held = self.held
        self.profile_scope.close()
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "cold credential is unavailable"):
            held.verify_cold_source()

    def test_staging_needs_a_valid_unit_and_a_private_fresh_runtime_root(self):
        root, unit = self.make_replica_root()
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "replica authority"):
            self.profile.stage_cold_source(root, "other.service", authorized=lambda: True)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "Unrecognized"):
            self.profile.stage_cold_source(root.parent / "elsewhere", unit, authorized=lambda: True)
        root.parent.chmod(0o750)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "parent is not private"):
            self.profile.stage_cold_source(root, unit, authorized=lambda: True)
        root.parent.chmod(0o700)
        (root / "profile").mkdir()
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "not private and fresh"):
            self.profile.stage_cold_source(root, unit, authorized=lambda: True)

    def test_an_interrupted_cleanup_after_a_failed_stage_is_reported_on_the_interrupt(self):
        root, unit = self.make_replica_root()
        write_private = registration._write_private
        interruption = KeyboardInterrupt("cleanup interrupted")

        def fail_settings(directory, name, payload):
            if name == "settings.json":
                raise OSError("disk full")
            return write_private(directory, name, payload)

        with patch.object(registration, "_write_private", side_effect=fail_settings), \
                patch.object(registration.ColdReplica, "abandon_unlaunched", side_effect=interruption), \
                self.assertRaises(KeyboardInterrupt) as raised:
            self.profile.stage_cold_source(root, unit, authorized=lambda: True)
        self.assertIs(raised.exception, interruption)
        self.assertTrue(interruption.cleanup_uncertainties)
        self.held._replica = None

    def test_launch_and_binding_need_the_owned_replica_and_its_unit(self):
        root, unit = self.make_replica_root()
        replica = self.profile.stage_cold_source(root, unit, authorized=lambda: True)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "does not own its replica"):
            self.held.reserve_cold_spawn(object(), lambda: True)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "service identity is invalid"):
            self.profile.bind_native_invocation(object(), authorized=lambda: True)
        identity = NativeInvocation("oc-google-acp-" + "c" * 24 + ".service", "c" * 32, b"/fixture", 123)
        service = NativeService(identity.unit, Mock(), "fixture")
        object.__setattr__(service, "attested", identity)
        self.enterContext(patch.object(NativeService, "invocation", return_value=identity))
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "was not authorized"):
            self.profile.bind_native_invocation(service, authorized=lambda: True)
        replica.reserve_spawn(lambda: True)
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "belongs to another unit"):
            self.profile.bind_native_invocation(service, authorized=lambda: True)

    def test_the_live_invocation_needs_its_replica_and_receipt(self):
        held = self.held
        held._native = Mock(invocation=Mock(return_value="identity"))
        held._invocation = "identity"
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "exact staged replica"):
            _NATIVE_CURRENT(held)
        root, unit = self.make_replica_root()
        self.profile.stage_cold_source(root, unit, authorized=lambda: True)
        held._native = Mock(invocation=Mock(return_value=SimpleNamespace(invocation_id="a" * 32)))
        held._invocation = held._native.invocation()
        registration._write_private(held._slot.directory.fd, registration._INVOCATION,
                                    json.dumps({"unit": unit, "invocation": "b" * 32}).encode())
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "invocation receipt changed"):
            _NATIVE_CURRENT(held)

    def test_custody_events_are_closed_and_only_for_launch_phases(self):
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "event is invalid"):
            self.profile.record_native_custody("deleted", {})
        held = self.held
        current = held._record
        held._record = replace(current, phase=registration.Phase.ENROLLMENT_RETIRED, check_nonce=None)
        try:
            with self.assertRaisesRegex(registration.RegistrationUnavailable, "phase is unavailable"):
                self.profile.record_native_custody("launch", {})
        finally:
            held._record = current

    def test_storage_and_authority_failures_are_redacted(self):
        with patch.object(registration.os, "pread", side_effect=OSError("key unreadable")), \
                self.assertRaisesRegex(registration.RegistrationUnavailable, "subject binding storage"):
            self.profile.bind_subject(b"bearer", SUBJECT, authorized=lambda: True)

        def broken():
            raise RuntimeError("owner check failed")

        with self.assertRaisesRegex(registration.RegistrationUnavailable, "dispatch authority"):
            self.held._check_authority(broken)

    def test_credential_bytes_must_match_the_pinned_file(self):
        held = self.held
        pread = os.pread
        with patch.object(registration.os, "pread", side_effect=lambda fd, size, offset: pread(fd, size, offset) + b"x"), \
                self.assertRaisesRegex(registration.RegistrationUnavailable, "credential changed"):
            registration._credential_bytes(held._profile, held._record)

    def test_a_diagnostic_scope_from_a_finished_round_trip_cannot_mark(self):
        authorities = []
        scoped = enrollment_session_module.scoped_post_token

        def capture(diagnostic, fence, authority):
            authorities.append(authority)
            return scoped(diagnostic, fence, authority)

        with patch.object(enrollment_session_module, "scoped_post_token", side_effect=capture):
            self.session()
        self.assertTrue(authorities)
        self.assertFalse(authorities[0]())

    def test_refresh_and_spend_storage_failures_are_redacted(self):
        with patch.object(registration._HeldProfile, "_verify_cold_bytes", side_effect=OSError("gone")), \
                self.assertRaisesRegex(registration.RegistrationUnavailable, "refresh credential"):
            self.profile.refresh_form(refresh_form())
        with patch.object(registration._HeldProfile, "_save", side_effect=OSError("gone")), \
                self.assertRaisesRegex(registration.RegistrationUnavailable, "enrollment storage"):
            self.profile.spend_metadata(TOKEN, lambda: None, authorized=lambda: True)


class RegistrationReceiptCodecTest(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory()))
        self.fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)

    def write(self, name, data):
        path = self.directory / name
        path.write_bytes(data)
        path.chmod(0o600)
        return path

    def test_private_receipts_must_be_single_linked_json_objects(self):
        path = self.write("receipt", b"{}")
        os.link(path, self.directory / "alias")
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "custody receipt"):
            registration._read_private_record(self.fd, "receipt")
        for data in (b"{bad", b"[]"):
            self.write("other-" + str(len(data)), data)
            with self.subTest(data=data), self.assertRaisesRegex(registration.RegistrationUnavailable, "custody receipt"):
                registration._read_private_record(self.fd, "other-" + str(len(data)))

    def test_custody_and_invocation_receipts_must_match_their_check(self):
        slot = SimpleNamespace(directory=SimpleNamespace(fd=self.fd))
        self.write(registration._CUSTODY, b'{"unexpected":1}')
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "does not match"):
            registration._custody_record(slot, SimpleNamespace(enrollment=None, check_nonce=None))
        self.write(registration._INVOCATION, b'{"unit":"other","invocation":"x"}')
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "invocation receipt"):
            registration._custody_invocation(slot, {"unit": "unit"})
        with self.assertRaisesRegex(registration.RegistrationUnavailable, "observation is incomplete"):
            registration._require_cold_observation(None, object())

    def test_held_profile_cleanup_failure_keeps_an_existing_cause(self):
        held = Mock()
        held.close.side_effect = ValueError("cleanup failed")
        cause = OSError("original cause")
        with self.assertRaises(RuntimeError) as raised:
            with registration._held_profile_lifetime(held):
                raise RuntimeError("primary") from cause
        self.assertIs(raised.exception.__cause__, cause)
        self.assertIn("cleanup remains unresolved", raised.exception.__notes__[0])

    def test_historical_pins_keep_the_first_close_error(self):
        first, second = OSError("first"), OSError("second")
        pins = registration._HistoricalPins()
        pins.callback(Mock(side_effect=second))
        pins.callback(Mock(side_effect=first))
        with self.assertRaises(OSError) as raised:
            with pins:
                pass
        self.assertIs(raised.exception, first)

    def test_historical_pins_report_interrupts_from_outside_their_callbacks(self):
        def interrupt(*_):
            raise KeyboardInterrupt

        pins = registration._HistoricalPins()
        pins.push(interrupt)
        with self.assertRaises(KeyboardInterrupt):
            with pins:
                pass
        pins = registration._HistoricalPins()
        pins.callback(interrupt)
        pins.callback(interrupt)
        with self.assertRaises(KeyboardInterrupt):
            with pins:
                pass
