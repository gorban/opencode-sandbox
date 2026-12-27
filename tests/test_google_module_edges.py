"""Refusals and edge paths of the small oc_google modules that the flow suites do not reach."""

from contextlib import nullcontext
import io
import json
import os
import pickle
import runpy
import socket
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from threading import Lock
from unittest.mock import Mock, patch

from hashlib import sha256
from pathlib import Path

from oc_google import (
    cold_catalog, enrollment, enrollment_session, google_relay_entry as entry, metadata_destination as destination, native_cli_elf,
    native_peer, text_adapter,
    text_broker, text_delivery,
    text_protocol, text_turn, workstation_io,
)
from oc_google.text_delivery import SubmittedResponse
from oc_google.text_protocol import TextReply
from oc_openai.connection import ConnectionError as RetiredConnection
from oc_google.account_binding import AccountBindingError, SubjectProof
from oc_google.cold_catalog import VerifiedColdCatalog, verify_cold_catalog
from oc_google.enrollment import EnrollmentMetadataError
from oc_google.metadata_destination import MetadataRoute
from oc_google.metadata_ingress import MetadataIngressError, read_cold_metadata_request
from oc_google.native_cli_verifier import ArtifactRefusal, refuse_native_admission
from oc_google.token_diagnostic import (
    LoadBodyReason, PostTokenDiagnostic, PostTokenStage, TokenDiagnostic, TokenStage,
)
from oc_openai.session_protocol import RequestRefused, StreamAborted
from tests.fixtures.seccomp_profile import guard_real_accounts

setUpModule = guard_real_accounts


VALID_ENTRY = ["relay", "inc_" + "0" * 32, "1", "2", "8416"]


def _model(provider="MODEL_PROVIDER_GOOGLE", api="API_PROVIDER_GOOGLE_GEMINI"):
    return {"displayName": "Gemini", "model": "gemini-model", "modelProvider": provider,
            "apiProvider": api, "maxTokens": 1000, "maxOutputTokens": 100}


def _catalog(**changes):
    value = {
        "models": {"gemini-a": _model(), "other-b": _model("MODEL_PROVIDER_OTHER", "API_PROVIDER_OTHER")},
        "defaultAgentModelId": "gemini-a",
        "agentModelSorts": [{"displayName": "Recommended",
                             "groups": [{"displayName": "Fast", "modelIds": ["gemini-a", "other-b"]}]}],
    }
    value.update(changes)
    return json.dumps(value).encode("utf-8")


class RelayEntryTests(unittest.TestCase):
    def test_a_malformed_incarnation_is_refused(self):
        with self.assertRaisesRegex(ValueError, "incarnation"):
            entry.parse_args([VALID_ENTRY[0], "inc_bad", *VALID_ENTRY[2:]])

    def test_main_and_module_execution_refuse_without_output(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        self.assertEqual(entry.main(VALID_ENTRY, stdout, stderr), 64)
        self.assertEqual((stdout.getvalue(), stderr.getvalue()), ("", entry.INERT_REFUSAL))
        stderr = io.StringIO()
        with patch.object(sys, "argv", VALID_ENTRY), patch.object(sys, "stderr", stderr), \
                self.assertRaises(SystemExit) as exited:
            runpy.run_path(entry.__file__, run_name="__main__")
        self.assertEqual((exited.exception.code, stderr.getvalue()), (64, entry.INERT_REFUSAL))


class WorkstationIoTests(unittest.TestCase):
    def test_a_missing_or_non_terminal_process_is_refused(self):
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(5)"],
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        self.addCleanup(child.wait)
        self.addCleanup(child.kill)
        for pid in (2**22 + 1, child.pid):
            with self.subTest(pid=pid), self.assertRaises(workstation_io.ControlError):
                workstation_io.terminal(pid)

    def test_a_foreground_controlling_terminal_is_identified(self):
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        # The parent keeps its slave end open so the master never reads EIO before the child opens it.
        self.addCleanup(os.close, slave)
        name = os.ttyname(slave)
        code =("import os, time; os.setsid(); fd = os.open(%r, os.O_RDWR); os.dup2(fd, 0); os.dup2(fd, 1); "
                "os.write(1, b'ready'); time.sleep(5)" % name)
        child = subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(child.wait)
        self.addCleanup(child.kill)
        self.assertEqual(os.read(master, 5), b"ready")
        device, inode, rdev, session, started = workstation_io.terminal(child.pid)
        info = os.stat(name)
        self.assertEqual((device, inode, rdev, session), (info.st_dev, info.st_ino, info.st_rdev, child.pid))
        self.assertTrue(started.isdigit())

    def test_one_send_reports_a_failed_syscall(self):
        first, second = socket.socketpair()
        self.addCleanup(first.close)
        self.addCleanup(second.close)
        self.assertEqual(workstation_io._send_once(first, b"x", send=lambda fd, data, size, flags: size), 1)
        with self.assertRaises(OSError):
            workstation_io._send_once(first, b"x", send=lambda *_: -1)


class ColdCatalogTests(unittest.TestCase):
    def test_sorted_sections_are_checked_and_only_gemini_models_are_reported(self):
        self.assertEqual(cold_catalog._observe_catalog(_catalog()), ("gemini-a",))
        bad_group = [{"displayName": "Recommended", "groups": [{"displayName": "Fast", "modelIds": ["missing"]}]}]
        bad_section = [{"displayName": "Recommended", "groups": "Fast"}]
        for body in (_catalog(agentModelSorts=bad_group), _catalog(agentModelSorts=bad_section),
                     json.dumps({"models": {}}).encode()):
            with self.subTest(body=body[:40]), self.assertRaises(EnrollmentMetadataError):
                cold_catalog._observe_catalog(body)

    def test_the_verified_reply_cannot_be_pickled(self):
        with self.assertRaisesRegex(TypeError, "in memory"):
            pickle.dumps(VerifiedColdCatalog(_catalog(), ("gemini-a",)))

    def test_only_a_bearer_authorization_is_accepted(self):
        for authorization in ("Bearer token", b"Basic token"):
            with self.subTest(authorization=authorization), \
                    self.assertRaisesRegex(EnrollmentMetadataError, "authorization"):
                verify_cold_catalog(proof=None, load_reply=None, authorization=authorization, body=b"{}",
                                    deadline=0, spend=None, destination=None)


class SmallRefusalTests(unittest.TestCase):
    def test_a_subject_proof_needs_a_valid_bearer(self):
        for bearer in (b"", "token", b"bad bearer", b"x" * 8193):
            with self.subTest(bearer=bearer[:12]), self.assertRaises(AccountBindingError):
                SubjectProof(b"d" * 32, bearer, operations=frozenset())

    def test_native_cli_admission_is_closed(self):
        with self.assertRaisesRegex(ArtifactRefusal, "closed"):
            refuse_native_admission("anything", key="value")

    def test_cold_metadata_reads_only_the_two_metadata_routes(self):
        with self.assertRaisesRegex(MetadataIngressError, "unavailable"):
            read_cold_metadata_request(None, route=MetadataRoute.TOKEN, deadline=0)


class NativePeerTests(unittest.TestCase):
    def test_peer_authority_must_be_a_unix_socket_and_a_clean_group(self):
        inet = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(inet.close)
        first, second = socket.socketpair()
        self.addCleanup(first.close)
        self.addCleanup(second.close)
        for connection, group in ((inet, b"/native"), (first, b"/"), (first, b"native"), (first, b"/a b")):
            with self.subTest(group=group), self.assertRaisesRegex(native_peer.NativePeerError, "authority"), \
                    native_peer.admit_native_peer(connection, expected_group=group, read_cgroup=None):
                pass

    def test_an_unreadable_group_is_inactive_and_close_is_idempotent(self):
        pidfd = os.pidfd_open(os.getpid())

        def unreadable(_pid):
            raise OSError("gone")

        peer = native_peer._NativePeer(os.getpid(), pidfd, b"/native", unreadable)
        self.assertFalse(peer.active())
        peer.close()
        peer.close()
        self.assertFalse(peer.active())


INSTRUCTIONS = "Measured ordinary-turn instructions."


def _request(**updates):
    body = {
        "model": "gemini-model", "stream": True, "store": False, "instructions": INSTRUCTIONS,
        "max_output_tokens": 64, "include": ["reasoning.encrypted_content"], "prompt_cache_key": "ses_synthetic",
        "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Hello"}]}],
    }
    body.update(updates)
    return json.dumps(body).encode("utf-8")


def _frame(**fields):
    return json.dumps({"jsonrpc": "2.0", **fields}).encode("utf-8")


def _update(text="Hi", *, session="session-1", update=None):
    update = update or {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": text}}
    return _frame(method="session/update", params={"sessionId": session, "update": update})


def _terminal(**changes):
    result = {"stopReason": "end_turn", "usage": {"inputTokens": 2, "outputTokens": 1, "totalTokens": 3}}
    result.update(changes)
    return _frame(id=text_protocol.PROMPT_ID, result=result)


class TextProtocolTests(unittest.TestCase):
    def lower(self, raw):
        return text_protocol.lower_text_request(raw, model="gemini-model", output_limit=64,
                                                instructions_digest=sha256(INSTRUCTIONS.encode()).hexdigest())

    def collect(self, *frames):
        packet = b"".join(frame + b"\n" for frame in frames)
        return text_protocol.collect_reply(packet, session_id="session-1", prompt_limit=10, output_limit=10)

    def test_only_one_measured_user_text_part_is_lowered(self):
        self.assertEqual(self.lower(_request()), "Hello")
        assistant = [{"type": "message", "role": "assistant", "content": [{"type": "input_text", "text": "Hi"}]}]
        for raw in (b"", b"x" * (text_protocol.MAX_HTTP_BODY + 1), b"[]", _request(extra=True), _request(input=assistant)):
            with self.subTest(raw=raw[:40]), self.assertRaises(RequestRefused):
                self.lower(raw)

    def test_a_reply_is_released_only_when_every_frame_validates(self):
        self.assertEqual(self.collect(_update("Hi"), _terminal()).text, "Hi")
        invalid = (
            (_update("Hi"), b"\r" + _terminal()),
            (_update("Hi"), b"\xef\xbb\xbf" + _terminal()),
            (_update("Hi"), json.dumps({"jsonrpc": "1.0"}).encode()),
            (_update(update={"sessionUpdate": "agent_message_chunk"}), _terminal()),
            (_update("bell\x07"), _terminal()),
            (_update("Hi"), _frame(id="3", result={})),
            (_update("Hi"), _terminal(stopReason="refusal")),
            (_update("Hi"), _terminal(usage={"inputTokens": 2})),
            (_terminal(),),
            (_update("Hi"),) * (text_protocol.MAX_DELTAS + 1) + (_terminal(),),
        )
        for frames in invalid:
            with self.subTest(frames=frames), self.assertRaises(StreamAborted):
                self.collect(*frames)
        for packet in (b"", _update("Hi") + b"\n" + _terminal()):
            with self.subTest(packet=packet[:20]), self.assertRaises(StreamAborted):
                text_protocol.collect_reply(packet, session_id="session-1", prompt_limit=10, output_limit=10)


class _Unreadable(ValueError):
    """An error whose diagnostic attributes raise when read."""

    @property
    def load_body_reasons(self):
        raise RuntimeError("unreadable")

    @property
    def load_account_details(self):
        raise RuntimeError("unreadable")


class _UnreadableDetails(ValueError):
    """Readable account reasons whose details raise when read."""

    load_body_reasons = (LoadBodyReason.CURRENT_TIER, LoadBodyReason.ORIGINAL_PROJECT)

    @property
    def load_account_details(self):
        raise RuntimeError("unreadable")


class TokenDiagnosticTests(unittest.TestCase):
    def test_token_stage_is_reported_only_for_a_typed_stage_marked_by_this_attempt(self):
        diagnostic, other = TokenDiagnostic(), TokenDiagnostic()
        plain, typed, forged = ValueError(), ValueError(), ValueError()
        typed.token_stage = TokenStage.HTTP_400
        forged.token_stage = "HTTP_400"
        for error in (plain, typed, forged):
            diagnostic.mark(error)
        forged.attended_token_diagnostic = diagnostic
        self.assertEqual([diagnostic.stage(error) for error in (plain, typed, forged)], [None, TokenStage.HTTP_400, None])
        self.assertIsNone(other.stage(typed))

    def test_post_token_failure_keeps_the_first_and_reads_reasons_defensively(self):
        diagnostic = PostTokenDiagnostic()
        with self.assertRaisesRegex(TypeError, "exact attempt"):
            pickle.dumps(diagnostic)
        diagnostic.mark(KeyboardInterrupt(), PostTokenStage.LOAD_BODY)
        diagnostic.mark(ValueError(), "LOAD_BODY")
        self.assertIsNone(diagnostic._failure)
        unreadable = _Unreadable()
        diagnostic.mark(unreadable, PostTokenStage.LOAD_BODY)
        self.assertEqual((diagnostic.load_body_reasons(unreadable), diagnostic.load_account_details(unreadable)),
                         ((), None))
        later = ValueError()
        later.load_body_reasons = (LoadBodyReason.SIZE,)
        diagnostic.mark(later, PostTokenStage.LOAD_BODY)
        self.assertEqual((diagnostic.stage(later), diagnostic.load_body_reasons(later),
                          diagnostic.load_account_details(later)), (None, (), None))
        diagnostic.clear()
        both = ValueError()
        both.load_body_reasons = (LoadBodyReason.CURRENT_TIER, LoadBodyReason.ORIGINAL_PROJECT)
        diagnostic.mark(both, PostTokenStage.LOAD_BODY)
        self.assertIsNone(diagnostic.load_account_details(both))
        diagnostic.clear()
        details = _UnreadableDetails()
        diagnostic.mark(details, PostTokenStage.LOAD_BODY)
        self.assertEqual((diagnostic.load_body_reasons(details), diagnostic.load_account_details(details)),
                         (_UnreadableDetails.load_body_reasons, None))


class _Worker:
    def __init__(self):
        self.checkpoints = 0

    def checkpoint(self):
        self.checkpoints += 1

    def identity_record(self):
        return {"worker_cookie": 7, "worker_peer_port": 41000}


class TextTurnTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.directory.chmod(0o700)
        self.binding = text_turn.GoogleTextBinding("google--personal", "gemini-model", "inc", "gen", "epoch", "c" * 64)
        self.policy = SimpleNamespace(receipt_dir=self.directory, instructions_digest="", output_limit=64)
        self.job = SimpleNamespace(generation=3, incarnation="session-1")

    def turn(self, *, approved=lambda _binding: True):
        return text_turn.SyntheticGoogleTurn(self.binding, lambda _binding: True, approved, self.job, self.policy,
                                             os.stat(self.directory))

    def test_receipt_directory_must_stay_private_and_pinned(self):
        parent = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, parent)
        identity = os.stat(self.directory)
        text_turn._verify_receipt_directory(parent, self.directory, identity)
        self.directory.chmod(0o750)
        with self.assertRaisesRegex(OSError, "untrusted"):
            text_turn._verify_receipt_directory(parent, self.directory, identity)

    def test_rollback_leaves_a_replaced_receipt_and_readback_refuses_a_held_reservation(self):
        parent = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, parent)
        staged = text_turn._stage_receipt(parent, "receipt.json.pending", {"n": 1})
        (self.directory / "receipt.json").write_bytes(text_turn._receipt_bytes({"n": 1}))
        (self.directory / "receipt.json").chmod(0o600)
        text_turn._rollback_receipt(parent, "receipt.json", "receipt.json.pending", staged)
        self.assertTrue((self.directory / "receipt.json").exists())
        with self.assertRaisesRegex(OSError, "still reserved"):
            text_turn._verify_receipt(parent, "receipt.json", {"n": 1})

    def test_reads_poll_until_the_deadline(self):
        first, second = socket.socketpair()
        self.addCleanup(first.close)
        self.addCleanup(second.close)
        checks = []
        with self.assertRaisesRegex(StreamAborted, "deadline"):
            text_turn._read(first, 10, time.monotonic() + 0.25, lambda: checks.append(1))
        self.assertGreater(len(checks), 1)

    def test_only_a_private_unix_stream_peer_is_accepted(self):
        inet = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(inet.close)
        with self.assertRaisesRegex(StreamAborted, "transport"):
            text_turn._require_private_peer(inet)

    def test_activity_needs_this_binding_and_an_approval_that_does_not_raise(self):
        closed = text_turn.ClosedGoogleConnection(self.binding, lambda _binding: True)
        with self.assertRaises(RetiredConnection):
            closed.require_active(text_turn.GoogleTextBinding(*[getattr(self.binding, f) for f in (
                "scoped_id", "model", "incarnation", "profile_generation", "selection_epoch", "config_digest")]))

        def unavailable(_binding):
            raise OSError("verifier unavailable")

        with self.assertRaises(RetiredConnection):
            self.turn(approved=unavailable).require_active(self.binding)

    def test_one_claim_then_deadline_and_short_writes_are_refused(self):
        turn = self.turn()
        first, second = socket.socketpair()
        self.addCleanup(first.close)
        self.addCleanup(second.close)
        with self.assertRaisesRegex(StreamAborted, "deadline"):
            turn._send(first, _Worker(), "Hello", nullcontext, time.monotonic() - 1, lambda: None)
        self.assertTrue((self.directory / "google-acp-claim.json").exists())
        with self.assertRaises(RetiredConnection):
            turn._claim_send(_Worker())

        class ShortPeer:
            def setblocking(self, _flag):
                pass

            def send(self, _packet):
                return 1

        (self.directory / "google-acp-claim.json").unlink()
        with self.assertRaisesRegex(StreamAborted, "write_uncertain"):
            self.turn()._send(ShortPeer(), _Worker(), "Hello", nullcontext, time.monotonic() + 5, lambda: None)

    def test_an_oversized_reply_and_an_unprojected_reply_are_refused(self):
        first, second = socket.socketpair()
        self.addCleanup(first.close)
        self.addCleanup(second.close)
        second.sendall(b"x" * (text_protocol.MAX_ACP_REPLY + 1))
        with self.assertRaisesRegex(StreamAborted, "reply_invalid"):
            self.turn()._read_reply(first, time.monotonic() + 5, lambda: None)
        events = text_turn.response_events

        def other_text(reply, model):
            return events(TextReply("Other", reply.input_tokens, reply.output_tokens), model)

        self.assertTrue(self.turn()._encode_reply(TextReply("Hi", 1, 1))[0].endswith(b"0\r\n\r\n"))
        with patch.object(text_turn, "response_events", side_effect=other_text), \
                self.assertRaisesRegex(StreamAborted, "handoff_invalid"):
            self.turn()._encode_reply(TextReply("Hi", 1, 1))

    def test_settlement_needs_the_claimed_worker(self):
        turn = self.turn()
        turn._claim_send(_Worker())
        with self.assertRaisesRegex(StreamAborted, "handoff_invalid"):
            turn.settle(SubmittedResponse(8, 41000, 1, "0" * 64), (1, 1), lambda: None)


class _ScriptedPeer:
    """A socket stand-in whose reads follow a script; waiting is patched out."""

    def __init__(self, *results):
        self._results = list(results)

    def _next(self):
        result = self._results.pop(0)
        if isinstance(result, BaseException):
            raise result
        return result

    def recv(self, _size):
        return self._next()

    def recvmsg(self, *_args):
        return self._next()


class TextDeliveryTests(unittest.TestCase):
    def test_any_ancillary_record_other_than_one_descriptor_is_malformed(self):
        descriptors = text_delivery.array("i")
        self.assertTrue(text_delivery._collect_rights([(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, b"x" * 12)],
                                                      descriptors))
        self.assertEqual(len(descriptors), 0)

    def test_a_spurious_wakeup_is_retried_and_waiting_ends_at_the_deadline(self):
        with patch.object(text_delivery, "_wait"):
            with self.assertRaisesRegex(StreamAborted, "google_worker_handoff"):
                text_delivery._receive_frame(_ScriptedPeer(BlockingIOError(), (b"", [], 0, None)), 0, None)
            worker = text_delivery.OriginalWorker(
                _ScriptedPeer(BlockingIOError(), b"POST / HTTP/1.1\r\n", b"Content-Length: 0\r\n\r\n"), 1, (1, 2))
            self.assertEqual(worker.read_request(0, None), b"POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n")
        first, second = socket.socketpair()
        self.addCleanup(first.close)
        self.addCleanup(second.close)
        checks = []
        with self.assertRaisesRegex(StreamAborted, "google_worker_deadline"):
            text_delivery._wait(first, text_delivery.select.POLLIN, time.monotonic() + 0.2, lambda: checks.append(1))
        self.assertGreater(len(checks), 1)

    def test_a_failing_owner_check_is_not_current(self):
        def unavailable():
            raise OSError("owner unavailable")

        self.assertFalse(text_delivery.LocalAttendedAuthority(unavailable).checkpoint())


class TextBrokerTests(unittest.TestCase):
    def broker(self):
        broker = text_broker.LocalGoogleTextBroker.__new__(text_broker.LocalGoogleTextBroker)
        broker._attended = SimpleNamespace(fence=nullcontext, checkpoint=lambda: True)
        broker._turn_lock = Lock()
        return broker

    def test_a_turn_spent_while_waiting_for_the_lock_is_refused(self):
        broker = self.broker()

        class SpentWhileWaiting:
            """Open at the first check, spent by the time the turn lock is held."""

            checks = iter((False, True))

            @property
            def spent(self):
                return next(self.checks)

        broker._connection = SpentWhileWaiting()
        broker._worker_token, broker._allowed_models, broker._expected_port = "t", (), 1
        broker._checkpoint = lambda: None
        worker = Mock()
        with patch.object(text_broker, "parse_worker_request", return_value=SimpleNamespace(route="responses")):
            broker._request(worker, 0, None)
        response = worker.submit.call_args.args[0]
        self.assertIn(b"google_slot_closed", response)
        self.assertFalse(broker._turn_lock.locked())

    def test_a_release_that_is_not_allowed_records_nothing(self):
        release = Mock()
        release.allows_release.return_value = False
        self.broker().finish_release(SimpleNamespace(release_permitted=lambda: True), release)
        release.deny_release.assert_not_called()
        release.record_outcome.assert_not_called()


class TextAdapterCloseTests(unittest.TestCase):
    def test_an_unselected_slot_records_no_outcome_when_release_is_not_allowed(self):
        release = Mock()
        release.allows_release.return_value = False
        broker = SimpleNamespace(close=Mock(), _lock=Lock(), _clients=())
        text_adapter._close_slot(SimpleNamespace(revoke=Mock()), broker, release, None)
        broker.close.assert_called_once_with()
        release.record_outcome.assert_not_called()


class MetadataDestinationTests(unittest.TestCase):
    def test_a_deadline_must_be_a_finite_future_number(self):
        with self.assertRaises(destination.MetadataDestinationError):
            destination._remaining("soon")
        for deadline in (10 ** 400, float("inf"), time.monotonic() - 1):
            with self.subTest(deadline=type(deadline)), self.assertRaises(destination._MetadataDeadlineError):
                destination._remaining(deadline)

    def test_only_tcp_stream_records_are_numeric_addresses(self):
        with self.assertRaises(ValueError):
            destination._numeric_address((socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP, "", ("8.8.8.8", 443)))

    def test_a_failed_lookup_or_missing_trust_store_refuses_setup(self):
        with patch.object(destination.socket, "getaddrinfo", side_effect=OSError("no dns")), \
                self.assertRaisesRegex(destination._MetadataSetupError, "DNS"):
            destination._resolve("example.invalid", time.monotonic() + 5)
        paths = SimpleNamespace(openssl_cafile="relative.pem", openssl_capath="/nonexistent-trust-dir")
        with patch.object(destination.ssl, "get_default_verify_paths", return_value=paths), \
                self.assertRaisesRegex(destination._MetadataSetupError, "trust"):
            destination._system_tls_context()

    def test_a_response_that_ends_before_its_head_is_incomplete(self):
        with patch.object(destination, "_recv", return_value=b""), \
                self.assertRaises(destination._ResponseRefused) as refused:
            destination._response_head(None, time.monotonic() + 5)
        self.assertIs(refused.exception.token_stage, destination.TokenStage.FRAMING)

    def test_failures_are_staged_by_what_was_already_written(self):
        observed = Mock()
        late = destination._MetadataDeadlineError("late")
        destination._observe_destination_failure(late, observed=observed, post_reply=False, token_written=True,
                                                 userinfo_pre_write=False)
        self.assertIs(late.token_stage, destination.TokenStage.TRANSPORT)
        early = destination._MetadataDeadlineError("early")
        destination._observe_destination_failure(early, observed=observed, post_reply=False, token_written=False,
                                                 userinfo_pre_write=True)
        self.assertIs(early.token_stage, destination.TokenStage.USERINFO_PRE_WRITE)
        refused = destination._ResponseRefused("refused", destination.TokenStage.FRAMING)
        destination._observe_destination_failure(refused, observed=observed, post_reply=False, token_written=False,
                                                 userinfo_pre_write=True)
        self.assertEqual([call.args[0] for call in observed._observe.call_args_list], [late, early])


class EnrollmentEdgeTests(unittest.TestCase):
    def test_dynamic_entries_after_the_terminator_are_refused(self):
        table = b"".join(native_cli_elf._DYNAMIC.pack(tag, value) for tag, value in ((0, 0), (1, 1)))
        with self.assertRaisesRegex(ValueError, "synthetic ELF"):
            native_cli_elf._dynamic_tags(table, 0, len(table))

    def test_ineligible_tiers_must_be_a_list(self):
        self.assertFalse(enrollment._valid_alternatives(None, {"tierId": "standard"}, []))

    def test_load_code_assist_is_claimed_once_and_needs_a_bearer(self):
        load = enrollment._LoadCodeAssist(None, 0, None, None)
        with self.assertRaisesRegex(EnrollmentMetadataError, "authorization"):
            load(authorization="Bearer token", body=b"{}")
        with self.assertRaisesRegex(EnrollmentMetadataError, "already consumed"):
            load(authorization=b"Bearer token", body=b"{}")


class EnrollmentSessionEdgeTests(unittest.TestCase):
    @staticmethod
    def fail(*_args):
        raise OSError("peer gone")

    def test_a_failed_publication_outside_load_is_refused_without_a_diagnostic(self):
        diagnostic = Mock()
        for route, live in ((MetadataRoute.TOKEN, diagnostic), (MetadataRoute.LOAD_CODE_ASSIST, None)):
            with self.subTest(route=route), \
                    self.assertRaisesRegex(enrollment_session.EnrollmentSessionError, "did not settle"):
                enrollment_session._publish_io(self.fail, None, route, live)
        diagnostic.mark.assert_not_called()

    def test_a_reply_whose_write_fails_is_refused(self):
        with self.assertRaisesRegex(enrollment_session.EnrollmentSessionError, "did not settle"):
            enrollment_session._publish_reply(
                Mock(), b"{}", fence=nullcontext(), deadline=time.monotonic() + 5, check_owner=lambda: None,
                active_authority=lambda: True, publish_io=self.fail)

    def test_authority_lost_during_the_native_check_retires_the_owner(self):
        answers = iter((True, False))
        profile = SimpleNamespace(verify_native_invocation=lambda authorized: None)
        with self.assertRaisesRegex(enrollment_session.EnrollmentSessionError, "retired"):
            enrollment_session._check_owner(profile, time.monotonic() + 5, False, lambda: next(answers))


class ColdCatalogMultiModelTests(unittest.TestCase):
    """Comprehensive tests for multi-model Gemini discovery, bounded JSON relaxation, and cap."""

    @staticmethod
    def _model_entry(model_id: str, **overrides) -> dict:
        entry = {
            "displayName": f"Display {model_id}",
            "model": model_id,
            "modelProvider": "MODEL_PROVIDER_GOOGLE",
            "apiProvider": "API_PROVIDER_GOOGLE_GEMINI",
            "maxTokens": 1_048_576,
            "maxOutputTokens": 65_536,
        }
        entry.update(overrides)
        return entry

    def _run_verify(self, payload: dict) -> VerifiedColdCatalog:
        from oc_google.account_binding import MetadataOperation

        raw = json.dumps(payload).encode("utf-8")
        proof = SubjectProof(b"\x01" * 32, b"tok", operations=frozenset({MetadataOperation.FETCH_AVAILABLE_MODELS}))
        load_reply = SimpleNamespace(body=b'{"cloudaicompanionProject":"p"}')
        with patch("oc_google.cold_catalog._exchange_observed", return_value=(raw, None)):
            return verify_cold_catalog(
                proof=proof,
                load_reply=load_reply,
                authorization=b"Bearer tok",
                body=b'{"project":"p"}',
                deadline=time.monotonic() + 10.0,
                spend=lambda op, send: send(),
                destination=Mock(),
            )

    def test_multi_model_ordering_filtering_capabilities_and_zero_display_name(self):
        payload = {
            "defaultAgentModelId": "gemini-2.5-pro",
            "agentModelSorts": [
                {
                    "displayName": "Recommended",
                    "groups": [
                        {"displayName": "Primary", "modelIds": ["gemini-2.5-flash", "gemini-2.5-pro"]},
                    ],
                    "extraSortMeta": {"tier": 1, "tags": ["a", "b"]},
                }
            ],
            "models": {
                "gemini-2.5-pro": self._model_entry(
                    "gemini-2.5-pro",
                    maxTokens=2_000_000,
                    maxOutputTokens=65_536,
                    extraField={"nested": [1, True, None, "ok"]},
                ),
                "gemini-2.5-flash": self._model_entry(
                    "gemini-2.5-flash",
                    maxTokens=1_000_000,
                    maxOutputTokens=8_192,
                    supportsTools=False,
                ),
                "gemini-2.5-lite": self._model_entry(
                    "gemini-2.5-lite",
                    maxTokens=131_072,
                    maxOutputTokens=4_096,
                    supportsFunctionCalling=False,
                ),
                "gemini-internal": self._model_entry("gemini-internal", isInternal=True),
                "gemini-deprecated": self._model_entry("gemini-deprecated", deprecated=True),
                "gemini-no-text": self._model_entry("gemini-no-text", supportsText=False),
                "claude-sonnet": self._model_entry(
                    "claude-sonnet",
                    modelProvider="MODEL_PROVIDER_ANTHROPIC",
                    apiProvider="API_PROVIDER_ANTHROPIC",
                ),
            },
            "futureTopField": {"note": "allowed-within-bounds"},
        }
        verified = self._run_verify(payload)
        self.assertEqual(
            verified.gemini_models,
            ("gemini-2.5-pro", "gemini-2.5-flash", "gemini-2.5-lite"),
        )
        self.assertFalse(verified.truncated)
        specs = {s.id: s for s in verified.model_specs}
        self.assertTrue(specs["gemini-2.5-pro"].tools)
        self.assertEqual(specs["gemini-2.5-pro"].context_limit, 2_000_000)
        self.assertEqual(specs["gemini-2.5-pro"].output_limit, 65_535)
        self.assertFalse(specs["gemini-2.5-flash"].tools)
        self.assertEqual(specs["gemini-2.5-flash"].output_limit, 8_192)
        self.assertFalse(specs["gemini-2.5-lite"].tools)
        self.assertEqual(specs["gemini-2.5-lite"].output_limit, 4_096)
        for spec in verified.model_specs:
            rec = spec.to_record_dict()
            self.assertEqual(set(rec), {"id", "tools", "context_limit", "output_limit"})
            self.assertNotIn("Display", json.dumps(rec))

    def test_cap_at_64_models_sets_truncated_and_empty_catalog_allowed(self):
        models = {
            f"gemini-model-{i:02d}": self._model_entry(f"gemini-model-{i:02d}")
            for i in range(70)
        }
        payload = {
            "defaultAgentModelId": "gemini-model-69",
            "agentModelSorts": [],
            "models": models,
        }
        verified = self._run_verify(payload)
        self.assertTrue(verified.truncated)
        self.assertEqual(len(verified.gemini_models), 64)
        self.assertEqual(verified.gemini_models[0], "gemini-model-69")
        self.assertEqual(len(verified.model_specs), 64)

        empty_payload = {
            "defaultAgentModelId": "claude-only",
            "agentModelSorts": [],
            "models": {
                "claude-only": self._model_entry(
                    "claude-only",
                    modelProvider="MODEL_PROVIDER_ANTHROPIC",
                    apiProvider="API_PROVIDER_ANTHROPIC",
                )
            },
        }
        empty_verified = self._run_verify(empty_payload)
        self.assertEqual(empty_verified.gemini_models, ())
        self.assertEqual(empty_verified.model_specs, ())
        self.assertFalse(empty_verified.truncated)

    def test_bounded_json_relaxation_rejects_excessive_depth_keys_lists_strings_and_bad_bools(self):
        from oc_google.cold_catalog import _check_json_structure
        from oc_google.enrollment import EnrollmentMetadataError

        self.assertFalse(_check_json_structure({"a": 1}, depth=9))
        self.assertFalse(_check_json_structure("a" * 1025))
        self.assertFalse(_check_json_structure("bad\ud800surr"))
        self.assertTrue(_check_json_structure(list(range(128))))
        self.assertFalse(_check_json_structure(list(range(129))))
        self.assertFalse(_check_json_structure({"bad\ud800k": 1}))
        self.assertFalse(_check_json_structure({"k" * 129: 1}))
        self.assertFalse(_check_json_structure({f"k{i}": i for i in range(33)}, depth=2))
        self.assertFalse(_check_json_structure(object()))

        # > 32 keys in nested object inside a model entry rejected (P3-1).
        nested_wide = self._model_entry("gemini-2.5-pro", extraMeta={f"k{i}": i for i in range(33)})
        with self.assertRaises(EnrollmentMetadataError):
            self._run_verify({
                "defaultAgentModelId": "gemini-2.5-pro",
                "agentModelSorts": [],
                "models": {"gemini-2.5-pro": nested_wide},
            })

        # 65..128 models listed in a single agentModelSorts group accepted (aligned _MAX_LIST_ITEMS = 128).
        many_models = {f"gemini-m-{i:03d}": self._model_entry(f"gemini-m-{i:03d}") for i in range(70)}
        verified_70 = self._run_verify({
            "defaultAgentModelId": "gemini-m-000",
            "agentModelSorts": [{
                "displayName": "All",
                "groups": [{"displayName": "Bulk", "modelIds": sorted(many_models)}],
            }],
            "models": many_models,
        })
        self.assertTrue(verified_70.truncated)
        self.assertEqual(len(verified_70.gemini_models), 64)

        # > 32 keys in model dict rejected.
        too_many_keys = self._model_entry("gemini-2.5-pro")
        for i in range(30):
            too_many_keys[f"k{i}"] = i
        with self.assertRaises(EnrollmentMetadataError):
            self._run_verify({
                "defaultAgentModelId": "gemini-2.5-pro",
                "agentModelSorts": [],
                "models": {"gemini-2.5-pro": too_many_keys},
            })

        # Non-bool capability flag rejected.
        with self.assertRaisesRegex(EnrollmentMetadataError, "boolean capability"):
            self._run_verify({
                "defaultAgentModelId": "gemini-2.5-pro",
                "agentModelSorts": [],
                "models": {"gemini-2.5-pro": self._model_entry("gemini-2.5-pro", supportsTools="yes")},
            })


if __name__ == "__main__":
    unittest.main()
