"""Synthetic ACP and original-worker delivery through local attended provider slots."""

from array import array
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import replace
import fcntl
from hashlib import sha256
import http.client
import io
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from oc_google import text_adapter, text_turn
from oc_google.text_adapter import SyntheticGooglePolicy, SyntheticGoogleProfile, SyntheticGoogleTextAdapter
from oc_google.text_protocol import PROMPT_ID
from oc_google.text_turn import GoogleTextBinding
from oc_openai import session_relay
from oc_providers.catalog import ResolvedLaunchPlan, project_picker_rows
from oc_providers.contracts import (
    ActiveBinding, ExposureHoldSummary, InstancePreflight, ProviderInstanceSpec, ProviderIntegrityError,
    ReadinessState, SelectionState,
)
from oc_providers.prepared_route import PreparedRouteBinding, project_prepared_route
from tests import google_tool_continuation_cases
from tests.fixtures.seccomp_profile import guard_real_accounts

setUpModule = guard_real_accounts

# Collect the cases through the suite that the trusted coverage runner selects from main.
TestToolContinuation = google_tool_continuation_cases.ToolContinuationTests


MODEL = "gemini-2.5-flash"
OTHER = "gemini-2.5-pro"
SCOPED = "google--personal"
INSTRUCTIONS = "Measured ordinary-turn instructions."
PROMPT = "Explain a fictional tide.\nUse plain text (海)."
REPLY = "The moon colors the fictional tide silver (銀)."
LIMIT = 64
TOKEN = "selected-google-token"
PORT = 8401


def _stock_body(**updates):
    return {
        "model": MODEL, "stream": True, "store": False, "instructions": INSTRUCTIONS, "max_output_tokens": LIMIT,
        "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": PROMPT}]}],
        "include": ["reasoning.encrypted_content"], "prompt_cache_key": "ses_synthetic", **updates,
    }


def _frame(**keys):
    return json.dumps({"jsonrpc": "2.0", **keys}).encode("utf-8") + b"\n"


def _text_delta(session, text, *, kind="agent_message_chunk"):
    return _frame(
        method="session/update", params={
            "sessionId": session, "update": {"sessionUpdate": kind, "content": {"type": "text", "text": text}},
        },
    )


def _reply(session, scene):
    terminal = _frame(id=PROMPT_ID, result={
        "stopReason": "end_turn", "usage": {"inputTokens": 20, "outputTokens": 10, "totalTokens": 30},
    })
    text = _text_delta(session, REPLY)
    if scene == "tool":
        return text + _text_delta(session, "forbidden", kind="tool_call") + terminal
    if scene == "callback":
        return text + _frame(id=94, method="session/request_permission", params={"sessionId": session}) + terminal
    if scene == "foreign":
        return _text_delta("different", REPLY) + terminal
    if scene == "tail":
        return text + terminal + _text_delta(session, "trailing")
    if scene == "uncounted":
        return text + terminal.replace(b'"totalTokens": 30', b'"totalTokens": false')
    if scene == "unbounded":
        return _text_delta(session, "x" * 4097) + terminal
    return _text_delta(session, REPLY[:10]) + _text_delta(session, REPLY[10:]) + terminal


class _ResponseConnection:
    def __init__(self, body):
        self.file = io.BytesIO(body)

    def makefile(self, _mode):
        return self.file


def _http_request(handle, token, body, *, host=None):
    method = "GET /v1/models" if body is None else "POST /v1/responses"
    payload = json.dumps(body).encode("utf-8") if body is not None else b""
    headers = (
        f"{method} HTTP/1.1\r\nHost: 127.0.0.1:{host or handle.port}\r\n"
        f"Authorization: Bearer {token}\r\nContent-Type: application/json\r\n"
        f"Content-Length: {len(payload)}\r\n\r\n"
    ).encode("ascii")
    return headers + payload


def _read_closed(peer):
    result = bytearray()
    while chunk := peer.recv(65536):
        result.extend(chunk)
    return bytes(result)


def _http_response(raw):
    with http.client.HTTPResponse(_ResponseConnection(raw)) as response:
        response.begin()
        return response.status, response.read()


def _text_deltas(raw):
    events = [json.loads(line[6:]) for line in raw.splitlines() if line.startswith(b"data: {")]
    return [event["delta"] for event in events if event["type"] == "response.output_text.delta"]


def _legacy_request(handle, token, body, *, host=None):
    request = _http_request(handle, token, body, host=host)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as relay:
        relay.settimeout(7)
        relay.connect(str(handle.relay_paths.provider_socket))
        relay.sendall(session_relay.relay.PROOF_PREFIX + handle.job.relay_proof
                      + session_relay.REQUEST_LENGTH.pack(len(request)) + request)
        return _http_response(_read_closed(relay))


class _SpoofedText(str):
    compared = False

    def __eq__(self, other):
        self.compared = True
        raise AssertionError("malformed text reached equality")

    def __hash__(self):
        self.compared = True
        raise AssertionError("malformed text reached hashing")


class PreparedGoogleFixtureTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.profile = SyntheticGoogleProfile("personal", "generation-1", "selection-1", (MODEL, OTHER))
        self.config_current = Mock(return_value=True)
        self.profile_current = Mock(return_value=True)
        self.peer = Mock(side_effect=AssertionError("prepared preflight opened a peer"))
        self.policy = SyntheticGooglePolicy(
            (SCOPED, MODEL), "0" * 64, "1" * 64, LIMIT, self.root, self.config_current,
            self.profile_current, Mock(return_value=True), self.peer,
        )
        self.adapter = SyntheticGoogleTextAdapter((self.profile,), self.policy)
        self.full = self.adapter.preflight_instance(self.adapter.discover_instances()[0])
        self.binding = PreparedRouteBinding(
            registration=ActiveBinding("google", "registration-1", self.profile.generation,
                                       self.profile.label, self.profile.selection_epoch),
            auth_mode="subscription", model=MODEL, route_policy=self.full.route_policy,
            worker_incarnation="worker-1", turn="turn-1", config_digest=self.policy.config_digest,
            placement_digest="2" * 64, exposure_digest=None,
        )
        sibling = InstancePreflight(
            ProviderInstanceSpec("claude", "work", True, "subscription"),
            ReadinessState.READY, ("claude-fixture",), route_policy="synthetic Claude",
        )
        plan = ResolvedLaunchPlan((self.full, sibling), (), {}, SCOPED, MODEL, "full", "fixture")
        self.projected = project_prepared_route(plan, self.binding).worker_plan.admitted[0]
        self.owner = Mock(return_value=None)
        self.allocate = Mock()
        self.addCleanup(self.peer.assert_not_called)
        self.addCleanup(lambda: self.assertEqual(list(self.root.iterdir()), []))

    def prepare(self, **overrides):
        inputs = {
            "projected": self.projected, "approved_binding": self.binding,
            "approved_full": self.full, "require_owner_current": self.owner,
        }
        inputs.update(overrides)
        verified = self.adapter.verify_prepared_fixture_preflight(**inputs)
        self.allocate(verified)
        return verified

    def assert_refused(self, **overrides):
        with self.assertRaisesRegex(ProviderIntegrityError, "google_prepared_fixture_refused") as refused:
            self.prepare(**overrides)
        self.allocate.assert_not_called()
        return refused.exception

    def test_actual_projected_row_reaches_one_inert_allocation(self):
        self.profile_current.reset_mock()
        verified = self.prepare()
        self.assertEqual(verified.models, (MODEL,))
        self.assertIs(verified.handle, self.profile)
        self.assertIsNot(verified, self.projected)
        self.allocate.assert_called_once_with(verified)
        self.assertEqual(self.owner.call_args_list, [call(self.binding, self.full)] * 2)
        self.assertEqual(self.profile_current.call_args_list, [call(self.profile)] * 2)
        self.config_current.assert_called_once_with()

    def test_existing_regular_and_discovery_slots_still_refuse_the_singleton(self):
        with patch.object(text_adapter, "_SessionJob") as job:
            for opener in (self.adapter.open_slot, self.adapter.open_discovery_slot):
                with self.subTest(opener=opener.__name__):
                    with self.assertRaisesRegex(ProviderIntegrityError, "Synthetic Google slot authority changed"):
                        with opener(
                            self.projected, slot_index=0, slot_root=self.root, port=PORT, worker_token=TOKEN,
                            acknowledged_exposure_digest=None, on_revoke=self.fail,
                        ):
                            self.fail("legacy synthetic slot accepted the singleton")
            job.assert_not_called()

    def test_other_models_and_non_model_projection_changes_refuse(self):
        changed = {
            "other model": replace(self.projected, models=(OTHER,)),
            "extra model": replace(self.projected, models=(MODEL, OTHER)),
            "missing model": replace(self.projected, models=()),
            "other spec": replace(self.projected, spec=replace(self.full.spec, credential_ref="other")),
            "other readiness": replace(self.projected, readiness=ReadinessState.DISCONNECTED),
            "unexpected hold": replace(self.projected, exposure_hold=ExposureHoldSummary("pool", 1, 0, "3" * 64)),
            "different policy": replace(self.projected, route_policy="different"),
            "other profile": replace(self.projected, handle=replace(self.profile, generation="generation-2")),
        }
        for case, row in changed.items():
            with self.subTest(case=case):
                self.assert_refused(projected=row)

    def test_wrong_binding_scope_or_policy_refuses(self):
        registration = self.binding.registration
        changes = (
            {"registration": replace(registration, provider="claude")}, {"auth_mode": "api_key"},
            {"registration": replace(registration, label="work")},
            {"registration": replace(registration, generation="generation-2")},
            {"registration": replace(registration, selection_epoch="selection-2")},
            {"config_digest": "f" * 64}, {"route_policy": "different"},
            {"exposure_digest": "3" * 64}, {"model": "unlisted"}, {"model": OTHER},
        )
        for values in changes:
            with self.subTest(values=values):
                other = replace(self.binding, **values)
                self.assert_refused(approved_binding=other)

    def test_malformed_rows_and_selection_do_not_reach_equality(self):
        spoofed = _SpoofedText("equal fixture values")
        for case, row in (
            ("spec", replace(self.full, spec=replace(self.full.spec, default_model=spoofed))),
            ("policy", replace(self.full, route_policy=spoofed)),
            ("models", replace(self.full, models=(spoofed,))),
            ("handle", replace(self.full, handle=replace(self.profile, selection_epoch=spoofed))),
        ):
            with self.subTest(case=case):
                self.assert_refused(approved_full=row)
        self.owner.assert_not_called()
        for selection in ((SCOPED,), (spoofed, MODEL)):
            with self.subTest(length=len(selection)):
                self.adapter = SyntheticGoogleTextAdapter((self.profile,), replace(self.policy, selected=selection))
                self.assert_refused()
        self.assertFalse(spoofed.compared)

    def test_incomplete_exact_type_objects_refuse_without_disclosing_fields(self):
        for field, uninitialized in (
            ("approved_binding", object.__new__(PreparedRouteBinding)),
            ("projected", object.__new__(InstancePreflight)),
            ("approved_full", object.__new__(InstancePreflight)),
        ):
            with self.subTest(field=field):
                refused = self.assert_refused(**{field: uninitialized})
                self.assertTrue(refused.__suppress_context__)
        self.owner.assert_not_called()

    def test_full_inventory_drift_and_receipt_or_profile_loss_prevent_allocation(self):
        self.assert_refused(approved_full=replace(self.full, models=(MODEL,)))
        changed = replace(self.profile, models=(MODEL,))
        with patch.dict(self.adapter._profiles, {self.profile.label: changed}):
            self.assert_refused()
        self.config_current.return_value = False
        self.assert_refused()
        self.config_current.return_value = True
        original = self.root.stat()
        replacement = SimpleNamespace(st_dev=original.st_dev, st_ino=original.st_ino + 1)
        with patch.object(text_adapter, "_receipt_identity", return_value=replacement):
            self.assert_refused()
        self.profile_current.side_effect = (True, False)
        self.assert_refused()

    def test_owner_assertion_is_required_and_rechecked_before_return(self):
        self.assert_refused(require_owner_current=None)
        self.owner.return_value = False
        with patch.object(self.adapter, "preflight_instance") as read:
            self.assert_refused()
            read.assert_not_called()
        self.owner.reset_mock()
        self.owner.side_effect = (None, False)
        self.assert_refused()
        self.assertEqual(self.owner.call_args_list, [call(self.binding, self.full)] * 2)

    def test_owner_exception_is_redacted_and_interrupt_propagates(self):
        foreign = replace(self.binding.registration, registration_id="foreign")

        def validate_registration(binding, _full):
            if binding.registration != self.binding.registration:
                raise RuntimeError("private registration")

        self.owner.side_effect = validate_registration
        refused = self.assert_refused(approved_binding=replace(self.binding, registration=foreign))
        self.assertTrue(refused.__suppress_context__)
        self.assertNotIn("private registration", str(refused))
        self.owner.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.prepare()
        self.allocate.assert_not_called()


class GoogleTextAdapterTests(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory(prefix="oc-ga-", dir="/tmp"))
        self.root = Path(temp)
        self.stack = self.enterContext(ExitStack())
        self.profiles = (
            SyntheticGoogleProfile("personal", "registration-personal", "selection-1", (MODEL, OTHER)),
            SyntheticGoogleProfile("work", "registration-work", "selection-2", (MODEL,)),
        )
        self.opened = []
        self.prompts = []
        self.revoked = []
        self.approved = True
        self.owner_current = True
        self.listeners = {}
        self.current = True
        self.scene = "ready"
        self.ownership_flip = None
        self.prompt_seen = threading.Event()
        self.release_reply = threading.Event()
        self.release_reply.set()
        self.policy = SyntheticGooglePolicy(
            (SCOPED, MODEL), "0" * 64, sha256(INSTRUCTIONS.encode("utf-8")).hexdigest(), LIMIT, self.root,
            lambda: self.current, lambda profile: profile in self.profiles, self._approved, self._open_fake_peer,
            attended_owner_current=lambda: self.owner_current,
            attended_relay_peer=(os.getpid(), os.getuid(), os.getgid()),
        )
        self.adapter = SyntheticGoogleTextAdapter(self.profiles, self.policy)
        self.preflight = tuple(map(self.adapter.preflight_instance, self.adapter.discover_instances()))

    def _approved(self, binding):
        return (self.approved and (binding.scoped_id, binding.model) == (SCOPED, MODEL)
                and binding.profile_generation == self.profiles[0].generation
                and binding.selection_epoch == self.profiles[0].selection_epoch
                and binding.config_digest == self.policy.config_digest
                and binding.placement == "sandbox" and binding.auth_mode == "subscription")

    @contextmanager
    def _open_fake_peer(self, binding):
        self.opened.append(binding)
        station, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        with station, peer, ThreadPoolExecutor(max_workers=1) as worker:
            fixture = worker.submit(self._run_fake_peer, peer, binding)
            try:
                if self.ownership_flip == "open":
                    self.approved = False
                yield station
            finally:
                station.close()
                fixture.result(timeout=6)

    def _run_fake_peer(self, peer, binding):
        with peer, peer.makefile("rb") as source:
            peer.settimeout(6)
            packet = source.readline(4096)
            if not packet:
                return
            self.prompts.append(packet)
            self.prompt_seen.set()
            if self.ownership_flip == "after-send":
                self.approved = False
                return
            if self.release_reply.wait(6):
                peer.sendall(_reply(binding.incarnation, self.scene))

    def _open(self, index=0, *, discovery=False, active=True, suffix=""):
        path = self.root / f"slot-{index}{suffix}"
        path.mkdir()
        opener = self.adapter.open_discovery_slot if discovery else self.adapter.open_slot
        listener = self.stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(5)
        port = listener.getsockname()[1]
        slot = self.stack.enter_context(opener(
            self.preflight[index], slot_index=index, slot_root=path, port=port,
            worker_token=TOKEN if index == 0 else "sibling-token", acknowledged_exposure_digest=None,
            on_revoke=self.revoked.append,
        ))
        if active:
            slot.activate_route()
        self.listeners[slot.job.incarnation] = listener
        return slot

    def _strict_wire(self, slot, token, body, *, host=None, half_close=False, close_after_terminal=False):
        from oc_google.text_delivery import transfer_worker

        listener = self.listeners[slot.job.incarnation]
        with socket.create_connection(listener.getsockname(), timeout=7) as worker:
            worker.sendall(_http_request(slot, token, body, host=host))
            if half_close:
                worker.shutdown(socket.SHUT_WR)
            relay, _ = listener.accept()
            with relay, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as control:
                control.connect(str(slot.relay_paths.provider_socket))
                with suppress(OSError):
                    transfer_worker(
                        control, relay, owner_peer=(os.getpid(), os.getuid(), os.getgid()), proof=slot.job.relay_proof,
                        lease=slot.lease, port=slot.port,
                    )
            raw = bytearray()
            with suppress(ConnectionResetError):
                while chunk := worker.recv(65536):
                    raw.extend(chunk)
                    if close_after_terminal and raw.endswith(b"0\r\n\r\n"):
                        break
            return bytes(raw)

    def _broker_request(self, slot, token, body, **kwargs):
        if hasattr(slot.broker, "_attended"):
            return _http_response(self._strict_wire(slot, token, body, **kwargs))
        return _legacy_request(slot, token, body, **kwargs)

    def test_catalog_and_selected_slot_only_send_real_fake_peer_text(self):
        self.assertEqual(self.adapter.provider_config_entry(
            self.preflight[0], port=PORT, worker_token=TOKEN, display_label="personal",
        )["models"][MODEL]["capabilities"], {"tools": False, "input": ["text"], "output": ["text"]})
        selected = self._open()
        sibling = self._open(1)
        self._assert_only_selected_slot_sends(
            selected, TOKEN, sibling, "sibling-token",
            GoogleTextBinding(SCOPED, MODEL, selected.job.incarnation, "registration-personal", "selection-1",
                              self.policy.config_digest),
        )

    def test_same_model_work_row_reaches_only_its_approved_peer(self):
        rows = [row for row in project_picker_rows(self.preflight) if row.upstream_model_id == MODEL]
        self.assertEqual(
            [(row.scoped_provider_id, row.kind, row.label, row.auth_mode) for row in rows],
            [(SCOPED, "google", "personal", "subscription"), ("google--work", "google", "work", "subscription")],
        )
        work = next(row for row in rows if row.scoped_provider_id == "google--work")

        def approve_work(binding):
            return (binding.scoped_id, binding.model, binding.profile_generation, binding.selection_epoch,
                    binding.config_digest, binding.placement, binding.auth_mode) == (
                "google--work", MODEL, "registration-work", "selection-2", self.policy.config_digest,
                "sandbox", "subscription",
            )

        self.adapter = SyntheticGoogleTextAdapter(self.profiles, replace(
            self.policy, selected=(work.scoped_provider_id, work.upstream_model_id), launch_approved=approve_work,
        ))
        personal_slot = self._open()
        work_slot = self._open(1)
        approved = GoogleTextBinding(
            "google--work", MODEL, work_slot.job.incarnation, "registration-work", "selection-2",
            self.policy.config_digest,
        )
        self._assert_only_selected_slot_sends(work_slot, "sibling-token", personal_slot, TOKEN, approved)

    def _assert_only_selected_slot_sends(self, selected, selected_token, sibling, sibling_token, approved):
        for slot, token in ((sibling, sibling_token), (selected, selected_token)):
            self.assertEqual(self._broker_request(slot, token, None)[0], 200)
        for slot, token, status in ((selected, sibling_token, 401), (sibling, selected_token, 401),
                                    (sibling, sibling_token, 403)):
            self.assertEqual(self._broker_request(slot, token, _stock_body())[0], status)
        self.assertEqual((self.opened, self.prompts), ([], []))
        claim_path = self.root / "google-acp-claim.json"
        self.assertFalse(claim_path.exists())

        status, raw = self._broker_request(selected, selected_token, _stock_body())
        self.assertEqual(status, 200)
        self.assertEqual(_text_deltas(raw), [REPLY])
        self.assertEqual(list(map(json.loads, self.prompts)), [{
            "jsonrpc": "2.0", "id": 3, "method": "session/prompt",
            "params": {"sessionId": selected.job.incarnation, "prompt": [{"type": "text", "text": PROMPT}]},
        }])
        self.assertEqual(self.opened, [approved])
        claim_bytes = claim_path.read_bytes()
        self.assertNotIn(PROMPT.encode("utf-8"), claim_bytes)
        claim = json.loads(claim_bytes)
        self.assertEqual(
            (claim["instance"], claim["model"], claim["incarnation"], claim["profile_generation"],
             claim["selection_epoch"], claim["config_digest"]),
            (approved.scoped_id, approved.model, approved.incarnation, approved.profile_generation,
             approved.selection_epoch, approved.config_digest),
        )
        handoff_path = self.root / "google-acp-handoff.json"
        handoff_bytes = handoff_path.read_bytes()
        self.assertEqual(json.loads(handoff_bytes)["tools"], 0)
        self.assertEqual(list(self.root.glob("*.pending")), [])
        self.assertEqual(self._broker_request(selected, selected_token, _stock_body())[0], 403)
        self.assertEqual(self.opened, [approved])
        self.assertEqual(len(self.prompts), 1)
        self.assertEqual(claim_path.read_bytes(), claim_bytes)
        self.assertEqual(handoff_path.read_bytes(), handoff_bytes)
        self.assertEqual(list(self.root.glob("*.pending")), [])

    def test_legacy_queue_is_rejected_before_strict_owner_inference(self):
        slot = self._open()
        receipt = self.root / "google-acp-handoff.json"

        def reject_legacy_delivery(_lease, _worker, _payload):
            raise AssertionError("strict owner must reject the legacy frame before relay delivery")

        client, relay = socket.socketpair()
        with client, relay, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as broker:
            broker.connect(str(slot.relay_paths.provider_socket))
            client.settimeout(5)
            client.sendall(_http_request(slot, TOKEN, _stock_body()))
            with patch.object(session_relay.relay, "deliver", side_effect=reject_legacy_delivery) as deliver:
                try:
                    session_relay.forward_stream(relay, broker, slot.lease, slot.job.relay_proof, time.monotonic() + 5)
                except OSError:
                    pass
            relay.close()
            self.assertEqual(_read_closed(client), b"")
        self.assertEqual(deliver.call_count, 0)
        self.assertEqual(self.prompts, [])
        self.assertFalse(receipt.exists(), "queued UDS bytes were recorded as submitted to the worker")

    def test_strict_first_physical_worker_write_failure_keeps_claim_unsettled(self):
        from oc_google.text_delivery import OriginalWorker

        slot = self._open()
        with patch.object(OriginalWorker, "_send", autospec=True, side_effect=OSError("first write failed")) as send:
            self.assertEqual(self._strict_wire(slot, TOKEN, _stock_body()), b"")
        self.assertEqual(send.call_count, 1)
        self._assert_spent_and_held(slot)

    def test_handoff_counts_exact_worker_wire_with_normal_half_close(self):
        slot = self._open()
        raw = self._strict_wire(slot, TOKEN, _stock_body(), half_close=True)
        status, body = _http_response(raw)
        self.assertEqual(status, 200)
        self.assertEqual(_text_deltas(body), [REPLY])
        self.assertTrue(raw.endswith(b"0\r\n\r\n"))
        claim = json.loads((self.root / "google-acp-claim.json").read_bytes())
        receipt = json.loads((self.root / "google-acp-handoff.json").read_bytes())
        for key in ("nonce", "worker_cookie", "worker_peer_port", "lease_generation", "incarnation"):
            self.assertEqual(receipt[key], claim[key])
        self.assertEqual((receipt["byte_count"], receipt["sha256"]), (len(raw), sha256(raw).hexdigest()))
        self.assertNotIn(b"OC-GOOGLE-WORKER", raw)
        self.stack.close()
        self.assertTrue(slot.lease_release_confirmed())

    def _assert_spent_and_held(self, slot):
        self.assertEqual(len(self.prompts), 1)
        self.assertTrue((self.root / "google-acp-claim.json").exists())
        self.assertFalse((self.root / "google-acp-handoff.json").exists())
        self.assertEqual(self._strict_wire(slot, TOKEN, _stock_body()), b"")
        self.assertEqual(len(self.prompts), 1)
        self.stack.close()
        self.assertFalse(slot.lease_release_confirmed())

    def test_owner_loss_at_final_write_checkpoint_submits_zero_bytes(self):
        from oc_google.text_delivery import OriginalWorker

        slot = self._open()
        submit = OriginalWorker.submit

        def lose_owner(worker, response, **kwargs):
            checkpoint = worker.checkpoint

            def final_worker_check():
                checkpoint()
                self.owner_current = False

            with patch.object(worker, "checkpoint", side_effect=final_worker_check):
                return submit(worker, response, **kwargs)

        with patch.object(OriginalWorker, "submit", autospec=True, side_effect=lose_owner):
            self.assertEqual(self._strict_wire(slot, TOKEN, _stock_body()), b"")
        self._assert_spent_and_held(slot)

    def test_reentrant_close_at_final_write_checkpoint_submits_zero_bytes(self):
        from oc_google.text_delivery import OriginalWorker

        slot = self._open()
        submit = OriginalWorker.submit
        close_now = threading.Event()

        def owner_current():
            if close_now.is_set():
                slot.broker.begin_close()
            return True

        def close_at_worker_checkpoint(worker, response, **kwargs):
            check_worker = worker.checkpoint

            def arm_close():
                check_worker()
                close_now.set()

            with patch.object(worker, "checkpoint", side_effect=arm_close):
                return submit(worker, response, **kwargs)

        with (patch.object(slot.broker._attended, "_owner_current", side_effect=owner_current),
              patch.object(OriginalWorker, "submit", autospec=True, side_effect=close_at_worker_checkpoint)):
            self.assertEqual(self._strict_wire(slot, TOKEN, _stock_body()), b"")
        self.assertTrue(close_now.is_set())
        self.assertEqual(len(self.prompts), 1)
        self.assertTrue((self.root / "google-acp-claim.json").exists())
        self.assertFalse((self.root / "google-acp-handoff.json").exists())
        self.stack.close()
        self.assertFalse(slot.lease_release_confirmed())

    def test_reentrant_close_at_settlement_readback_rolls_back_receipt(self):
        slot = self._open()
        close_now = threading.Event()
        verify = text_turn._verify_receipt

        def owner_current():
            if close_now.is_set():
                slot.broker.begin_close()
            return True

        def arm_close_at_readback(parent, name, record):
            verify(parent, name, record)
            if name == "google-acp-handoff.json":
                close_now.set()

        with (patch.object(slot.broker._attended, "_owner_current", side_effect=owner_current),
              patch.object(text_turn, "_verify_receipt", side_effect=arm_close_at_readback)):
            raw = self._strict_wire(slot, TOKEN, _stock_body())
        self.assertTrue(close_now.is_set())
        self.assertEqual(_text_deltas(_http_response(raw)[1]), [REPLY])
        self.assertEqual(len(self.prompts), 1)
        self.assertTrue((self.root / "google-acp-claim.json").exists())
        self.assertFalse((self.root / "google-acp-handoff.json").exists())
        self.stack.close()
        self.assertFalse(slot.lease_release_confirmed())

    def test_pending_stop_before_first_write_submits_zero_bytes(self):
        from oc_google.text_delivery import OriginalWorker

        slot = self._open()
        submit = OriginalWorker.submit

        def signal(worker, response, **kwargs):
            slot.broker._attended.latch_pending_stop()
            return submit(worker, response, **kwargs)

        with patch.object(OriginalWorker, "submit", autospec=True, side_effect=signal):
            self.assertEqual(self._strict_wire(slot, TOKEN, _stock_body()), b"")
        self._assert_spent_and_held(slot)

    def test_pending_stop_racing_syscall_leaves_only_prefix_and_hold(self):
        from oc_google.text_delivery import OriginalWorker

        slot = self._open()
        send = OriginalWorker._send

        def signal_at_syscall(worker, data):
            slot.broker._attended.latch_pending_stop()
            return send(worker, data[:12])

        with patch.object(OriginalWorker, "_send", autospec=True, side_effect=signal_at_syscall) as write:
            self.assertEqual(self._strict_wire(slot, TOKEN, _stock_body()), b"HTTP/1.1 200")
        self.assertEqual(write.call_count, 1)
        self._assert_spent_and_held(slot)

    def test_committed_revoke_between_short_writes_keeps_only_prefix(self):
        from oc_google import text_delivery

        slot = self._open()
        send = text_delivery.OriginalWorker._send
        wait = text_delivery._wait
        prefix_sent = threading.Event()

        def send_prefix(worker, data):
            count = send(worker, data[:12])
            prefix_sent.set()
            return count

        with ThreadPoolExecutor(max_workers=1) as pool:
            def stop_before_poll(*args):
                if prefix_sent.is_set():
                    # A separate thread can commit only when the write fence is released.
                    pool.submit(slot.broker._attended.stop).result(timeout=3)
                return wait(*args)

            with (patch.object(text_delivery.OriginalWorker, "_send", autospec=True, side_effect=send_prefix) as write,
                  patch.object(text_delivery, "_wait", side_effect=stop_before_poll)):
                self.assertEqual(self._strict_wire(slot, TOKEN, _stock_body()), b"HTTP/1.1 200")
            self.assertEqual(write.call_count, 1)
        self._assert_spent_and_held(slot)

    def test_eagain_and_short_write_retry_counts_only_submitted_bytes(self):
        from oc_google.text_delivery import OriginalWorker

        slot = self._open()
        send = OriginalWorker._send
        attempts = [0, 12]

        def intermittent_write(worker, data):
            if attempts:
                limit = attempts.pop(0)
                if not limit:
                    raise BlockingIOError
                return send(worker, data[:limit])
            return send(worker, data)

        with patch.object(OriginalWorker, "_send", autospec=True, side_effect=intermittent_write) as write:
            wire = self._strict_wire(slot, TOKEN, _stock_body())
        self.assertEqual(write.call_count, 3)
        self.assertEqual(_text_deltas(_http_response(wire)[1]), [REPLY])
        receipt = json.loads((self.root / "google-acp-handoff.json").read_bytes())
        self.assertEqual((receipt["byte_count"], receipt["sha256"]), (len(wire), sha256(wire).hexdigest()))

    def test_expired_lease_after_upstream_reply_submits_zero_bytes(self):
        from oc_google.text_delivery import OriginalWorker

        slot = self._open()
        submit = OriginalWorker.submit

        def expire(worker, response, **kwargs):
            object.__setattr__(slot.lease, "deadline_ns", time.monotonic_ns())
            return submit(worker, response, **kwargs)

        with patch.object(OriginalWorker, "submit", autospec=True, side_effect=expire):
            self.assertEqual(self._strict_wire(slot, TOKEN, _stock_body()), b"")
        self.assertEqual(len(self.prompts), 1)
        self.assertFalse((self.root / "google-acp-handoff.json").exists())
        self.stack.close()
        self.assertFalse(slot.lease_release_confirmed())

    def test_worker_close_immediately_after_terminal_chunk_still_settles(self):
        slot = self._open()
        verify = text_turn._verify_receipt
        terminal_read = threading.Event()

        def wait_for_worker_close(parent, filename, record):
            if filename == "google-acp-handoff.json":
                self.assertTrue(terminal_read.wait(3))
            return verify(parent, filename, record)

        with patch.object(text_turn, "_verify_receipt", side_effect=wait_for_worker_close):
            raw = self._strict_wire(slot, TOKEN, _stock_body(), close_after_terminal=True)
            terminal_read.set()
            deadline = time.monotonic() + 3
            while slot.has_active_clients() and time.monotonic() < deadline:
                time.sleep(.01)
        self.assertFalse(slot.has_active_clients())
        self.assertEqual(_text_deltas(_http_response(raw)[1]), [REPLY])
        self.assertTrue((self.root / "google-acp-handoff.json").exists())
        self.stack.close()
        self.assertTrue(slot.lease_release_confirmed())

    def test_unverified_shared_relay_cannot_start_strict_slot(self):
        slot = self._open()
        with self.assertRaisesRegex(ProviderIntegrityError, "fixture-only"):
            slot.build_relay_args({})

    def test_missing_local_owner_policy_keeps_inference_closed(self):
        policy = replace(self.policy, attended_owner_current=None)
        self.adapter = SyntheticGoogleTextAdapter(self.profiles, policy)
        slot = self._open()
        self.assertEqual(_legacy_request(slot, TOKEN, _stock_body())[0], 403)
        self.assertEqual(self.opened, [])

    def _malformed_handoff(self, slot, defect):
        from oc_google import text_delivery as delivery

        listener = self.listeners[slot.job.incarnation]
        with (socket.create_connection(listener.getsockname(), timeout=3) as client,
              socket.create_connection(listener.getsockname(), timeout=3) as other,
              socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as control):
            accepted, _ = listener.accept()
            alternate, _ = listener.accept()
            with accepted, alternate:
                client.sendall(_http_request(slot, TOKEN, _stock_body()))
                other.sendall(_http_request(slot, TOKEN, _stock_body()))
                identity = delivery._tcp_identity(accepted, slot.port)
                mode = b"X" * len(delivery._MODE) if defect == "mode" else delivery._MODE
                frame = mode + delivery._SOCKET_ID.pack(*identity)
                active_record = slot.lease.active_record
                if defect == "generation":
                    active_record = active_record.replace(b" 1 ", b" 2 ")
                frame += delivery._mac(slot.job.relay_proof, active_record, frame)
                fds = {
                    "duplicate": [accepted.fileno()] * 2,
                    "truncated": [accepted.fileno()] * 5,
                    "substitute": [alternate.fileno()],
                    "wrong-socket": [control.fileno()],
                }.get(defect, [accepted.fileno()])
                control.connect(str(slot.relay_paths.provider_socket))
                with suppress(BrokenPipeError, ConnectionResetError):
                    control.sendmsg([frame], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", fds))])
                    if defect == "trailing":
                        control.sendall(b"extra")
            control.close()
            for receiver in (client, other):
                with suppress(ConnectionResetError):
                    self.assertEqual(_read_closed(receiver), b"")

    def test_wrong_fd_ancillary_mode_peer_and_generation_fail_before_upstream(self):
        slot = self._open()
        for defect in ("duplicate", "truncated", "substitute", "wrong-socket", "mode", "generation", "trailing"):
            with self.subTest(defect=defect):
                self._malformed_handoff(slot, defect)
        with patch.object(slot.broker, "_relay_peer", (0, 0, 0)):
            self._malformed_handoff(slot, "peer")
        self.assertEqual(self.opened, [])
        self.assertFalse((self.root / "google-acp-claim.json").exists())
        self.assertFalse((self.root / "google-acp-handoff.json").exists())

    def test_pending_stop_during_receipt_readback_leaves_hold(self):
        slot = self._open()
        verify = text_turn._verify_receipt

        def pending_stop(parent, name, record):
            if name == "google-acp-handoff.json":
                slot.broker._attended.latch_pending_stop()
            return verify(parent, name, record)

        with patch.object(text_turn, "_verify_receipt", side_effect=pending_stop):
            raw = self._strict_wire(slot, TOKEN, _stock_body())
        self.assertEqual(_text_deltas(_http_response(raw)[1]), [REPLY])
        self._assert_spent_and_held(slot)

    def test_receipt_readback_failure_holds_lease(self):
        slot = self._open()
        verify = text_turn._verify_receipt

        def fail_readback(parent, name, record):
            if name == "google-acp-handoff.json":
                raise OSError("receipt readback failure")
            return verify(parent, name, record)

        with patch.object(text_turn, "_verify_receipt", side_effect=fail_readback):
            raw = self._strict_wire(slot, TOKEN, _stock_body())
        self.assertEqual(_text_deltas(_http_response(raw)[1]), [REPLY])
        self._assert_spent_and_held(slot)

    def test_release_rejects_receipt_changed_after_submission(self):
        slot = self._open()
        self._strict_wire(slot, TOKEN, _stock_body())
        (self.root / "google-acp-handoff.json").write_bytes(b"modified\n")
        self.stack.close()
        self.assertFalse(slot.lease_release_confirmed())

    def _assert_bound_release(self, *, pending_stop):
        slot = self._open()
        wire = self._strict_wire(slot, TOKEN, _stock_body())
        self.assertTrue(wire.endswith(b"0\r\n\r\n"))
        receipt = self.root / "google-acp-handoff.json"
        original = receipt.read_bytes()
        authority_checked = threading.Event()

        def release_authority():
            authority_checked.set()
            if pending_stop:
                slot.broker._attended.latch_pending_stop()
            return True

        slot.bind_release_authority(release_authority)
        slot.mark_relay_created()
        slot.confirm_relay_removed()
        slot.authorize_lease_release()
        self.stack.close()

        self.assertTrue(authority_checked.is_set())
        self.assertEqual(receipt.read_bytes(), original)
        self.assertEqual(slot.lease_release_confirmed(), not pending_stop)
        if pending_stop:
            slot.authorize_lease_release()
            self.assertFalse(slot.lease_release_confirmed())

    def test_pending_stop_from_bound_authority_denies_release(self):
        self._assert_bound_release(pending_stop=True)

    def test_pending_stop_at_release_outcome_keeps_hold(self):
        from oc_openai.session_adapter import _SlotReleaseGate

        slot = self._open()
        self.assertTrue(self._strict_wire(slot, TOKEN, _stock_body()).endswith(b"0\r\n\r\n"))
        record = _SlotReleaseGate.record_outcome

        def latch_before_record(gate, outcome):
            slot.broker._attended.latch_pending_stop()
            return record(gate, outcome)

        with patch.object(_SlotReleaseGate, "record_outcome", autospec=True, side_effect=latch_before_record):
            self.stack.close()
        self.assertFalse(slot.lease_release_confirmed())
        self.assertTrue((self.root / "google-acp-handoff.json").exists())

    def test_pending_stop_just_after_release_outcome_keeps_hold(self):
        from oc_openai.session_adapter import _SlotReleaseGate

        slot = self._open()
        self.assertTrue(self._strict_wire(slot, TOKEN, _stock_body()).endswith(b"0\r\n\r\n"))
        record = _SlotReleaseGate.record_outcome

        def latch_after_record(gate, outcome):
            record(gate, outcome)
            slot.broker._attended.latch_pending_stop()

        with patch.object(_SlotReleaseGate, "record_outcome", autospec=True, side_effect=latch_after_record):
            self.stack.close()
        self.assertFalse(slot.lease_release_confirmed())

    def test_current_bound_authority_confirms_release(self):
        self._assert_bound_release(pending_stop=False)

    def _assert_settlement_deadline(self, *, expire):
        from oc_google import text_broker

        readback = threading.Event()
        clock_offset = 0
        verify = text_turn._verify_receipt
        owner_current = self.policy.attended_owner_current

        def owner_checkpoint():
            nonlocal clock_offset
            if expire and readback.is_set():
                clock_offset = 11
            return owner_current()

        def verify_receipt(parent, filename, record):
            verify(parent, filename, record)
            if filename == "google-acp-handoff.json":
                readback.set()

        self.adapter = SyntheticGoogleTextAdapter(
            self.profiles, replace(self.policy, attended_owner_current=owner_checkpoint),
        )
        slot = self._open()
        clock = SimpleNamespace(monotonic=lambda: time.monotonic() + clock_offset)
        with (patch.object(text_turn, "_verify_receipt", side_effect=verify_receipt),
              patch.object(text_broker, "time", clock)):
            wire = self._strict_wire(slot, TOKEN, _stock_body())
        self.assertTrue(wire.endswith(b"0\r\n\r\n"))
        self.assertTrue(readback.is_set())
        self.assertEqual(len(self.prompts), 1)
        self.stack.close()

        receipt = self.root / "google-acp-handoff.json"
        claim = json.loads((self.root / "google-acp-claim.json").read_bytes())
        self.assertEqual(receipt.exists(), not expire)
        self.assertEqual(slot.lease_release_confirmed(), not expire)
        if expire:
            pending = json.loads(receipt.with_suffix(".json.pending").read_bytes())
            self.assertEqual(pending["nonce"], claim["nonce"])

    def test_worker_deadline_during_final_owner_checkpoint_rolls_back_receipt(self):
        self._assert_settlement_deadline(expire=True)

    def test_current_worker_deadline_at_final_owner_checkpoint_settles(self):
        self._assert_settlement_deadline(expire=False)

    def test_pending_and_discovery_slots_have_zero_upstream_effect(self):
        slot = self._open(discovery=True, active=False)
        self.assertEqual(self._broker_request(slot, TOKEN, _stock_body())[0], 401)
        slot.activate_route()
        self.assertEqual(self._broker_request(slot, TOKEN, None)[0], 200)
        self.assertEqual(self._broker_request(slot, TOKEN, _stock_body())[0], 403)
        self.assertEqual((self.opened, self.prompts), ([], []))

    def test_changed_profile_and_exposure_refuse_before_relay(self):
        slotdir = self.root / "slot"
        slotdir.mkdir()
        args = {"slot_index": 0, "slot_root": slotdir, "port": PORT, "worker_token": TOKEN,
                "on_revoke": self.revoked.append}
        with self.assertRaises(ProviderIntegrityError), self.adapter.open_slot(
            self.preflight[0], **args, acknowledged_exposure_digest="earlier-hold",
        ):
            self.fail("a held slot was opened")
        self.profiles = (replace(self.profiles[0], generation="replacement"), self.profiles[1])
        with self.assertRaises(ProviderIntegrityError), self.adapter.open_slot(
            self.preflight[0], **args, acknowledged_exposure_digest=None,
        ):
            self.fail("an obsolete slot was opened")
        self.assertEqual(list(slotdir.iterdir()), [])

    def test_reject_unknown_title_summary_restore_tools_attachments_and_other_model(self):
        slot = self._open()
        changes = (
            {"instructions": "Generate a title"}, {"instructions": "Write a summary"},
            {"previous_response_id": "prior_session"}, {"input": _stock_body()["input"] * 2},
            {"tools": [{"type": "web_search"}]},
            {"input": [{"type": "message", "role": "user", "content": [
                {"type": "input_image", "image_url": "file://state"},
            ]}]},
            {"model": OTHER}, {"max_output_tokens": True}, {"prompt_cache_key": "unknown"},
            {"input": [{"type": "message", "role": "user", "content": [
                {"type": "input_text", "text": "海" * 171},
            ]}]},
        )
        for update in changes:
            with self.subTest(update=update):
                self.assertIn(self._broker_request(slot, TOKEN, _stock_body(**update))[0], (400, 403))
        self.assertEqual(self._broker_request(slot, TOKEN, _stock_body(), host=slot.port + 1)[0], 403)
        self.assertEqual((self.opened, self.prompts), ([], []))

    def test_prewrite_authority_loss_writes_zero_prompt_frames(self):
        self.ownership_flip = "open"
        slot = self._open()
        self._assert_no_worker_text(slot)
        self.assertEqual(self.prompts, [])
        self.assertFalse((self.root / "google-acp-claim.json").exists())

    def test_existing_uncertain_claim_refuses_a_second_physical_send(self):
        claim = self.root / "google-acp-claim.json"
        claim.write_text('{"state":"may_have_sent"}', encoding="ascii")
        slot = self._open()
        self._assert_no_worker_text(slot)
        self.assertEqual(self.prompts, [])
        self.assertEqual(claim.read_text(encoding="ascii"), '{"state":"may_have_sent"}')
        self.assertFalse((self.root / "google-acp-handoff.json").exists())

    @contextmanager
    def _interrupt_receipt(self, filename, phase, *, block_rollback=False):
        sync = os.fsync
        unlink = os.unlink
        final = self.root / filename
        pending = final.with_suffix(final.suffix + ".pending")
        failures = []

        def failing_fsync(fd):
            current = Path(f"/proc/self/fd/{fd}").readlink()
            target = {
                "file": current in (final, pending),
                "reservation": current == self.root and pending.exists() and not final.exists(),
                "publication": current == self.root and final.exists() and pending.exists(),
                "cleanup-sync": current == self.root and final.exists() and not pending.exists(),
            }.get(phase, False)
            if target and not failures:
                failures.append(current)
                raise OSError("synthetic receipt sync failure")
            return sync(fd)

        def failing_unlink(name, *, dir_fd=None):
            if dir_fd is not None and Path(f"/proc/self/fd/{dir_fd}").readlink() == self.root:
                if phase == "cleanup-unlink" and name == pending.name:
                    failures.append(name)
                    raise OSError("synthetic pending unlink failure")
                if block_rollback and name == filename:
                    raise OSError("synthetic rollback unlink failure")
            return unlink(name, dir_fd=dir_fd)

        with (patch("oc_google.text_turn.os.fsync", side_effect=failing_fsync),
              patch("oc_google.text_turn.os.unlink", side_effect=failing_unlink)):
            yield
        self.assertEqual(len(failures), 1, phase)

    def _assert_claim_interruption_blocks_retry(self, phase):
        slot = self._open()
        claim = self.root / "google-acp-claim.json"
        pending = self.root / "google-acp-claim.json.pending"
        with self._interrupt_receipt(claim.name, phase):
            self._assert_no_worker_text(slot)
        self.assertFalse(claim.exists())
        reserved = pending.read_bytes()
        self.assertEqual(json.loads(reserved)["incarnation"], slot.job.incarnation)
        self.stack.close()
        self.assertFalse(slot.lease_release_confirmed())

        retry = self._open(suffix="-retry")
        self.assertNotEqual(retry.job.incarnation, slot.job.incarnation)
        self._assert_no_worker_text(retry)
        self.assertEqual(self.prompts, [])
        self.assertEqual(pending.read_bytes(), reserved)
        self.assertFalse(claim.exists())
        self.stack.close()
        self.assertFalse(retry.lease_release_confirmed())

    def test_claim_file_sync_failure_blocks_mismatched_retry(self):
        self._assert_claim_interruption_blocks_retry("file")

    def test_claim_reservation_sync_failure_blocks_mismatched_retry(self):
        self._assert_claim_interruption_blocks_retry("reservation")

    def test_claim_publication_sync_failure_blocks_mismatched_retry(self):
        self._assert_claim_interruption_blocks_retry("publication")

    def test_claim_cleanup_unlink_failure_blocks_mismatched_retry(self):
        self._assert_claim_interruption_blocks_retry("cleanup-unlink")

    def test_claim_cleanup_sync_failure_blocks_mismatched_retry(self):
        self._assert_claim_interruption_blocks_retry("cleanup-sync")

    def test_unremoved_final_and_pending_pair_cannot_authorize_retry(self):
        slot = self._open()
        claim = self.root / "google-acp-claim.json"
        pending = self.root / "google-acp-claim.json.pending"
        with self._interrupt_receipt(claim.name, "cleanup-unlink", block_rollback=True):
            self._assert_no_worker_text(slot)
        self.assertTrue(claim.samefile(pending))
        reserved = pending.read_bytes()
        self.stack.close()
        self.assertFalse(slot.lease_release_confirmed())

        retry = self._open(suffix="-retry")
        self._assert_no_worker_text(retry)
        self.stack.close()
        self.assertFalse(retry.lease_release_confirmed())
        self.assertTrue(claim.samefile(pending))
        self.assertEqual(pending.read_bytes(), reserved)
        self.assertEqual(self.prompts, [])

    def _assert_handoff_interruption_holds_lease(self, phase):
        slot = self._open()
        handoff = self.root / "google-acp-handoff.json"
        claim = self.root / "google-acp-claim.json"
        with self._interrupt_receipt(handoff.name, phase):
            self._broker_request(slot, TOKEN, _stock_body())
        self.assertTrue(claim.is_file())
        self.assertFalse(handoff.exists())
        pending = self.root / "google-acp-handoff.json.pending"
        self.assertEqual(json.loads(pending.read_bytes())["incarnation"], slot.job.incarnation)
        self.assertEqual(len(self.prompts), 1)
        self.stack.close()
        self.assertFalse(slot.lease_release_confirmed())

    def test_handoff_file_sync_failure_holds_lease(self):
        self._assert_handoff_interruption_holds_lease("file")

    def test_handoff_publication_sync_failure_holds_lease(self):
        self._assert_handoff_interruption_holds_lease("publication")

    def test_handoff_cleanup_unlink_failure_holds_lease(self):
        self._assert_handoff_interruption_holds_lease("cleanup-unlink")

    def test_handoff_cleanup_sync_failure_holds_lease(self):
        self._assert_handoff_interruption_holds_lease("cleanup-sync")

    def test_competing_publishers_leave_winners_receipt_without_pending(self):
        first_reached_stage = threading.Event()
        resume_first = threading.Event()
        stage = text_turn._stage_receipt
        first = {"incarnation": "first"}
        second = {"incarnation": "second"}
        receipt = self.root / "google-acp-claim.json"
        identity = self.root.lstat()

        def stage_after_other_publisher(parent, pending, record):
            if record is first:
                first_reached_stage.set()
                if not resume_first.wait(3):
                    raise AssertionError("competing publisher did not finish")
            return stage(parent, pending, record)

        def publish(record):
            try:
                text_turn._publish(self.root, identity, receipt.name, record)
            except OSError:
                return False
            return True

        with (patch.object(text_turn, "_stage_receipt", side_effect=stage_after_other_publisher),
              ThreadPoolExecutor(max_workers=1) as pool):
            first_attempt = pool.submit(publish, first)
            try:
                self.assertTrue(first_reached_stage.wait(3))
                second_published = publish(second)
            finally:
                resume_first.set()
            first_published = first_attempt.result(timeout=3)

        self.assertNotEqual(first_published, second_published)
        self.assertEqual(json.loads(receipt.read_bytes()), first if first_published else second)
        self.assertFalse(receipt.with_suffix(".json.pending").exists())

    def test_contended_claim_writes_no_prompt_and_holds_lease(self):
        slot = self._open()
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._assert_no_worker_text(slot)
        finally:
            os.close(fd)

        self._assert_no_worker_text(slot)
        self.assertEqual(self.prompts, [])
        self.assertEqual(list(self.root.glob("google-acp-*")), [])
        self.stack.close()
        self.assertFalse(slot.lease_release_confirmed())

    def test_concurrent_send_and_replay_write_once(self):
        slot = self._open()
        self.release_reply.clear()
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(self._broker_request, slot, TOKEN, _stock_body())
            try:
                self.assertTrue(self.prompt_seen.wait(3))
                self.assertIn(self._broker_request(slot, TOKEN, _stock_body())[0], (401, 403, 502))
                self.assertEqual(len(self.prompts), 1)
            finally:
                self.release_reply.set()
            self.assertEqual(first.result(timeout=7)[0], 200)
        self.assertEqual(len(self.opened), 1)


    def _assert_no_worker_text(self, slot):
        try:
            status, raw = self._broker_request(slot, TOKEN, _stock_body())
        except http.client.BadStatusLine:
            return
        self.assertIn(status, (401, 502))
        self.assertNotIn(REPLY.encode("utf-8"), raw)

    def test_tool_callback_foreign_updates_trailing_output_and_usage_withhold_all_text(self):
        for index, scene in enumerate(("tool", "callback", "foreign", "tail", "uncounted", "unbounded"), 1):
            with self.subTest(scene=scene):
                self.scene = scene
                slot = self._open()
                self._assert_no_worker_text(slot)
                self.assertEqual(len(self.prompts), index)
                claim = self.root / "google-acp-claim.json"
                self.assertTrue(claim.exists())
                self.assertFalse((self.root / "google-acp-handoff.json").exists())
                self.stack.close()
                self.assertFalse(slot.lease_release_confirmed())
                claim.rename(self.root / f"claim-{scene}.json")
                (self.root / "slot-0").rename(self.root / f"slot-{scene}")

    def test_postwrite_authority_loss_withholds_answer_and_keeps_claim(self):
        self.ownership_flip = "after-send"
        slot = self._open()
        self._assert_no_worker_text(slot)
        self.assertEqual(len(self.prompts), 1)
        self.assertTrue((self.root / "google-acp-claim.json").exists())
        self.assertFalse((self.root / "google-acp-handoff.json").exists())


    def test_adapter_refuses_an_invalid_policy_profile_set_or_receipt_directory(self):
        for name, policy, profiles, code in (
            ("config digest", replace(self.policy, config_digest="x"), self.profiles, "google_fixture_policy"),
            ("output limit", replace(self.policy, output_limit=0), self.profiles, "google_fixture_policy"),
            ("repeated label", self.policy, (self.profiles[0], self.profiles[0]), "google_fixture_profile"),
            ("no models", self.policy, (replace(self.profiles[0], models=()),), "google_fixture_profile"),
        ):
            with self.subTest(name), self.assertRaises(ProviderIntegrityError) as raised:
                SyntheticGoogleTextAdapter(profiles, policy)
            self.assertEqual(raised.exception.code, code)
        self.root.chmod(0o750)
        with self.assertRaises(ProviderIntegrityError) as raised:
            SyntheticGoogleTextAdapter(self.profiles, self.policy)
        self.assertEqual(raised.exception.code, "google_fixture_receipt_dir")

    def test_selection_and_preflight_for_unknown_or_ineligible_instances(self):
        self.assertIsNone(self.adapter.active_label())
        self.assertIs(self.adapter.selection_state().state, SelectionState.UNSET)
        for spec, readiness in ((ProviderInstanceSpec("google", "missing", True, "subscription"), ReadinessState.DISCONNECTED),
                                (ProviderInstanceSpec("google", "personal", False, "subscription"), ReadinessState.UNQUALIFIED),
                                (ProviderInstanceSpec("google", "personal", True, "api_key", "ref"), ReadinessState.UNQUALIFIED)):
            with self.subTest(spec=spec):
                self.assertIs(self.adapter.preflight_instance(spec).readiness, readiness)

    def test_a_failing_currency_check_means_not_current(self):
        def unavailable():
            raise OSError("config unavailable")

        adapter = SyntheticGoogleTextAdapter(self.profiles, replace(self.policy, config_current=unavailable))
        self.assertFalse(adapter._current(self.profiles[0]))

    def test_an_approved_model_outside_the_profile_refuses_the_slot(self):
        self.adapter = SyntheticGoogleTextAdapter(self.profiles, replace(self.policy, selected=(SCOPED, "gemini-gone")))
        with self.assertRaises(ProviderIntegrityError) as raised:
            self._open()
        self.assertEqual(raised.exception.code, "google_fixture_model")

    def test_an_unselected_slot_builds_ordinary_relay_arguments(self):
        slot = self._open(1)
        with patch.object(text_adapter, "_build_relay_args", return_value=["relay"]) as build:
            self.assertEqual(slot.build_relay_args({"pod": "pod"}), ["relay"])
        build.assert_called_once_with({"pod": "pod"}, slot.job, slot_index=1, port=slot.port,
                                      provider_label="google/work")

    def test_broker_clients_that_do_not_retire_deny_the_lease_release(self):
        slot = self._open(1)
        with patch.object(text_adapter, "_active_clients", return_value=True), \
                self.assertRaisesRegex(RuntimeError, "did not retire"):
            self.stack.close()
        self.assertFalse(slot.lease_release_confirmed())

    def test_two_google_labels_sharing_account_key_share_ordinary_hold_and_isolate_other_account(self):
        from oc_google.account_binding import derive_shared_account_hold_key
        from oc_providers.ordinary_holds import OrdinaryHoldRecord, OrdinaryHoldStore, PendingSendEntry

        hold_store = OrdinaryHoldStore(self.root, "google")
        shared_key = hold_store.load_or_create_scope_key()
        acct_shared = derive_shared_account_hold_key(shared_key, b'{"id":"00123456"}')
        acct_other = derive_shared_account_hold_key(shared_key, b'{"id":"00999999"}')

        profiles = (
            replace(self.profiles[0], label="work", account_key=acct_shared),
            replace(self.profiles[0], label="backup", account_key=acct_shared),
            replace(self.profiles[1], label="other", account_key=acct_other),
        )
        policy = replace(self.policy, ordinary_hold_store=hold_store, profile_current=lambda p: p in profiles)
        adapter = SyntheticGoogleTextAdapter(profiles, policy)

        spec_work = ProviderInstanceSpec("google", "work", True, "subscription")
        spec_backup = ProviderInstanceSpec("google", "backup", True, "subscription")
        spec_other = ProviderInstanceSpec("google", "other", True, "subscription")
        self.assertIs(adapter.preflight_instance(spec_work).readiness, ReadinessState.READY)
        self.assertIs(adapter.preflight_instance(spec_backup).readiness, ReadinessState.READY)
        self.assertIs(adapter.preflight_instance(spec_other).readiness, ReadinessState.READY)

        # Hold acct_shared via google/work -> BOTH work and backup become HELD; other stays READY.
        live = hold_store.acquire_live_slot(acct_shared, slot_live_id="a" * 32)
        try:
            with hold_store.write_fence(acct_shared) as acct:
                hold_store.record_pending_send_locked(
                    acct,
                    PendingSendEntry(
                        operation_id="1" * 32, launch_id="2" * 32, slot_live_id="a" * 32,
                        model="gemini-2.5-pro", worst_case_input=50, worst_case_output=50,
                        worst_case_units=100, created_at_unix=1_700_000_000,
                    ),
                )
            hold_rec = OrdinaryHoldRecord(
                provider="google", account_key=acct_shared, reason="ambiguous_send_hold",
                created_at_unix=1_700_000_001, launch_id="2" * 32, slot_live_id="a" * 32,
                operation_id="1" * 32, model="gemini-2.5-pro", worst_case_input=50,
                worst_case_output=50, worst_case_units=100, observed_input=None,
                observed_output=None, consecutive_missing_usage=0,
            )
            hold_store.settle_pending_send(
                acct_shared, operation_id="1" * 32, settlement_outcome="uncertain_charged",
                hold_on_ambiguity=True, hold_record=hold_rec,
            )
        finally:
            hold_store.release_live_slot_clean(live)

        pf_work = adapter.preflight_instance(spec_work)
        pf_backup = adapter.preflight_instance(spec_backup)
        pf_other = adapter.preflight_instance(spec_other)
        self.assertIs(pf_work.readiness, ReadinessState.HELD)
        self.assertIs(pf_backup.readiness, ReadinessState.HELD)
        self.assertEqual(pf_work.ordinary_hold.reason, "ambiguous_send_hold")
        self.assertEqual(pf_backup.ordinary_hold.reason, "ambiguous_send_hold")
        self.assertIs(pf_other.readiness, ReadinessState.READY)

        # Contended ordinary-hold.lock -> NEEDS_VERIFY (fail closed without misclassifying as READY).
        with hold_store.write_fence(acct_other):
            pf_busy = adapter.preflight_instance(spec_other)
        self.assertIs(pf_busy.readiness, ReadinessState.NEEDS_VERIFY)


class _FakeBudgetError(RuntimeError):
    def __init__(self, code: str, message: str = "budget exceeded", *, retry_after: int | None = None):
        super().__init__(message)
        self.code = code
        self.retry_after = retry_after


class _FakeRequestBudget:
    """Minimal L1 r4.1 RequestBudgetProtocol test double."""

    def __init__(self, *, max_requests: int = 100, max_usage: int = 10_000_000):
        self.max_requests = max_requests
        self.max_usage = max_usage
        self.used_requests = 0
        self.used_tokens = 0
        self.inflight = 0
        self.held_reason: str | None = None
        self.missing_streak = 0
        self.claims: list[dict] = []
        self.settlements: list[tuple] = []

    def _check(self, worst_case_units: int, attempts: int) -> None:
        if self.held_reason is not None:
            raise _FakeBudgetError(self.held_reason, f"Instance held: {self.held_reason}")
        if self.used_requests + attempts > self.max_requests:
            raise _FakeBudgetError("instance_request_limit_reached", "Instance request limit reached")
        if self.used_tokens + worst_case_units > self.max_usage:
            raise _FakeBudgetError("instance_usage_limit_reached", "Instance usage limit reached")

    @contextmanager
    def attempt(self, *, worst_case_units: int, attempts: int = 1):
        self._check(worst_case_units, attempts)
        self.inflight += 1
        state = {"claimed": False, "claim": None}
        try:
            yield state
        finally:
            self.inflight -= 1

    def check_claimable(self, *, worst_case_units: int, attempts: int = 1) -> None:
        self._check(worst_case_units, attempts)

    def claim_before_write(
        self, state: dict, *, worst_case_input: int, worst_case_output: int, attempts: int = 1, claim_id: str | None = None,
    ):
        wc_total = attempts * (worst_case_input + worst_case_output)
        self._check(wc_total, attempts)
        self.used_requests += attempts
        self.used_tokens += wc_total
        claim = SimpleNamespace(
            claim_id=claim_id if claim_id is not None else f"{len(self.claims) + 1:032x}",
            worst_case_input=worst_case_input,
            worst_case_output=worst_case_output,
            worst_case_units=wc_total,
        )
        self.claims.append({"in": worst_case_input, "out": worst_case_output, "total": wc_total})
        state["claimed"] = True
        state["claim"] = claim
        return claim

    def record_completed_usage(self, claim, *, actual_usage, upstream_completed: bool) -> str:
        self.settlements.append((actual_usage, upstream_completed))
        if actual_usage is not None:
            in_tok, out_tok = actual_usage
            self.missing_streak = 0
            if in_tok > claim.worst_case_input or out_tok > claim.worst_case_output or (in_tok + out_tok) > claim.worst_case_units:
                self.held_reason = "overage_hold"
                return "overage_hold"
            self.used_tokens -= claim.worst_case_units - (in_tok + out_tok)
            return "ok"
        if upstream_completed:
            self.missing_streak += 1
            if self.missing_streak >= 3:
                self.held_reason = "telemetry_missing_hold"
                return "telemetry_missing_hold"
            return "telemetry_missing_warn"
        return "uncertain_charged"


class GoogleLiveSessionAdapterTest(unittest.TestCase):
    def setUp(self):
        from tempfile import TemporaryDirectory
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def _pipe_acp_pair(self):
        c2s_r, c2s_w = os.pipe()
        s2c_r, s2c_w = os.pipe()
        proc = SimpleNamespace(
            stdin=os.fdopen(c2s_w, "wb", buffering=0),
            stdout=os.fdopen(s2c_r, "rb", buffering=0),
            poll=lambda: None,
        )
        server_in = os.fdopen(c2s_r, "rb", buffering=0)
        server_out = os.fdopen(s2c_w, "wb", buffering=0)
        self.addCleanup(proc.stdin.close)
        self.addCleanup(proc.stdout.close)
        self.addCleanup(server_in.close)
        self.addCleanup(server_out.close)
        return proc, server_in, server_out

    def test_live_acp_client_enforces_enabled_tools_empty_prompt_prefix_tool_fault_and_receipt_authority(self):
        from oc_google.live_acp_client import AcpAuthExpiredError, AcpToolFaultError, LiveAcpClient
        from oc_google.metadata_destination import InferenceForwardReceipt
        from oc_google.metadata_ingress import TurnPermit

        proc, server_in, server_out = self._pipe_acp_pair()
        captured: list[dict] = []

        def fake_server():
            while True:
                line = server_in.readline()
                if not line:
                    break
                msg = json.loads(line.decode("utf-8"))
                captured.append(msg)
                mid = msg["id"]
                method = msg["method"]
                if method == "initialize":
                    reply = {"jsonrpc": "2.0", "id": mid, "result": {
                        "protocolVersion": 1,
                        "agentInfo": {"name": "antigravity-acp", "version": "1.5.2"},
                        "authMethods": [{"id": "oauth-personal"}],
                    }}
                elif method == "session/new":
                    reply = {"jsonrpc": "2.0", "id": mid, "result": {"sessionId": f"sid-{mid}"}}
                elif method == "session/set_config_option":
                    reply = {"jsonrpc": "2.0", "id": mid, "result": {
                        "configOptions": [{"id": "model", "currentValue": msg["params"]["value"]}],
                    }}
                elif method == "session/prompt":
                    text = msg["params"]["prompt"][0]["text"]
                    if "TRIGGER_PERM" in text:
                        perm = {"jsonrpc": "2.0", "id": 999, "method": "session/request_permission", "params": {}}
                        server_out.write(json.dumps(perm).encode("utf-8") + b"\n")
                        continue
                    chunk = {
                        "jsonrpc": "2.0", "method": "session/update",
                        "params": {"sessionId": msg["params"]["sessionId"], "update": {
                            "sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "Hello 世界"},
                        }},
                    }
                    server_out.write(json.dumps(chunk).encode("utf-8") + b"\n")
                    reply = {"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}}
                else:
                    reply = {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "unknown"}}
                server_out.write(json.dumps(reply).encode("utf-8") + b"\n")

        t = threading.Thread(target=fake_server, daemon=True)
        t.start()

        client = LiveAcpClient(proc)
        client.initialize(deadline=time.monotonic() + 5)
        sid = client.new_session(deadline=time.monotonic() + 5)
        self.assertEqual(captured[1]["params"]["_meta"], {"antigravity": {"enabledTools": []}})
        client.set_model(sid, "gemini-2.5-pro", deadline=time.monotonic() + 5)

        # Clean turn with verified 200 SSE receipt succeeds and always prefixes [OC_CURRENT_USER_MESSAGE]\n.
        ok_permit = TurnPermit(expected_model="gemini-2.5-pro")
        ok_permit.receipt = InferenceForwardReceipt(
            status=200, raw_sse=b"", complete_200_sse=True, finish_reason="STOP",
            prompt_tokens=100, candidates_tokens=20, thoughts_tokens=5, total_tokens=125,
            saw_function_call=False,
        )
        res = client.prompt(sid, "hi there", permit=ok_permit, deadline=time.monotonic() + 5)
        self.assertEqual(res.text, "Hello 世界")
        self.assertTrue(captured[3]["params"]["prompt"][0]["text"].startswith("[OC_CURRENT_USER_MESSAGE]\n"))

        # Forwarder receipt authority: even with ACP stopReason=end_turn, refused_extra_call raises AcpToolFaultError!
        refused_permit = TurnPermit(expected_model="gemini-2.5-pro")
        refused_permit.refused_extra_call = True
        with self.assertRaises(AcpToolFaultError):
            client.prompt(sid, "second", permit=refused_permit, deadline=time.monotonic() + 5)

        # Forwarder receipt 401 raises AcpAuthExpiredError even with ACP end_turn!
        auth_permit = TurnPermit(expected_model="gemini-2.5-pro")
        auth_permit.receipt = InferenceForwardReceipt(
            status=401, raw_sse=b"", complete_200_sse=False, finish_reason=None,
            prompt_tokens=None, candidates_tokens=None, thoughts_tokens=None, total_tokens=None,
            saw_function_call=False,
        )
        with self.assertRaises(AcpAuthExpiredError):
            client.prompt(sid, "third", permit=auth_permit, deadline=time.monotonic() + 5)

        # Inbound session/request_permission immediately raises AcpToolFaultError with 0 approval replies written.
        sent_before = len(captured)
        perm_permit = TurnPermit(expected_model="gemini-2.5-pro")
        with self.assertRaises(AcpToolFaultError):
            client.prompt(sid, "TRIGGER_PERM", permit=perm_permit, deadline=time.monotonic() + 5)
        self.assertEqual(len(captured), sent_before + 1)  # only the prompt itself, zero approval replies!

    def test_google_session_adapter_one_picker_hooks_history_wire_budget_queue_and_isolation(self):
        from oc_google.live_acp_client import AcpAuthExpiredError, AcpToolFaultError, LiveAcpTurnResult
        from oc_google.metadata_destination import InferenceForwardReceipt
        from oc_google.session_adapter import GoogleSessionAdapter, GoogleProfileSnapshot
        from oc_openai.session_broker import _REQUIRED_CALLABLE_SLOT_HOOKS
        from oc_providers.catalog import (
            expected_provider_display_name,
            plan_interactive_launch,
        )
        from oc_providers.contracts import RelayMountPaths
        from oc_providers.registry import UnqualifiedProviderAdapter

        from oc_providers.ordinary_holds import OrdinaryHoldStore

        hold_state = self.root / "hold-state-1"
        hold_state.mkdir(mode=0o700)
        OrdinaryHoldStore(hold_state, "google", sandbox_root=self.root / "opencode-sandbox").load_or_create_scope_key()
        profiles = {
            "personal": GoogleProfileSnapshot(
                label="personal", generation="gen-p", build_digest="a" * 64,
                models=("gemini-2.5-pro", "gemini-2.5-flash"),
                profile_dir=self.root / "prof-p",
                account_hold_key="d" * 64,
            ),
            "work": GoogleProfileSnapshot(
                label="work", generation="gen-w", build_digest="a" * 64,
                models=("gemini-2.5-pro",),
                profile_dir=self.root / "prof-w",
                account_hold_key="e" * 64,
            ),
        }

        starts: list[str] = []
        kills: list[str] = []
        sessions_opened: list[tuple[str, str]] = []
        prompts_sent: list[tuple[str, str, str]] = []
        behavior = {"mode": "ok", "hold_turn": None, "hold_entered": None, "thoughts": 10, "missing_usage": False}

        class _FakeRunner:
            def __init__(self, label):
                self.label = label
                self.alive = True
                self._sid_n = 0
                starts.append(label)

            def new_session(self, *, deadline):
                self._sid_n += 1
                sid = f"{self.label}-s{self._sid_n}"
                sessions_opened.append((self.label, sid))
                return sid

            def run_turn(self, *, session_id, model, prompt_text, deadline, cancel_event, claim_budget, on_receipt=None):
                del on_receipt
                prompts_sent.append((self.label, session_id, prompt_text))
                reenc = json.dumps({"model": model, "project": "p", "request": {"contents": [{"role": "user", "parts": [{"text": prompt_text}]}]}}).encode("utf-8")
                wc_in = len(reenc) + 16_384
                claim_budget(wc_in)
                if behavior["hold_entered"] is not None:
                    behavior["hold_entered"].set()
                if behavior["hold_turn"] is not None:
                    behavior["hold_turn"].wait(timeout=3.0)
                mode = behavior["mode"]
                if mode == "tool_fault":
                    raise AcpToolFaultError("model_tool_fault")
                if mode == "auth_401":
                    raise AcpAuthExpiredError("upstream_auth_failed")
                if mode == "cancel":
                    raise RuntimeError("cancelled")
                prompt_tok = None if behavior["missing_usage"] else 100
                cand_tok = None if behavior["missing_usage"] else 25
                thoughts_tok = None if behavior["missing_usage"] else behavior["thoughts"]
                total_tok = None if behavior["missing_usage"] else (100 + 25 + behavior["thoughts"])
                receipt = InferenceForwardReceipt(
                    status=200, raw_sse=b"", complete_200_sse=True, finish_reason="STOP",
                    prompt_tokens=prompt_tok, candidates_tokens=cand_tok,
                    thoughts_tokens=thoughts_tok, total_tokens=total_tok,
                    saw_function_call=False,
                )
                return LiveAcpTurnResult(text=f"reply:{session_id}:世界", receipt=receipt)

            def close(self):
                if self.alive:
                    self.alive = False
                    kills.append(self.label)

        adapter = GoogleSessionAdapter(
            profile_loader=lambda: profiles,
            runner_factory=lambda snap: _FakeRunner(snap.label),
            expected_build_digest=lambda: "a" * 64,
            hold_state_dir=hold_state,
        )
        self.assertFalse(getattr(adapter, "requires_prepared_grant", False))
        self.assertTrue(adapter.is_qualified("subscription", "sandbox"))
        self.assertFalse(adapter.is_qualified("api_key", "sandbox"))

        # Plain multi-provider launch: discovers both Google instances; Claude stays unqualified/excluded.
        discovered = adapter.discover_instances()
        self.assertEqual([s.scoped_id for s in discovered], ["google--personal", "google--work"])
        pref_p = adapter.preflight_instance(discovered[0])
        pref_w = adapter.preflight_instance(discovered[1])
        self.assertIs(pref_p.readiness, ReadinessState.READY)
        self.assertIs(pref_w.readiness, ReadinessState.READY)
        entry = adapter.provider_config_entry(pref_p, port=8402, worker_token="tok-p", display_label="google/personal")
        self.assertEqual(entry["name"], expected_provider_display_name(pref_p, "google/personal"))
        self.assertIs(entry["models"]["gemini-2.5-pro"]["capabilities"]["tools"], True)
        hardened_entry = adapter.provider_config_entry(
            pref_p, port=8402, worker_token="tok-p", display_label="google/personal", proof_hardened=True,
        )
        self.assertIs(hardened_entry["models"]["gemini-2.5-pro"]["capabilities"]["tools"], False)
        self.assertEqual(entry["models"]["gemini-2.5-pro"]["limit"]["output"], 65535)

        class _Term:
            def attended(self): return True
            def write(self, _t): pass
            def error(self, _t): pass
            def confirm(self, _p): return True
            def choose(self, _p, _opts): return 0

        plan = plan_interactive_launch(
            instance_name="default", cwd="work", provider_filter="",
            cli_ui_mode="default", config=None,
            adapters={"google": adapter, "claude": UnqualifiedProviderAdapter("claude")},
            terminal=_Term(),
        )
        self.assertEqual([a.spec.scoped_id for a in plan.admitted], ["google--personal", "google--work"])

        # Narrowed launch (--provider google/work).
        plan_w = plan_interactive_launch(
            instance_name="default", cwd="work", provider_filter="google/work",
            cli_ui_mode="default", config=None,
            adapters={"google": adapter, "claude": UnqualifiedProviderAdapter("claude")},
            terminal=_Term(),
        )
        self.assertEqual([a.spec.scoped_id for a in plan_w.admitted], ["google--work"])

        # Open slots for both Google instances: verify lazy start (0 runners started) + all 12 SlotHandle hooks!
        budget_p = _FakeRequestBudget()
        budget_w = _FakeRequestBudget()
        slot_root_p = self.root / "slot-p"
        slot_root_w = self.root / "slot-w"
        slot_root_p.mkdir(mode=0o700)
        slot_root_w.mkdir(mode=0o700)
        revoked: list[int] = []

        def _send_http(handle, token, body_dict, *, port):
            from oc_openai.session_broker import REQUEST_LENGTH, relay_mod as _relay_mod

            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.settimeout(5.0)
                sock.connect(str(handle.relay_paths.provider_socket))
                if body_dict is None:
                    req = (
                        f"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                        f"Authorization: Bearer {token}\r\nConnection: close\r\n\r\n"
                    ).encode("ascii")
                else:
                    raw_body = json.dumps(body_dict).encode("utf-8")
                    req = (
                        f"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                        f"Authorization: Bearer {token}\r\nContent-Type: application/json\r\n"
                        f"Content-Length: {len(raw_body)}\r\nConnection: close\r\n\r\n"
                    ).encode("ascii") + raw_body
                sock.sendall(_relay_mod.PROOF_PREFIX + handle.job.relay_proof + REQUEST_LENGTH.pack(len(req)) + req)
                out = bytearray()
                while True:
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    out.extend(chunk)
                head, _, body = bytes(out).partition(b"\r\n\r\n")
                status = int(head.split(b" ", 2)[1])
                return status, head, body
            finally:
                sock.close()

        with adapter.open_slot(
            pref_p, slot_index=0, slot_root=slot_root_p, port=8402, worker_token="tok-p",
            acknowledged_exposure_digest=None, on_revoke=revoked.append, request_budget=budget_p,
        ) as slot_p, adapter.open_slot(
            pref_w, slot_index=1, slot_root=slot_root_w, port=8403, worker_token="tok-w",
            acknowledged_exposure_digest=None, on_revoke=revoked.append, request_budget=budget_w,
        ) as slot_w:
            # Verify all 12 required SlotHandle hooks + relay_paths + lazy start (0 processes yet).
            self.assertEqual(starts, [])
            self.assertIsInstance(slot_p.relay_paths, RelayMountPaths)
            for hook in _REQUIRED_CALLABLE_SLOT_HOOKS:
                self.assertTrue(callable(getattr(slot_p, hook)), f"missing hook {hook}")
            slot_p.activate_route()
            slot_w.activate_route()

            # 1. OpenCode v2.3.0 wire (tool_choice='none' runs text-only mode cleanly, returns UTF-8 SSE).
            st, _, body = _send_http(slot_p, "tok-p", {
                "model": "gemini-2.5-pro",
                "instructions": "X" * 8600,
                "tools": [{"type": "function", "name": f"t{i}", "parameters": {"type": "object"}} for i in range(12)],
                "tool_choice": "none",
                "include": ["reasoning.encrypted_content"],
                "stream": True,
                "store": False,
                "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "hello"}]}],
            }, port=8402)
            self.assertEqual(st, 200)
            self.assertIn("世界".encode("utf-8"), body)
            self.assertEqual(starts, ["personal"])
            self.assertEqual(budget_p.claims[-1]["out"], 65535)
            self.assertEqual(budget_p.settlements[-1], ((100, 35), True))  # 25 candidates + 10 thoughts!

            # 2. Disposable auxiliary title request does NOT touch main session!
            main_sid = sessions_opened[-1][1]
            st_t, _, _ = _send_http(slot_p, "tok-p", {
                "model": "gemini-2.5-pro",
                "instructions": "You name conversations with a short title.",
                "stream": True,
                "store": False,
                "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "<message>hello</message>"}]}],
            }, port=8402)
            self.assertEqual(st_t, 200)
            self.assertNotEqual(sessions_opened[-1][1], main_sid)

            # 3. Slash command refusal on ASCII + Unicode whitespace + BOM (HTTP 400, 0 budget claimed),
            #    while ordinary Unix file paths pass through cleanly (narrowed regex ^/[A-Za-z][A-Za-z0-9_:-]*\Z).
            claims_before = len(budget_p.claims)
            for bad_slash in (
                "/logout", "/usage", "/help", "/help arg", "\ufeff /mcp:list", "/my-cmd_1",
                "\t/logout", "\n/logout", "\u00a0/logout", "\u2003/logout", "\u3000/logout", "\ufeff/logout",
            ):
                st_s, _, body_s = _send_http(slot_p, "tok-p", {
                    "model": "gemini-2.5-pro", "stream": True, "store": False,
                    "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": bad_slash}]}],
                }, port=8402)
                self.assertEqual(st_s, 400, bad_slash)
                self.assertIn(b"slash_command_blocked", body_s)
            self.assertEqual(len(budget_p.claims), claims_before)
            for ok_path in (
                "/tmp/build.log what does this mean?",
                "/sandbox/work is where the code is",
                "/.env",
            ):
                st_ok, _, _ = _send_http(slot_p, "tok-p", {
                    "model": "gemini-2.5-pro", "stream": True, "store": False,
                    "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": ok_path}]}],
                }, port=8402)
                self.assertEqual(st_ok, 200, ok_path)

            # 4. Large GPT->Gemini history with >384 KiB tool output shortens cleanly; >256 KiB newest refuses 400.
            st_big_new, _, body_big = _send_http(slot_p, "tok-p", {
                "model": "gemini-2.5-pro", "stream": True, "store": False,
                "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "A" * 262145}]}],
            }, port=8402)
            self.assertEqual(st_big_new, 400)
            self.assertIn(b"message_too_large", body_big)

            big_hist = [
                {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "check repo"}]},
                {"type": "function_call", "call_id": "c1", "name": "read_file", "arguments": '{"path":"a"}'},
                {"type": "function_call_output", "call_id": "c1", "output": "bad\x01ctrl" + ("Z" * 410_000)},
                {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "partial esc reply"}]},
                {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "now summarize"}]},
            ]
            st_h, _, _ = _send_http(slot_p, "tok-p", {
                "model": "gemini-2.5-pro", "stream": True, "store": False, "input": big_hist,
            }, port=8402)
            self.assertEqual(st_h, 200)
            last_prompt = prompts_sent[-1][2]
            self.assertIn("[OC_PRIOR_TOOL_OUTPUT_SHORTENED original_bytes=", last_prompt)
            self.assertNotIn("\x01", last_prompt)

            # 5. Wait queue bound (max 3 waiters -> all 3 succeed, 4th gets 429 + Retry-After: 2)
            hold_ev = threading.Event()
            entered_ev = threading.Event()
            behavior["hold_turn"] = hold_ev
            behavior["hold_entered"] = entered_ev
            req_body = {
                "model": "gemini-2.5-pro", "stream": True, "store": False,
                "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "queued"}]}],
            }
            results_q: list[tuple[int, bytes]] = []
            def _worker_call():
                s, h, _ = _send_http(slot_p, "tok-p", req_body, port=8402)
                results_q.append((s, h))

            t_active = threading.Thread(target=_worker_call, daemon=True)
            t_active.start()
            self.assertTrue(entered_ev.wait(2.0))
            wait_threads = [threading.Thread(target=_worker_call, daemon=True) for _ in range(3)]
            for wt in wait_threads:
                wt.start()
            # Wait briefly until all 3 waiters are genuinely queued behind the 1 active turn!
            deadline_q = time.monotonic() + 2.0
            while slot_p.broker._waiter_count() < 3 and time.monotonic() < deadline_q:
                time.sleep(0.01)
            self.assertEqual(slot_p.broker._waiter_count(), 3)
            # 4th waiter immediately gets 429 + Retry-After: 2!
            st_429, hdr_429, _ = _send_http(slot_p, "tok-p", req_body, port=8402)
            self.assertEqual(st_429, 429)
            self.assertIn(b"Retry-After: 2", hdr_429)
            hold_ev.set()
            t_active.join(timeout=3.0)
            for wt in wait_threads:
                wt.join(timeout=3.0)
            self.assertEqual([st for st, _ in results_q], [200, 200, 200, 200])
            behavior["hold_turn"] = None
            behavior["hold_entered"] = None

            # 5b. Post-acquire disconnected-client recheck: queued client closes before lock release -> 0 budget claimed!
            hold_ev2 = threading.Event()
            entered_ev2 = threading.Event()
            behavior["hold_turn"] = hold_ev2
            behavior["hold_entered"] = entered_ev2
            claims_pre_dc = len(budget_p.claims)
            t_active2 = threading.Thread(target=_worker_call, daemon=True)
            t_active2.start()
            self.assertTrue(entered_ev2.wait(2.0))
            self.assertEqual(slot_p.broker._waiter_count(), 0)
            from oc_openai.session_broker import REQUEST_LENGTH as _REQ_LEN, relay_mod as _rm
            dc_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            dc_sock.connect(str(slot_p.relay_paths.provider_socket))
            dc_body = json.dumps(req_body).encode("utf-8")
            dc_req = (
                f"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8402\r\n"
                f"Authorization: Bearer tok-p\r\nContent-Type: application/json\r\n"
                f"Content-Length: {len(dc_body)}\r\nConnection: close\r\n\r\n"
            ).encode("ascii") + dc_body
            dc_sock.sendall(_rm.PROOF_PREFIX + slot_p.job.relay_proof + _REQ_LEN.pack(len(dc_req)) + dc_req)
            deadline_dc = time.monotonic() + 2.0
            while slot_p.broker._waiter_count() < 1 and time.monotonic() < deadline_dc:
                time.sleep(0.01)
            self.assertEqual(slot_p.broker._waiter_count(), 1)
            dc_sock.close()
            time.sleep(0.05)
            hold_ev2.set()
            t_active2.join(timeout=3.0)
            deadline_drain = time.monotonic() + 2.0
            while slot_p.broker._waiter_count() > 0 and time.monotonic() < deadline_drain:
                time.sleep(0.01)
            # Only t_active2 claimed budget (+1); the disconnected waiter claimed ZERO!
            self.assertEqual(len(budget_p.claims), claims_pre_dc + 1)
            behavior["hold_turn"] = None
            behavior["hold_entered"] = None

            # 6. Overage (candidates + thoughts > 65535) triggers budget hold -> next turn gets HTTP 400!
            behavior["thoughts"] = 65520  # 25 + 65520 = 65545 > 65535!
            st_ov, _, _ = _send_http(slot_p, "tok-p", req_body, port=8402)
            self.assertEqual(st_ov, 200)
            self.assertEqual(budget_p.held_reason, "overage_hold")
            st_held, _, body_held = _send_http(slot_p, "tok-p", req_body, port=8402)
            self.assertEqual(st_held, 400)
            self.assertIn(b"overage_hold", body_held)
            budget_p.held_reason = None
            hold_json_p = hold_state / "ordinary-holds" / ("d" * 64) / "ordinary-hold.json"
            if hold_json_p.exists():
                hold_json_p.unlink()
            behavior["thoughts"] = 10

            # 7. 3 consecutive tool faults close ONLY personal slot; work slot keeps answering!
            behavior["mode"] = "tool_fault"
            for attempt_i in range(3):
                st_tf, _, body_tf = _send_http(slot_p, "tok-p", req_body, port=8402)
                self.assertEqual(st_tf, 400, attempt_i)
                if attempt_i == 2:
                    self.assertIn(b"slot_closed", body_tf)
            behavior["mode"] = "ok"
            # Personal stays closed (400), while sibling google--work still answers 200!
            st_p_closed, _, _ = _send_http(slot_p, "tok-p", req_body, port=8402)
            self.assertEqual(st_p_closed, 400)
            st_w_ok, _, _ = _send_http(slot_w, "tok-w", req_body, port=8403)
            self.assertEqual(st_w_ok, 200)

            # 8. Upstream 401 on work returns HTTP 400 with reconnect instruction.
            behavior["mode"] = "auth_401"
            st_401, _, body_401 = _send_http(slot_w, "tok-w", req_body, port=8403)
            self.assertEqual(st_401, 400)
            self.assertIn(b"oc-sandbox google disconnect work", body_401)

    def test_pr1b_r2_security_and_general_regressions(self):
        import stat as _stat
        from oc_google import live_acp_client, registration as _reg, session_adapter as _sa
        from oc_google.live_acp_client import AcpAuthExpiredError, AcpToolFaultError, AcpUpstreamError, _verify_turn_receipt
        from oc_google.metadata_destination import InferenceForwardReceipt
        from oc_google.metadata_ingress import InferenceGateState, TurnPermit
        from oc_google.session_adapter import (
            GoogleProfileSnapshot,
            GoogleSessionAdapter,
            _InferenceForwardServer,
            _LiveAgyProcessRunner,
            _is_auxiliary_turn,
        )
        from oc_openai.session_broker import REQUEST_LENGTH as _RL, relay_mod as _rm
        from oc_providers.catalog import plan_interactive_launch

        def _send(handle, token, body_dict, *, port):
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.settimeout(5.0)
                sock.connect(str(handle.relay_paths.provider_socket))
                raw_body = json.dumps(body_dict).encode("utf-8")
                req = (
                    f"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                    f"Authorization: Bearer {token}\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {len(raw_body)}\r\nConnection: close\r\n\r\n"
                ).encode("ascii") + raw_body
                sock.sendall(_rm.PROOF_PREFIX + handle.job.relay_proof + _RL.pack(len(req)) + req)
                out = bytearray()
                while True:
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    out.extend(chunk)
                head, _, body = bytes(out).partition(b"\r\n\r\n")
                status = int(head.split(b" ", 2)[1]) if head else 0
                return status, head, body
            finally:
                sock.close()

        req_body = {
            "model": "gemini-2.5-pro", "stream": True, "store": False,
            "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "ping"}]}],
        }

        # --- Reg 1 (Sec P2-3): 429/503/401 + retry hitting 403 gate must NEVER become AcpToolFaultError ---
        for code, expected_exc in ((429, AcpUpstreamError), (503, AcpUpstreamError), (401, AcpAuthExpiredError)):
            p = TurnPermit(expected_model="gemini-2.5-pro")
            p.receipt = InferenceForwardReceipt(code, b"", False, None, None, None, None, None, False)
            p.refused_extra_call = True
            with self.subTest(status=code), self.assertRaises(expected_exc):
                _verify_turn_receipt(p)

        # --- Reg 2 (Sec P3-3 & Gen P3-1): _is_auxiliary_turn handles tools=[] and ignores bare "summarize"/"compact" ---
        self.assertTrue(_is_auxiliary_turn({"tools": []}, "You name conversations with a short title.", [{}]))
        self.assertFalse(_is_auxiliary_turn({}, "You are a coding assistant. Always summarize your reasoning.", [{}, {}]))
        self.assertFalse(_is_auxiliary_turn({}, "Keep answers compact and clear.", [{}]))

        # --- Reg 3 (Sec P2-2): _LiveAgyProcessRunner.close() uses dir_fd + O_NOFOLLOW, never chmods symlink targets ---
        outside = self.root / "outside-0755"
        outside.mkdir(mode=0o755)
        outside.chmod(0o755)
        rt_dir = self.root / "rt-sym"
        rt_dir.mkdir(mode=0o700)
        acp_st = rt_dir / "acp-state"
        acp_st.mkdir(mode=0o700)
        (acp_st / "escape").symlink_to(outside)
        dummy_runner = object.__new__(_LiveAgyProcessRunner)
        dummy_runner._closed = False
        dummy_runner._root = rt_dir
        dummy_runner._forwarder = None
        dummy_runner._service_cm = None
        dummy_runner.close()
        self.assertFalse(rt_dir.exists())
        self.assertEqual(_stat.S_IMODE(outside.lstat().st_mode), 0o755)

        # --- Reg 4 (Sec P2-1 & Gen P1-2): _LiveAgyProcessRunner.__init__ unwinds root, forwarder & service on error ---
        fake_home = self.root / "runner-home"
        fake_home.mkdir(mode=0o700)
        prof_dir = fake_home / "prof"
        (prof_dir / "antigravity-acp").mkdir(parents=True, mode=0o700)
        (prof_dir / "antigravity-acp" / "acp_token.json").write_text('{"refresh_token":"tok-canary"}', encoding="ascii")
        rt_parent = self.root / "rt-parent"
        rt_parent.mkdir(mode=0o700)
        fake_build = SimpleNamespace(entrypoint=fake_home / "verified" / "agy_acp_server.par", digest="a" * 64)
        snap = GoogleProfileSnapshot("personal", "gen-1", "a" * 64, ("gemini-2.5-pro",), prof_dir, account_hold_key="f" * 64)

        for fail_stage in ("prepare_ns", "enter_service", "initialize"):
            exited = []
            class _FakeSvcCm:
                def __enter__(self):
                    if fail_stage == "enter_service":
                        raise RuntimeError("boom enter")
                    return SimpleNamespace(control_group=lambda: b"/user.slice/u.service", process=SimpleNamespace(stdin=None, stdout=None))
                def __exit__(self, *a):
                    exited.append(True)
                    return False

            def _fake_cert(r):
                c, k = r / "metadata.pem", r / "metadata-key.pem"
                c.write_bytes(b"cert"); k.write_bytes(b"key")
                return c, k

            class _FakeFwd:
                def __init__(self, **kw):
                    self.connector = kw["sock_dir"] / "metadata.sock"
                    self.lifeline = kw["sock_dir"] / "lifeline.sock"
                    self.closed = False
                def bind_cgroup(self, _g): pass
                def wait_mcp_port(self, **_kw): return 18765
                def close(self): self.closed = True

            fwd_box = []
            def _make_fwd(**kw):
                f = _FakeFwd(**kw)
                fwd_box.append(f)
                return f

            with self.subTest(fail_stage=fail_stage), \
                    patch.object(_sa, "_account_home", return_value=fake_home), \
                    patch.object(_sa, "scratch_parent", return_value=rt_parent), \
                    patch.object(_sa, "ensure_verified_build", return_value=fake_build), \
                    patch.object(_sa, "_mint_inference_cert", side_effect=_fake_cert), \
                    patch.object(_sa, "_InferenceForwardServer", side_effect=_make_fwd), \
                    patch.object(_sa, "prepare_inference_namespace", side_effect=(RuntimeError("boom ns") if fail_stage == "prepare_ns" else lambda *a, **k: SimpleNamespace())), \
                    patch.object(_sa, "_run_service", return_value=_FakeSvcCm()), \
                    patch.object(_sa, "LiveAcpClient", side_effect=RuntimeError("boom init")):
                with self.assertRaises(RuntimeError):
                    _LiveAgyProcessRunner(snap)
            self.assertEqual(list(rt_parent.iterdir()), [])
            self.assertTrue(fwd_box[-1].closed)
            if fail_stage == "initialize":
                self.assertEqual(exited, [True])

        # --- Reg 5 (Sec P2-4): broken Google state excludes ONLY Google, never stops GPT launch ---
        bad_home = self.root / "bad-home"
        bad_home.mkdir(mode=0o700)
        bad_google = bad_home / ".local" / "state" / "oc-sandbox" / "google"
        bad_google.mkdir(parents=True, mode=0o755)
        bad_google.chmod(0o755)
        with patch.object(_reg, "_account_home", return_value=bad_home), \
                patch.object(_sa, "_account_home", return_value=bad_home):
            g_adapter = GoogleSessionAdapter()
            self.assertEqual(g_adapter.discover_instances(), ())
            pf = g_adapter.preflight_instance(ProviderInstanceSpec("google", "personal", True, "subscription"))
            self.assertIs(pf.readiness, ReadinessState.NEEDS_VERIFY)
            class _FakeOpenAI:
                kind = "openai"
                def is_qualified(self, m, p): return m == "subscription" and p == "sandbox"
                def discover_instances(self): return (ProviderInstanceSpec("openai", "personal", True, "subscription"),)
                def preflight_instance(self, s): return InstancePreflight(s, ReadinessState.READY, ("gpt-5",), route_policy="sub")
                def active_label(self): return "personal"
                def selection_state(self): return PersistedSelection(SelectionState.SELECTED, "personal")
            class _T:
                def attended(self): return True
                def write(self, _): pass
                def error(self, _): pass
                def confirm(self, _): return True
                def choose(self, _, __): return 0
            plan = plan_interactive_launch(
                instance_name="default", cwd="work", provider_filter="", cli_ui_mode="default",
                config=None, adapters={"openai": _FakeOpenAI(), "google": g_adapter}, terminal=_T(),
            )
            self.assertEqual([a.spec.scoped_id for a in plan.admitted], ["openai--personal"])

        # --- Reg 6 (Sec P1-1, P2-5, Gen P2-2, P2-3, P2-4): disconnect revocation, new-gen, busy retry, non-dict state, faulted-turn overage, runner retirement ---
        reg_state = {"status": _reg.RegistrationStatus("personal", "r1", "gen-1", _reg.Phase.COLD_RETIREMENT_OBSERVED, "a" * 64), "busy_once": False}
        def _status_check(_label):
            if reg_state["busy_once"]:
                reg_state["busy_once"] = False
                raise _reg.RegistrationBusy("busy")
            return reg_state["status"]

        runner_events = {"created": 0, "closed": 0, "turns": 0, "fail_new_session": False, "fault_with_overage": False, "claim_err": None, "block_factory": None, "factory_entered": None}
        class _R2Runner:
            def __init__(self, _snap):
                runner_events["created"] += 1
                if runner_events["factory_entered"] is not None:
                    runner_events["factory_entered"].set()
                if runner_events["block_factory"] is not None:
                    runner_events["block_factory"].wait(timeout=3.0)
                self.alive = True
            def new_session(self, *, deadline):
                if runner_events["fail_new_session"]:
                    raise live_acp_client.LiveAcpError("broken session/new")
                return "s-1"
            def run_turn(self, *, session_id, model, prompt_text, deadline, cancel_event, claim_budget, on_receipt=None):
                runner_events["turns"] += 1
                claim_budget(20_000)
                if runner_events["fault_with_overage"]:
                    rec = InferenceForwardReceipt(200, b"", True, "STOP", 100, 100, 65500, 65700, True)
                    if on_receipt is not None:
                        on_receipt(rec)
                    raise AcpToolFaultError("functionCall")
                rec = InferenceForwardReceipt(200, b"", True, "STOP", 100, 20, 5, 125, False)
                if on_receipt is not None:
                    on_receipt(rec)
                return live_acp_client.LiveAcpTurnResult(text="ok", receipt=rec)
            def close(self):
                if self.alive:
                    self.alive = False
                    runner_events["closed"] += 1

        # Non-dict attempt() state object (Gen P2-2) + overage settlement on faulted turn (Gen P2-4)!
        class _NonDictBudget(_FakeRequestBudget):
            @contextmanager
            def attempt(self, *, worst_case_units: int, attempts: int = 1):
                self._check(worst_case_units, attempts)
                yield object()  # NOT a dict!
            def claim_before_write(self, _state, *, worst_case_input: int, worst_case_output: int, attempts: int = 1, claim_id: str | None = None):
                if runner_events["claim_err"] is not None:
                    raise runner_events["claim_err"]
                return super().claim_before_write({}, worst_case_input=worst_case_input, worst_case_output=worst_case_output, attempts=attempts, claim_id=claim_id)

        hold_state2 = self.root / "hold-state-2"
        hold_state2.mkdir(mode=0o700)
        from oc_providers.ordinary_holds import OrdinaryHoldStore as _OHS
        _ohs2 = _OHS(hold_state2, "google", sandbox_root=self.root / "opencode-sandbox")
        _ohs2.load_or_create_scope_key()
        adapter2 = GoogleSessionAdapter(
            profile_loader=lambda: {"personal": snap},
            runner_factory=_R2Runner,
            expected_build_digest=lambda: "a" * 64,
            status_checker=_status_check,
            hold_state_dir=hold_state2,
        )
        pf2 = adapter2.preflight_instance(ProviderInstanceSpec("google", "personal", True, "subscription"))
        budget2 = _NonDictBudget()
        sr2 = self.root / "slot-r2"
        sr2.mkdir(mode=0o700)
        with adapter2.open_slot(
            pf2, slot_index=0, slot_root=sr2, port=8404, worker_token="tok-2",
            acknowledged_exposure_digest=None, on_revoke=lambda _i: None, request_budget=budget2,
        ) as slot2:
            slot2.activate_route()
            # Busy lock recovers cleanly on bounded retry (Sec P1-1) + non-dict attempt state settles (Gen P2-2)!
            reg_state["busy_once"] = True
            st1, _, b1 = _send(slot2, "tok-2", req_body, port=8404)
            self.assertEqual(st1, 200)
            self.assertNotIn(b"google_broker_error", b1)
            self.assertEqual(len(budget2.settlements), 1)
            self.assertEqual(budget2.settlements[-1], ((100, 25), True))

            # Failed new_session retires the broken runner (Sec P2-5)!
            runner_events["fail_new_session"] = True
            closed_before = runner_events["closed"]
            st_ns, _, _ = _send(slot2, "tok-2", {**req_body, "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "x"}]}, {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "y"}]}]}, port=8404)
            self.assertEqual(st_ns, 400)
            self.assertEqual(runner_events["closed"], closed_before + 1)
            runner_events["fail_new_session"] = False

            # Faulted turn with 200 SSE overage STILL settles and latches overage_hold (Gen P2-4)!
            runner_events["fault_with_overage"] = True
            st_fo, _, _ = _send(slot2, "tok-2", req_body, port=8404)
            self.assertEqual(st_fo, 400)
            self.assertEqual(budget2.held_reason, "overage_hold")
            budget2.held_reason = None
            runner_events["fault_with_overage"] = False
            hold_json = hold_state2 / "ordinary-holds" / ("f" * 64) / "ordinary-hold.json"
            if hold_json.exists():
                hold_json.unlink()

            # Disconnect mid-launch -> watcher revokes & retires runner; even reconnecting with gen-2 stays retired (Sec P1-1)!
            st_ok, _, _ = _send(slot2, "tok-2", req_body, port=8404)
            self.assertEqual(st_ok, 200)
            turns_before_dc = runner_events["turns"]
            closed_before_dc = runner_events["closed"]
            reg_state["status"] = None
            dl = time.monotonic() + 2.0
            while not slot2.is_revoked() and time.monotonic() < dl:
                time.sleep(0.02)
            self.assertTrue(slot2.is_revoked())
            self.assertGreater(runner_events["closed"], closed_before_dc)
            # Reconnect with a NEW generation: slot stays permanently retired for this launch!
            reg_state["status"] = _reg.RegistrationStatus("personal", "r2", "gen-2", _reg.Phase.COLD_RETIREMENT_OBSERVED, "a" * 64)
            st_after, _, _ = _send(slot2, "tok-2", req_body, port=8404)
            self.assertNotEqual(st_after, 200)
            self.assertEqual(runner_events["turns"], turns_before_dc)

        # --- Reg 7 (Sec P2-5): closing slot while runner_factory is running immediately retires the returned runner ---
        reg_state["status"] = _reg.RegistrationStatus("personal", "r1", "gen-1", _reg.Phase.COLD_RETIREMENT_OBSERVED, "a" * 64)
        fac_ent = threading.Event()
        fac_blk = threading.Event()
        runner_events["factory_entered"] = fac_ent
        runner_events["block_factory"] = fac_blk
        sr3 = self.root / "slot-r3"
        sr3.mkdir(mode=0o700)
        created_before = runner_events["created"]
        closed_before = runner_events["closed"]
        with adapter2.open_slot(
            pf2, slot_index=0, slot_root=sr3, port=8405, worker_token="tok-3",
            acknowledged_exposure_digest=None, on_revoke=lambda _i: None, request_budget=_FakeRequestBudget(),
        ) as slot3:
            slot3.activate_route()
            t_req = threading.Thread(target=lambda: _send(slot3, "tok-3", req_body, port=8405), daemon=True)
            t_req.start()
            self.assertTrue(fac_ent.wait(2.0))
            slot3.close_broker()
            fac_blk.set()
            t_req.join(timeout=3.0)
        self.assertEqual(runner_events["created"], created_before + 1)
        self.assertEqual(runner_events["closed"], closed_before + 1)
        runner_events["factory_entered"] = None
        runner_events["block_factory"] = None

        # --- Reg 8 (Sec P3-1, Gen P2-3, Gen P3-2): forwarder refuses functionCall with 403, catches claim_fn budget error with 403, uses Error reason on non-200 ---
        class _CapStream:
            def __init__(self): self.written = bytearray()
            def sendall(self, data): self.written.extend(data)

        fake_srv = object.__new__(_InferenceForwardServer)
        fake_srv._permit_lock = threading.Lock()
        fake_srv._gate = InferenceGateState()
        fake_srv._clock = time.monotonic
        fake_srv._on_fault = None
        valid_body = json.dumps({
            "model": "gemini-2.5-pro", "project": "p1",
            "request": {"contents": [{"role": "user", "parts": [{"text": "hi"}]}]},
        }).encode("utf-8")
        req_obj = SimpleNamespace(authorization=b"Bearer valid-tok-12345", body=valid_body)

        # (a) Budget error in claim_fn -> 403 sent to agy, permit.claim_error recorded, zero uncaught exception!
        p_bud = TurnPermit(expected_model="gemini-2.5-pro")
        fake_srv._active_permit = p_bud
        fake_srv._active_claim_fn = lambda _wc, _send: (_ for _ in ()).throw(_FakeBudgetError("instance_usage_limit_reached", "cap"))
        s_bud = _CapStream()
        with patch.object(_sa, "exchange_inference_sse", side_effect=lambda **kw: kw["deliver"](lambda: None)):
            fake_srv._handle_inference_call(s_bud, req_obj)
        self.assertTrue(bytes(s_bud.written).startswith(b"HTTP/1.1 403 Forbidden\r\n"))
        self.assertIsNotNone(p_bud.claim_error)
        self.assertEqual(getattr(p_bud.claim_error, "code", None), "instance_usage_limit_reached")

        # (b) Upstream SSE containing functionCall -> forwarder sends HTTP 403 (NOT functionCall SSE!) to agy!
        p_fc = TurnPermit(expected_model="gemini-2.5-pro")
        fake_srv._active_permit = p_fc
        fake_srv._active_claim_fn = lambda _wc, _send: _send()
        s_fc = _CapStream()
        fc_rec = InferenceForwardReceipt(200, b"data: {\"functionCall\":1}\n\n", True, "STOP", 10, 5, 0, 15, True)
        with patch.object(_sa, "exchange_inference_sse", return_value=fc_rec):
            fake_srv._handle_inference_call(s_fc, req_obj)
        self.assertTrue(bytes(s_fc.written).startswith(b"HTTP/1.1 403 Forbidden\r\n"))
        self.assertNotIn(b"functionCall", bytes(s_fc.written))

        # (c) Non-200 status uses "Error" reason phrase (not "OK")!
        p_503 = TurnPermit(expected_model="gemini-2.5-pro")
        fake_srv._active_permit = p_503
        s_503 = _CapStream()
        rec_503 = InferenceForwardReceipt(503, b"busy", False, None, None, None, None, None, False)
        with patch.object(_sa, "exchange_inference_sse", return_value=rec_503):
            fake_srv._handle_inference_call(s_503, req_obj)
        self.assertTrue(bytes(s_503.written).startswith(b"HTTP/1.1 503 Error\r\n"))

        # --- Reg 9 (Sec P3-2): lifeline.sock rejects unverified peer and accepts at most 1 verified peer ---
        life_dir = self.root / "life-sock"
        life_dir.mkdir(mode=0o700)
        life_path = life_dir / "lifeline.sock"
        life_srv = object.__new__(_InferenceForwardServer)
        life_srv._stop = threading.Event()
        life_srv._expected_group = b"/user.slice/u.service"
        life_srv._cgroup_ready = threading.Event()
        life_srv._cgroup_ready.set()
        life_srv._mcp_port_ready = threading.Event()
        life_srv._mcp_port = None
        life_srv._clock = time.monotonic
        life_srv._poll_factory = _sa.select.poll
        life_srv._on_lifeline_violation = None
        life_srv._life_peers = []
        life_srv._life_listener = _InferenceForwardServer._bind_sock(life_path, backlog=2)
        admit_calls = [False, True]
        @contextmanager
        def _fake_admit(_peer, *, expected_group, read_cgroup):
            if not admit_calls.pop(0):
                raise _sa.NativePeerError("wrong cgroup")
            yield SimpleNamespace(active=lambda: True)
        with patch.object(_sa, "admit_native_peer", side_effect=_fake_admit):
            t_life = threading.Thread(target=life_srv._serve_lifeline, daemon=True)
            t_life.start()
            bad_cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            bad_cli.connect(str(life_path))
            bad_cli.settimeout(1.0)
            self.assertEqual(bad_cli.recv(1), b"")
            bad_cli.close()
            good_cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            good_cli.connect(str(life_path))
            good_cli.sendall(b"18765\n")
            self.assertEqual(life_srv.wait_mcp_port(timeout=2.0), 18765)
            life_srv._stop.set()
            t_life.join(timeout=2.0)
            self.assertFalse(t_life.is_alive())
            self.assertEqual(len(life_srv._life_peers), 1)
            # 2nd connection refused because listener closed after accepting 1 verified peer!
            second_cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            with self.assertRaises(OSError):
                second_cli.connect(str(life_path))
            second_cli.close()
            good_cli.close()
            for p in life_srv._life_peers:
                p.close()


class GooglePr1bR3OrdinaryHoldAndP3Tests(unittest.TestCase):
    """TDD tests for PR 1b r3: L2 durable shared ordinary holds, account_hold_key, and r2 P3s."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="oc-google-r3-")
        self.root = Path(self._tmp.name).resolve()
        os.chmod(self.root, 0o700)
        self.home = self.root / "home"
        self.home.mkdir(mode=0o700)
        self.state_dir = self.home / ".local" / "state" / "oc-sandbox" / "google"
        self.state_dir.mkdir(parents=True, mode=0o700)

    def tearDown(self):
        self._tmp.cleanup()

    def _enroll_label(self, label: str, userinfo_id: str) -> str:
        from oc_google import registration as _reg

        with patch.object(_reg, "_account_home", return_value=self.home):
            journal = _reg.RegistrationJournal(label)
            enrollment = journal.begin("a" * 64)
            with journal.enrollment_profile(enrollment) as prof:
                prof.bind_subject(
                    b"access-tok-1",
                    json.dumps({"id": userinfo_id}).encode("utf-8"),
                    authorized=lambda: True,
                )
            st = journal.status()
            self.assertIsNotNone(st)
            return st.account_hold_key

    def test_enrollment_persists_shared_account_hold_key_without_raw_id(self):
        key_personal = self._enroll_label("personal", "123456789012345")
        key_work = self._enroll_label("work", "123456789012345")
        key_other = self._enroll_label("other", "987654321098765")

        self.assertIsNotNone(key_personal)
        self.assertRegex(key_personal, r"^[0-9a-f]{64}$")
        self.assertEqual(key_personal, key_work)
        self.assertNotEqual(key_personal, key_other)

        raw_personal = (self.state_dir / "registrations" / "personal" / "registration.json").read_text(encoding="utf-8")
        self.assertNotIn("123456789012345", raw_personal)
        self.assertIn(key_personal, raw_personal)

    def test_pre_l2_registration_missing_account_hold_key_refused_without_label_fallback(self):
        from oc_google.session_adapter import GoogleProfileSnapshot, GoogleSessionAdapter
        from oc_providers.contracts import InstancePreflight, ProviderInstanceSpec, ProviderIntegrityError, ReadinessState

        snap_missing = GoogleProfileSnapshot(
            label="legacy",
            generation="gen-legacy",
            build_digest="a" * 64,
            models=("gemini-2.5-pro",),
            profile_dir=self.root / "p-legacy",
        )
        adapter = GoogleSessionAdapter(
            profile_loader=lambda: {"legacy": snap_missing},
            expected_build_digest=lambda: "a" * 64,
            hold_state_dir=self.state_dir,
        )
        spec = ProviderInstanceSpec("google", "legacy", True, "subscription")
        pf = adapter.preflight_instance(spec)
        self.assertEqual(pf.readiness, ReadinessState.NEEDS_VERIFY)
        self.assertIn("reconnect needed", pf.route_policy.lower())
        self.assertIn("oc-sandbox google disconnect legacy", pf.route_policy)
        self.assertIn("oc-sandbox google connect legacy", pf.route_policy)

        forged_ready = InstancePreflight(spec=spec, readiness=ReadinessState.READY, models=("gemini-2.5-pro",), handle=snap_missing)
        sr = self.root / "slot-legacy"
        sr.mkdir(mode=0o700)
        with self.assertRaises(ProviderIntegrityError) as err:
            with adapter.open_slot(
                forged_ready, slot_index=0, slot_root=sr, port=8406, worker_token="tok-leg",
                acknowledged_exposure_digest=None, on_revoke=lambda _i: None, request_budget=_FakeRequestBudget(),
            ):
                pass
        self.assertEqual(err.exception.code, "google_reconnect_needed")

    def test_open_slot_fails_closed_without_request_budget(self):
        from oc_google.session_adapter import GoogleProfileSnapshot, GoogleSessionAdapter
        from oc_providers.contracts import ProviderInstanceSpec, ProviderIntegrityError, ReadinessState
        from oc_providers.ordinary_holds import OrdinaryHoldStore

        OrdinaryHoldStore(self.state_dir, "google", sandbox_root=self.home / "opencode-sandbox").load_or_create_scope_key()
        snap = GoogleProfileSnapshot(
            label="personal", generation="gen-1", build_digest="a" * 64,
            models=("gemini-2.5-pro",), profile_dir=self.root / "p1", account_hold_key="b" * 64,
        )
        adapter = GoogleSessionAdapter(
            profile_loader=lambda: {"personal": snap},
            expected_build_digest=lambda: "a" * 64,
            hold_state_dir=self.state_dir,
        )
        pf = adapter.preflight_instance(ProviderInstanceSpec("google", "personal", True, "subscription"))
        self.assertEqual(pf.readiness, ReadinessState.READY)
        sr = self.root / "slot-nobudget"
        sr.mkdir(mode=0o700)
        with self.assertRaises(ProviderIntegrityError) as err:
            with adapter.open_slot(
                pf, slot_index=0, slot_root=sr, port=8406, worker_token="tok-nb",
                acknowledged_exposure_digest=None, on_revoke=lambda _i: None, request_budget=None,
            ):
                pass
        self.assertEqual(err.exception.code, "missing_request_budget")

    def test_durable_shared_ordinary_hold_crash_esc_and_p3_fixes(self):
        from oc_google import live_acp_client
        from oc_google.live_acp_client import AcpUpstreamError
        from oc_google.metadata_destination import InferenceForwardReceipt
        from oc_google.session_adapter import GoogleProfileSnapshot, GoogleSessionAdapter
        from oc_providers.contracts import ProviderInstanceSpec, ReadinessState
        from oc_providers.launch_limits import LaunchBudgetCoordinator
        from oc_providers.ordinary_holds import OrdinaryHoldStore, PendingSendEntry

        store = OrdinaryHoldStore(self.state_dir, "google", sandbox_root=self.home / "opencode-sandbox")
        store.load_or_create_scope_key()
        shared_key = "1" * 64
        other_key = "2" * 64

        snap_p = GoogleProfileSnapshot("personal", "gen-p", "a" * 64, ("gemini-2.5-pro",), self.root / "pp", account_hold_key=shared_key)
        snap_w = GoogleProfileSnapshot("work", "gen-w", "a" * 64, ("gemini-2.5-pro",), self.root / "pw", account_hold_key=shared_key)
        snap_o = GoogleProfileSnapshot("other", "gen-o", "a" * 64, ("gemini-2.5-pro",), self.root / "po", account_hold_key=other_key)

        mode = {"kind": "ok", "closed": 0, "created": 0, "run_calls": 0}
        class _ModeRunner:
            def __init__(self, _snap):
                mode["created"] += 1
                self.alive = True
            def new_session(self, *, deadline):
                return "s-r3"
            def run_turn(self, *, session_id, model, prompt_text, deadline, cancel_event, claim_budget, on_receipt=None):
                mode["run_calls"] += 1
                if mode["kind"] == "type_error":
                    raise TypeError("on_receipt internal bug")
                claim_budget(10_000)
                if mode["kind"] == "esc":
                    raise AcpUpstreamError("user cancelled")
                if mode["kind"] == "overage":
                    rec = InferenceForwardReceipt(200, b"", True, "STOP", 100, 100, 65500, 65700, False)
                    if on_receipt is not None:
                        on_receipt(rec)
                    return live_acp_client.LiveAcpTurnResult(text="over", receipt=rec)
                rec = InferenceForwardReceipt(200, b"", True, "STOP", 50, 10, 5, 65, False)
                if on_receipt is not None:
                    on_receipt(rec)
                return live_acp_client.LiveAcpTurnResult(text="ok", receipt=rec)
            def close(self):
                if self.alive:
                    self.alive = False
                    mode["closed"] += 1

        profiles = {"personal": snap_p, "work": snap_w, "other": snap_o}
        adapter = GoogleSessionAdapter(
            profile_loader=lambda: profiles,
            runner_factory=_ModeRunner,
            expected_build_digest=lambda: "a" * 64,
            hold_state_dir=self.state_dir,
            idle_reap_s=0.2,
        )
        req_body = {
            "model": "gemini-2.5-pro",
            "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "hello"}]}],
        }

        def _send_req(slot, tok, port):
            import struct
            from oc_openai.managed import relay as _rm

            raw_body = json.dumps(req_body).encode("utf-8")
            raw = (
                f"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {tok}\r\n"
                f"Content-Type: application/json\r\nContent-Length: {len(raw_body)}\r\nConnection: close\r\n\r\n"
            ).encode("ascii") + raw_body
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(5.0)
                s.connect(str(slot.job.provider_socket))
                s.sendall(_rm.PROOF_PREFIX + slot.job.relay_proof + struct.pack("!I", len(raw)) + raw)
                buf = bytearray()
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    buf.extend(chunk)
            return int(bytes(buf).split(b" ", 2)[1]), bytes(buf)

        spec_p = ProviderInstanceSpec("google", "personal", True, "subscription")
        spec_w = ProviderInstanceSpec("google", "work", True, "subscription")
        spec_o = ProviderInstanceSpec("google", "other", True, "subscription")
        pf_p = adapter.preflight_instance(spec_p)
        now = [100.0]
        coord = LaunchBudgetCoordinator(clock=lambda: now[0])
        budget_p = coord.budget_for("google--personal", "google/personal")

        sr = self.root / "slot-r3"
        sr.mkdir(mode=0o700)
        with adapter.open_slot(
            pf_p, slot_index=0, slot_root=sr, port=8406, worker_token="tok-r3",
            acknowledged_exposure_digest=None, on_revoke=lambda _i: None, request_budget=budget_p,
        ) as slot:
            slot.activate_route()

            # P3-3: TypeError mentioning on_receipt is NOT retried twice!
            mode["kind"] = "type_error"
            calls_before = mode["run_calls"]
            st_te, _ = _send_req(slot, "tok-r3", 8406)
            self.assertEqual(st_te, 400)
            self.assertEqual(mode["run_calls"], calls_before + 1)
            now[0] += 5.0  # advance past L1 pre-write abort backoff

            # Live Esc / abort: worst-case charge kept, pending-send removed, NO durable hold!
            mode["kind"] = "esc"
            st_esc, _ = _send_req(slot, "tok-r3", 8406)
            self.assertEqual(st_esc, 400)
            self.assertFalse(store.inspect_account(shared_key).held)

            # Normal turn + P3-2 proactive idle reap WITHOUT waiting for next turn!
            mode["kind"] = "ok"
            st_ok, _ = _send_req(slot, "tok-r3", 8406)
            self.assertEqual(st_ok, 200)
            closed_after_ok = mode["closed"]
            dl = time.monotonic() + 2.0
            while mode["closed"] == closed_after_ok and time.monotonic() < dl:
                time.sleep(0.05)
            self.assertGreater(mode["closed"], closed_after_ok, "Idle runner was not proactively reaped")

            # Overage -> persists durable ordinary-hold.json for shared_key!
            mode["kind"] = "overage"
            st_ov, _ = _send_req(slot, "tok-r3", 8406)
            self.assertEqual(st_ov, 200)
            self.assertTrue(store.inspect_account(shared_key).held)
            self.assertEqual(store.inspect_account(shared_key).reason, "overage_hold")

        # After relaunch (broker closed), BOTH personal AND work preflight as HELD; other stays READY!
        pf_p2 = adapter.preflight_instance(spec_p)
        pf_w2 = adapter.preflight_instance(spec_w)
        pf_o2 = adapter.preflight_instance(spec_o)
        self.assertEqual(pf_p2.readiness, ReadinessState.HELD)
        self.assertEqual(pf_p2.ordinary_hold.reason, "overage_hold")
        self.assertEqual(pf_p2.ordinary_hold.recovery_command, "oc-sandbox google recover-hold personal")
        self.assertEqual(pf_w2.readiness, ReadinessState.HELD)
        self.assertEqual(pf_w2.ordinary_hold.reason, "overage_hold")
        self.assertEqual(pf_w2.ordinary_hold.recovery_command, "oc-sandbox google recover-hold work")
        self.assertEqual(pf_o2.readiness, ReadinessState.READY)

        # Abrupt crash simulation on other_key: dead pending-send.json -> unsettled_crash_hold!
        dead_lock = store.acquire_live_slot(other_key)
        with store.write_fence(other_key) as acct:
            store.record_pending_send_locked(
                acct,
                PendingSendEntry(
                    operation_id="a" * 32, launch_id="b" * 32, slot_live_id=dead_lock.slot_live_id,
                    model="gemini-2.5-pro", worst_case_input=100, worst_case_output=100,
                    worst_case_units=200, created_at_unix=int(time.time()),
                ),
            )
        dead_lock.release_without_unlink()
        pf_o_crash = adapter.preflight_instance(spec_o)
        self.assertEqual(pf_o_crash.readiness, ReadinessState.HELD)
        self.assertEqual(pf_o_crash.ordinary_hold.reason, "unsettled_crash_hold")

    def test_ended_turn_aborts_pending_claim_before_send_without_crash_hold(self):
        """Regression for tunnel-thread claim/send racing with turn end / slot close."""
        import struct
        from oc_google.live_acp_client import AcpUpstreamError, LiveAcpError, LiveAcpTurnResult
        from oc_google.metadata_destination import InferenceForwardReceipt
        from oc_google.session_adapter import GoogleProfileSnapshot, GoogleSessionAdapter
        from oc_openai.managed import relay as _rm
        from oc_providers.contracts import ProviderInstanceSpec
        from oc_providers.launch_limits import LaunchBudgetCoordinator
        from oc_providers import ordinary_holds as _oh

        store = _oh.OrdinaryHoldStore(self.state_dir, "google", sandbox_root=self.home / "opencode-sandbox")
        store.load_or_create_scope_key()
        key = "3" * 64
        snap = GoogleProfileSnapshot("personal", "gen-p", "a" * 64, ("gemini-2.5-pro",), self.root / "pp", account_hold_key=key)

        sent = [0]
        fwd_done = threading.Event()
        journal_entered = threading.Event()
        journal_release = threading.Event()

        class _ThreadedRunner:
            def __init__(self, _snap):
                self.closed = threading.Event()
            def new_session(self, *, deadline):
                return "s-race"
            def run_turn(self, *, session_id, model, prompt_text, deadline, cancel_event, claim_budget, on_receipt=None):
                box: dict[str, object] = {}
                def _fwd():
                    try:
                        claim_budget(10_000, lambda: sent.__setitem__(0, sent[0] + 1))
                        box["ok"] = True
                    except Exception as exc:
                        box["err"] = exc
                    finally:
                        fwd_done.set()
                threading.Thread(target=_fwd, daemon=True).start()
                while not fwd_done.wait(0.005):
                    if self.closed.is_set():
                        raise LiveAcpError("pipe closed")
                    if cancel_event.is_set():
                        raise AcpUpstreamError("Turn cancelled")
                if "err" in box:
                    raise box["err"]  # type: ignore[misc]
                rec = InferenceForwardReceipt(200, b"", True, "STOP", 50, 10, 5, 65, False)
                if on_receipt is not None:
                    on_receipt(rec)
                return LiveAcpTurnResult(text="ok", receipt=rec)
            def close(self):
                self.closed.set()

        orig_record = _oh.OrdinaryHoldStore.record_pending_send_locked
        def _blocked_record(self_store, acct, entry):
            journal_entered.set()
            journal_release.wait(timeout=5.0)
            return orig_record(self_store, acct, entry)

        adapter = GoogleSessionAdapter(
            profile_loader=lambda: {"personal": snap},
            runner_factory=_ThreadedRunner,
            expected_build_digest=lambda: "a" * 64,
            hold_state_dir=self.state_dir,
        )
        spec = ProviderInstanceSpec("google", "personal", True, "subscription")
        pf = adapter.preflight_instance(spec)
        budget = LaunchBudgetCoordinator().budget_for("google--personal", "google/personal")
        sr = self.root / "slot-race"
        sr.mkdir(mode=0o700)
        raw_body = json.dumps({
            "model": "gemini-2.5-pro",
            "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "hi"}]}],
        }).encode("utf-8")
        req = (
            f"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8406\r\nAuthorization: Bearer tok-race\r\n"
            f"Content-Type: application/json\r\nContent-Length: {len(raw_body)}\r\nConnection: close\r\n\r\n"
        ).encode("ascii") + raw_body

        with patch.object(_oh.OrdinaryHoldStore, "record_pending_send_locked", _blocked_record):
            with adapter.open_slot(
                pf, slot_index=0, slot_root=sr, port=8406, worker_token="tok-race",
                acknowledged_exposure_digest=None, on_revoke=lambda _i: None, request_budget=budget,
            ) as slot:
                slot.activate_route()
                cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                cli.connect(str(slot.job.provider_socket))
                cli.sendall(_rm.PROOF_PREFIX + slot.job.relay_proof + struct.pack("!I", len(req)) + req)
                self.assertTrue(journal_entered.wait(timeout=3.0))
                # Close slot while forwarder thread is blocked inside record_pending_send_locked!
                closer = threading.Thread(target=slot.close_broker, daemon=True)
                closer.start()
                time.sleep(0.05)
                journal_release.set()
                closer.join(timeout=5.0)
                cli.close()
        self.assertTrue(fwd_done.wait(timeout=3.0))
        self.assertEqual(sent[0], 0)
        pending_file = self.state_dir / "ordinary-holds" / key / "pending-send.json"
        self.assertFalse(pending_file.exists())
        self.assertFalse(store.inspect_account(key).held)

    def test_client_disconnect_cancels_long_turn_retires_runner_and_serves_next_promptly(self):
        """Regression for Esc / client disconnect cancelling a long turn and surfacing reconnect detail."""
        import struct
        from oc_google.live_acp_client import AcpUpstreamError, LiveAcpTurnResult
        from oc_google.metadata_destination import InferenceForwardReceipt
        from oc_google.session_adapter import GoogleProfileSnapshot, GoogleSessionAdapter
        from oc_openai.managed import relay as _rm
        from oc_providers.catalog import LaunchRefusedError, plan_interactive_launch
        from oc_providers.contracts import ProviderInstanceSpec
        from oc_providers.launch_limits import LaunchBudgetCoordinator
        from oc_providers.ordinary_holds import OrdinaryHoldStore

        store = OrdinaryHoldStore(self.state_dir, "google", sandbox_root=self.home / "opencode-sandbox")
        store.load_or_create_scope_key()
        key = "4" * 64
        snap = GoogleProfileSnapshot("personal", "gen-p", "a" * 64, ("gemini-2.5-pro",), self.root / "pp", account_hold_key=key)

        state_box = {"turn_num": 0, "closed": 0, "started": threading.Event()}

        class _SlowRunner:
            def __init__(self, _snap):
                self.alive = True
            def new_session(self, *, deadline):
                return "s-slow"
            def run_turn(self, *, session_id, model, prompt_text, deadline, cancel_event, claim_budget, on_receipt=None):
                state_box["turn_num"] += 1
                num = state_box["turn_num"]
                claim_budget(10_000)
                if num == 1:
                    state_box["started"].set()
                    if cancel_event.wait(timeout=6.0):
                        raise AcpUpstreamError("Turn cancelled")
                rec = InferenceForwardReceipt(200, b"", True, "STOP", 50, 10, 5, 65, False)
                if on_receipt is not None:
                    on_receipt(rec)
                return LiveAcpTurnResult(text=f"ok-{num}", receipt=rec)
            def close(self):
                if self.alive:
                    self.alive = False
                    state_box["closed"] += 1

        adapter = GoogleSessionAdapter(
            profile_loader=lambda: {"personal": snap},
            runner_factory=_SlowRunner,
            expected_build_digest=lambda: "a" * 64,
            hold_state_dir=self.state_dir,
        )
        spec = ProviderInstanceSpec("google", "personal", True, "subscription")
        pf = adapter.preflight_instance(spec)
        budget = LaunchBudgetCoordinator().budget_for("google--personal", "google/personal")
        sr = self.root / "slot-esc"
        sr.mkdir(mode=0o700)
        raw_body = json.dumps({
            "model": "gemini-2.5-pro",
            "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "slow"}]}],
        }).encode("utf-8")
        req = (
            f"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8406\r\nAuthorization: Bearer tok-esc\r\n"
            f"Content-Type: application/json\r\nContent-Length: {len(raw_body)}\r\nConnection: close\r\n\r\n"
        ).encode("ascii") + raw_body

        with adapter.open_slot(
            pf, slot_index=0, slot_root=sr, port=8406, worker_token="tok-esc",
            acknowledged_exposure_digest=None, on_revoke=lambda _i: None, request_budget=budget,
        ) as slot:
            slot.activate_route()
            c1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c1.connect(str(slot.job.provider_socket))
            c1.sendall(_rm.PROOF_PREFIX + slot.job.relay_proof + struct.pack("!I", len(req)) + req)
            self.assertTrue(state_box["started"].wait(timeout=3.0))
            c1.close()  # Esc / client disconnect mid-turn!

            t0 = time.monotonic()
            c2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c2.settimeout(5.0)
            c2.connect(str(slot.job.provider_socket))
            c2.sendall(_rm.PROOF_PREFIX + slot.job.relay_proof + struct.pack("!I", len(req)) + req)
            buf = bytearray()
            while True:
                chunk = c2.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
            c2.close()
            elapsed = time.monotonic() - t0
            self.assertTrue(bytes(buf).startswith(b"HTTP/1.1 200"))
            self.assertLess(elapsed, 2.0, f"Second message waited {elapsed:.2f}s for cancelled first turn")
            self.assertGreaterEqual(state_box["closed"], 1)
            self.assertFalse(store.inspect_account(key).held)

        # Verify catalog surfaces actionable reconnect-needed detail for pre-L2 NEEDS_VERIFY registration.
        legacy_snap = GoogleProfileSnapshot("legacy", "gen-l", "a" * 64, ("gemini-2.5-pro",), self.root / "pl")
        legacy_ad = GoogleSessionAdapter(
            profile_loader=lambda: {"legacy": legacy_snap},
            expected_build_digest=lambda: "a" * 64,
            hold_state_dir=self.state_dir,
        )
        class _T:
            def attended(self): return True
            def write(self, _): pass
            def error(self, _): pass
            def confirm(self, _): return True
            def choose(self, _, __): return 0
        with self.assertRaises(LaunchRefusedError) as err:
            plan_interactive_launch(
                instance_name="default", cwd="work", provider_filter="google/legacy",
                cli_ui_mode="default", config=None, adapters={"google": legacy_ad}, terminal=_T(),
            )
        self.assertIn("reconnect needed", str(err.exception).lower())
        self.assertIn("oc-sandbox google disconnect legacy", str(err.exception))

    def test_esc_through_real_session_relay_cancels_gemini_turn_and_preserves_gpt_half_close(self):
        """Regression for TCP Esc through oc_openai.session_relay.forward_stream and GPT SHUT_WR half-close."""
        from oc_google.live_acp_client import AcpUpstreamError, LiveAcpTurnResult
        from oc_google.metadata_destination import InferenceForwardReceipt
        from oc_google.session_adapter import GoogleProfileSnapshot, GoogleSessionAdapter
        from oc_openai import session_relay
        from oc_openai.managed import relay as _rm
        from oc_openai.session_broker import SessionBroker, SessionPolicy
        from oc_providers.contracts import ProviderInstanceSpec
        from oc_providers.launch_limits import LaunchBudgetCoordinator
        from oc_providers.ordinary_holds import OrdinaryHoldStore

        # Part A: Gemini silent turn over TCP -> real forward_stream -> TCP close() cancels promptly (< 2s)!
        store = OrdinaryHoldStore(self.state_dir, "google", sandbox_root=self.home / "opencode-sandbox")
        store.load_or_create_scope_key()
        key = "5" * 64
        snap = GoogleProfileSnapshot("personal", "gen-p", "a" * 64, ("gemini-2.5-pro",), self.root / "pp", account_hold_key=key)
        box = {"turns": 0, "closed": 0, "started": threading.Event()}

        class _RelaySlowRunner:
            def __init__(self, _snap):
                self.alive = True
            def new_session(self, *, deadline):
                return "s-rel"
            def run_turn(self, *, session_id, model, prompt_text, deadline, cancel_event, claim_budget, on_receipt=None):
                box["turns"] += 1
                num = box["turns"]
                claim_budget(10_000)
                if num == 1:
                    box["started"].set()
                    if cancel_event.wait(timeout=6.0):
                        raise AcpUpstreamError("Turn cancelled")
                rec = InferenceForwardReceipt(200, b"", True, "STOP", 50, 10, 5, 65, False)
                if on_receipt is not None:
                    on_receipt(rec)
                return LiveAcpTurnResult(text=f"rel-ok-{num}", receipt=rec)
            def close(self):
                if self.alive:
                    self.alive = False
                    box["closed"] += 1

        adapter = GoogleSessionAdapter(
            profile_loader=lambda: {"personal": snap},
            runner_factory=_RelaySlowRunner,
            expected_build_digest=lambda: "a" * 64,
            hold_state_dir=self.state_dir,
        )
        spec = ProviderInstanceSpec("google", "personal", True, "subscription")
        pf = adapter.preflight_instance(spec)
        budget = LaunchBudgetCoordinator().budget_for("google--personal", "google/personal")
        sr = self.root / "slot-relay-esc"
        sr.mkdir(mode=0o700)
        raw_body = json.dumps({
            "model": "gemini-2.5-pro",
            "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "slow"}]}],
        }).encode("utf-8")
        http_req = (
            f"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8406\r\nAuthorization: Bearer tok-rel\r\n"
            f"Content-Type: application/json\r\nContent-Length: {len(raw_body)}\r\nConnection: close\r\n\r\n"
        ).encode("ascii") + raw_body

        tcp_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp_srv.bind(("127.0.0.1", 0))
        tcp_srv.listen(8)
        relay_threads: list[threading.Thread] = []
        try:
            with adapter.open_slot(
                pf, slot_index=0, slot_root=sr, port=8406, worker_token="tok-rel",
                acknowledged_exposure_digest=None, on_revoke=lambda _i: None, request_budget=budget,
            ) as slot:
                slot.activate_route()
                def _serve_one(w_sock):
                    try:
                        with w_sock, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as b_sock:
                            b_sock.settimeout(_rm.GRANT_POLL)
                            b_sock.connect(str(slot.job.provider_socket))
                            session_relay.forward_stream(
                                w_sock, b_sock, slot.lease, slot.job.relay_proof, time.monotonic() + 30.0,
                            )
                    except (OSError, session_relay.RelayError):
                        pass
                def _accept_loop():
                    while True:
                        try:
                            w_sock, _ = tcp_srv.accept()
                        except OSError:
                            return
                        t = threading.Thread(target=_serve_one, args=(w_sock,), daemon=True)
                        relay_threads.append(t)
                        t.start()
                threading.Thread(target=_accept_loop, daemon=True).start()

                c1 = socket.create_connection(tcp_srv.getsockname(), timeout=5.0)
                c1.sendall(http_req)
                self.assertTrue(box["started"].wait(timeout=3.0))
                time.sleep(0.1)
                t0 = time.monotonic()
                c1.close()  # TCP FIN (POLLRDHUP on relay) simulating Esc in OpenCode!

                c2 = socket.create_connection(tcp_srv.getsockname(), timeout=5.0)
                c2.settimeout(5.0)
                c2.sendall(http_req)
                out = bytearray()
                while chunk := c2.recv(4096):
                    out.extend(chunk)
                c2.close()
                elapsed = time.monotonic() - t0
                self.assertTrue(bytes(out).startswith(b"HTTP/1.1 200"))
                self.assertIn(b"rel-ok-2", bytes(out))
                self.assertLess(elapsed, 2.0, f"Second TCP request through relay waited {elapsed:.2f}s")
                self.assertGreaterEqual(box["closed"], 1)
                self.assertFalse(store.inspect_account(key).held)
        finally:
            tcp_srv.close()
            for t in relay_threads:
                t.join(timeout=2.0)

        # Part B: GPT stream over real forward_stream with client SHUT_WR half-close still arrives completely!
        from oc_openai.session_broker import _SessionJob

        gpt_state = self.home / ".local" / "state" / "oc-sandbox" / "openai-hc"
        gpt_state.mkdir(parents=True, mode=0o700)
        gpt_store = OrdinaryHoldStore(gpt_state, "openai", sandbox_root=self.home / "opencode-sandbox")
        gpt_key = "6" * 64
        gpt_root = self.root / "gpt-hc-job"
        gpt_root.mkdir(mode=0o700)
        gpt_job = _SessionJob(gpt_root, "inc_hc")
        gpt_job.prepare(config_payload=None)
        gpt_job.activate()
        gpt_sock = gpt_job.provider_socket
        gpt_proof = gpt_job.relay_proof
        gpt_lease = gpt_job.lease

        class _HalfCloseGptConn:
            def require_active(self, _binding): return None
            @contextmanager
            def interactive_responses(self, _binding, _body, before_write, *, write_fence, **_kw):
                with write_fence():
                    before_write()
                def _events():
                    time.sleep(0.1)
                    yield {"type": "response.created", "response": {"id": "resp_hc", "status": "in_progress"}}
                    yield {"type": "response.output_text.delta", "delta": "gpt-half-close-ok"}
                    yield {
                        "type": "response.completed",
                        "response": {
                            "id": "resp_hc", "status": "completed", "output": [],
                            "usage": {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
                        },
                    }
                yield _events()

        gpt_budget = LaunchBudgetCoordinator().budget_for("openai--work", "openai/work")
        gpt_broker = SessionBroker(
            socket_path=gpt_sock, relay_proof=gpt_proof, worker_token="tok-gpt",
            lease=gpt_lease, connection=_HalfCloseGptConn(), binding=object(), models=("gpt-6.2-sol",),
            profile_label="work", expected_port=8401,
            policy=SessionPolicy(
                exposure_dir=gpt_state, request_budget=gpt_budget,
                ordinary_hold_store=gpt_store, account_key=gpt_key, hold_on_ambiguity=False,
            ),
        )
        gpt_broker.start()
        try:
            w_cli, w_rel = socket.socketpair()
            b_rel = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            b_rel.settimeout(_rm.GRANT_POLL)
            b_rel.connect(str(gpt_sock))
            def _run_gpt_relay():
                with w_rel, b_rel:
                    session_relay.forward_stream(w_rel, b_rel, gpt_lease, gpt_proof, time.monotonic() + 15.0)

            t_rel = threading.Thread(target=_run_gpt_relay, daemon=True)
            t_rel.start()
            gpt_body = json.dumps({
                "model": "gpt-6.2-sol", "stream": True, "store": False,
                "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "hi"}]}],
            }).encode("utf-8")
            gpt_req = (
                f"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8401\r\nAuthorization: Bearer tok-gpt\r\n"
                f"Content-Type: application/json\r\nContent-Length: {len(gpt_body)}\r\nConnection: close\r\n\r\n"
            ).encode("ascii") + gpt_body
            w_cli.settimeout(5.0)
            w_cli.sendall(gpt_req)
            w_cli.shutdown(socket.SHUT_WR)  # Half-close BEFORE server replies!
            chunks = bytearray()
            while data := w_cli.recv(4096):
                chunks.extend(data)
            w_cli.close()
            t_rel.join(timeout=5.0)
            self.assertIn(b"gpt-half-close-ok", bytes(chunks))
            self.assertIn(b"response.completed", bytes(chunks))
        finally:
            gpt_broker.close()


class LiveAcpClientCoverageTests(unittest.TestCase):
    """Behavioral tests covering all frame parsing, transport, receipt, and protocol edges in live_acp_client.py."""

    def _pipe_client(self):
        from oc_google.live_acp_client import LiveAcpClient

        in_r, in_w = os.pipe()
        out_r, out_w = os.pipe()
        in_rf = os.fdopen(in_r, "rb", buffering=0)
        in_wf = os.fdopen(in_w, "wb", buffering=0)
        out_rf = os.fdopen(out_r, "rb", buffering=0)
        out_wf = os.fdopen(out_w, "wb", buffering=0)
        for f in (in_rf, in_wf, out_rf, out_wf):
            self.addCleanup(f.close)
        proc = SimpleNamespace(stdin=in_wf, stdout=out_rf)
        return LiveAcpClient(proc), in_rf, out_wf

    def test_frame_parsing_method_filters_config_match_and_receipt_verification(self):
        from oc_google import live_acp_client as lac
        from oc_google.metadata_destination import InferenceForwardReceipt
        from oc_google.metadata_ingress import TurnPermit

        # _parse_acp_frame errors
        for bad in (b"", b"{\"jsonrpc\":\"2.0\"}\r", b"\xef\xbb\xbf{\"jsonrpc\":\"2.0\"}"):
            with self.assertRaisesRegex(lac.LiveAcpError, "frame ending"):
                lac._parse_acp_frame(bad)
        with self.assertRaisesRegex(lac.LiveAcpError, "Malformed"):
            lac._parse_acp_frame(b"{not-json")
        with self.assertRaisesRegex(lac.LiveAcpError, "envelope"):
            lac._parse_acp_frame(b"[]")
        with self.assertRaisesRegex(lac.LiveAcpError, "envelope"):
            lac._parse_acp_frame(b'{"jsonrpc":"1.0"}')

        # _is_forbidden_method & _extract_chunk_or_fault
        self.assertFalse(lac._is_forbidden_method(123))
        self.assertTrue(lac._is_forbidden_method("session/request_permission"))
        self.assertTrue(lac._is_forbidden_method("fs/read"))
        self.assertFalse(lac._is_forbidden_method("session/update"))

        self.assertEqual(lac._extract_chunk_or_fault({"method": "other"}, "s1"), "")
        self.assertEqual(lac._extract_chunk_or_fault({"method": "session/update", "params": "bad"}, "s1"), "")
        self.assertEqual(lac._extract_chunk_or_fault({"method": "session/update", "params": {"sessionId": "other"}}, "s1"), "")
        self.assertEqual(lac._extract_chunk_or_fault({"method": "session/update", "params": {"sessionId": "s1", "update": "bad"}}, "s1"), "")
        with self.assertRaisesRegex(lac.AcpToolFaultError, "tool_call"):
            lac._extract_chunk_or_fault({"method": "session/update", "params": {"sessionId": "s1", "update": {"sessionUpdate": "tool_call"}}}, "s1")
        self.assertEqual(
            lac._extract_chunk_or_fault({"method": "session/update", "params": {"sessionId": "s1", "update": {"sessionUpdate": "plan"}}}, "s1"),
            "",
        )
        self.assertEqual(
            lac._extract_chunk_or_fault({"method": "session/update", "params": {"sessionId": "s1", "update": {"sessionUpdate": "other_kind"}}}, "s1"),
            "",
        )
        self.assertEqual(
            lac._extract_chunk_or_fault(
                {"method": "session/update", "params": {"sessionId": "s1", "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "image"}}}},
                "s1",
            ),
            "",
        )

        # _config_option_matches
        self.assertFalse(lac._config_option_matches("not-dict", "m1"))
        self.assertTrue(lac._config_option_matches({"currentValue": "m1"}, "m1"))
        self.assertFalse(lac._config_option_matches({"configOptions": "not-list"}, "m1"))
        self.assertTrue(lac._config_option_matches({"configOptions": [{"id": "model", "currentValue": "m1"}]}, "m1"))

        # _verify_turn_receipt error branches
        p_err = TurnPermit(expected_model="m1")
        p_err.claim_error = RuntimeError("claim boom")
        with self.assertRaisesRegex(RuntimeError, "claim boom"):
            lac._verify_turn_receipt(p_err)

        p_val = TurnPermit(expected_model="m1")
        p_val.refused_validation = True
        with self.assertRaisesRegex(lac.AcpUpstreamError, "validation"):
            lac._verify_turn_receipt(p_val)

        p_extra0 = TurnPermit(expected_model="m1")
        p_extra0.refused_extra_call = True
        with self.assertRaisesRegex(lac.AcpToolFaultError, "extra inference"):
            lac._verify_turn_receipt(p_extra0)

        p_none = TurnPermit(expected_model="m1")
        with self.assertRaisesRegex(lac.AcpUpstreamError, "no upstream inference receipt"):
            lac._verify_turn_receipt(p_none)

        base_kw = dict(raw_sse=b"", prompt_tokens=1, candidates_tokens=1, thoughts_tokens=0, total_tokens=2, finish_reason="STOP", complete_200_sse=True)
        p_fn = TurnPermit(expected_model="m1")
        p_fn.receipt = InferenceForwardReceipt(status=200, saw_function_call=True, **base_kw)
        with self.assertRaisesRegex(lac.AcpToolFaultError, "functionCall"):
            lac._verify_turn_receipt(p_fn)

        p_extra200 = TurnPermit(expected_model="m1")
        p_extra200.refused_extra_call = True
        p_extra200.receipt = InferenceForwardReceipt(status=200, saw_function_call=False, **base_kw)
        with self.assertRaisesRegex(lac.AcpToolFaultError, "extra inference call after 200"):
            lac._verify_turn_receipt(p_extra200)

        p_inc = TurnPermit(expected_model="m1")
        p_inc.receipt = InferenceForwardReceipt(status=200, saw_function_call=False, **{**base_kw, "complete_200_sse": False})
        with self.assertRaisesRegex(lac.AcpUpstreamError, "incomplete 200 SSE"):
            lac._verify_turn_receipt(p_inc)

    def test_client_io_poll_and_protocol_error_paths(self):
        from oc_google import live_acp_client as lac
        from oc_google.metadata_destination import InferenceForwardReceipt
        from oc_google.metadata_ingress import TurnPermit

        client, in_rf, out_wf = self._pipe_client()
        dl = time.monotonic() + 5.0

        # _wait_fd cancellation, empty poll retry, POLLHUP, and POLLIN-ignore-other
        ev = threading.Event()
        ev.set()
        with self.assertRaisesRegex(lac.AcpUpstreamError, "cancelled"):
            client._wait_fd(client._output, lac.select.POLLIN, dl, ev)

        polls = iter([[], [(client._output, lac.select.POLLIN)]])
        fake_poll = SimpleNamespace(register=lambda *_a: None, poll=lambda _ms: next(polls))
        with patch.object(lac.select, "poll", return_value=fake_poll):
            client._wait_fd(client._output, lac.select.POLLIN, dl)

        polls_hup = iter([[(client._output, 0)], [(client._output, lac.select.POLLHUP)]])
        fake_poll_hup = SimpleNamespace(register=lambda *_a: None, poll=lambda _ms: next(polls_hup))
        with (
            patch.object(lac.select, "poll", return_value=fake_poll_hup),
            self.assertRaisesRegex(lac.LiveAcpError, "pipe closed"),
        ):
            client._wait_fd(client._output, lac.select.POLLIN, dl)

        # _write_all BlockingIOError retry, OSError, and 0-byte write
        writes = iter([BlockingIOError(), 2])
        def fake_write(_fd, data):
            nxt = next(writes)
            if isinstance(nxt, BaseException):
                raise nxt
            return len(data)
        with patch.object(lac.os, "write", side_effect=fake_write):
            client._write_all(b"hi", dl)
        with patch.object(lac.os, "write", side_effect=OSError("broken")), self.assertRaisesRegex(lac.LiveAcpError, "Failed to write"):
            client._write_all(b"hi", dl)
        with patch.object(lac.os, "write", return_value=0), self.assertRaisesRegex(lac.LiveAcpError, "stdin closed"):
            client._write_all(b"hi", dl)

        # _read_frame BlockingIOError retry, OSError, EOF, oversize
        reads = iter([BlockingIOError(), b'{"jsonrpc":"2.0","id":1}\n'])
        def fake_read(_fd, _n):
            nxt = next(reads)
            if isinstance(nxt, BaseException):
                raise nxt
            return nxt
        with patch.object(client, "_wait_fd"), patch.object(lac.os, "read", side_effect=fake_read):
            self.assertEqual(client._read_frame(dl)["id"], 1)
        with patch.object(client, "_wait_fd"), patch.object(lac.os, "read", side_effect=OSError("io")), \
                self.assertRaisesRegex(lac.LiveAcpError, "Failed to read"):
            client._read_frame(dl)
        with patch.object(client, "_wait_fd"), patch.object(lac.os, "read", return_value=b""), \
                self.assertRaisesRegex(lac.LiveAcpError, "closed stdout"):
            client._read_frame(dl)
        with (
            patch.object(lac, "_FRAME_LIMIT", 4),
            patch.object(client, "_wait_fd"),
            patch.object(lac.os, "read", return_value=b"12345"),
            self.assertRaisesRegex(lac.LiveAcpError, "size bound"),
        ):
            client._read_frame(dl)
        client._buffer.clear()

        # _read_reply skips benign notification, faults on forbidden method, rejects wrong id
        frames = iter([
            {"jsonrpc": "2.0", "method": "session/update"},
            {"jsonrpc": "2.0", "id": 5, "result": {}},
        ])
        with patch.object(client, "_read_frame", side_effect=lambda *_a: next(frames)):
            self.assertEqual(client._read_reply(5, dl)["id"], 5)
        with patch.object(client, "_read_frame", return_value={"jsonrpc": "2.0", "method": "fs/write"}), \
                self.assertRaisesRegex(lac.AcpToolFaultError, "Forbidden"):
            client._read_reply(5, dl)
        with patch.object(client, "_read_frame", return_value={"jsonrpc": "2.0", "id": 99}), \
                self.assertRaisesRegex(lac.LiveAcpError, "response id"):
            client._read_reply(5, dl)

        # initialize, new_session, set_model error branches
        with patch.object(client, "_send_request", return_value=1):
            with patch.object(client, "_read_reply", return_value={"result": {"protocolVersion": 2}}), \
                    self.assertRaisesRegex(lac.LiveAcpError, "protocolVersion"):
                client.initialize(deadline=dl)
            with patch.object(client, "_read_reply", return_value={"result": {"protocolVersion": 1, "agentInfo": {"version": "0.0"}}}), \
                    self.assertRaisesRegex(lac.LiveAcpError, "identity"):
                client.initialize(deadline=dl)
            with patch.object(client, "_read_reply", return_value={"result": {"sessionId": "bad id!"}}), \
                    self.assertRaisesRegex(lac.LiveAcpError, "valid sessionId"):
                client.new_session(deadline=dl)
            with patch.object(client, "_read_reply", return_value={"result": {"currentValue": "wrong"}}), \
                    self.assertRaisesRegex(lac.LiveAcpError, "confirm requested model"):
                client.set_model("s1", "gemini-2.5-pro", deadline=dl)

        # _append_chunk empty and oversize
        chunks: list[str] = []
        self.assertEqual(client._append_chunk(chunks, 3, ""), 3)
        with patch.object(lac, "_MAX_ANSWER_BYTES", 4), self.assertRaisesRegex(lac.AcpUpstreamError, "byte limit"):
            client._append_chunk(chunks, 3, "ab")

        # prompt wrong id & bad stopReason
        permit = TurnPermit(expected_model="m1")
        permit.receipt = InferenceForwardReceipt(
            status=200, saw_function_call=False, raw_sse=b"", prompt_tokens=1, candidates_tokens=1,
            thoughts_tokens=0, total_tokens=2, finish_reason="STOP", complete_200_sse=True,
        )
        with patch.object(client, "_send_request", return_value=7):
            with patch.object(client, "_read_frame", return_value={"jsonrpc": "2.0", "id": 8}), \
                    self.assertRaisesRegex(lac.LiveAcpError, "prompt response id"):
                client.prompt("s1", "hi", permit=permit, deadline=dl)
            with patch.object(client, "_read_frame", return_value={"jsonrpc": "2.0", "id": 7, "result": {"stopReason": "cancelled"}}), \
                    self.assertRaisesRegex(lac.AcpUpstreamError, "finish cleanly"):
                client.prompt("s1", "hi", permit=permit, deadline=dl)
        _ = (in_rf, out_wf)


class GoogleSessionAdapterCoverageTests(unittest.TestCase):
    """Behavioral tests covering budget, parser, forwarder, runner, broker, and adapter edges in session_adapter.py."""

    def test_default_launch_budget_parsing_prompt_and_helpers(self):
        from tempfile import TemporaryDirectory
        from oc_google import session_adapter as sa
        from oc_google.metadata_ingress import MetadataRoute

        # _DefaultLaunchBudget full lifecycle
        budget = sa._DefaultLaunchBudget(max_requests=2, max_usage=100)
        self.assertEqual(budget.consecutive_missing_usage, 0)
        budget.check_claimable(worst_case_units=50, attempts=1)
        with budget.attempt(worst_case_units=50, attempts=1) as st:
            claim = budget.claim_before_write(st, worst_case_input=20, worst_case_output=30, attempts=1, claim_id="c1")
            self.assertTrue(st["claimed"])
            self.assertEqual(claim.claim_id, "c1")
            budget.abort_unwritten_claim(st, claim)
            self.assertFalse(st["claimed"])
            claim2 = budget.claim_before_write("non-dict", worst_case_input=20, worst_case_output=30)
            budget.abort_unwritten_claim("non-dict", claim2)
            c_ok = budget.claim_before_write(st, worst_case_input=20, worst_case_output=30)
            self.assertEqual(budget.record_completed_usage(c_ok, actual_usage=(10, 10), upstream_completed=True), "ok")
            self.assertEqual(budget.record_completed_usage(c_ok, actual_usage=None, upstream_completed=False), "uncertain_charged")
            self.assertEqual(budget.record_completed_usage(c_ok, actual_usage=None, upstream_completed=True), "telemetry_missing_warn")
            self.assertEqual(budget.record_completed_usage(c_ok, actual_usage=None, upstream_completed=True), "telemetry_missing_warn")
            self.assertEqual(budget.record_completed_usage(c_ok, actual_usage=None, upstream_completed=True), "telemetry_missing_hold")
            self.assertEqual(budget.consecutive_missing_usage, 3)

        budget_ov = sa._DefaultLaunchBudget(max_requests=1, max_usage=100)
        with self.assertRaisesRegex(sa._LocalBudgetError, "request limit"):
            budget_ov.check_claimable(worst_case_units=10, attempts=2)
        with self.assertRaisesRegex(sa._LocalBudgetError, "usage limit"):
            budget_ov.check_claimable(worst_case_units=200, attempts=1)
        c_ov = budget_ov.claim_before_write({}, worst_case_input=10, worst_case_output=10)
        self.assertEqual(budget_ov.record_completed_usage(c_ov, actual_usage=(15, 10), upstream_completed=True), "overage_hold")
        budget_ov.latch_hold("second_reason")
        with self.assertRaisesRegex(sa._LocalBudgetError, "overage_hold"):
            budget_ov.check_claimable(worst_case_units=1, attempts=1)

        budget_latch = sa._DefaultLaunchBudget()
        budget_latch.latch_hold("manual_hold", account_key="k")
        with self.assertRaisesRegex(sa._LocalBudgetError, "manual_hold"):
            budget_latch.check_claimable(worst_case_units=1)

        # _extract_content_text
        self.assertEqual(sa._extract_content_text("plain"), "plain")
        with self.assertRaises(sa.RequestRefused):
            sa._extract_content_text(123)
        with self.assertRaises(sa.RequestRefused):
            sa._extract_content_text(["bad"])
        self.assertEqual(sa._extract_content_text([{"type": "refusal", "refusal": "nope"}]), "nope")
        with self.assertRaises(sa.RequestRefused):
            sa._extract_content_text([{"type": "image_url"}])

        # _parse_header_map & _parse_http_head
        with self.assertRaises(sa.RequestRefused):
            sa._parse_header_map([b"NoColonHeader"])
        with self.assertRaises(sa.RequestRefused):
            sa._parse_header_map([b"Host: a", b"host: b"])
        with self.assertRaises(sa.RequestRefused):
            sa._parse_http_head(b"no-delim", "tok", 8401)
        with self.assertRaises(sa.RequestRefused):
            sa._parse_http_head(b"GET / HTTP/1.0\r\n\r\n", "tok", 8401)
        with self.assertRaises(sa.RequestRefused):
            sa._parse_http_head(b"GET /v1/models HTTP/1.1\r\nHost: wrong\r\n\r\n", "tok", 8401)
        with self.assertRaises(sa.RequestRefused):
            sa._parse_http_head(b"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1:8401\r\nAuthorization: Basic x\r\n\r\n", "tok", 8401)
        self.assertEqual(
            sa._parse_http_head(b"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1:8401\r\nAuthorization: Bearer tok\r\n\r\n", "tok", 8401),
            ("models", b""),
        )
        with self.assertRaises(sa.RequestRefused):
            sa._parse_http_head(b"GET /other HTTP/1.1\r\nHost: 127.0.0.1:8401\r\nAuthorization: Bearer tok\r\n\r\n", "tok", 8401)
        with patch.object(sa, "MAX_INTERACTIVE_BODY", 2), self.assertRaises(sa.RequestRefused):
            sa._parse_http_head(
                b"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8401\r\nAuthorization: Bearer tok\r\n\r\n1234",
                "tok", 8401,
            )

        # _normalize_prior_item & parse_google_responses_request
        with self.assertRaises(sa.RequestRefused):
            sa._normalize_prior_item("bad")
        self.assertIsNone(sa._normalize_prior_item({"type": "reasoning"}))
        with self.assertRaises(sa.RequestRefused):
            sa._normalize_prior_item({"type": "message", "role": "alien", "content": "x"})
        with self.assertRaises(sa.RequestRefused):
            sa._normalize_prior_item({"type": "unknown_item"})

        head_ok = b"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8401\r\nAuthorization: Bearer tok\r\n\r\n"
        self.assertEqual(
            sa.parse_google_responses_request(
                b"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1:8401\r\nAuthorization: Bearer tok\r\n\r\n",
                expected_token="tok", allowed_models=frozenset({"m1"}), expected_port=8401,
            ).route,
            "models",
        )
        for bad_body in (
            b"{bad",
            b'{"model":"m1","extra_key":1}',
            b'{"model":"bad","input":[{"role":"user","content":"hi"}]}',
            b'{"model":"m1","input":[]}',
            b'{"model":"m1","input":[{"type":"reasoning"}]}',
        ):
            with self.assertRaises(sa.RequestRefused):
                sa.parse_google_responses_request(
                    head_ok + bad_body, expected_token="tok", allowed_models=frozenset({"m1"}), expected_port=8401,
                )

        # _shorten_field & build_prompt_for_turn edge cases
        items_short = [
            {"kind": "function_call_output", "call_id": "1", "output": "x" * 200},
            {"kind": "function_call_output", "call_id": "2", "output": "short"},
            {"kind": "function_call_output", "call_id": "3", "output": "y" * 200},
        ]
        ov_left, did_short = sa._shorten_field(items_short, "function_call_output", "output", 50)
        self.assertTrue(did_short)
        self.assertLessEqual(ov_left, 0)
        items_tiny = [{"kind": "function_call_output", "call_id": "1", "output": "hi"}]
        self.assertEqual(sa._shorten_field(items_tiny, "function_call_output", "output", 50), (50, False))

        parsed_fast = sa._ParsedGoogleRequest(route="responses", model="m1", newest_text="hi")
        self.assertEqual(sa.build_prompt_for_turn(parsed_fast, reuse_session=True), sa._CURRENT_USER_PREFIX + "hi")

        parsed_call_short = sa._ParsedGoogleRequest(
            route="responses",
            model="m1",
            newest_text="now",
            prior_items=({"kind": "function_call", "call_id": "c1", "name": "f", "arguments": "A" * 400_000},),
        )
        built_call = sa.build_prompt_for_turn(parsed_call_short, reuse_session=False)
        self.assertIn("[OC_PRIOR_TOOL_OUTPUT_SHORTENED", built_call)

        # Stage 3 drops oldest huge prior messages cleanly; only an oversized current step refuses 384 KiB.
        parsed_huge_prior = sa._ParsedGoogleRequest(
            route="responses",
            model="m1",
            newest_text="now",
            prior_items=({"kind": "message", "role": "user", "text": "B" * 400_000},),
        )
        built_dropped = sa.build_prompt_for_turn(parsed_huge_prior, reuse_session=False)
        self.assertIn("1 items / 0 tool outputs", built_dropped)

        parsed_huge_msg = sa._ParsedGoogleRequest(
            route="responses",
            model="m1",
            newest_text="B" * 400_000,
        )
        with self.assertRaisesRegex(sa.RequestRefused, "384 KiB"):
            sa.build_prompt_for_turn(parsed_huge_msg, reuse_session=False)

        # _peer_is_alive, _extract_token_secret, _mint_inference_cert, _route_for_host_and_target
        s_closed = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s_closed.close()
        self.assertFalse(sa._peer_is_alive(s_closed))
        self.assertFalse(sa._peer_is_alive(SimpleNamespace(fileno=lambda: (_ for _ in ()).throw(OSError("bad")))))
        self.assertEqual(sa._extract_token_secret(b"{bad", "k"), b"")

        root = Path(self.enterContext(TemporaryDirectory()))
        root.chmod(0o700)
        def fake_host(*args, **kwargs):
            Path(args[-2]).write_bytes(b"CERT")
            Path(args[-1]).write_bytes(b"KEY")
        with patch.object(sa, "host", side_effect=fake_host):
            c_path, k_path = sa._mint_inference_cert(root)
        self.assertEqual(c_path.read_bytes(), b"CERT")
        self.assertEqual(k_path.read_bytes(), b"KEY")

        self.assertIs(sa._route_for_host_and_target("oauth2.googleapis.com", b"/token"), MetadataRoute.TOKEN)
        self.assertIsNone(sa._route_for_host_and_target("unknown.example", b"/nope"))

    def test_inference_forward_server_prefixed_stream_and_process_runner(self):
        import ssl
        import subprocess
        from tempfile import TemporaryDirectory
        from oc_google import session_adapter as sa
        from oc_google.metadata_destination import InferenceForwardReceipt
        from oc_google.metadata_ingress import InferenceGateState, MetadataIngressError, MetadataRoute, TurnPermit
        from oc_google.native_peer import NativePeerError

        root = Path(self.enterContext(TemporaryDirectory()))
        root.chmod(0o700)
        sock_dir = root / "sock"
        sock_dir.mkdir(mode=0o700)

        # Generate a real ephemeral self-signed cert in temp dir via openssl so SSLContext loads cleanly
        cert = root / "metadata.pem"
        key = root / "metadata-key.pem"
        subprocess.run(
            [
                "/usr/bin/openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-sha256", "-days", "1", "-subj", "/CN=localhost",
                "-out", str(cert), "-keyout", str(key),
            ],
            check=True, capture_output=True, timeout=10,
        )
        cert.chmod(0o400)
        key.chmod(0o600)

        # _PrefixedStream
        c1, c2 = socket.socketpair()
        self.addCleanup(c1.close)
        self.addCleanup(c2.close)
        c2.sendall(b"WORLD")
        ps = sa._PrefixedStream(c1, b"HELLO")
        ps.settimeout(1.0)
        self.assertEqual(ps.recv(3), b"HEL")
        self.assertEqual(ps.recv(5), b"LO")
        self.assertEqual(ps.recv(5), b"WORLD")

        # _InferenceForwardServer unit & tunnel paths
        gate = InferenceGateState(secret_canaries=(b"refresh-canary",))
        srv = sa._InferenceForwardServer(sock_dir=sock_dir, cert=cert, key=key, gate=gate)
        self.addCleanup(srv.close)

        # _serve_lifeline with cgroup not ready -> closes peer cleanly
        srv._cgroup_ready.clear()
        with patch.object(srv._cgroup_ready, "wait", return_value=False):
            lp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            lp.connect(str(srv.lifeline))
            lp.settimeout(2.0)
            self.assertEqual(lp.recv(16), b"")
            lp.close()

        # Bind cgroup, test lifeline reject (inactive peer) then accept (active peer)
        srv.bind_cgroup(b"/fake/cgroup")
        admit_calls = iter([
            SimpleNamespace(active=lambda: False),
            SimpleNamespace(active=lambda: True),
        ])
        @contextmanager
        def fake_admit(*_a, **_kw):
            yield next(admit_calls)

        with patch.object(sa, "admit_native_peer", side_effect=fake_admit):
            lp_bad = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            lp_bad.connect(str(srv.lifeline))
            lp_bad.settimeout(2.0)
            self.assertEqual(lp_bad.recv(16), b"")
            lp_bad.close()

            lp_ok = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.addCleanup(lp_ok.close)
            lp_ok.connect(str(srv.lifeline))
            lp_ok.sendall(b"18765\n")
            self.assertEqual(srv.wait_mcp_port(timeout=2.0), 18765)
            self.assertEqual(len(srv._life_peers), 1)

        # _read_connect_host EOF, invalid, valid
        a, b = socket.socketpair()
        b.close()
        with self.assertRaises(MetadataIngressError):
            srv._read_connect_host(a)
        a.close()

        a, b = socket.socketpair()
        b.sendall(b"GET / HTTP/1.1\r\n\r\n")
        with self.assertRaises(MetadataIngressError):
            srv._read_connect_host(a)
        a.close()
        b.close()

        a, b = socket.socketpair()
        b.sendall(b"CONNECT oauth2.googleapis.com:443 HTTP/1.1\r\nHost: oauth2.googleapis.com:443\r\n\r\n")
        self.assertEqual(srv._read_connect_host(a), "oauth2.googleapis.com")
        a.close()
        b.close()

        # _handle_tunnel edge branches: cgroup not ready, peer inactive, unknown host, full TLS wrap
        a, b = socket.socketpair()
        srv._tunnel_slots.acquire()
        with patch.object(srv._cgroup_ready, "wait", return_value=False):
            srv._handle_tunnel(a)
        b.close()

        a, b = socket.socketpair()
        srv._tunnel_slots.acquire()
        @contextmanager
        def admit_inactive(*_a, **_kw):
            yield SimpleNamespace(active=lambda: False)
        with patch.object(sa, "admit_native_peer", side_effect=admit_inactive):
            srv._handle_tunnel(a)
        b.close()

        a, b = socket.socketpair()
        b.sendall(b"CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n")
        srv._tunnel_slots.acquire()
        @contextmanager
        def admit_ok(*_a, **_kw):
            yield SimpleNamespace(active=lambda: True)
        with patch.object(sa, "admit_native_peer", side_effect=admit_ok):
            srv._handle_tunnel(a)
        b.close()

        # Full TLS tunnel via _serve_metadata + semaphore saturation check
        with patch.object(sa, "admit_native_peer", side_effect=admit_ok):
            t_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            t_sock.connect(str(srv.connector))
            t_sock.sendall(b"CONNECT oauth2.googleapis.com:443 HTTP/1.1\r\nHost: oauth2.googleapis.com:443\r\n\r\n")
            resp_200 = t_sock.recv(128)
            self.assertIn(b"200 Connection established", resp_200)
            cctx = ssl.create_default_context(cafile=str(cert))
            cctx.minimum_version = ssl.TLSVersion.TLSv1_2
            cctx.check_hostname = False
            cctx.verify_mode = ssl.CERT_NONE
            with cctx.wrap_socket(t_sock, server_hostname="oauth2.googleapis.com") as tls_cli:
                tls_cli.sendall(b"GET /bad HTTP/1.1\r\nHost: oauth2.googleapis.com\r\n\r\n")
                self.assertIn(b"403", tls_cli.recv(256))

        # Semaphore full path in _serve_metadata. The tunnel above frees its slot in its own
        # thread, so wait for every slot: with one free, the connection would be served instead.
        acquired = [srv._tunnel_slots.acquire(timeout=5.0) for _ in range(8)]
        try:
            self.assertEqual(acquired, [True] * 8)
            with patch.object(srv, "_handle_tunnel") as served:
                sat = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.addCleanup(sat.close)
                sat.connect(str(srv.connector))
                sat.settimeout(2.0)
                self.assertEqual(sat.recv(16), b"")
            served.assert_not_called()
        finally:
            for got in acquired:
                if got:
                    srv._tunnel_slots.release()

        # _peek_route EOF, non-POST, valid
        a, b = socket.socketpair()
        b.close()
        self.assertEqual(srv._peek_route(a, "oauth2.googleapis.com"), (None, b""))
        a.close()

        # _handle_tls_request metadata admitted (TOKEN -> _observe_token_reply) and refused
        class FakeStream:
            def __init__(self, data: bytes):
                self._buf = bytearray(data)
                self.sent = bytearray()
            def settimeout(self, _t):
                pass
            def recv(self, n):
                out = bytes(self._buf[:n])
                del self._buf[:n]
                return out
            def sendall(self, data):
                self.sent.extend(data)

        tok_req = b"POST /token HTTP/1.1\r\nHost: oauth2.googleapis.com\r\nContent-Length: 2\r\n\r\n{}"
        fs_tok = FakeStream(tok_req)
        with (
            patch.object(sa, "read_inference_request", return_value=SimpleNamespace(authorization="", body=b"{}")),
            patch.object(sa, "exchange", return_value=b'{"access_token":"tok-secret","expires_in":120}'),
        ):
            srv._handle_tls_request(fs_tok, "oauth2.googleapis.com")
        self.assertIn(b"200 OK", bytes(fs_tok.sent))
        self.assertIn(b"tok-secret", gate.canaries())

        srv._observe_token_reply(b"{not-json")
        fs_denied = FakeStream(tok_req)
        with (
            patch.object(sa, "read_inference_request", return_value=SimpleNamespace(authorization="", body=b"{}")),
            patch.object(gate, "admit_metadata", return_value=False),
        ):
            srv._handle_tls_request(fs_denied, "oauth2.googleapis.com")
        self.assertIn(b"403", bytes(fs_denied.sent))

        # _handle_inference_call all branches (permit None, validation fail, deliver without claim_fn, exchange exc, fn call, 200 & 500)
        req_obj = SimpleNamespace(authorization="Bearer x", body=b"{}")
        fs_inf = FakeStream(b"")
        srv.set_turn(None, None)
        srv._handle_inference_call(fs_inf, req_obj)
        self.assertIn(b"403", bytes(fs_inf.sent))

        p_val = TurnPermit(expected_model="m1")
        srv.set_turn(p_val, None)
        fs_val = FakeStream(b"")
        with patch.object(sa, "validate_inference_request_body", side_effect=MetadataIngressError("bad")):
            srv._handle_inference_call(fs_val, req_obj)
        self.assertTrue(p_val.refused_validation)

        p_exc = TurnPermit(expected_model="m1")
        srv.set_turn(p_exc, None)
        fs_exc = FakeStream(b"")
        with (
            patch.object(sa, "validate_inference_request_body", return_value=(b"{}", 10)),
            patch.object(sa, "exchange_inference_sse", side_effect=lambda **kw: (kw["deliver"](lambda: None), (_ for _ in ()).throw(RuntimeError("net")))[1]),
        ):
            srv._handle_inference_call(fs_exc, req_obj)
        self.assertIsInstance(p_exc.claim_error, RuntimeError)

        base_r = dict(raw_sse=b"data: {}\n\n", prompt_tokens=1, candidates_tokens=1, thoughts_tokens=0, total_tokens=2, finish_reason="STOP", complete_200_sse=True)
        p_fn = TurnPermit(expected_model="m1")
        srv.set_turn(p_fn, lambda wc, send: send())
        fs_fn = FakeStream(b"")
        with (
            patch.object(sa, "validate_inference_request_body", return_value=(b"{}", 10)),
            patch.object(sa, "exchange_inference_sse", side_effect=lambda **kw: (kw["deliver"](lambda: None), InferenceForwardReceipt(status=200, saw_function_call=True, **base_r))[1]),
        ):
            srv._handle_inference_call(fs_fn, req_obj)
        self.assertIn(b"403", bytes(fs_fn.sent))

        p_200 = TurnPermit(expected_model="m1")
        srv.set_turn(p_200, None)
        stream_host = MetadataRoute.STREAM_GENERATE_CONTENT.value[0]
        stream_target = MetadataRoute.STREAM_GENERATE_CONTENT.value[2]
        fs_200 = FakeStream(b"POST " + stream_target + b" HTTP/1.1\r\nHost: " + stream_host.encode("ascii") + b"\r\n\r\n")
        with (
            patch.object(sa, "read_inference_request", return_value=req_obj),
            patch.object(sa, "validate_inference_request_body", return_value=(b"{}", 10)),
            patch.object(sa, "exchange_inference_sse", return_value=InferenceForwardReceipt(status=200, saw_function_call=False, **base_r)),
        ):
            srv._handle_tls_request(fs_200, stream_host)
        self.assertIn(b"text/event-stream", bytes(fs_200.sent))

        # _serve_lifeline & _serve_metadata TimeoutError continue + clean _stop exit, plus OSError exit when closed
        srv.close()
        srv._stop.clear()
        def timeout_then_stop():
            srv._stop.set()
            raise TimeoutError("poll timeout")
        with patch.object(srv, "_life_listener", SimpleNamespace(accept=timeout_then_stop)):
            srv._serve_lifeline()
        srv._stop.clear()
        with patch.object(srv, "_meta_listener", SimpleNamespace(accept=timeout_then_stop)):
            srv._serve_metadata()
        srv._stop.clear()
        srv._serve_lifeline()
        srv._serve_metadata()
        srv._stop.set()

        # _handle_tunnel: peer becomes inactive after TLS wrap (696->701) & TLS wrap OSError (698-699)
        a, b = socket.socketpair()
        b.sendall(b"CONNECT oauth2.googleapis.com:443 HTTP/1.1\r\nHost: oauth2.googleapis.com:443\r\n\r\n")
        b.close()
        srv._tunnel_slots.acquire()
        with patch.object(sa, "admit_native_peer", side_effect=admit_ok):
            srv._handle_tunnel(a)  # wrap_socket hits EOF -> OSError caught at 698-699

        a, b = socket.socketpair()
        b.sendall(b"CONNECT oauth2.googleapis.com:443 HTTP/1.1\r\nHost: oauth2.googleapis.com:443\r\n\r\n")
        srv._tunnel_slots.acquire()
        active_seq = iter([True, False])
        @contextmanager
        def admit_then_drop(*_a, **_kw):
            yield SimpleNamespace(active=lambda: next(active_seq))
        fake_tls_ctx = SimpleNamespace(wrap_socket=lambda conn, server_side=True: contextmanager(lambda: (yield conn))())
        with (
            patch.object(sa, "admit_native_peer", side_effect=admit_then_drop),
            patch.dict(srv._contexts, {"oauth2.googleapis.com": fake_tls_ctx}),
        ):
            srv._handle_tunnel(a)
        b.close()

        # _handle_tls_request non-TOKEN metadata route (731->733) and _observe_token_reply normal TTL (745->exit)
        lca_host = MetadataRoute.LOAD_CODE_ASSIST.value[0]
        lca_target = MetadataRoute.LOAD_CODE_ASSIST.value[2]
        fs_lca = FakeStream(b"POST " + lca_target + b" HTTP/1.1\r\nHost: " + lca_host.encode("ascii") + b"\r\n\r\n")
        with (
            patch.object(sa, "read_inference_request", return_value=SimpleNamespace(authorization="", body=b"{}")),
            patch.object(gate, "admit_metadata", return_value=True),
            patch.object(sa, "exchange", return_value=b'{"ok":true}'),
        ):
            srv._handle_tls_request(fs_lca, lca_host)
        self.assertIn(b"200 OK", bytes(fs_lca.sent))
        srv._observe_token_reply(b'{"access_token":"t2","expires_in":3600}')

        # _safe_remove_runtime_root missing dir + real dir
        sa._safe_remove_runtime_root(root / "does-not-exist")
        rt_rm = root / "rt-to-remove"
        rt_rm.mkdir(mode=0o700)
        (rt_rm / "acp_token.json").write_bytes(b"{}")
        sa._safe_remove_runtime_root(rt_rm)
        self.assertFalse(rt_rm.exists())

        # _LiveAgyProcessRunner init failure, success, new_session, run_turn, close idempotency
        home_r = root / "home-r"
        prof_r = root / "prof-r"
        (prof_r / "antigravity-acp").mkdir(parents=True, mode=0o700)
        (prof_r / "antigravity-acp" / "acp_token.json").write_bytes(b'{"refresh_token":"rt"}')
        snap = sa.GoogleProfileSnapshot("personal", "g1", "a" * 64, ("gemini-2.5-pro",), prof_r, "b" * 64)

        with (
            patch.object(sa, "_account_home", return_value=home_r),
            patch.object(sa, "ensure_verified_build", side_effect=RuntimeError("no build")),
            self.assertRaisesRegex(RuntimeError, "no build"),
        ):
            sa._LiveAgyProcessRunner(snap)

        fake_client = SimpleNamespace(
            initialize=lambda deadline: None,
            new_session=lambda deadline: "sid-1",
            set_model=lambda sid, m, deadline: None,
            prompt=lambda sid, txt, permit, deadline, cancel_event: (
                setattr(permit, "receipt", InferenceForwardReceipt(status=200, saw_function_call=False, **base_r)),
                sa.LiveAcpTurnResult(text="hi", receipt=permit.receipt),
            )[1],
        )
        fake_svc = SimpleNamespace(control_group=lambda: b"/cg", process=SimpleNamespace())
        @contextmanager
        def fake_run_svc(_ns):
            yield fake_svc

        with (
            patch.object(sa, "_account_home", return_value=home_r),
            patch.object(sa, "scratch_parent", return_value=root),
            patch.object(sa, "ensure_verified_build", return_value=SimpleNamespace(entrypoint=root / "par", digest="a" * 64)),
            patch.object(sa, "_mint_inference_cert", return_value=(cert, key)),
            patch.object(sa, "prepare_inference_namespace", return_value=SimpleNamespace()),
            patch.object(sa, "_run_service", side_effect=fake_run_svc),
            patch.object(sa._InferenceForwardServer, "wait_mcp_port", return_value=18765),
            patch.object(sa, "LiveAcpClient", return_value=fake_client),
        ):
            runner = sa._LiveAgyProcessRunner(snap)
            self.assertEqual(runner.new_session(deadline=time.monotonic() + 5), "sid-1")
            got_receipts = []
            res = runner.run_turn(
                session_id="sid-1", model="gemini-2.5-pro", prompt_text="hi",
                deadline=time.monotonic() + 5, cancel_event=threading.Event(),
                claim_budget=None, on_receipt=got_receipts.append,
            )
            self.assertEqual(res.text, "hi")
            self.assertEqual(len(got_receipts), 1)
            runner.close()
            runner.close()  # idempotent

    def test_broker_connection_loader_and_adapter_edge_branches(self):
        from tempfile import TemporaryDirectory
        from oc_google import registration as _reg, session_adapter as sa
        from oc_openai import session_relay
        from oc_openai.session_broker import SessionPolicy, _SessionJob
        from oc_providers.contracts import InstancePreflight, ProviderInstanceSpec, ReadinessState, SelectionState
        from oc_providers.launch_limits import BudgetExceededError, ProviderIntegrityError
        from oc_providers.ordinary_holds import (
            OrdinaryHoldActiveError,
            OrdinaryHoldError,
            OrdinaryHoldLockBusyError,
            OrdinaryHoldStore,
            PendingWriteDirSyncError,
        )

        root = Path(self.enterContext(TemporaryDirectory()))
        root.chmod(0o700)
        snap = sa.GoogleProfileSnapshot("personal", "g1", "a" * 64, ("gemini-2.5-pro",), root, "b" * 64)

        # _default_status_check & _GoogleSlotConnection retry/busy/unavail/sticky-retired
        with patch.object(sa.RegistrationJournal, "status", return_value=None):
            self.assertIsNone(sa._default_status_check("personal"))

        conn_busy = sa._GoogleSlotConnection(snap, status_checker=lambda _l: (_ for _ in ()).throw(_reg.RegistrationBusy("b")))
        with patch.object(sa.time, "sleep"), self.assertRaises(sa.OpenAIConnectionError):
            conn_busy.require_active(None)
        with self.assertRaises(sa.OpenAIConnectionError):
            conn_busy.require_active(None)  # sticky retired

        conn_err = sa._GoogleSlotConnection(snap, status_checker=lambda _l: (_ for _ in ()).throw(_reg.RegistrationUnavailable("u")))
        self.assertIsNone(conn_err._read_status_bounded())

        # Broker edge paths
        job = _SessionJob(root / "slot", "inc_" + "a" * 32)
        (root / "slot").mkdir(mode=0o700)
        job.prepare(config_payload=None)
        job.activate()
        store = OrdinaryHoldStore(root / "hold-state", "google", sandbox_root=root / "sb")
        (root / "hold-state").mkdir(mode=0o700)
        broker = sa.GoogleTextSessionBroker(
            snapshot=snap,
            runner_factory=lambda _s: SimpleNamespace(new_session=lambda deadline: "s1", close=lambda: None),
            socket_path=job.provider_socket,
            relay_proof=job.relay_proof,
            worker_token="tok",
            lease=job.lease,
            connection=sa._GoogleSlotConnection(snap, status_checker=lambda _l: sa._SnapshotRegStatus("g1", _reg.Phase.COLD_RETIREMENT_OBSERVED, "a" * 64)),
            binding=snap,
            models=("gemini-2.5-pro",),
            profile_label="personal",
            expected_port=8401,
            policy=SessionPolicy(
                ordinary_hold_store=store,
                account_key="b" * 64,
                hold_on_ambiguity=False,
            ),
        )
        self.addCleanup(broker.close)

        # _check_active_peer_disconnect with cancel already set
        ev_set = threading.Event()
        ev_set.set()
        s_a, s_b = socket.socketpair()
        self.addCleanup(s_a.close)
        self.addCleanup(s_b.close)
        broker._active_turn_peer = (s_a, ev_set)
        self.assertTrue(broker._check_active_peer_disconnect())
        broker._active_turn_peer = None

        # _watch_revocation exits immediately if _generic_revoked is True, and skips reg check when now < next_reg_check
        broker._generic_revoked = True
        broker._watch_revocation()
        broker._generic_revoked = False
        mono = iter([10.0, 10.01, 10.02])
        waits = [0]
        def stop_on_second_wait(_t):
            waits[0] += 1
            if waits[0] >= 2:
                broker._stopped.set()
        with (
            patch.object(sa.time, "monotonic", side_effect=lambda: next(mono, 10.03)),
            patch.object(broker._stopped, "wait", side_effect=stop_on_second_wait),
            patch.object(broker, "_binding_or_profile_is_retired", return_value=False),
        ):
            broker._watch_revocation()
        broker._stopped.clear()

        # _acquire_turn_slot timeout and exception-before-decrement
        with patch.object(broker, "_turn_lock", SimpleNamespace(acquire=lambda **_kw: False, release=lambda: None)), \
                self.assertRaisesRegex(sa.RequestRefused, "Timed out"):
            with broker._acquire_turn_slot():
                pass
        def fail_acquire(**_kw):
            raise RuntimeError("boom")
        with patch.object(broker, "_turn_lock", SimpleNamespace(acquire=fail_acquire, release=lambda: None)), \
                self.assertRaisesRegex(RuntimeError, "boom"):
            with broker._acquire_turn_slot():
                pass
        self.assertEqual(broker._waiter_count(), 0)

        # _recheck_after_acquire closed + OpenAIConnectionError
        broker._slot_closed = True
        with self.assertRaisesRegex(sa.RequestRefused, "no longer active"):
            broker._recheck_after_acquire(s_a)
        broker._slot_closed = False
        with (
            patch.object(broker._connection, "require_active", side_effect=sa.OpenAIConnectionError("gone")),
            patch.object(broker, "_trigger_revocation"),
            self.assertRaisesRegex(sa.RequestRefused, "disconnected"),
        ):
            broker._recheck_after_acquire(s_a)

        # _settle_google_durable_hold edges: no store, empty op_id, lock busy (hold + non-hold), OrdinaryHoldError
        saved_store = broker._ordinary_hold_store
        broker._ordinary_hold_store = None
        broker._settle_google_durable_hold("m1", sa._LocalClaim(1, 1, 2, "op1"), "ok", None)
        broker._ordinary_hold_store = saved_store
        broker._settle_google_durable_hold("m1", sa._LocalClaim(1, 1, 2, ""), "ok", None)
        with (
            patch.object(store, "settle_pending_send", side_effect=OrdinaryHoldLockBusyError("busy")),
            patch.object(broker, "_fail_closed_durable_settlement") as fc,
        ):
            broker._settle_google_durable_hold("m1", sa._LocalClaim(1, 1, 2, "op1"), "overage_hold", (1, 1))
            fc.assert_called_once()
        with patch.object(store, "settle_pending_send", side_effect=OrdinaryHoldLockBusyError("busy")):
            broker._settle_google_durable_hold("m1", sa._LocalClaim(1, 1, 2, "op2"), "ok", (1, 1))
            self.assertIn("op2", broker._pending_removals)
        with (
            patch.object(store, "settle_pending_send", side_effect=OrdinaryHoldError("err", "bad")),
            patch.object(broker, "_fail_closed_durable_settlement") as fc2,
        ):
            broker._settle_google_durable_hold("m1", sa._LocalClaim(1, 1, 2, "op3"), "ok", (1, 1))
            fc2.assert_called_once()

        # _open_turn_session reuse, _claim_google_budget without store, _rollback_google_pending, _record_google_pending
        broker._main_session_id = "existing-sid"
        self.assertEqual(broker._open_turn_session(SimpleNamespace(), sa._ParsedGoogleRequest(route="responses"), True, 0.0), "existing-sid")
        broker._ordinary_hold_store = None
        c_nostore = broker._claim_google_budget({}, wc_in=5, op_id="op")
        self.assertTrue(c_nostore.claim_id)
        broker._ordinary_hold_store = saved_store

        with (
            patch.object(store, "remove_pending_send_locked", side_effect=OSError("rm fail")),
            patch.object(broker, "_latch_in_memory_hold"),
        ):
            broker._rollback_google_pending({}, sa._LocalClaim(1, 1, 2, "op4"), object(), PendingWriteDirSyncError("sync"))
            self.assertIn("op4", broker._pending_removals)
        with patch.object(broker, "_budget", SimpleNamespace()), patch.object(broker, "_latch_in_memory_hold"):
            broker._rollback_google_pending({}, sa._LocalClaim(1, 1, 2, ""), None, RuntimeError("e"))

        with (
            patch.object(store, "record_pending_send_locked", side_effect=OrdinaryHoldError("rec_err", "msg")),
            patch.object(broker, "_rollback_google_pending"),
            self.assertRaises(OrdinaryHoldActiveError),
        ):
            broker._record_google_pending("m1", {}, sa._LocalClaim(1, 1, 2, "op5"), object())

        # _google_write_fence no-store + exceptions
        broker._ordinary_hold_store = None
        with broker._google_write_fence({"acct": None}):
            pass
        broker._ordinary_hold_store = saved_store
        for exc_type in (OrdinaryHoldLockBusyError("b"), OrdinaryHoldActiveError("h", "m")):
            with patch.object(store, "write_fence", side_effect=exc_type), self.assertRaises(type(exc_type)):
                with broker._google_write_fence({"acct": None}):
                    pass
        with (
            patch.object(store, "write_fence", side_effect=OrdinaryHoldError("code", "msg")),
            patch.object(broker, "_latch_in_memory_hold"),
            self.assertRaises(OrdinaryHoldActiveError),
        ):
            with broker._google_write_fence({"acct": None}):
                pass

        # _abort_ended_turn_claim & _claim_and_deliver_turn edges
        with patch.object(store, "remove_pending_send_locked", side_effect=OSError("fail")):
            broker._abort_ended_turn_claim({}, sa._LocalClaim(1, 1, 2, "op6"), object())
            self.assertIn("op6", broker._pending_removals)
        with patch.object(broker, "_budget", SimpleNamespace()):
            broker._abort_ended_turn_claim({}, sa._LocalClaim(1, 1, 2, ""), None)

        ended_turn = sa._GoogleTurnLifecycle()
        ended_turn.ended = True
        with self.assertRaisesRegex(sa.RequestRefused, "turn ended"):
            broker._claim_and_deliver_turn(s_a, "m1", {}, ended_turn, 5)

        t_mid = sa._GoogleTurnLifecycle()
        @contextmanager
        def end_inside_fence(_wctx):
            t_mid.ended = True
            yield
        with (
            patch.object(broker, "_recheck_after_acquire"),
            patch.object(broker, "_google_write_fence", side_effect=end_inside_fence),
            self.assertRaisesRegex(sa.RequestRefused, "turn ended"),
        ):
            broker._claim_and_deliver_turn(s_a, "m1", {}, t_mid, 5)

        t_ok = sa._GoogleTurnLifecycle()
        sent_flag = []
        broker._ordinary_hold_store = None
        with patch.object(broker, "_recheck_after_acquire"):
            broker._claim_and_deliver_turn(s_a, "m1", {}, t_ok, 5, send=lambda: sent_flag.append(True))
        self.assertEqual(sent_flag, [True])
        broker._ordinary_hold_store = saved_store

        # _execute_turn exception branches (OrdinaryHoldLockBusyError, OrdinaryHoldActiveError, coded BaseException)
        parsed_turn = sa._ParsedGoogleRequest(route="responses", model="gemini-2.5-pro", newest_text="hi")
        for exc_obj, expect_type in (
            (OrdinaryHoldLockBusyError("busy"), OrdinaryHoldLockBusyError),
            (OrdinaryHoldActiveError("held", "m"), OrdinaryHoldActiveError),
            (sa._LocalBudgetError("code", "msg"), sa._LocalBudgetError),
        ):
            with (
                patch.object(broker, "_recheck_after_acquire"),
                patch.object(broker, "_ensure_runner", side_effect=exc_obj),
                self.assertRaises(expect_type),
            ):
                broker._execute_turn(s_a, parsed_turn, threading.Event())
        @contextmanager
        def nondict_attempt(**_kw):
            yield None
        with (
            patch.object(broker._budget, "attempt", side_effect=nondict_attempt),
            patch.object(broker, "_recheck_after_acquire"),
            patch.object(broker, "_ensure_runner", side_effect=OrdinaryHoldLockBusyError("busy")),
            self.assertRaises(OrdinaryHoldLockBusyError),
        ):
            broker._execute_turn(s_a, parsed_turn, threading.Event())

        # _format_peer_exception all branches
        self.assertIn(b"recover-hold", broker._format_peer_exception(OrdinaryHoldActiveError("overage_hold", "m")))
        self.assertIn(b"503", broker._format_peer_exception(OrdinaryHoldLockBusyError("busy")))
        self.assertIn(b"400", broker._format_peer_exception(OrdinaryHoldError("err", "m")))
        self.assertIn(b"400", broker._format_peer_exception(ProviderIntegrityError("pi", "bad")))
        self.assertIn(
            b"429",
            broker._format_peer_exception(
                BudgetExceededError("rate", http_status=429, scope_label="google/personal", used=10, limit=10, retry_after=5)
            ),
        )
        self.assertIn(
            b"400",
            broker._format_peer_exception(
                BudgetExceededError("cap", http_status=400, scope_label="google/personal", used=10, limit=10)
            ),
        )

        # _handle_peer raw=None and GET /v1/models
        p1, p2 = socket.socketpair()
        self.addCleanup(p2.close)
        with patch.object(broker, "_read_peer_request", return_value=None):
            broker._handle_peer(p1)
        p3, p4 = socket.socketpair()
        self.addCleanup(p4.close)
        models_req = b"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1:8401\r\nAuthorization: Bearer tok\r\n\r\n"
        with patch.object(broker, "_read_peer_request", return_value=models_req):
            broker._handle_peer(p3)
        self.assertIn(b"gemini-2.5-pro", p4.recv(4096))

        # _default_profile_loader skipping non-ready, busy, empty-models, and returning ready snapshot
        inv = _reg.LabelInventory(valid=("a", "b", "c", "d"), unsafe_positions=(), resumable_disconnects=())
        statuses = iter([
            None,
            _reg.RegistrationBusy("busy"),
            _reg.RegistrationStatus("c", "r", "g", _reg.Phase.COLD_RETIREMENT_OBSERVED, sa.pinned_build_digest(), "b" * 64),
            _reg.RegistrationStatus("d", "r2", "g2", _reg.Phase.COLD_RETIREMENT_OBSERVED, sa.pinned_build_digest(), "b" * 64),
        ])
        cats = iter([SimpleNamespace(models=()), SimpleNamespace(models=("gemini-2.5-pro",))])
        def next_status(self_j):
            val = next(statuses)
            if isinstance(val, BaseException):
                raise val
            return val
        with (
            patch.object(sa.RegistrationJournal, "list_labels", return_value=inv),
            patch.object(sa, "_account_home", return_value=root),
            patch.object(sa.RegistrationJournal, "status", next_status),
            patch.object(sa.RegistrationJournal, "read_historical_catalog", side_effect=lambda *a, **kw: next(cats)),
        ):
            loaded_profs = sa._default_profile_loader()
            self.assertEqual(list(loaded_profs), ["d"])

        # _active_clients & _build_slot_handle relay_args
        self.assertFalse(sa._active_clients(broker))
        spec_g = ProviderInstanceSpec(kind="google", label="personal", enabled=True, auth_mode="subscription")
        pf_ready = InstancePreflight(spec=spec_g, readiness=ReadinessState.READY, models=("gemini-2.5-pro",), handle=snap)
        handle = sa._build_slot_handle(pf_ready, 0, 8401, job, broker, sa._SlotReleaseGate())
        with patch.object(sa, "_build_relay_args", return_value=["--arg"]):
            self.assertEqual(handle.build_relay_args({}), ["--arg"])

        # GoogleSessionAdapter edge paths
        adapter_err = sa.GoogleSessionAdapter(
            profile_loader=lambda: (_ for _ in ()).throw(_reg.RegistrationUnavailable("err")),
            hold_state_dir=root / "hold-state",
        )
        self.assertIsNone(adapter_err.active_label())
        self.assertEqual(adapter_err.selection_state().state, SelectionState.UNSET)
        self.assertEqual(adapter_err.discover_instances(), ())
        self.assertEqual(adapter_err.preflight_instance(spec_g).readiness, ReadinessState.NEEDS_VERIFY)

        adapter_ok = sa.GoogleSessionAdapter(
            profile_loader=lambda: {"personal": snap},
            expected_build_digest=lambda: "a" * 64,
            hold_state_dir=root / "hold-state",
        )
        self.assertEqual(adapter_ok.selection_state().state, SelectionState.SELECTED)
        self.assertEqual(
            adapter_ok.preflight_instance(ProviderInstanceSpec(kind="google", label="personal", enabled=False, auth_mode="subscription")).readiness,
            ReadinessState.UNQUALIFIED,
        )
        self.assertEqual(
            adapter_ok.preflight_instance(ProviderInstanceSpec(kind="google", label="other", enabled=True, auth_mode="subscription")).readiness,
            ReadinessState.DISCONNECTED,
        )
        adapter_bad_dig = sa.GoogleSessionAdapter(
            profile_loader=lambda: {"personal": snap},
            expected_build_digest=lambda: "f" * 64,
            hold_state_dir=root / "hold-state",
        )
        self.assertEqual(adapter_bad_dig.preflight_instance(spec_g).readiness, ReadinessState.NEEDS_VERIFY)

        with patch.object(sa.OrdinaryHoldStore, "inspect_account", side_effect=OrdinaryHoldLockBusyError("busy")):
            self.assertEqual(adapter_ok._inspect_ordinary_hold(spec_g, "b" * 64).readiness, ReadinessState.NEEDS_VERIFY)
        with patch.object(
            sa.OrdinaryHoldStore,
            "inspect_account",
            return_value=SimpleNamespace(held=True, recoverable=False, reason="hold_store_untrusted", digest="d", detail="x"),
        ):
            pf_untrusted = adapter_ok._inspect_ordinary_hold(spec_g, "b" * 64)
            self.assertIn("inspect permissions", pf_untrusted.ordinary_hold.detail)

        # _resolve_slot_hold, _open_slot_impl, open_discovery_slot
        self.assertEqual(adapter_ok._resolve_slot_hold(snap, discovery_only=True, request_budget=None), (None, None))
        with patch.object(sa.OrdinaryHoldStore, "inspect_account", side_effect=OrdinaryHoldLockBusyError("busy")), \
                self.assertRaises(ProviderIntegrityError):
            adapter_ok._resolve_slot_hold(snap, discovery_only=False, request_budget=sa._DefaultLaunchBudget())
        with patch.object(
            sa.OrdinaryHoldStore, "inspect_account", return_value=SimpleNamespace(held=True, reason="overage_hold"),
        ), self.assertRaises(ProviderIntegrityError):
            adapter_ok._resolve_slot_hold(snap, discovery_only=False, request_budget=sa._DefaultLaunchBudget())

        with self.assertRaises(ProviderIntegrityError):
            with adapter_ok.open_discovery_slot(
                InstancePreflight(spec=spec_g, readiness=ReadinessState.DISCONNECTED),
                slot_index=0, slot_root=root / "dslot", port=8401, worker_token="tok",
                acknowledged_exposure_digest=None, on_revoke=lambda _i: None,
            ):
                pass

        # open_discovery_slot + _snapshot_status returning None + broker is None on init error + release denied
        with adapter_ok.open_discovery_slot(
            pf_ready, slot_index=0, slot_root=root / "dslot-ok", port=8401, worker_token="tok",
            acknowledged_exposure_digest=None, on_revoke=lambda _i: None,
        ) as disc_handle:
            self.assertEqual(disc_handle.port, 8401)
            disc_handle.deny_lease_release()
            with patch.object(adapter_ok, "_safe_load_profiles", return_value=({}, True)):
                self.assertIsNone(disc_handle.broker._connection._status_checker("personal"))

        with (
            patch.object(sa, "GoogleTextSessionBroker", side_effect=RuntimeError("broker init boom")),
            self.assertRaisesRegex(RuntimeError, "broker init boom"),
        ):
            with adapter_ok.open_discovery_slot(
                pf_ready, slot_index=0, slot_root=root / "dslot-fail", port=8401, worker_token="tok",
                acknowledged_exposure_digest=None, on_revoke=lambda _i: None,
            ):
                pass

        # A hold that cannot be saved: the live lock goes first, so that another start sees the unsettled send.
        order: list[str] = []
        live_lock = SimpleNamespace(active=True, release_without_unlink=lambda: order.append("live lock"))
        with (
            patch.object(broker, "_live_lock", live_lock),
            patch.object(broker, "_retire_runner", side_effect=lambda: order.append("runner")),
        ):
            broker._fail_closed_durable_settlement("hold_store_untrusted")
        self.assertEqual(order, ["live lock", "runner"])
        self.assertTrue(broker._revoked.is_set())

    def test_preflight_marks_revoked_attempted_and_tampered_siblings_unready_until_reconnected(self):
        from oc_google import registration as reg, session_adapter as sa

        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "google-state"
            state_dir.mkdir(mode=0o700)
            acct_key = "a" * 64
            gen_old = "1" * 32
            gen_new = "2" * 32
            spec_old = ProviderInstanceSpec(kind="google", label="work", enabled=True, auth_mode="subscription")
            spec_new = ProviderInstanceSpec(kind="google", label="personal", enabled=True, auth_mode="subscription")
            snaps = {
                "work": sa.GoogleProfileSnapshot(
                    label="work", generation=gen_old, build_digest="d" * 64,
                    models=("gemini-2.5-flash",), profile_dir=state_dir / "profiles" / gen_old,
                    account_hold_key=acct_key, record_mtime_ns=100,
                ),
                "personal": sa.GoogleProfileSnapshot(
                    label="personal", generation=gen_new, build_digest="d" * 64,
                    models=("gemini-2.5-flash",), profile_dir=state_dir / "profiles" / gen_new,
                    account_hold_key=acct_key, record_mtime_ns=100,
                ),
            }
            adapter = sa.GoogleSessionAdapter(
                profile_loader=lambda: snaps,
                expected_build_digest=lambda: "d" * 64,
                hold_state_dir=state_dir,
            )

            # Initially both READY
            self.assertIs(adapter.preflight_instance(spec_old).readiness, ReadinessState.READY)

            # Attempted revocation marks sibling NEEDS_VERIFY ("may need sign in again")
            reg.record_account_revocation(
                acct_key, state="attempted", trigger_label="personal",
                extra_generations=(gen_old,), state_root=state_dir,
            )
            pf_att = adapter.preflight_instance(spec_old)
            self.assertIs(pf_att.readiness, ReadinessState.NEEDS_VERIFY)
            self.assertIn("may need sign in again", pf_att.route_policy)

            # Finalized revocation marks sibling NEEDS_VERIFY ("sign in again")
            reg.record_account_revocation(
                acct_key, state="revoked", trigger_label="personal",
                extra_generations=(gen_old,), state_root=state_dir,
            )
            pf_rev = adapter.preflight_instance(spec_old)
            self.assertIs(pf_rev.readiness, ReadinessState.NEEDS_VERIFY)
            self.assertIn("sign in again", pf_rev.route_policy)

            # Freshly reconnected generation becomes READY while older sibling stays NEEDS_VERIFY
            reg.mark_generation_fresh(acct_key, gen_new, state_root=state_dir)
            self.assertIs(adapter.preflight_instance(spec_new).readiness, ReadinessState.READY)
            self.assertIs(adapter.preflight_instance(spec_old).readiness, ReadinessState.NEEDS_VERIFY)

            # Tampered revocation marker fails closed with NEEDS_VERIFY
            rev_file = state_dir / "revoked-accounts" / f"{acct_key}.json"
            rev_file.write_text("{corrupt", encoding="ascii")
            pf_bad = adapter.preflight_instance(spec_new)
            self.assertIs(pf_bad.readiness, ReadinessState.NEEDS_VERIFY)
            self.assertIn("inspection", pf_bad.route_policy)

            # Hold check precedes revocation check (consistent with status_report order)
            from oc_providers.ordinary_holds import OrdinaryHoldRecord, OrdinaryHoldStore
            store = OrdinaryHoldStore(state_dir, "google", sandbox_root=Path(tmp) / "sb")
            store.load_or_create_scope_key()
            live = store.acquire_live_slot(acct_key)
            store.settle_pending_send(
                acct_key,
                operation_id="2" * 32,
                settlement_outcome="overage_hold",
                hold_on_ambiguity=False,
                hold_record=OrdinaryHoldRecord(
                    provider="google", account_key=acct_key, reason="overage_hold",
                    created_at_unix=1_760_000_000, launch_id="1" * 32, slot_live_id=live.slot_live_id,
                    operation_id="2" * 32, model="gemini-2.5-flash", worst_case_input=10,
                    worst_case_output=10, worst_case_units=20, observed_input=10,
                    observed_output=30, consecutive_missing_usage=0,
                ),
            )
            store.release_live_slot_clean(live)
            pf_held = adapter.preflight_instance(spec_new)
            self.assertIs(pf_held.readiness, ReadinessState.HELD)

    def test_malformed_sse_forwarder_refusal_and_settlement_policy(self):
        import secrets
        import shutil
        import struct
        import oc_google.session_adapter as sa
        from oc_google.live_acp_client import AcpUpstreamError, LiveAcpTurnResult, _verify_turn_receipt
        from oc_google.metadata_destination import InferenceForwardReceipt, parse_inference_sse_receipt
        from oc_google.metadata_ingress import InferenceGateState, TurnPermit
        from oc_google.session_adapter import GoogleProfileSnapshot, GoogleTextSessionBroker, _InferenceForwardServer
        from oc_openai import session_relay
        from oc_openai.session_broker import SessionPolicy
        from oc_providers.launch_limits import LaunchBudgetCoordinator
        from oc_providers.ordinary_holds import OrdinaryHoldStore

        # 1. _verify_turn_receipt raises AcpUpstreamError (never AcpToolFaultError) on saw_malformed_frame.
        p_bad = TurnPermit(expected_model="gemini-2.5-pro")
        p_bad.receipt = parse_inference_sse_receipt(
            200,
            b'data: {"dup":1,"dup":2,"response":{"candidates":[{"content":{"role":"model","parts":['
            b'{"functionCall":{"name":"mcp_oc_read","args":{}}}]}}]}}\r\n\r\n'
            b'data: {"response":{"candidates":[{"finishReason":"STOP"}],'
            b'"usageMetadata":{"promptTokenCount":10,"candidatesTokenCount":4}}}\r\n\r\n',
        )
        self.assertTrue(p_bad.receipt.saw_malformed_frame)
        self.assertFalse(p_bad.receipt.complete_200_sse)
        with self.assertRaisesRegex(AcpUpstreamError, "malformed SSE frame"):
            _verify_turn_receipt(p_bad)

        # 2. _InferenceForwardServer refuses forwarding ANY raw_sse bytes on saw_malformed_frame or incomplete 200 SSE.
        root = Path(tempfile.mkdtemp(prefix="oc-g-1br10-"))
        self.addCleanup(shutil.rmtree, root, True)
        sock_dir = root / "sock"
        sock_dir.mkdir(mode=0o700)
        with patch.object(sa.ssl, "SSLContext"):
            srv = _InferenceForwardServer(
                sock_dir=sock_dir, cert=root / "c.pem", key=root / "k.pem", gate=InferenceGateState(),
            )
        self.addCleanup(srv.close)

        class _BufStream:
            def __init__(self):
                self.sent = bytearray()

            def sendall(self, data: bytes) -> None:
                self.sent.extend(data)

        req_obj = SimpleNamespace(authorization=b"Bearer tok", body=b"{}")
        for label, receipt in (
            ("malformed_with_stop", p_bad.receipt),
            (
                "incomplete_200",
                InferenceForwardReceipt(
                    status=200, raw_sse=b'data: {"response":{"candidates":[{"content":{"parts":[{"text":"partial"}]}}]}}\r\n\r\n',
                    complete_200_sse=False, finish_reason=None,
                    prompt_tokens=None, candidates_tokens=None, thoughts_tokens=None, total_tokens=None,
                    saw_function_call=False, saw_malformed_frame=False,
                ),
            ),
        ):
            with self.subTest(forwarder_refuse=label):
                permit = TurnPermit(expected_model="gemini-2.5-pro")
                srv.set_turn(permit, lambda _wc, send: send())
                stream = _BufStream()
                with (
                    patch.object(sa, "validate_inference_request_body", return_value=(b"{}", 10)),
                    patch.object(
                        sa, "exchange_inference_sse",
                        side_effect=lambda **kw: (kw["deliver"](lambda: None), receipt)[1],
                    ),
                ):
                    srv._handle_inference_call(stream, req_obj)
                raw_out = bytes(stream.sent)
                self.assertTrue(raw_out.startswith(b"HTTP/1.1 403 "))
                self.assertNotIn(b"mcp_oc_read", raw_out)
                self.assertNotIn(b"partial", raw_out)
                self.assertIs(permit.receipt, receipt)

        # 2b. _InferenceForwardServer forwards ONLY receipt.canonical_sse (never raw_sse) on clean HTTP 200 SSE.
        p_canon = TurnPermit(expected_model="gemini-2.5-pro")
        srv.set_turn(p_canon, lambda _wc, send: send())
        canon_receipt = parse_inference_sse_receipt(
            200,
            b'data: {"Response":{"candidates":[{"content":{"parts":[{"functionCall":{"name":"n","args":{}}}]}}]}}\r\n\r\n'
            b'data: {"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"hi /home/app"}]},'
            b'"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":5,"candidatesTokenCount":2,"totalTokenCount":7},'
            b'"traceId":"dropped-meta"}}\r\n\r\n',
        )
        stream_canon = _BufStream()
        with (
            patch.object(sa, "validate_inference_request_body", return_value=(b"{}", 10)),
            patch.object(
                sa, "exchange_inference_sse",
                side_effect=lambda **kw: (kw["deliver"](lambda: None), canon_receipt)[1],
            ),
        ):
            srv._handle_inference_call(stream_canon, req_obj)
        out_canon = bytes(stream_canon.sent)
        self.assertTrue(out_canon.startswith(b"HTTP/1.1 200 OK\r\n"))
        self.assertIn(b"hi /home/app", out_canon)
        self.assertNotIn(b"Response", out_canon)
        self.assertNotIn(b"functionCall", out_canon)
        self.assertNotIn(b"dropped-meta", out_canon)

        # 3. End-to-end broker settlement & durable hold policy across all 3 malformed-frame cases.
        def _run_broker_scenario(
            *, receipts: list[InferenceForwardReceipt | None], hold_on_ambiguity: bool = False,
            wc_in: int = 500, max_usage: int = 2_000_000,
        ):
            sdir = root / f"scen-{secrets.token_hex(4)}"
            sdir.mkdir(mode=0o700)
            hold_dir = sdir / "holds"
            hold_dir.mkdir(mode=0o700)
            store = OrdinaryHoldStore(hold_dir, "google", sandbox_root=sdir / "sandbox")
            store.load_or_create_scope_key()
            acct_key = "a" * 64
            snap = GoogleProfileSnapshot(
                label="personal", generation="g1", build_digest="b" * 64,
                models=("gemini-2.5-pro",), profile_dir=sdir / "prof", account_hold_key=acct_key,
            )
            coord = LaunchBudgetCoordinator(max_total_requests=20, max_total_usage_tokens=max_usage)
            budget = coord.budget_for("google:personal", "Google (personal)", max_requests=20, max_usage_tokens=max_usage)
            idx = {"n": 0}
            retired = {"n": 0}

            class _Runner:
                def new_session(self, *, deadline):
                    del deadline
                    return "sid-1"

                def run_turn(self, *, session_id, model, prompt_text, deadline, cancel_event, claim_budget, on_receipt=None):
                    del session_id, model, prompt_text, deadline, cancel_event
                    claim_budget(wc_in)
                    rec = receipts[idx["n"]]
                    idx["n"] += 1
                    if on_receipt is not None and rec is not None:
                        on_receipt(rec)
                    if rec is not None and (rec.saw_malformed_frame or not rec.complete_200_sse):
                        raise AcpUpstreamError("Upstream response did not complete cleanly")
                    return LiveAcpTurnResult(text="clean-ok", receipt=rec)

                def close(self):
                    retired["n"] += 1

            conn = SimpleNamespace(require_active=lambda _b: None)
            lease = SimpleNamespace(active=lambda: True, status=lambda: "active")
            broker = GoogleTextSessionBroker(
                socket_path=sdir / "broker.sock",
                relay_proof=b"p" * 32,
                worker_token="tok-1",
                lease=lease,
                connection=conn,
                binding=SimpleNamespace(),
                models=("gemini-2.5-pro",),
                profile_label="personal",
                snapshot=snap,
                runner_factory=lambda _s: _Runner(),
                expected_port=41000,
                policy=SessionPolicy(
                    request_budget=budget,
                    ordinary_hold_store=store,
                    account_key=acct_key,
                    launch_id="c" * 32,
                    hold_on_ambiguity=hold_on_ambiguity,
                ),
            )
            self.addCleanup(broker.close)
            broker.start()
            responses: list[bytes] = []
            for turn_i in range(len(receipts)):
                body = json.dumps({
                    "model": "gemini-2.5-pro", "stream": True,
                    "input": [{"role": "user", "content": f"hello {turn_i}"}],
                }).encode("utf-8")
                req = (
                    b"POST /v1/responses HTTP/1.1\r\n"
                    b"Host: 127.0.0.1:41000\r\n"
                    b"Authorization: Bearer tok-1\r\n"
                    b"Content-Type: application/json\r\n"
                    + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                    + body
                )
                c_sock, s_sock = socket.socketpair()
                t = threading.Thread(target=broker._handle_peer, args=(s_sock,), daemon=True)
                t.start()
                c_sock.sendall(session_relay.relay.PROOF_PREFIX + (b"p" * 32) + struct.pack("!I", len(req)) + req)
                buf = bytearray()
                while True:
                    chunk = c_sock.recv(4096)
                    if not chunk:
                        break
                    buf.extend(chunk)
                c_sock.close()
                t.join(timeout=5.0)
                responses.append(bytes(buf))
            return responses, budget, store, acct_key, broker, retired["n"]

        # Case A: Malformed frame + clean STOP + valid usage -> settle actual spend, no lasting hold, next turn succeeds!
        r_bad_known = InferenceForwardReceipt(
            status=200, raw_sse=b"", complete_200_sse=False, finish_reason="STOP",
            prompt_tokens=30, candidates_tokens=10, thoughts_tokens=5, total_tokens=45,
            saw_function_call=False, saw_malformed_frame=True,
        )
        r_clean = InferenceForwardReceipt(
            status=200, raw_sse=b"", complete_200_sse=True, finish_reason="STOP",
            prompt_tokens=20, candidates_tokens=5, thoughts_tokens=0, total_tokens=25,
            saw_function_call=False, saw_malformed_frame=False,
        )
        resps_a, bud_a, store_a, key_a, brk_a, ret_a = _run_broker_scenario(receipts=[r_bad_known, r_clean])
        self.assertIn(b"google_turn_failed", resps_a[0])
        self.assertIn(b"clean-ok", resps_a[1])
        self.assertEqual(brk_a._consecutive_tool_faults, 0)
        self.assertGreaterEqual(ret_a, 1)
        self.assertEqual(bud_a._usage_used, 45 + 25)
        self.assertFalse(store_a.inspect_account(key_a).held)

        # Case A2: Malformed frame + clean STOP + overage usage still latches overage_hold!
        r_bad_over = InferenceForwardReceipt(
            status=200, raw_sse=b"", complete_200_sse=False, finish_reason="STOP",
            prompt_tokens=999, candidates_tokens=10, thoughts_tokens=0, total_tokens=1009,
            saw_function_call=False, saw_malformed_frame=True,
        )
        resps_over, _bud_o, store_o, key_o, _brk_o, _ret_o = _run_broker_scenario(receipts=[r_bad_over], wc_in=500)
        self.assertIn(b"google_turn_failed", resps_over[0])
        self.assertEqual(store_o.inspect_account(key_o).reason, "overage_hold")

        # Case B: Malformed frame + clean STOP + NO usage -> charges worst case + increments missing-usage streak (3 -> hold).
        r_bad_nousage = InferenceForwardReceipt(
            status=200, raw_sse=b"", complete_200_sse=False, finish_reason="STOP",
            prompt_tokens=None, candidates_tokens=None, thoughts_tokens=None, total_tokens=None,
            saw_function_call=False, saw_malformed_frame=True,
        )
        resps_b, bud_b, store_b, key_b, _brk_b, _ret_b = _run_broker_scenario(
            receipts=[r_bad_nousage, r_bad_nousage, r_bad_nousage], wc_in=500,
        )
        for resp in resps_b:
            self.assertIn(b"google_turn_failed", resp)
        self.assertEqual(bud_b._usage_used, 3 * (500 + sa._MAX_OUTPUT_TOKENS))
        self.assertEqual(store_b.inspect_account(key_b).reason, "telemetry_missing_hold")

        # Case C: Malformed frame WITHOUT finishReason (even with mid-stream usage!) -> uncertain_charged + hold_on_ambiguity!
        r_bad_nostop = InferenceForwardReceipt(
            status=200, raw_sse=b"", complete_200_sse=False, finish_reason=None,
            prompt_tokens=30, candidates_tokens=10, thoughts_tokens=0, total_tokens=40,
            saw_function_call=False, saw_malformed_frame=True,
        )
        resps_c, bud_c, store_c, key_c, _brk_c, _ret_c = _run_broker_scenario(
            receipts=[r_bad_nostop], hold_on_ambiguity=True, wc_in=500,
        )
        self.assertIn(b"google_turn_failed", resps_c[0])
        self.assertEqual(bud_c._usage_used, 500 + sa._MAX_OUTPUT_TOKENS)
        self.assertEqual(store_c.inspect_account(key_c).reason, "ambiguous_send_hold")

        # Case D (P2-1): Incomplete 200 SSE WITHOUT malformed frame (saw_malformed_frame=False, finish_reason=None)
        # carrying partial mid-stream usageMetadata must NOT refund worst-case reservation -> uncertain_charged + hold!
        r_inc_mid_usage = InferenceForwardReceipt(
            status=200, raw_sse=b"", complete_200_sse=False, finish_reason=None,
            prompt_tokens=30, candidates_tokens=10, thoughts_tokens=0, total_tokens=40,
            saw_function_call=False, saw_malformed_frame=False,
        )
        resps_d, bud_d, store_d, key_d, _brk_d, _ret_d = _run_broker_scenario(
            receipts=[r_inc_mid_usage], hold_on_ambiguity=True, wc_in=500,
        )
        self.assertIn(b"google_turn_failed", resps_d[0])
        self.assertEqual(bud_d._usage_used, 500 + sa._MAX_OUTPUT_TOKENS)
        self.assertEqual(store_d.inspect_account(key_d).reason, "ambiguous_send_hold")


class GooglePr1c3SandboxToolsTests(unittest.TestCase):
    """Comprehensive deterministic offline tests for PR 1c-3 (Gemini sandbox tools over ACP)."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="oc-g1c3-")
        self.root = Path(self._tmp.name).resolve()
        os.chmod(self.root, 0o700)

    def tearDown(self):
        self._tmp.cleanup()

    @staticmethod
    def _post_raw(body_dict: dict, *, token: str = "tok", port: int = 8401, extra_headers: str = "") -> bytes:
        body = json.dumps(body_dict, ensure_ascii=False).encode("utf-8")
        head = (
            f"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
            f"Authorization: Bearer {token}\r\n{extra_headers}"
            f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n"
        ).encode("ascii")
        return head + body

    def test_request_parsing_tools_schemas_surrogates_shortening_and_scrubbing(self):
        from oc_google import session_adapter as sa

        models = frozenset({"gemini-2.5-pro"})

        # 1. Strict HTTP headers, bearer raw-bytes compare, and session binding headers.
        for bad_raw in (
            b"POST /v1/responses HTTP/1.1\r\nHost : 127.0.0.1:8401\r\nAuthorization: Bearer tok\r\n\r\n{}",
            b"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8401\r\nAuthorization: Bearer \xfftok\r\n\r\n{}",
            b"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8401\r\nAuthorization: Bearer tok\r\nX-Test: \xff\r\n\r\n{}",
            b"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8401\r\nAuthorization: Bearer tok\r\nX-Session-Id: " + (b"a" * 257) + b"\r\n\r\n{}",
        ):
            with self.assertRaises(sa.RequestRefused):
                sa._parse_http_head_with_headers(bad_raw, "tok", 8401)
        with self.assertRaises(sa.RequestRefused):
            sa._parse_http_head_with_headers(
                b"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8401\r\nAuthorization: Bearer tok\r\n\r\n{}",
                "tok-\u00e9", 8401,
            )

        # 2. Lone UTF-16 surrogates in JSON keys refused; lone surrogates in values replaced with U+FFFD; depth/nodes capped.
        head_ok = b"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8401\r\nAuthorization: Bearer tok\r\n\r\n"
        with self.assertRaisesRegex(sa.RequestRefused, "Invalid JSON object key"):
            sa.parse_google_responses_request(
                head_ok + b'{"model":"gemini-2.5-pro","input":[{"role":"user","content":"hi"}],"bad\\ud800":1}',
                expected_token="tok", allowed_models=models, expected_port=8401,
            )
        p_surr = sa.parse_google_responses_request(
            head_ok + b'{"model":"gemini-2.5-pro","input":[{"role":"user","content":"half \\ud83d full \\ud83d\\ude00"}]}',
            expected_token="tok", allowed_models=models, expected_port=8401,
        )
        self.assertEqual(p_surr.newest_text, "half \ufffd full \U0001f600")
        deep = {}
        cur = deep
        for _ in range(36):
            nxt: dict = {}
            cur["a"] = nxt
            cur = nxt
        with self.assertRaisesRegex(sa.RequestRefused, "depth or node limit"):
            sa._sanitize_responses_json(deep)
        with patch.object(sa, "_MAX_SCAN_NODES", 5), self.assertRaisesRegex(sa.RequestRefused, "depth or node limit"):
            sa._sanitize_responses_json([1, 2, 3, 4, 5, 6])

        # 3. Invalid instructions & prompt_cache_key.
        for bad_body in (
            {"model": "gemini-2.5-pro", "instructions": 123, "input": [{"role": "user", "content": "hi"}]},
            {"model": "gemini-2.5-pro", "prompt_cache_key": "a" * 257, "input": [{"role": "user", "content": "hi"}]},
            {"model": "gemini-2.5-pro", "input": ["not-a-dict"]},
        ):
            with self.assertRaises(sa.RequestRefused):
                sa.parse_google_responses_request(
                    self._post_raw(bad_body), expected_token="tok", allowed_models=models, expected_port=8401,
                )

        # 4. Tools & tool_choice validation.
        good_tool = {
            "type": "function",
            "name": "read_file",
            "description": "Read a file\x01clean",
            "parameters": {
                "type": "object",
                "properties": {"path": {"type": "string", "$ref": "#/$defs/p"}},
                "$defs": {"p": {"type": "string"}},
            },
            "strict": True,
        }
        with self.assertRaisesRegex(sa.RequestRefused, "Tools are disabled"):
            sa.parse_google_responses_request(
                self._post_raw({"model": "gemini-2.5-pro", "tools": [good_tool], "input": [{"role": "user", "content": "hi"}]}),
                expected_token="tok", allowed_models=models, expected_port=8401, allow_tools=False,
            )

        for bad_tools_req in (
            {"tools": "bad"},
            {"tools": [good_tool] * 129},
            {"tools": ["bad"]},
            {"tools": [{"type": "other", "name": "x"}]},
            {"tools": [{"type": "function", "name": "1bad"}]},
            {"tools": [{"type": "function", "name": "MCP_OC_read"}]},
            {"tools": [{"type": "function", "name": "List_Resources"}]},
            {"tools": [{"type": "function", "name": "dup"}, {"type": "function", "name": "dup"}]},
            {"tools": [{"type": "function", "name": "ok", "description": 123}]},
            {"tools": [{"type": "function", "name": "ok", "description": "x" * 8193}]},
            {"tools": [{"type": "function", "name": "ok", "strict": "yes"}]},
            {"tools": [{"type": "function", "name": "ok", "parameters": "bad"}]},
            {"tools": [{"type": "function", "name": "ok", "parameters": {"properties": {"toolAction": {"type": "string"}}}}]},
            {"tools": [{"type": "function", "name": "ok", "parameters": {"$id": "https://evil"}}]},
            {"tools": [{"type": "function", "name": "ok", "parameters": {"$ref": "https://evil/schema"}}]},
            {"tools": [{"type": "function", "name": "ok", "parameters": {"a": {"b": {"c": {"d": {"e": {"f": {"g": {"h": {"i": {"j": {"k": {"l": {"m": {"n": {"o": {"p": {"q": 1}}}}}}}}}}}}}}}}}}]},
            {"tools": [{"type": "function", "name": "ok", "parameters": {"type": "object", "desc": "x" * 33_000}}]},
            {"tools": [{"type": "function", "name": f"t{i}", "parameters": {"type": "object", "d": "x" * 30_000}} for i in range(7)]},
            {"tools": [], "tool_choice": "required"},
            {"tools": [good_tool], "tool_choice": "bogus"},
            {"tools": [good_tool], "tool_choice": {"type": "function", "name": "missing"}},
        ):
            with self.assertRaises(sa.RequestRefused, msg=str(bad_tools_req)[:80]):
                sa.parse_google_responses_request(
                    self._post_raw({"model": "gemini-2.5-pro", "input": [{"role": "user", "content": "hi"}], **bad_tools_req}),
                    expected_token="tok", allowed_models=models, expected_port=8401,
                )

        # Valid tool_choice modes: auto, none, required, specific function, omitted parameters.
        p_req = sa.parse_google_responses_request(
            self._post_raw({
                "model": "gemini-2.5-pro",
                "instructions": "Project rules\x01here",
                "prompt_cache_key": "ses-1",
                "tools": [good_tool, {"type": "function", "name": "echo"}],
                "tool_choice": "required",
                "input": [{"role": "user", "content": "hi"}],
            }, extra_headers="X-OpenCode-Session: s1\r\nX-Session-Affinity: a1\r\n"),
            expected_token="tok", allowed_models=models, expected_port=8401,
        )
        self.assertTrue(p_req.tools_active)
        self.assertEqual([t.name for t in p_req.active_tools], ["read_file", "echo"])
        self.assertEqual(p_req.session_binding, ("s1", "", "", "a1", "ses-1"))
        self.assertEqual(p_req.bounded_instructions, "Project rules?here")

        p_pick = sa.parse_google_responses_request(
            self._post_raw({
                "model": "gemini-2.5-pro",
                "tools": [good_tool, {"type": "function", "name": "echo"}],
                "tool_choice": {"type": "function", "name": "echo"},
                "input": [{"role": "user", "content": "hi"}],
            }),
            expected_token="tok", allowed_models=models, expected_port=8401,
        )
        self.assertEqual([t.name for t in p_pick.active_tools], ["echo"])

        p_none = sa.parse_google_responses_request(
            self._post_raw({
                "model": "gemini-2.5-pro",
                "tools": [good_tool],
                "tool_choice": "none",
                "input": [{"role": "user", "content": "hi"}],
            }),
            expected_token="tok", allowed_models=models, expected_port=8401,
        )
        self.assertFalse(p_none.tools_active)

        # 5. Bounded instructions truncation (> 64 KiB) & 256 KiB newest message acceptance.
        big_ins = "R" * 70_000
        bounded_ins = sa._bound_opencode_instructions(big_ins)
        self.assertLessEqual(len(bounded_ins.encode("utf-8")), sa._MAX_INSTRUCTIONS_BYTES)
        self.assertIn("[OC_INSTRUCTIONS_SHORTENED original_bytes=70000]", bounded_ins)
        self.assertEqual(sa._bound_opencode_instructions(""), "")
        p_200k = sa.parse_google_responses_request(
            self._post_raw({
                "model": "gemini-2.5-pro",
                "instructions": big_ins,
                "tools": [good_tool],
                "input": [{"role": "user", "content": "M" * 200_000}],
            }),
            expected_token="tok", allowed_models=models, expected_port=8401,
        )
        prompt_200k, was_short = sa._build_prompt_with_meta(p_200k, reuse_session=False)
        self.assertFalse(was_short)
        self.assertTrue(prompt_200k.startswith(sa._CURRENT_USER_PREFIX + sa._TOOLS_ENABLED_INSTRUCTIONS))
        self.assertIn("[Sandbox instructions from OpenCode]\n", prompt_200k)
        self.assertIn("[/Sandbox instructions from OpenCode]\n", prompt_200k)

        # 6. Trailing function_call_output validation + fresh-session recovery rendering + 3-stage shortening.
        for bad_out in (
            [{"type": "function_call_output", "call_id": "bad id!", "output": "x"}],
            [{"type": "function_call", "call_id": "c1", "name": "echo", "arguments": "{}"},
             {"type": "function_call_output", "call_id": "c1", "output": "x" * 262_145}],
            [{"type": "function_call_output", "call_id": "missing_c", "output": "ok"}],
        ):
            with self.assertRaises(sa.RequestRefused):
                sa.parse_google_responses_request(
                    self._post_raw({"model": "gemini-2.5-pro", "tools": [good_tool], "input": bad_out}),
                    expected_token="tok", allowed_models=models, expected_port=8401,
                )
        p_trail = sa.parse_google_responses_request(
            self._post_raw({
                "model": "gemini-2.5-pro",
                "tools": [good_tool],
                "input": [
                    {"type": "message", "role": "user", "content": "old " + ("U" * 200_000)},
                    {"type": "message", "role": "assistant", "content": "old2 " + ("V" * 200_000)},
                    {"type": "function_call", "call_id": "c1", "name": "read_file", "arguments": '{"path":"a"}'},
                    {"type": "function_call_output", "call_id": "c1", "status": "failed",
                     "output": [{"type": "input_text", "text": "/leading-slash-tool-output"}]},
                ],
            }),
            expected_token="tok", allowed_models=models, expected_port=8401,
        )
        self.assertIsNotNone(p_trail.trailing_tool_output)
        self.assertTrue(p_trail.trailing_tool_output.is_error)
        rec_prompt, rec_short = sa._build_prompt_with_meta(p_trail, reuse_session=False)
        self.assertTrue(rec_short)
        self.assertIn("was shortened to fit the 384 KiB prompt limit", rec_prompt)
        self.assertIn("/leading-slash-tool-output", rec_prompt)
        self.assertIn("[Current step]\nContinue using the tool result above.", rec_prompt)

        # 7. _scrub_sandbox_text & _format_function_call_sse (with and without commentary).
        with patch.object(sa, "_account_home", return_value=Path("/tmp/fake-home-scrub")):
            scrubbed = sa._scrub_sandbox_text(
                "err /run/oc-proof/x /run/oc-transport/mcp.sock 127.0.0.1:18765 /tmp/fake-home-scrub/file",
                mcp_port=18765,
            )
        self.assertNotIn("/run/oc-proof", scrubbed)
        self.assertNotIn("127.0.0.1:18765", scrubbed)
        self.assertNotIn("/tmp/fake-home-scrub", scrubbed)
        from oc_google.mcp_bridge import PendingMcpCall
        fc_frames = sa._format_function_call_sse(
            "gemini-2.5-pro",
            PendingMcpCall(call_id="oc_gcall_1", opencode_name="read_file", arguments_json='{"path":"a"}'),
            "resp_1",
            None,
            commentary="checking file",
            item_seq=2,
        )
        joined_fc = b"".join(fc_frames)
        self.assertIn(b"checking file", joined_fc)
        self.assertIn(b"fc_local_2", joined_fc)
        self.assertIn(b"oc_gcall_1", joined_fc)

    def test_forwarder_lifeline_port_settle_before_refuse_and_runner_mcp_wiring(self):
        from collections import Counter
        import select as _sel
        from oc_google import session_adapter as sa
        from oc_google.live_acp_client import AcpToolFaultError, LiveAcpError
        from oc_google.mcp_bridge import McpBridgeFault, McpToolSpec, PendingMcpCall
        from oc_google.metadata_destination import InferenceForwardReceipt, ObservedFunctionCall
        from oc_google.metadata_ingress import InferenceGateState, TurnPermit
        from oc_providers.ordinary_holds import OrdinaryHoldActiveError

        # 1. _read_lifeline_port edge branches (valid, bad regex, low port, EOF, timeout, OSError, retry after TimeoutError)
        now = [10.0]
        srv = object.__new__(sa._InferenceForwardServer)
        srv._stop = threading.Event()
        srv._clock = lambda: now[0]
        srv._mcp_port = None
        srv._mcp_port_ready = threading.Event()
        violations: list[bool] = []
        srv._on_lifeline_violation = lambda: violations.append(True)

        class _FakeLifeSock:
            def __init__(self, chunks):
                self._chunks = list(chunks)

            def settimeout(self, _t):
                pass

            def recv(self, _n):
                if not self._chunks:
                    return b""
                item = self._chunks.pop(0)
                if isinstance(item, BaseException):
                    raise item
                return item

        self.assertEqual(srv._read_lifeline_port(_FakeLifeSock([TimeoutError(), b"1876", b"5\n"])), 18765)
        self.assertIsNone(srv._read_lifeline_port(_FakeLifeSock([b"80\n"])))
        self.assertIsNone(srv._read_lifeline_port(_FakeLifeSock([b"bad\n"])))
        self.assertIsNone(srv._read_lifeline_port(_FakeLifeSock([b""])))
        self.assertIsNone(srv._read_lifeline_port(_FakeLifeSock([OSError("bad")])))
        now[0] = 10.0
        def _adv():
            now[0] += 3.0
            return now[0]
        srv._clock = _adv
        self.assertIsNone(srv._read_lifeline_port(_FakeLifeSock([b"1"])))
        srv._clock = lambda: 10.0

        with self.assertRaises(LiveAcpError):
            srv.wait_mcp_port(timeout=0.01)

        # _monitor_lifeline_peer fires violation on POLLIN/POLLHUP and stays quiet on clean stop
        poll_ev = iter([[], [(5, _sel.POLLIN)]])
        srv._poll_factory = lambda: SimpleNamespace(register=lambda *_a: None, poll=lambda _ms: next(poll_ev))
        srv._monitor_lifeline_peer(SimpleNamespace(fileno=lambda: 5))
        self.assertEqual(len(violations), 1)

        # _serve_lifeline rejects invalid port and fires violation
        sock_dir = self.root / "life-bad"
        sock_dir.mkdir(mode=0o700)
        srv._life_listener = sa._InferenceForwardServer._bind_sock(sock_dir / "lifeline.sock", backlog=2)
        srv._life_peers = []
        srv._expected_group = b"/cg"
        srv._cgroup_ready = threading.Event()
        srv._cgroup_ready.set()
        @contextmanager
        def _admit_ok(*_a, **_kw):
            yield SimpleNamespace(active=lambda: True)
        with patch.object(sa, "admit_native_peer", side_effect=_admit_ok):
            t_l = threading.Thread(target=srv._serve_lifeline, daemon=True)
            t_l.start()
            cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            cli.connect(str(sock_dir / "lifeline.sock"))
            cli.sendall(b"nope\n")
            t_l.join(timeout=2.0)
            cli.close()
            for p in srv._life_peers:
                p.close()
        self.assertEqual(len(violations), 2)

        # 2. _handle_inference_call 5-step settle-before-refuse + 200 SSE gates (hold, incomplete, canary, >16 calls, arm_fn False, clean)
        class _Cap:
            def __init__(self):
                self.buf = bytearray()

            def sendall(self, data):
                self.buf.extend(data)

        faults: list[tuple[Exception, bool]] = []
        fwd = object.__new__(sa._InferenceForwardServer)
        fwd._permit_lock = threading.Lock()
        fwd._gate = InferenceGateState(secret_canaries=(b"CANARY_SECRET_TOKEN_99",))
        fwd._clock = time.monotonic
        fwd._on_fault = lambda e, c: faults.append((e, c))
        valid_body = json.dumps({
            "model": "gemini-2.5-pro", "project": "p1",
            "request": {
                "contents": [{"role": "user", "parts": [{"text": "hi"}]}],
                "tools": [{"functionDeclarations": [
                    {"name": "mcp_oc_echo", "description": "e", "parametersJsonSchema": {"type": "object"}},
                    {"name": "list_resources", "description": "l", "parametersJsonSchema": {"type": "object"}},
                    {"name": "read_resource", "description": "r", "parametersJsonSchema": {"type": "object"}},
                ]}],
            },
        }).encode("utf-8")
        req_obj = SimpleNamespace(authorization=b"Bearer valid-tok-12345", body=valid_body)
        declared = frozenset({"mcp_oc_echo", "list_resources", "read_resource"})
        callable_t = frozenset({"mcp_oc_echo"})

        def _run_fwd(receipt, *, settle_ret=False, arm_ret=True):
            p = TurnPermit(expected_model="gemini-2.5-pro", allowed_declared_tools=declared, allowed_callable_tools=callable_t)
            settled_calls: list[InferenceForwardReceipt] = []
            fwd.set_turn(p, lambda _wc, s: s(), settle_fn=lambda r: (settled_calls.append(r), settle_ret)[1], arm_fn=lambda _r: arm_ret)
            cap = _Cap()
            with patch.object(sa, "exchange_inference_sse", return_value=receipt):
                fwd._handle_inference_call(cap, req_obj)
            return p, bytes(cap.buf), settled_calls

        # (a) settle_fn returns True (hold latched) -> 403 + async OrdinaryHoldActiveError fault, never 200 SSE!
        r_ok = InferenceForwardReceipt(200, b"data: {}\r\n\r\n", True, "STOP", 10, 5, 0, 15, False, canonical_sse=b"data: {}\r\n\r\n")
        p_h, out_h, sc_h = _run_fwd(r_ok, settle_ret=True)
        self.assertEqual(len(sc_h), 1)
        self.assertTrue(out_h.startswith(b"HTTP/1.1 403"))
        self.assertIsInstance(faults[-1][0], OrdinaryHoldActiveError)

        # (b) incomplete 200 SSE -> settled FIRST, permit.incomplete_200_sse=True, 403
        r_inc = InferenceForwardReceipt(200, b"", False, None, 10, None, None, None, False)
        p_inc, out_inc, sc_inc = _run_fwd(r_inc)
        self.assertEqual(len(sc_inc), 1)
        self.assertTrue(p_inc.incomplete_200_sse)
        self.assertTrue(out_inc.startswith(b"HTTP/1.1 403"))

        # (c) canary inside \uXXXX-escaped JSON in SSE -> 403 + async AcpToolFaultError(canary_hit=True)
        escaped_sse = b'data: {"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"\\u0043ANARY_SECRET_TOKEN_99"}]}}]}}\r\n\r\n'
        r_can = InferenceForwardReceipt(200, escaped_sse, True, "STOP", 10, 5, 0, 15, False, canonical_sse=escaped_sse)
        _p_c, out_c, _sc_c = _run_fwd(r_can)
        self.assertTrue(out_c.startswith(b"HTTP/1.1 403"))
        self.assertIsInstance(faults[-1][0], AcpToolFaultError)
        self.assertTrue(faults[-1][1])

        # (d) > 16 function calls in one batch -> 403 + permit.refused_validation
        many_fcs = tuple(ObservedFunctionCall(name="mcp_oc_echo", args_json="{}", call_id=f"c{i}") for i in range(17))
        r_many = InferenceForwardReceipt(200, b"data: {}\r\n\r\n", True, "STOP", 10, 5, 0, 15, True, function_calls=many_fcs, canonical_sse=b"data: {}\r\n\r\n")
        p_m, out_m, _ = _run_fwd(r_many)
        self.assertTrue(p_m.refused_validation)
        self.assertTrue(out_m.startswith(b"HTTP/1.1 403"))

        # (e) arm_fn False -> 403
        _p_a, out_a, _ = _run_fwd(r_ok, arm_ret=False)
        self.assertTrue(out_a.startswith(b"HTTP/1.1 403"))

        # (f) clean -> 200 canonical_sse
        _p_ok, out_ok, _ = _run_fwd(r_ok, arm_ret=True)
        self.assertTrue(out_ok.startswith(b"HTTP/1.1 200 OK"))

        # 3. _LiveAgyProcessRunner tool methods & callbacks
        async_faults: list[tuple[Exception, bool]] = []
        r_obj = object.__new__(sa._LiveAgyProcessRunner)
        r_obj._on_async_fault = lambda e, c: async_faults.append((e, c))
        r_obj._gate = InferenceGateState()
        r_obj._mcp_port = 19123
        r_obj._tool_call_lock = threading.Lock()
        r_obj._on_tool_call_cb = None
        seen_pending: list[PendingMcpCall] = []
        r_obj._handle_mcp_call(PendingMcpCall(call_id="c0", opencode_name="echo", arguments_json="{}"))
        r_obj._on_tool_call_cb = seen_pending.append
        r_obj._handle_mcp_call(PendingMcpCall(call_id="c1", opencode_name="echo", arguments_json="{}"))
        self.assertEqual(len(seen_pending), 1)
        r_obj._handle_mcp_fault(McpBridgeFault("bad", canary_hit=True))
        self.assertTrue(async_faults[-1][1])
        r_obj._handle_lifeline_violation()
        self.assertIsInstance(async_faults[-1][0], LiveAcpError)

        bridge_calls: list[tuple] = []
        r_obj._mcp_bridge = SimpleNamespace(
            configure_session=lambda tools, *, session_token, mcp_port: bridge_calls.append(("cfg", len(tools), session_token, mcp_port)),
            revoke_session=lambda: bridge_calls.append(("revoke",)),
            arm_step_calls=lambda c: bridge_calls.append(("arm", dict(c))),
            arm_next_sequential_call=lambda: bridge_calls.append(("next",)),
            remaining_calls=lambda: 2,
            clear_step_calls=lambda: bridge_calls.append(("clear",)),
            close=lambda: bridge_calls.append(("close",)),
        )
        r_obj._forwarder = SimpleNamespace(
            set_turn=lambda p, c, **kw: bridge_calls.append(("turn", p is not None)),
            close=lambda: None,
        )
        start_order: list[str] = []
        r_obj._client = SimpleNamespace(
            new_session=lambda **kw: ("sid-tools" if "mcp_url" in kw else "sid-text"),
            set_model=lambda sid, m, deadline: None,
            allocate_request_id=lambda: 7,
            start_prompt=lambda sid, txt, deadline, req_id=None: (start_order.append("start_prompt"), req_id or 7)[1],
        )
        r_obj._closed = False
        r_obj._service_cm = None
        r_obj._service = None
        r_obj._root = None

        self.assertEqual(r_obj.mcp_port(), 19123)
        sid_t = r_obj.new_session(deadline=time.monotonic() + 2.0, tools=(McpToolSpec("echo", "d", {"type": "object"}),))
        self.assertEqual(sid_t, "sid-tools")
        # Verify 256-bit session_mcp_token was added to gate.canaries() BEFORE session/new!
        self.assertEqual(len(r_obj.canaries()), 1)
        self.assertEqual(len(r_obj.canaries()[0]), 64)
        self.assertEqual(r_obj.new_session(deadline=time.monotonic() + 2.0), "sid-text")
        r_obj.set_step_turn(None, None)
        r_obj.arm_mcp_step_calls(Counter({("echo", "{}"): 1}))
        r_obj.arm_next_mcp_call()
        self.assertEqual(r_obj.remaining_mcp_calls(), 2)
        r_obj.clear_mcp_step_calls()
        fake_drv_events: list[str] = []
        fake_drv = SimpleNamespace(
            stop=lambda: fake_drv_events.append("stop"),
            join=lambda timeout=1.0: fake_drv_events.append("join"),
        )
        with patch.object(sa, "AcpTurnDriver", return_value=fake_drv):
            drv = r_obj.start_tool_turn(
                session_id="sid-tools", model="gemini-2.5-pro", prompt_text="hi", deadline=time.monotonic() + 2.0,
                permit=TurnPermit(expected_model="gemini-2.5-pro"), claim_budget=None, settle_fn=None, arm_fn=None,
                on_driver_ready=lambda _d: start_order.append("on_driver_ready"),
                on_tool_call=lambda _p: None, on_complete=lambda _t: None, on_fault=lambda _e: None,
                on_before_resource_deny=lambda: None,
            )
        self.assertIs(drv, fake_drv)
        self.assertEqual(start_order, ["on_driver_ready", "start_prompt"])
        # start_prompt failure stops & joins the already-started driver cleanly!
        r_obj._client.start_prompt = lambda *_a, **_k: (_ for _ in ()).throw(LiveAcpError("prompt write failed"))
        with patch.object(sa, "AcpTurnDriver", return_value=fake_drv):
            with self.assertRaisesRegex(LiveAcpError, "prompt write failed"):
                r_obj.start_tool_turn(
                    session_id="sid-tools", model="gemini-2.5-pro", prompt_text="hi", deadline=time.monotonic() + 2.0,
                    permit=TurnPermit(expected_model="gemini-2.5-pro"), claim_budget=None, settle_fn=None, arm_fn=None,
                    on_driver_ready=lambda _d: None,
                    on_tool_call=lambda _p: None, on_complete=lambda _t: None, on_fault=lambda _e: None,
                    on_before_resource_deny=lambda: None,
                )
        self.assertEqual(fake_drv_events, ["stop", "join"])
        r_obj.close()

    def test_end_to_end_tool_loop_sequential_resume_retries_recovery_cancel_holds_and_subprocess_crashes(self):
        from collections import Counter
        import struct
        import subprocess
        import sys
        from oc_google import session_adapter as sa
        from oc_google.live_acp_client import AcpAuthExpiredError, AcpToolFaultError, AcpTurnDriver, AcpUpstreamError, LiveAcpClient
        from oc_google.mcp_bridge import PendingMcpCall
        from oc_google.metadata_destination import InferenceForwardReceipt, ObservedFunctionCall
        from oc_openai.managed import relay as _rm
        from oc_providers.contracts import ProviderInstanceSpec
        from oc_providers.launch_limits import LaunchBudgetCoordinator
        from oc_providers.ordinary_holds import OrdinaryHoldStore

        home = self.root / "home"
        state_dir = home / ".local" / "state" / "oc-sandbox" / "google"
        state_dir.mkdir(parents=True, mode=0o700)
        store = OrdinaryHoldStore(state_dir, "google", sandbox_root=home / "opencode-sandbox")
        store.load_or_create_scope_key()
        acct_key = "7" * 64
        snap = sa.GoogleProfileSnapshot("personal", "gen-1c3", "a" * 64, ("gemini-2.5-pro", "gemini-2.5-flash"), self.root / "prof", account_hold_key=acct_key)

        now = [1000.0]
        scenario: dict[str, object] = {"mode": "multi_batch", "sessions": 0, "cancels": 0, "retires": 0, "upstream_calls": 0}

        class _FakeToolDriver:
            def __init__(self, runner, on_complete, on_fault, on_before_resource_deny):
                self._runner = runner
                self._on_complete = on_complete
                self._on_fault = on_fault
                self._on_before_resource_deny = on_before_resource_deny
                self._commentary = ""
                self.perms = Counter()
                self.res_denials = Counter()
                self.cleared_in_flight = 0
                self.stopped = False

            def arm_step_permissions(self, perms, res_denials):
                self.perms = Counter(perms)
                self.res_denials = Counter(res_denials)

            def clear_permission_in_flight(self):
                self.cleared_in_flight += 1

            def drain_text(self):
                txt = self._commentary
                self._commentary = ""
                return txt

            def request_cancel(self, *, timeout_s: float = 2.0) -> bool:
                scenario["cancels"] = int(scenario["cancels"]) + 1
                return scenario.get("cancel_clean", True)

            def stop(self):
                self.stopped = True

            def join(self, timeout: float = 1.0):
                pass

        class _ScriptedToolsRunner:
            def __init__(self, _snap):
                self._pending_mcp = Counter()
                self._permit = None
                self._claim = None
                self._settle = None
                self._arm = None
                self._canaries: tuple[bytes, ...] = (b"SECRET_LEAK_CANARY_88",)
                self.alive = True
                self.revoked_mcp = 0

            def canaries(self):
                return self._canaries

            def mcp_port(self):
                return 18765

            def revoke_mcp_session(self):
                self.revoked_mcp += 1

            def set_step_turn(self, permit, claim_budget, *, settle_fn=None, arm_fn=None):
                self._permit = permit
                self._claim = claim_budget
                self._settle = settle_fn
                self._arm = arm_fn

            def arm_mcp_step_calls(self, expected_calls):
                self._pending_mcp = Counter(expected_calls)

            def arm_next_mcp_call(self):
                pass

            def remaining_mcp_calls(self):
                return sum(self._pending_mcp.values())

            def clear_mcp_step_calls(self):
                self._pending_mcp.clear()

            def new_session(self, *, deadline, tools=()):
                scenario["sessions"] = int(scenario["sessions"]) + 1
                return f"sid-{scenario['sessions']}"

            def _do_upstream(self, receipt: InferenceForwardReceipt) -> bool:
                scenario["upstream_calls"] = int(scenario["upstream_calls"]) + 1
                if self._claim is not None:
                    self._claim(5_000, lambda: None)
                if self._permit is not None:
                    self._permit.receipt = receipt
                if self._settle is not None and self._settle(receipt):
                    return False
                if self._arm is not None:
                    return self._arm(receipt)
                return True

            def start_tool_turn(
                self, *, session_id, model, prompt_text, deadline, permit, claim_budget,
                settle_fn, arm_fn, on_driver_ready, on_tool_call, on_complete, on_fault, on_before_resource_deny,
            ):
                drv = _FakeToolDriver(self, on_complete, on_fault, on_before_resource_deny)
                on_driver_ready(drv)
                self.set_step_turn(permit, claim_budget, settle_fn=settle_fn, arm_fn=arm_fn)
                mode = str(scenario["mode"])

                def _worker():
                    try:
                        if mode == "multi_batch":
                            rec1 = InferenceForwardReceipt(
                                200, b"", True, "STOP", 40, 10, 0, 50, True,
                                function_calls=(
                                    ObservedFunctionCall("mcp_oc_read", '{"path":"a.py","toolAction":"read"}', "fc1"),
                                    ObservedFunctionCall("mcp_oc_read", '{"path":"b.py"}', "fc2"),
                                ),
                                thought_signatures=("sig-1",),
                            )
                            self._do_upstream(rec1)
                            # Call 1
                            self._pending_mcp[("read", '{"path":"a.py"}')] -= 1
                            if self._pending_mcp[("read", '{"path":"a.py"}')] == 0:
                                del self._pending_mcp[("read", '{"path":"a.py"}')]
                            drv._commentary = "inspecting /run/oc-proof/secret 127.0.0.1:18765"
                            p1 = PendingMcpCall("oc_gcall_1111", "read", '{"path":"a.py"}')
                            on_tool_call(p1)
                            p1.resume_event.wait(timeout=3.0)
                            if p1.cancelled or drv.stopped:
                                return
                            # Call 2 (local sequential — 0 upstream calls!)
                            self._pending_mcp[("read", '{"path":"b.py"}')] -= 1
                            if self._pending_mcp[("read", '{"path":"b.py"}')] == 0:
                                del self._pending_mcp[("read", '{"path":"b.py"}')]
                            p2 = PendingMcpCall("oc_gcall_2222", "read", '{"path":"b.py"}')
                            on_tool_call(p2)
                            p2.resume_event.wait(timeout=3.0)
                            if p2.cancelled or drv.stopped:
                                return
                            # Final upstream completion after both tool results
                            rec2 = InferenceForwardReceipt(200, b"", True, "STOP", 60, 15, 0, 75, False)
                            self._do_upstream(rec2)
                            on_complete("All files inspected cleanly.")
                        elif mode == "resource_and_unknown":
                            # 1) list_resources -> on_before_resource_deny renews permit; 2) unknown_tool -> arm_fn renews permit; 3) final text!
                            rec_lr = InferenceForwardReceipt(
                                200, b"", True, "STOP", 20, 5, 0, 25, True,
                                function_calls=(ObservedFunctionCall("list_resources", "{}", "lr1"),),
                            )
                            self._do_upstream(rec_lr)
                            on_before_resource_deny()
                            rec_unk = InferenceForwardReceipt(
                                200, b"", True, "STOP", 20, 5, 0, 25, True,
                                function_calls=(ObservedFunctionCall("hallucinated_tool", "{}", "u1"),),
                            )
                            ok_unk = self._do_upstream(rec_unk)
                            if not ok_unk:
                                on_fault(AcpUpstreamError("unknown_tool retry failed"))
                                return
                            rec_fin = InferenceForwardReceipt(200, b"", True, "STOP", 30, 10, 0, 40, False)
                            self._do_upstream(rec_fin)
                            on_complete("Recovered after list_resources and unknown_tool.")
                        elif mode == "loop_200":
                            # Keep requesting tool calls until round limit trips!
                            for idx in range(5):
                                rec = InferenceForwardReceipt(
                                    200, b"", True, "STOP", 10, 5, 0, 15, True,
                                    function_calls=(ObservedFunctionCall("mcp_oc_read", f'{{"path":"{idx}.py"}}', f"c{idx}"),),
                                )
                                self._do_upstream(rec)
                                self._pending_mcp.clear()
                                p = PendingMcpCall(f"oc_gcall_loop_{idx}", "read", f'{{"path":"{idx}.py"}}')
                                on_tool_call(p)
                                p.resume_event.wait(timeout=3.0)
                                if p.cancelled or drv.stopped:
                                    return
                        elif mode == "overage_round2":
                            rec1 = InferenceForwardReceipt(
                                200, b"", True, "STOP", 10, 5, 0, 15, True,
                                function_calls=(ObservedFunctionCall("mcp_oc_read", '{"path":"ov.py"}', "ov1"),),
                            )
                            self._do_upstream(rec1)
                            self._pending_mcp.clear()
                            p = PendingMcpCall("oc_gcall_ov", "read", '{"path":"ov.py"}')
                            on_tool_call(p)
                            p.resume_event.wait(timeout=3.0)
                            if p.cancelled or drv.stopped:
                                return
                            # Round 2 overage (> 65535 output tokens) -> settle_fn returns True!
                            rec_ov = InferenceForwardReceipt(200, b"", True, "STOP", 10, 100, 65500, 65610, False)
                            if not self._do_upstream(rec_ov):
                                on_fault(sa.OrdinaryHoldActiveError("overage_hold", "overage"))
                        elif mode == "canary_reply":
                            rec = InferenceForwardReceipt(200, b"", True, "STOP", 10, 5, 0, 15, False)
                            self._do_upstream(rec)
                            on_complete("leaked SECRET_LEAK_CANARY_88 here")
                        elif mode == "zero_receipt":
                            on_complete("unbacked 127.0.0.1:18765 error")
                        elif mode == "auth_401":
                            on_fault(AcpAuthExpiredError("expired"))
                        elif mode == "tool_fault":
                            on_fault(AcpToolFaultError("forbidden"))
                        elif mode == "fresh_done":
                            rec = InferenceForwardReceipt(200, b"", True, "STOP", 20, 10, 0, 30, False)
                            self._do_upstream(rec)
                            on_complete("Fresh session continued cleanly.")
                    except Exception as exc:
                        on_fault(exc)

                threading.Thread(target=_worker, daemon=True).start()
                return drv

            def close(self):
                if self.alive:
                    self.alive = False
                    scenario["retires"] = int(scenario["retires"]) + 1

        adapter = sa.GoogleSessionAdapter(
            profile_loader=lambda: {"personal": snap},
            runner_factory=_ScriptedToolsRunner,
            expected_build_digest=lambda: "a" * 64,
            hold_state_dir=state_dir,
        )
        pf = adapter.preflight_instance(ProviderInstanceSpec("google", "personal", True, "subscription"))
        self.assertIn("sandbox tools", pf.route_policy)
        budget = LaunchBudgetCoordinator(clock=lambda: now[0]).budget_for("google--personal", "google/personal")

        def _call_slot(slot, body_dict, *, token="tok-1c3", port=8410, extra_headers=""):
            raw = self._post_raw(body_dict, token=token, port=port, extra_headers=extra_headers)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(5.0)
                s.connect(str(slot.job.provider_socket))
                s.sendall(_rm.PROOF_PREFIX + slot.job.relay_proof + struct.pack("!I", len(raw)) + raw)
                out = bytearray()
                while chunk := s.recv(65536):
                    out.extend(chunk)
            head, _, body = bytes(out).partition(b"\r\n\r\n")
            return int(head.split(b" ", 2)[1]), head, body

        read_tool = {"type": "function", "name": "read", "description": "Read", "parameters": {"type": "object", "properties": {"path": {"type": "string"}}}}
        sr = self.root / "slot-1c3"
        sr.mkdir(mode=0o700)

        # Discovery-only slot refuses tools!
        sr_disc = self.root / "slot-disc"
        sr_disc.mkdir(mode=0o700)
        with adapter.open_discovery_slot(
            pf, slot_index=1, slot_root=sr_disc, port=8411, worker_token="tok-disc",
            acknowledged_exposure_digest=None, on_revoke=lambda _i: None,
        ) as disc_slot:
            disc_slot.activate_route()
            st_d, _, b_d = _call_slot(disc_slot, {"model": "gemini-2.5-pro", "tools": [read_tool], "input": [{"role": "user", "content": "hi"}]}, token="tok-disc", port=8411)
            self.assertEqual(st_d, 400)
            self.assertIn(b"tools_disabled_on_slot", b_d)

        with adapter.open_slot(
            pf, slot_index=0, slot_root=sr, port=8410, worker_token="tok-1c3",
            acknowledged_exposure_digest=None, on_revoke=lambda _i: None, request_budget=budget,
        ) as slot:
            slot.broker._clock = lambda: now[0]
            slot.broker._suspended_tool_timeout_s = 600.0
            slot.activate_route()

            # A. Multi-call batch: step 1 -> commentary scrubbed + call_1 SSE; auxiliary -> 400 auxiliary_turn_busy;
            #    step 2 -> 0 upstream calls -> call_2 SSE; step 3 -> final text SSE!
            hist = [{"type": "message", "role": "user", "content": "check two files"}]
            st1, _, b1 = _call_slot(slot, {"model": "gemini-2.5-pro", "tools": [read_tool], "instructions": "ins-1", "input": hist}, extra_headers="X-OpenCode-Session: s1\r\n")
            self.assertEqual(st1, 200)
            self.assertIn(b"oc_gcall_1111", b1)
            self.assertNotIn(b"/run/oc-proof", b1)
            self.assertNotIn(b"127.0.0.1:18765", b1)
            self.assertEqual(scenario["upstream_calls"], 1)

            # Auxiliary title request during active open turn -> non-retryable 400 auxiliary_turn_busy, open turn intact!
            st_aux, _, b_aux = _call_slot(slot, {
                "model": "gemini-2.5-pro", "instructions": "You are a title generator.",
                "input": [{"type": "message", "role": "user", "content": "hi"}],
            })
            self.assertEqual(st_aux, 400)
            self.assertIn(b"auxiliary_turn_busy", b_aux)

            # Step 2: return result for call_1 -> LOCAL SEQUENTIAL RESUME (ZERO upstream calls!)
            hist.append({"type": "message", "role": "assistant", "content": "inspecting [redacted-runtime-path] [redacted-loopback]"})
            hist.append({"type": "function_call", "call_id": "oc_gcall_1111", "name": "read", "arguments": '{"path":"a.py"}'})
            hist.append({"type": "function_call_output", "call_id": "oc_gcall_1111", "output": "content-a"})
            up_before = int(scenario["upstream_calls"])
            st2, _, b2 = _call_slot(slot, {"model": "gemini-2.5-pro", "tools": [read_tool], "instructions": "ins-1", "input": hist}, extra_headers="X-OpenCode-Session: s1\r\n")
            self.assertEqual(st2, 200)
            self.assertIn(b"oc_gcall_2222", b2)
            self.assertEqual(scenario["upstream_calls"], up_before)  # ZERO upstream calls!

            # Step 3: return error result for call_2 -> 1 upstream call -> final text SSE!
            hist.append({"type": "function_call", "call_id": "oc_gcall_2222", "name": "read", "arguments": '{"path":"b.py"}'})
            hist.append({"type": "function_call_output", "call_id": "oc_gcall_2222", "status": "failed", "output": "ENOENT"})
            st3, _, b3 = _call_slot(slot, {"model": "gemini-2.5-pro", "tools": [read_tool], "instructions": "ins-1", "input": hist}, extra_headers="X-OpenCode-Session: s1\r\n")
            self.assertEqual(st3, 200)
            self.assertIn(b"All files inspected cleanly.", b3)
            self.assertEqual(scenario["upstream_calls"], up_before + 1)
            self.assertGreater(
                slot.broker._committed_prompt_bytes,
                len("content-a") + len("ENOENT") + len("All files inspected cleanly."),
            )

            # B. Fast-path reuse check: changing instructions_sha256 forces fresh session/new!
            sessions_before = int(scenario["sessions"])
            scenario["mode"] = "fresh_done"
            hist.append({"type": "message", "role": "assistant", "content": "All files inspected cleanly."})
            hist.append({"type": "message", "role": "user", "content": "follow-up"})
            st_re, _, _ = _call_slot(slot, {"model": "gemini-2.5-pro", "tools": [read_tool], "instructions": "ins-1", "input": hist}, extra_headers="X-OpenCode-Session: s1\r\n")
            self.assertEqual(st_re, 200)
            self.assertEqual(scenario["sessions"], sessions_before)  # reused!
            hist.append({"type": "message", "role": "assistant", "content": "Fresh session continued cleanly."})
            hist.append({"type": "message", "role": "user", "content": "edited AGENTS.md"})
            st_newins, _, _ = _call_slot(slot, {"model": "gemini-2.5-pro", "tools": [read_tool], "instructions": "ins-2-updated", "input": hist}, extra_headers="X-OpenCode-Session: s1\r\n")
            self.assertEqual(st_newins, 200)
            self.assertEqual(scenario["sessions"], sessions_before + 1)  # fresh session/new!

            # C. Non-fault list_resources denial + unknown_tool internal 1-shot permit renewal!
            scenario["mode"] = "resource_and_unknown"
            st_ru, _, b_ru = _call_slot(slot, {"model": "gemini-2.5-pro", "tools": [read_tool], "input": [{"role": "user", "content": "go"}]})
            self.assertEqual(st_ru, 200)
            self.assertIn(b"Recovered after list_resources and unknown_tool.", b_ru)

            # D. 7-field mismatch aborts open turn cleanly (M2.5 cancel) + orphaned function_call_output recovery (§3.2) after 600s idle reap!
            scenario["mode"] = "multi_batch"
            st_open, _, _ = _call_slot(slot, {"model": "gemini-2.5-pro", "tools": [read_tool], "input": [{"role": "user", "content": "open"}]})
            self.assertEqual(st_open, 200)
            self.assertIsNotNone(slot.broker._open_turn)
            # Advance fake clock by 601s -> idle reap cancels & retires open turn!
            now[0] += 601.0
            slot.broker._reap_if_idle()
            self.assertIsNone(slot.broker._open_turn)
            # Now submit orphaned function_call_output -> seamlessly continues on fresh ACP session (§3.2)!
            scenario["mode"] = "fresh_done"
            st_orph, _, b_orph = _call_slot(slot, {
                "model": "gemini-2.5-pro", "tools": [read_tool],
                "input": [
                    {"type": "message", "role": "user", "content": "open"},
                    {"type": "function_call", "call_id": "oc_gcall_1111", "name": "read", "arguments": '{"path":"a.py"}'},
                    {"type": "function_call_output", "call_id": "oc_gcall_1111", "output": "late-result"},
                ],
            })
            self.assertEqual(st_orph, 200)
            self.assertIn(b"Fresh session continued cleanly.", b_orph)

            # E. 200-round safety limit (patched to 2 for speed; constant asserted == 200) + next prompt works!
            self.assertEqual(sa._MAX_TOOL_ROUNDS_PER_TURN, 200)
            scenario["mode"] = "loop_200"
            with patch.object(sa, "_MAX_TOOL_ROUNDS_PER_TURN", 2):
                st_l1, _, _ = _call_slot(slot, {"model": "gemini-2.5-pro", "tools": [read_tool], "input": [{"role": "user", "content": "loop"}]})
                self.assertEqual(st_l1, 200)
                st_l2, _, b_l2 = _call_slot(slot, {
                    "model": "gemini-2.5-pro", "tools": [read_tool],
                    "input": [
                        {"type": "message", "role": "user", "content": "loop"},
                        {"type": "function_call", "call_id": "oc_gcall_loop_0", "name": "read", "arguments": '{"path":"0.py"}'},
                        {"type": "function_call_output", "call_id": "oc_gcall_loop_0", "output": "ok"},
                    ],
                })
                self.assertEqual(st_l2, 400)
                self.assertIn(b"tool_round_limit_reached", b_l2)
            scenario["mode"] = "fresh_done"
            st_after_l, _, _ = _call_slot(slot, {"model": "gemini-2.5-pro", "tools": [read_tool], "input": [{"role": "user", "content": "continue"}]})
            self.assertEqual(st_after_l, 200)

            # F. Zero-receipt end_turn, auth 401, tool fault, and round-2 overage durable hold!
            scenario["mode"] = "zero_receipt"
            st_zr, _, b_zr = _call_slot(slot, {"model": "gemini-2.5-pro", "tools": [read_tool], "input": [{"role": "user", "content": "zr"}]})
            self.assertEqual(st_zr, 400)
            self.assertNotIn(b"127.0.0.1:18765", b_zr)
            now[0] += 10.0

            scenario["mode"] = "auth_401"
            st_a401, _, b_a401 = _call_slot(slot, {"model": "gemini-2.5-pro", "tools": [read_tool], "input": [{"role": "user", "content": "a"}]})
            self.assertEqual(st_a401, 400)
            self.assertIn(b"upstream_auth_failed", b_a401)
            now[0] += 10.0

            scenario["mode"] = "tool_fault"
            st_tf, _, b_tf = _call_slot(slot, {"model": "gemini-2.5-pro", "tools": [read_tool], "input": [{"role": "user", "content": "t"}]})
            self.assertEqual(st_tf, 400)
            self.assertIn(b"model_tool_fault", b_tf)
            now[0] += 10.0

            scenario["mode"] = "overage_round2"
            st_ov1, _, _ = _call_slot(slot, {"model": "gemini-2.5-pro", "tools": [read_tool], "input": [{"role": "user", "content": "ov"}]})
            self.assertEqual(st_ov1, 200)
            st_ov2, _, b_ov2 = _call_slot(slot, {
                "model": "gemini-2.5-pro", "tools": [read_tool],
                "input": [
                    {"type": "message", "role": "user", "content": "ov"},
                    {"type": "function_call", "call_id": "oc_gcall_ov", "name": "read", "arguments": '{"path":"ov.py"}'},
                    {"type": "function_call_output", "call_id": "oc_gcall_ov", "output": "ok"},
                ],
            })
            self.assertEqual(st_ov2, 400)
            self.assertIn(b"overage_hold", b_ov2)
            self.assertTrue(store.inspect_account(acct_key).held)
            # Clear hold so we can test canary slot revocation!
            hold_file = state_dir / "ordinary-holds" / acct_key / "ordinary-hold.json"
            if hold_file.exists():
                hold_file.unlink()
            slot.broker._budget._held_reason = None
            slot.broker._budget._coord._held_accounts.clear()

            # G. Outbound assistant text canary -> immediate slot revocation!
            scenario["mode"] = "canary_reply"
            st_can, _, b_can = _call_slot(slot, {"model": "gemini-2.5-pro", "tools": [read_tool], "input": [{"role": "user", "content": "can"}]})
            self.assertEqual(st_can, 400)
            self.assertIn(b"slot_closed", b_can)
            self.assertTrue(slot.is_revoked())

        # H. Real-subprocess crash/hang proofs (per review guidance):
        #    (1) child exits mid-turn, (2) sandbox client disconnects mid-turn, (3) child stops reading stdin!
        fake_child_script = self.root / "fake_agy_child.py"
        fake_child_script.write_text(
            "import json, os, sys, time\n"
            "mode = sys.argv[1]\n"
            "for raw in sys.stdin:\n"
            "    msg = json.loads(raw)\n"
            "    m = msg.get('method')\n"
            "    rid = msg.get('id')\n"
            "    if m == 'initialize':\n"
            "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':rid,'result':{'protocolVersion':1,'agentInfo':{'version':'1.5.2'},'authMethods':[{'id':'oauth-personal'}]}}) + '\\n'); sys.stdout.flush()\n"
            "    elif m == 'session/new':\n"
            "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':rid,'result':{'sessionId':'sub-1'}}) + '\\n'); sys.stdout.flush()\n"
            "    elif m == 'session/set_config_option':\n"
            "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':rid,'result':{'currentValue':msg['params']['value']}}) + '\\n'); sys.stdout.flush()\n"
            "    elif m == 'session/prompt':\n"
            "        if mode == 'crash_mid_turn':\n"
            "            os._exit(1)\n"
            "        elif mode == 'hang_silent':\n"
            "            time.sleep(30)\n"
            "            break\n"
            "        elif mode == 'cancel_ok':\n"
            "            for c_raw in sys.stdin:\n"
            "                c_msg = json.loads(c_raw)\n"
            "                if c_msg.get('method') == 'session/cancel':\n"
            "                    sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':rid,'result':{'stopReason':'cancelled'}}) + '\\n'); sys.stdout.flush()\n"
            "                    break\n",
            encoding="ascii",
        )

        for sub_mode in ("crash_mid_turn", "cancel_ok", "hang_silent"):
            proc = subprocess.Popen(
                [sys.executable, "-B", str(fake_child_script), sub_mode],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            )
            try:
                client = LiveAcpClient(proc)
                client.initialize(deadline=time.monotonic() + 5.0)
                sid = client.new_session(deadline=time.monotonic() + 5.0)
                req_id = client.start_prompt(sid, "hello", deadline=time.monotonic() + 5.0)
                ev = threading.Event()
                got_faults: list[BaseException] = []
                drv = AcpTurnDriver(
                    client, session_id=sid, prompt_req_id=req_id,
                    on_complete=lambda _t: ev.set(),
                    on_fault=lambda exc: (got_faults.append(exc), ev.set()),
                )
                t0 = time.monotonic()
                if sub_mode == "crash_mid_turn":
                    self.assertTrue(ev.wait(timeout=2.0))
                    self.assertLess(time.monotonic() - t0, 2.0)
                    self.assertTrue(got_faults)
                elif sub_mode == "cancel_ok":
                    self.assertTrue(drv.request_cancel(timeout_s=2.0))
                    self.assertLess(time.monotonic() - t0, 2.0)
                else:
                    self.assertFalse(drv.request_cancel(timeout_s=0.15))
                    self.assertLess(time.monotonic() - t0, 1.0)
                drv.stop()
                drv.join(timeout=1.0)
            finally:
                with suppress(Exception):
                    proc.kill()
                proc.wait(timeout=2.0)
                if proc.stdin is not None:
                    proc.stdin.close()
                if proc.stdout is not None:
                    proc.stdout.close()

    def test_pr1c3_remaining_branch_edges(self):
        from collections import Counter
        import queue
        from oc_google import session_adapter as sa
        from oc_google.live_acp_client import AcpUpstreamError, LiveAcpError, LiveAcpTurnResult
        from oc_google.mcp_bridge import McpToolSpec, PendingMcpCall
        from oc_google.metadata_destination import InferenceForwardReceipt, ObservedFunctionCall
        from oc_google.metadata_ingress import InferenceGateState, TurnPermit
        from oc_openai.session_broker import SessionPolicy, _SessionJob
        from oc_providers.ordinary_holds import OrdinaryHoldActiveError, OrdinaryHoldError, OrdinaryHoldLockBusyError

        # 1. Schema with list value (549) & _budget_error_status_and_retry without retry_after (1707).
        schema_w_list, _ = sa._validate_tool_schema({"type": "object", "required": ["path"], "properties": {"path": {"type": "string"}}})
        self.assertEqual(schema_w_list["required"], ["path"])
        self.assertEqual(sa._budget_error_status_and_retry(sa._LocalBudgetError("cap", "msg"))[0], 400)

        # 2. _InferenceForwardServer with _on_fault=None on canary & hold-latched settle_fn (1365->1367, 1424->1426).
        class _Cap:
            def __init__(self):
                self.buf = bytearray()

            def sendall(self, d):
                self.buf.extend(d)

        fwd = object.__new__(sa._InferenceForwardServer)
        fwd._permit_lock = threading.Lock()
        fwd._gate = InferenceGateState(secret_canaries=(b"CANARY_EDGE_1",))
        fwd._clock = time.monotonic
        fwd._on_fault = None
        vbody = json.dumps({"model": "m1", "project": "p1", "request": {"contents": [{"role": "user", "parts": [{"text": "hi"}]}]}}).encode()
        req = SimpleNamespace(authorization=b"Bearer tok-12345", body=vbody)
        r_can = InferenceForwardReceipt(200, b"data: CANARY_EDGE_1\r\n\r\n", True, "STOP", 5, 5, 0, 10, False, canonical_sse=b"data: x\r\n\r\n")
        for settle_ret in ("overage_hold", None):
            fwd.set_turn(TurnPermit(expected_model="m1"), lambda _wc, s: s(), settle_fn=lambda _r, sr=settle_ret: sr)
            with patch.object(sa, "exchange_inference_sse", return_value=r_can):
                fwd._handle_inference_call(_Cap(), req)

        # 3. _LiveAgyProcessRunner._emit_async_fault with _on_async_fault=None (1511->exit).
        r_none = object.__new__(sa._LiveAgyProcessRunner)
        r_none._on_async_fault = None
        r_none._emit_async_fault(RuntimeError("x"), False)

        # 4. _partition_step_function_calls malformed / non-dict args_json (1855, 1857-1858).
        ot_dummy = sa._OpenTurn(
            runner=SimpleNamespace(arm_mcp_step_calls=lambda _c: None, remaining_mcp_calls=lambda: 0, clear_mcp_step_calls=lambda: None, set_step_turn=lambda *_a, **_k: None, revoke_mcp_session=lambda: None, close=lambda: None),
            session_id="s1", model="m1", session_binding=("", "", "", "", ""),
            instructions_sha256="h", tools_fingerprint="t",
            active_tools=(McpToolSpec("echo", "d", {"type": "object"}),),
            prior_items=(), turn_items_log=[],
            driver=SimpleNamespace(arm_step_permissions=lambda *_a: None, clear_permission_in_flight=lambda: None, request_cancel=lambda **_k: True, stop=lambda: None, join=lambda **_k: None),
            pending_call=None, event_queue=queue.Queue(),
        )
        for bad_args in ("[]", "{bad"):
            r_bad_fc = InferenceForwardReceipt(200, b"", True, "STOP", 5, 5, 0, 10, True, function_calls=(ObservedFunctionCall("mcp_oc_echo", bad_args, "id1"),))
            self.assertFalse(sa._partition_step_function_calls(ot_dummy, r_bad_fc, renew_fn=lambda: True))

        # 5. Broker edge paths: _GoogleStepAccountant skip_backoff, _on_runner_async_fault, _retire_runner(permit=None),
        #    _ensure_runner with _LiveAgyProcessRunner, _reap_if_idle async_fault (canary False/True),
        #    _require_account_not_held (None, LockBusy, HoldError), _wait_open_turn_event (cancel, timeout, queue.Empty),
        #    _raise_step_exception (canary, AcpUpstreamError, RuntimeError), _make_internal_renew_fn (limit, error),
        #    _on_before_resource_deny_for (remaining>0, unconsumed permit, renew_fn None),
        #    _resume_local_sequential_call / _resume_upstream_tool_step / _start_new_tool_turn errors,
        #    _execute_turn non-matching abort, _execute_text_only_turn trailing_tool_output.
        edge_slot_dir = self.root / "edge-slot"
        edge_slot_dir.mkdir(mode=0o700)
        job = _SessionJob(edge_slot_dir, "inc_" + "b" * 32)
        job.prepare(config_payload=None)
        snap = sa.GoogleProfileSnapshot("personal", "g1", "a" * 64, ("m1",), self.root, "9" * 64)
        clock_val = [100.0]
        brk = sa.GoogleTextSessionBroker(
            snapshot=snap,
            runner_factory=sa._LiveAgyProcessRunner,
            socket_path=job.provider_socket,
            relay_proof=job.relay_proof,
            worker_token="tok-e",
            lease=SimpleNamespace(active=lambda: True, status=lambda: "active"),
            connection=SimpleNamespace(require_active=lambda _b: None),
            binding=snap,
            models=("m1",),
            profile_label="personal",
            expected_port=8420,
            policy=SessionPolicy(acknowledged_exposure_digest=None, on_revoke=lambda: None, job_incarnation=job.incarnation),
            clock=lambda: clock_val[0],
        )
        self.addCleanup(brk.close)

        # _GoogleStepAccountant OrdinaryHoldLockBusyError -> skip_backoff=True (1831)
        pa, pb = socket.socketpair()
        self.addCleanup(pa.close)
        self.addCleanup(pb.close)
        acc = sa._GoogleStepAccountant(brk, pa, "m1")
        st_box: dict[str, object] = {}
        acc._cm = SimpleNamespace(__exit__=lambda *_a: None)
        acc._state = st_box
        acc._turn = None
        acc.close_call(completed=False, exc_info=(OrdinaryHoldLockBusyError, OrdinaryHoldLockBusyError("busy", "b"), None))
        self.assertTrue(st_box.get("skip_backoff"))

        # _ensure_runner with _LiveAgyProcessRunner branch (1972)
        fake_live = SimpleNamespace(close=lambda: None, new_session=lambda **_k: "s1")
        with patch.object(sa, "_LiveAgyProcessRunner", return_value=fake_live):
            brk._runner_factory = sa._LiveAgyProcessRunner
            self.assertIs(brk._ensure_runner(), fake_live)

        # _on_runner_async_fault (with & without open_turn) & _reap_if_idle async_fault (canary False -> True)
        brk._on_runner_async_fault(RuntimeError("bg1"), False)
        brk._reap_if_idle()
        brk._open_turn = ot_dummy
        ot_dummy.step_permit = None
        brk._retire_runner()
        brk._open_turn = ot_dummy
        brk._on_runner_async_fault(RuntimeError("bg2"), True)
        brk._reap_if_idle()
        self.assertTrue(brk._slot_closed)
        brk._slot_closed = False
        brk._revoked.clear()

        # _require_account_not_held: None -> returns; LockBusy -> raises; HoldError -> latches & raises OrdinaryHoldActiveError
        brk._require_account_not_held()
        brk._account_key = "9" * 64
        brk._ordinary_hold_store = SimpleNamespace(inspect_account=lambda _k: (_ for _ in ()).throw(OrdinaryHoldLockBusyError("busy", "b")))
        with self.assertRaises(OrdinaryHoldLockBusyError):
            brk._require_account_not_held()
        brk._ordinary_hold_store = SimpleNamespace(inspect_account=lambda _k: (_ for _ in ()).throw(OrdinaryHoldError("untrusted", "bad")))
        with self.assertRaises(OrdinaryHoldActiveError):
            brk._require_account_not_held()
        brk._ordinary_hold_store = None
        brk._budget._held_reason = None

        # _wait_open_turn_event: cancel, deadline, and queue.Empty -> event
        ev_cancel = threading.Event()
        ev_cancel.set()
        with self.assertRaisesRegex(AcpUpstreamError, "cancelled"):
            brk._wait_open_turn_event(ot_dummy, ev_cancel, 200.0)
        ev_ok = threading.Event()
        with self.assertRaisesRegex(AcpUpstreamError, "timed out"):
            brk._wait_open_turn_event(ot_dummy, ev_ok, 50.0)
        q_calls = [0]
        def _pop_once(timeout=0.05):
            q_calls[0] += 1
            if q_calls[0] == 1:
                raise queue.Empty()
            return ("complete", "ok")
        ot_dummy.event_queue = SimpleNamespace(get=_pop_once, put=lambda _x: None)  # type: ignore[assignment]
        self.assertEqual(brk._wait_open_turn_event(ot_dummy, ev_ok, 200.0), ("complete", "ok"))

        # _raise_step_exception: canary_hit=True, AcpUpstreamError, unknown RuntimeError
        with self.assertRaisesRegex(sa.RequestRefused, "canary violation"):
            brk._raise_step_exception(pa, fake_live, RuntimeError("c"), canary_hit=True)
        brk._slot_closed = False
        brk._revoked.clear()
        with self.assertRaisesRegex(sa.RequestRefused, "Google turn failed"):
            brk._raise_step_exception(pa, fake_live, AcpUpstreamError("up"), canary_hit=False)
        with self.assertRaisesRegex(RuntimeError, "other"):
            brk._raise_step_exception(pa, fake_live, RuntimeError("other"), canary_hit=False)

        # _make_internal_renew_fn (limit & exception) + _on_before_resource_deny_for (3 branches)
        ot_dummy.internal_retries_used = sa._MAX_INTERNAL_ERROR_RETRIES_PER_STEP
        rfn = brk._make_internal_renew_fn(ot_dummy, acc, 1000)
        self.assertFalse(rfn())
        ot_dummy.internal_retries_used = 0
        with patch.object(brk, "_require_account_not_held", side_effect=RuntimeError("boom")):
            self.assertFalse(rfn())
        ot_dummy.runner = SimpleNamespace(remaining_mcp_calls=lambda: 1, set_step_turn=lambda *_a, **_k: None, clear_mcp_step_calls=lambda: None, revoke_mcp_session=lambda: None, arm_next_mcp_call=lambda: None, close=lambda: None)
        brk._on_before_resource_deny_for(ot_dummy)  # remaining > 0 -> returns
        ot_dummy.runner = SimpleNamespace(remaining_mcp_calls=lambda: 0, set_step_turn=lambda *_a, **_k: None, clear_mcp_step_calls=lambda: None, revoke_mcp_session=lambda: None, arm_next_mcp_call=lambda: None, close=lambda: None)
        ot_dummy.step_permit = TurnPermit(expected_model="m1")
        brk._on_before_resource_deny_for(ot_dummy)  # unconsumed permit -> returns
        ot_dummy.step_permit = None
        ot_dummy.renew_fn = None
        fault_box: list[tuple] = []
        ot_dummy.event_queue = SimpleNamespace(put=fault_box.append)  # type: ignore[assignment]
        brk._on_before_resource_deny_for(ot_dummy)
        self.assertEqual(fault_box[0][0], "fault")

        # _resume_local_sequential_call & _resume_upstream_tool_step catching AcpUpstreamError -> RequestRefused
        p_call = PendingMcpCall("oc_gcall_x", "echo", "{}")
        t_out = sa._TrailingToolOutput("oc_gcall_x", "out", False)
        brk._open_turn = ot_dummy
        with self.assertRaisesRegex(sa.RequestRefused, "Google turn failed"):
            brk._resume_local_sequential_call(pa, ot_dummy, p_call, t_out, ev_cancel)
        brk._open_turn = ot_dummy
        with self.assertRaisesRegex(sa.RequestRefused, "Google turn failed"):
            brk._resume_upstream_tool_step(pa, ot_dummy, p_call, t_out, ev_cancel)

        # _start_new_tool_turn catching AcpUpstreamError (with ot) and LiveAcpError (before ot -> 2720->2727)
        parsed_t = sa._ParsedGoogleRequest(
            route="responses", model="m1", newest_text="hi",
            active_tools=(McpToolSpec("echo", "d", {"type": "object"}),),
            tools_fingerprint="tfp",
        )
        brk._runner = SimpleNamespace(
            new_session=lambda **_k: (_ for _ in ()).throw(LiveAcpError("init dead")),
            close=lambda: None,
        )
        with self.assertRaisesRegex(sa.RequestRefused, "init dead"):
            brk._start_new_tool_turn(pa, parsed_t, ev_ok)
        brk._runner = SimpleNamespace(
            new_session=lambda **_k: "sid-cancel",
            start_tool_turn=lambda **k: (k["on_driver_ready"](ot_dummy.driver), ot_dummy.driver)[1],
            set_step_turn=lambda *_a, **_k: None,
            clear_mcp_step_calls=lambda: None,
            revoke_mcp_session=lambda: None,
            close=lambda: None,
        )
        with self.assertRaisesRegex(sa.RequestRefused, "Turn cancelled"):
            brk._start_new_tool_turn(pa, parsed_t, ev_cancel)

        # _execute_turn non-matching request aborts open turn (2747) + _execute_text_only_turn trailing_tool_output (2787)
        brk._open_turn = ot_dummy
        brk._runner = SimpleNamespace(
            new_session=lambda **_k: "sid-txt",
            run_turn=lambda **_k: LiveAcpTurnResult(
                text="recovered text",
                receipt=InferenceForwardReceipt(200, b"", True, "STOP", 5, 5, 0, 10, False),
            ),
            close=lambda: None,
        )
        parsed_txt_trail = sa._ParsedGoogleRequest(
            route="responses", model="m1",
            prior_items=({"kind": "function_call", "call_id": "c_old", "name": "echo", "arguments": "{}"},),
            trailing_tool_output=sa._TrailingToolOutput("c_old", "res", False),
        )
        brk._execute_turn(pa, parsed_txt_trail, ev_ok)
        self.assertIsNone(brk._open_turn)
        self.assertIn(b"recovered text", pb.recv(65536))

    def test_pr1c3_r2_security_and_general_regressions(self):
        from collections import Counter
        import queue
        from oc_google import session_adapter as sa
        from oc_google.live_acp_client import AcpToolFaultError, AcpUpstreamError
        from oc_google.mcp_bridge import McpToolSpec, PendingMcpCall
        from oc_google.metadata_destination import InferenceForwardReceipt, ObservedFunctionCall
        from oc_google.metadata_ingress import InferenceGateState, TurnPermit
        from oc_openai.session_broker import SessionPolicy, _SessionJob
        from oc_providers.launch_limits import LaunchBudgetCoordinator
        from oc_providers.ordinary_holds import OrdinaryHoldActiveError, OrdinaryHoldStore

        # 1. P2-4 / Gen P3-1a: toolAction/toolSummary rejected inside nested allOf / anyOf / oneOf / $defs!
        for nested_schema in (
            {"type": "object", "allOf": [{"type": "object", "properties": {"toolAction": {"type": "string"}}}]},
            {"type": "object", "anyOf": [{"type": "object", "properties": {"toolSummary": {"type": "string"}}}]},
            {"type": "object", "$defs": {"sub": {"type": "object", "properties": {"toolAction": {"type": "string"}}}}},
        ):
            with self.assertRaisesRegex(sa.RequestRefused, "reserved property"):
                sa._validate_tool_schema(nested_schema)

        # 2. P2-1 / Gen P2-1 & P2-3b: non-200 error body containing a secret canary is blocked (403) + canary fault,
        #    and settle_fn hold reason (e.g., telemetry_missing_hold / ambiguous_send_hold) is preserved verbatim!
        class _Cap:
            def __init__(self):
                self.buf = bytearray()

            def sendall(self, d):
                self.buf.extend(d)

        fwd_faults: list[tuple[Exception, bool]] = []
        fwd = object.__new__(sa._InferenceForwardServer)
        fwd._permit_lock = threading.Lock()
        fwd._gate = InferenceGateState(secret_canaries=(b"NON200_SECRET_CANARY_77",))
        fwd._clock = time.monotonic
        fwd._on_fault = lambda exc, hit: fwd_faults.append((exc, hit))
        vbody = json.dumps({"model": "m1", "project": "p1", "request": {"contents": [{"role": "user", "parts": [{"text": "hi"}]}]}}).encode()
        req = SimpleNamespace(authorization=b"Bearer tok-12345", body=vbody)
        rec_500_canary = InferenceForwardReceipt(500, b'{"error":"NON200_SECRET_CANARY_77"}', False, None, None, None, None, None, False)
        fwd.set_turn(TurnPermit(expected_model="m1"), lambda _wc, s: s(), settle_fn=lambda _r: None)
        cap500 = _Cap()
        with patch.object(sa, "exchange_inference_sse", return_value=rec_500_canary):
            fwd._handle_inference_call(cap500, req)
        self.assertTrue(bytes(cap500.buf).startswith(b"HTTP/1.1 403"))
        self.assertNotIn(b"NON200_SECRET_CANARY_77", bytes(cap500.buf))
        self.assertTrue(fwd_faults[-1][1])

        rec_200 = InferenceForwardReceipt(200, b"data: {}\r\n\r\n", True, "STOP", 10, 5, 0, 15, False, canonical_sse=b"data: {}\r\n\r\n")
        fwd.set_turn(TurnPermit(expected_model="m1"), lambda _wc, s: s(), settle_fn=lambda _r: "telemetry_missing_hold")
        cap_tm = _Cap()
        with patch.object(sa, "exchange_inference_sse", return_value=rec_200):
            fwd._handle_inference_call(cap_tm, req)
        self.assertTrue(bytes(cap_tm.buf).startswith(b"HTTP/1.1 403"))
        self.assertIsInstance(fwd_faults[-1][0], OrdinaryHoldActiveError)
        self.assertEqual(fwd_faults[-1][0].code, "telemetry_missing_hold")

        # 3. P1-1 / Gen P1-1: Round 2 crash after completed Round 1 NEVER settles Round 2 using stale Round 1 receipt!
        home = self.root / "r2-home"
        state_dir = home / ".local" / "state" / "oc-sandbox" / "google"
        state_dir.mkdir(parents=True, mode=0o700)
        store = OrdinaryHoldStore(state_dir, "google", sandbox_root=home / "opencode-sandbox")
        store.load_or_create_scope_key()
        acct_key = "8" * 64
        snap = sa.GoogleProfileSnapshot("personal", "g-r2", "a" * 64, ("m1",), self.root, account_hold_key=acct_key)
        slot_dir = self.root / "r2-slot"
        slot_dir.mkdir(mode=0o700)
        job = _SessionJob(slot_dir, "inc_" + "c" * 32)
        job.prepare(config_payload=None)
        budget = LaunchBudgetCoordinator().budget_for("google--personal", "google/personal")
        budget.bind_account_key(acct_key)
        brk = sa.GoogleTextSessionBroker(
            snapshot=snap,
            runner_factory=lambda _s: None,
            request_budget=budget,
            socket_path=job.provider_socket,
            relay_proof=job.relay_proof,
            worker_token="tok-r2",
            lease=SimpleNamespace(active=lambda: True, status=lambda: "active"),
            connection=SimpleNamespace(require_active=lambda _b: None),
            binding=snap,
            models=("m1",),
            profile_label="personal",
            expected_port=8425,
            policy=SessionPolicy(
                acknowledged_exposure_digest=None, on_revoke=lambda: None, job_incarnation=job.incarnation,
                request_budget=budget, ordinary_hold_store=store, account_key=acct_key, hold_on_ambiguity=True,
            ),
        )
        brk.start()
        self.addCleanup(brk.close)

        pa, pb = socket.socketpair()
        self.addCleanup(pa.close)
        self.addCleanup(pb.close)
        r1_receipt = InferenceForwardReceipt(200, b"", True, "STOP", 100, 50, 0, 150, True)
        p_pending = PendingMcpCall("oc_gcall_r2", "read", '{"path":"a"}')

        class _CrashR2Runner:
            def __init__(self):
                self._claim = None
                self.closed = False

            def canaries(self):
                return (b"ERR_SECRET_CANARY_55",)

            def mcp_port(self):
                return 18999

            def set_step_turn(self, permit, claim_budget, *, settle_fn=None, arm_fn=None):
                self._claim = claim_budget

            def arm_mcp_step_calls(self, _c):
                pass

            def remaining_mcp_calls(self):
                return 0

            def clear_mcp_step_calls(self):
                pass

            def revoke_mcp_session(self):
                pass

            def close(self):
                self.closed = True

        r2_runner = _CrashR2Runner()
        ev_q: queue.Queue = queue.Queue()
        ot_r2 = sa._OpenTurn(
            runner=r2_runner, session_id="s1", model="m1", session_binding=("", "", "", "", ""),
            instructions_sha256="h", tools_fingerprint="t",
            active_tools=(McpToolSpec("read", "d", {"type": "object"}),),
            prior_items=(), turn_items_log=[],
            driver=SimpleNamespace(clear_permission_in_flight=lambda: None, request_cancel=lambda **_k: True, stop=lambda: None, join=lambda **_k: None),
            pending_call=p_pending, event_queue=ev_q, sse_receipt=r1_receipt,
        )

        def _crash_after_claim():
            p_pending.resume_event.wait(timeout=2.0)
            # Simulate Round 2 claiming budget & writing pending-send.json, then crashing BEFORE any Round 2 receipt!
            r2_runner._claim(1_000, lambda: None)
            ev_q.put(("fault", AcpUpstreamError("upstream crash /run/oc-native/leak 127.0.0.1:18999"), False))

        t_crash = threading.Thread(target=_crash_after_claim, daemon=True)
        t_crash.start()
        brk._open_turn = ot_r2
        brk._runner = r2_runner
        with self.assertRaises(sa.RequestRefused) as cm_r2:
            brk._resume_upstream_tool_step(pa, ot_r2, p_pending, sa._TrailingToolOutput("oc_gcall_r2", "result-data", False), threading.Event())
        t_crash.join(timeout=2.0)
        # Round 2 error message scrubbed internal paths & port (Gen P2-1)!
        self.assertNotIn("/run/oc-native", cm_r2.exception.message)
        self.assertNotIn("127.0.0.1:18999", cm_r2.exception.message)
        # Round 2 charged worst-case (~66,535 tokens) and latched durable ambiguous_send_hold (NOT settled as 150 tokens)!
        self.assertGreater(budget._usage_used, 60_000)
        insp = store.inspect_account(acct_key)
        self.assertTrue(insp.held)
        self.assertEqual(insp.reason, "ambiguous_send_hold")
        self.assertEqual(brk._committed_prompt_bytes, 0)

        # Clear hold for remaining assertions on brk
        hold_file = state_dir / "ordinary-holds" / acct_key / "ordinary-hold.json"
        if hold_file.exists():
            hold_file.unlink()
        budget._held_reason = None
        budget._coord._held_accounts.clear()

        # 4. P1-2 (forced-order proof): publish driver & open_turn BEFORE anything is sent to the child,
        #    proven deterministically by blocking start_prompt AFTER writing session/prompt until a real
        #    child subprocess completes forwarder arm_fn, ACP request_permission, and MCP tools/call!
        import http.server
        import subprocess
        import sys
        from oc_google.live_acp_client import LiveAcpClient
        from oc_google.mcp_bridge import VirtualMcpBridgeServer

        arm_holder: dict[str, object] = {}
        child_armed = threading.Event()
        child_reached_mcp = threading.Event()
        start_prompt_returned = threading.Event()
        order_flags = {"arm_before_return": False, "mcp_before_return": False}

        class _TriggerHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                arm_fn = arm_holder["arm_fn"]
                rec = InferenceForwardReceipt(
                    200, b"", True, "STOP", 20, 10, 0, 30, True,
                    function_calls=(ObservedFunctionCall("mcp_oc_read", '{"path":"forced.py"}', "fc_forced"),),
                )
                order_flags["arm_before_return"] = not start_prompt_returned.is_set()
                ok_arm = arm_fn(rec)
                child_armed.set()
                self.send_response(200 if ok_arm else 403)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *_args):
                pass

        trig_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TriggerHandler)
        trig_port = trig_srv.server_address[1]
        threading.Thread(target=trig_srv.serve_forever, daemon=True).start()
        self.addCleanup(trig_srv.shutdown)
        self.addCleanup(trig_srv.server_close)

        mcp_sock = self.root / "forced-mcp.sock"
        child_code = (
            "import json, socket, sys, urllib.request\n"
            "trig_port = int(sys.argv[1])\n"
            "mcp_sock = sys.argv[2]\n"
            "mcp_port = None\n"
            "mcp_tok = None\n"
            "def send(o): sys.stdout.write(json.dumps(o) + '\\n'); sys.stdout.flush()\n"
            "def post_mcp(body, sid=None):\n"
            "    raw = json.dumps(body).encode()\n"
            "    hdrs = [f'POST /mcp HTTP/1.1', f'Host: 127.0.0.1:{mcp_port}', f'Authorization: {mcp_tok}', 'Content-Type: application/json', f'Content-Length: {len(raw)}']\n"
            "    if sid: hdrs.append(f'Mcp-Session-Id: {sid}')\n"
            "    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
            "    s.settimeout(5.0)\n"
            "    s.connect(mcp_sock)\n"
            "    s.sendall(('\\r\\n'.join(hdrs) + '\\r\\n\\r\\n').encode() + raw)\n"
            "    resp = s.recv(65536)\n"
            "    s.close()\n"
            "    return resp\n"
            "for line in sys.stdin:\n"
            "    msg = json.loads(line)\n"
            "    m = msg.get('method')\n"
            "    if m == 'initialize':\n"
            "        send({'jsonrpc':'2.0','id':msg['id'],'result':{'protocolVersion':1,'agentInfo':{'version':'1.5.2'},'authMethods':[{'id':'oauth-personal'}]}})\n"
            "    elif m == 'session/new':\n"
            "        srv = msg['params']['mcpServers'][0]\n"
            "        mcp_port = srv['url'].split(':')[2].split('/')[0]\n"
            "        mcp_tok = srv['headers'][0]['value']\n"
            "        send({'jsonrpc':'2.0','id':msg['id'],'result':{'sessionId':'sid-forced-order'}})\n"
            "    elif m == 'session/set_config_option':\n"
            "        send({'jsonrpc':'2.0','id':msg['id'],'result':{'currentValue':msg['params']['value']}})\n"
            "    elif m == 'session/prompt':\n"
            "        pid = msg['id']\n"
            "        urllib.request.urlopen(urllib.request.Request(f'http://127.0.0.1:{trig_port}/arm', data=b'1', method='POST'), timeout=5).read()\n"
            "        send({'jsonrpc':'2.0','id':901,'method':'session/request_permission','params':{'sessionId':'sid-forced-order','toolCall':{'toolCallId':'tc1','title':'mcp_oc_read','_meta':{'is_mcp_tool_call':True,'mcp':{'server':'oc','tool':'read'}},'rawInput':{'arguments':{'path':'forced.py'}}},'options':[{'optionId':'allow1','kind':'allow_once'},{'optionId':'rej1','kind':'reject_once'}]}})\n"
            "        perm_reply = json.loads(sys.stdin.readline())\n"
            "        assert perm_reply['result']['outcome']['optionId'] == 'allow1'\n"
            "        init_resp = post_mcp({'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2025-03-26'}})\n"
            "        msid = [ln.split(':',1)[1].strip() for ln in init_resp.decode('latin1').splitlines() if ln.lower().startswith('mcp-session-id:')][0]\n"
            "        post_mcp({'jsonrpc':'2.0','id':2,'method':'tools/call','params':{'name':'read','arguments':{'path':'forced.py'}}}, sid=msid)\n"
            "        send({'jsonrpc':'2.0','id':pid,'result':{'stopReason':'end_turn'}})\n"
            "        break\n"
        )
        proc_fo = subprocess.Popen(
            [sys.executable, "-u", "-c", child_code, str(trig_port), str(mcp_sock)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )

        def _cleanup_fo():
            with suppress(Exception):
                proc_fo.kill()
            with suppress(Exception):
                proc_fo.wait(timeout=2)
            for s in (proc_fo.stdin, proc_fo.stdout):
                if s is not None:
                    with suppress(Exception):
                        s.close()

        self.addCleanup(_cleanup_fo)
        client_fo = LiveAcpClient(proc_fo)
        client_fo.initialize(deadline=time.monotonic() + 5.0)
        runner_fo = object.__new__(sa._LiveAgyProcessRunner)
        runner_fo._gate = InferenceGateState()
        runner_fo._on_async_fault = brk._on_runner_async_fault
        runner_fo._tool_call_lock = threading.Lock()
        runner_fo._on_tool_call_cb = None
        runner_fo._mcp_port = 18901
        from contextlib import nullcontext
        runner_fo._mcp_bridge = VirtualMcpBridgeServer(
            sock_path=mcp_sock,
            on_tool_call=lambda p: (
                order_flags.__setitem__("mcp_before_return", not start_prompt_returned.is_set()),
                child_reached_mcp.set(),
                runner_fo._handle_mcp_call(p),
            ),
            on_fault=runner_fo._handle_mcp_fault,
            peer_admitter=lambda *_a, **_k: nullcontext(SimpleNamespace(pid=1, active=lambda: True)),
            read_cgroup=lambda _p: b"forced-cg",
        )
        runner_fo._mcp_bridge.bind_cgroup(b"forced-cg")
        self.addCleanup(runner_fo._mcp_bridge.close)
        runner_fo._forwarder = SimpleNamespace(
            set_turn=lambda p, c, *, settle_fn=None, arm_fn=None: arm_holder.__setitem__("arm_fn", arm_fn),
            close=lambda: None,
        )
        runner_fo._client = client_fo
        runner_fo._closed = False
        runner_fo._service_cm = None
        runner_fo._service = None
        runner_fo._root = None
        orig_start_prompt = client_fo.start_prompt

        def _forced_order_start_prompt(*args, **kwargs):
            rid = orig_start_prompt(*args, **kwargs)
            # Force the child to complete arm_fn + request_permission + /mcp BEFORE start_prompt returns!
            assert child_reached_mcp.wait(timeout=5.0), "child did not reach /mcp before start_prompt returned"
            start_prompt_returned.set()
            return rid

        client_fo.start_prompt = _forced_order_start_prompt  # type: ignore[method-assign]
        brk._runner = runner_fo
        brk._committed_fingerprint = None
        brk._session_id = None
        p_fo_a, p_fo_b = socket.socketpair()
        self.addCleanup(p_fo_a.close)
        self.addCleanup(p_fo_b.close)
        p_fo_b.settimeout(5.0)
        parsed_fo = sa._ParsedGoogleRequest(
            route="responses", model="m1", newest_text="run forced order",
            active_tools=(McpToolSpec("read", "Read file", {"type": "object", "properties": {"path": {"type": "string"}}}),),
            tools_fingerprint="tfp-fo",
        )
        brk._start_new_tool_turn(p_fo_a, parsed_fo, threading.Event())
        fo_wire = p_fo_b.recv(65536)
        self.assertTrue(child_armed.is_set())
        self.assertTrue(child_reached_mcp.is_set())
        self.assertTrue(order_flags["arm_before_return"])
        self.assertTrue(order_flags["mcp_before_return"])
        self.assertIn(b"response.function_call_arguments.done", fo_wire)
        self.assertIn(b"forced.py", fo_wire)
        self.assertIsNotNone(brk._open_turn)
        # Cleanly release suspended MCP call and retire runner_fo
        brk._open_turn.pending_call.result_text = "ok"
        brk._open_turn.pending_call.resume_event.set()
        brk._open_turn.driver.join(timeout=2.0)
        brk._retire_runner()

        # 5. P2-3: _check_outbound_text_security normalizes lone surrogates BEFORE canary scan (never UnicodeEncodeError)!
        with self.assertRaisesRegex(sa.RequestRefused, "canary violation"):
            brk._check_outbound_text_security(pa, r2_runner, "half \ud83d ERR_SECRET_CANARY_55")
        brk._slot_closed = False
        brk._revoked.clear()
        self.assertEqual(brk._check_outbound_text_security(pa, r2_runner, "ok \ud83d clean"), "ok \ufffd clean")

        # 6. P2-2 & Gen P2-3a & idle 3-strike exact-1x accounting:
        #    (a) _retire_runner clears handled non-tool _async_fault without incrementing tool faults
        brk._consecutive_tool_faults = 0
        brk._on_runner_async_fault(RuntimeError("handled"), False)
        brk._retire_runner()
        self.assertIsNone(brk._async_fault)
        self.assertEqual(brk._consecutive_tool_faults, 0)
        #    (b) sticky canary_hit=True is NOT downgraded by a later non-canary fault, and _retire_runner revokes!
        brk._on_runner_async_fault(RuntimeError("canary"), True)
        brk._on_runner_async_fault(AcpToolFaultError("later-non-canary"), False)
        brk._retire_runner()
        self.assertTrue(brk._slot_closed)
        self.assertTrue(brk._revoked.is_set())
        brk._slot_closed = False
        brk._revoked.clear()
        #    (c) idle AcpToolFaultError cleared directly by _retire_runner STILL counts exact 1 strike (3 strikes revoke)!
        brk._consecutive_tool_faults = 0
        for strike in range(3):
            brk._on_runner_async_fault(AcpToolFaultError(f"retire-strike-{strike}"), False)
            brk._retire_runner()
            self.assertEqual(brk._consecutive_tool_faults, strike + 1)
        self.assertTrue(brk._slot_closed)
        self.assertTrue(brk._revoked.is_set())
        brk._slot_closed = False
        brk._revoked.clear()
        #    (d) idle AcpToolFaultError handled by _reap_if_idle counts exact 1 strike (NOT 2!), 3 strikes revoke!
        brk._consecutive_tool_faults = 0
        for strike in range(3):
            brk._on_runner_async_fault(AcpToolFaultError(f"reap-strike-{strike}"), False)
            brk._reap_if_idle()
            self.assertEqual(brk._consecutive_tool_faults, strike + 1)
        self.assertTrue(brk._slot_closed)
        self.assertTrue(brk._revoked.is_set())
        brk._slot_closed = False
        brk._revoked.clear()
        #    (e) active-turn AcpToolFaultError via event_queue clears _async_fault and counts exact 1 strike (NOT 2!)
        brk._consecutive_tool_faults = 0
        ot_af = sa._OpenTurn(
            runner=r2_runner, session_id="s-af", model="m1", session_binding=("", "", "", "", ""),
            instructions_sha256="h", tools_fingerprint="t", active_tools=(), prior_items=(), turn_items_log=[],
            driver=SimpleNamespace(request_cancel=lambda **_k: True, stop=lambda: None, join=lambda **_k: None),
            pending_call=None, event_queue=queue.Queue(),
        )
        brk._open_turn = ot_af
        brk._on_runner_async_fault(AcpToolFaultError("active-strike"), False)
        ev_af = ot_af.event_queue.get(timeout=1.0)
        with self.assertRaisesRegex(sa.RequestRefused, "disabled tool call"):
            brk._handle_open_turn_event(pa, ot_af, ev_af)
        self.assertEqual(brk._consecutive_tool_faults, 1)
        self.assertIsNone(brk._async_fault)
        brk._consecutive_tool_faults = 0

        # Pending canary_hit _async_fault refuses _execute_turn BEFORE spawning any runner!
        spawned: list[bool] = []
        brk._runner_factory = lambda _s: (spawned.append(True), r2_runner)[1]
        brk._runner = None
        brk._on_runner_async_fault(AcpToolFaultError("bg-canary"), True)
        with self.assertRaisesRegex(sa.RequestRefused, "no longer active"):
            brk._execute_turn(pa, sa._ParsedGoogleRequest(route="responses", model="m1", newest_text="hi"), threading.Event())
        self.assertEqual(spawned, [])

    def test_partition_step_function_calls_updates_whole_thought_signatures(self):
        import queue as _q
        from oc_google import session_adapter as sa
        from oc_google.metadata_destination import InferenceForwardReceipt

        # InferenceForwardReceipt always defaults thought_signatures to an empty tuple (never None or bare str).
        default_rec = InferenceForwardReceipt(200, b"", True, "STOP", 10, 5, 0, 15, False)
        self.assertEqual(default_rec.thought_signatures, ())
        self.assertIs(type(default_rec.thought_signatures), tuple)

        drv = SimpleNamespace(arm_step_permissions=lambda _p, _r: None)
        runner = SimpleNamespace(arm_mcp_step_calls=lambda _c: None)
        ot = sa._OpenTurn(
            runner=runner,
            session_id="s1",
            model="m1",
            session_binding=("a",),
            instructions_sha256="0" * 64,
            tools_fingerprint="1" * 64,
            active_tools=(),
            prior_items=(),
            turn_items_log=[],
            driver=drv,
            pending_call=None,
            event_queue=_q.Queue(),
        )
        # Empty tuple leaves observed_thought_signatures empty.
        self.assertTrue(sa._partition_step_function_calls(ot, default_rec, renew_fn=lambda: True))
        self.assertEqual(ot.observed_thought_signatures, set())

        # Tuple of whole signatures is merged as whole strings (never split into characters).
        rec_sigs = InferenceForwardReceipt(
            200, b"", True, "STOP", 10, 5, 0, 15, False,
            thought_signatures=("sig-alpha", "sig-beta"),
        )
        self.assertTrue(sa._partition_step_function_calls(ot, rec_sigs, renew_fn=lambda: True))
        self.assertEqual(ot.observed_thought_signatures, {"sig-alpha", "sig-beta"})

    def test_pr1c3_r3_canary_queue_race_and_hold_canary_regressions(self):
        import queue
        from oc_google import session_adapter as sa
        from oc_google.live_acp_client import AcpToolFaultError, LiveAcpError
        from oc_google.metadata_destination import InferenceForwardReceipt
        from oc_google.metadata_ingress import InferenceGateState, TurnPermit
        from oc_openai.session_broker import SessionPolicy, _SessionJob
        from oc_providers.launch_limits import LaunchBudgetCoordinator
        from oc_providers.ordinary_holds import OrdinaryHoldStore

        def _make_broker(tag: str):
            home = self.root / f"r3-home-{tag}"
            state_dir = home / ".local" / "state" / "oc-sandbox" / "google"
            state_dir.mkdir(parents=True, mode=0o700)
            st = OrdinaryHoldStore(state_dir, "google", sandbox_root=home / "opencode-sandbox")
            st.load_or_create_scope_key()
            ak = "9" * 64
            sn = sa.GoogleProfileSnapshot("personal", f"g-r3-{tag}", "a" * 64, ("m1",), self.root, account_hold_key=ak)
            sdir = self.root / f"r3-slot-{tag}"
            sdir.mkdir(mode=0o700)
            jb = _SessionJob(sdir, f"inc_{tag}_" + "d" * 24)
            jb.prepare(config_payload=None)
            bd = LaunchBudgetCoordinator().budget_for("google--personal", "google/personal")
            bd.bind_account_key(ak)
            rev: list[bool] = []
            b = sa.GoogleTextSessionBroker(
                snapshot=sn,
                runner_factory=lambda _s: None,
                request_budget=bd,
                socket_path=jb.provider_socket,
                relay_proof=jb.relay_proof,
                worker_token="tok-r3",
                lease=SimpleNamespace(active=lambda: True, status=lambda: "active"),
                connection=SimpleNamespace(require_active=lambda _b: None),
                binding=sn,
                models=("m1",),
                profile_label="personal",
                expected_port=8426,
                policy=SessionPolicy(
                    acknowledged_exposure_digest=None, on_revoke=lambda: rev.append(True),
                    job_incarnation=jb.incarnation, request_budget=bd,
                    ordinary_hold_store=st, account_key=ak, hold_on_ambiguity=True,
                ),
            )
            b.start()
            self.addCleanup(b.close)
            return b, st, ak, rev

        pa, pb = socket.socketpair()
        self.addCleanup(pa.close)
        self.addCleanup(pb.close)
        dummy_runner = SimpleNamespace(
            canaries=lambda: (), mcp_port=lambda: None,
            clear_mcp_step_calls=lambda: None, revoke_mcp_session=lambda: None, close=lambda: None,
        )
        dummy_driver = SimpleNamespace(request_cancel=lambda **_k: True, stop=lambda: None, join=lambda **_k: None)

        def _make_ot(sid: str) -> sa._OpenTurn:
            return sa._OpenTurn(
                runner=dummy_runner, session_id=sid, model="m1", session_binding=("", "", "", "", ""),
                instructions_sha256="h", tools_fingerprint="t", active_tools=(), prior_items=(), turn_items_log=[],
                driver=dummy_driver, pending_call=None, event_queue=queue.Queue(),
            )

        # Row 1: tool fault queued BEFORE a canary_hit=True fault MUST still close slot & revoke!
        with self.subTest("tool_fault_then_canary"):
            brk1, _, _, rev1 = _make_broker("r1")
            ot1 = _make_ot("s-r3-1")
            brk1._open_turn = ot1
            brk1._on_runner_async_fault(AcpToolFaultError("tool fault first"), False)
            brk1._on_runner_async_fault(AcpToolFaultError("secret canary hit"), True)
            brk1._on_runner_async_fault(AcpToolFaultError("later non-canary"), False)
            self.assertTrue(ot1.pending_fault is not None and ot1.pending_fault[1])
            first_ev = ot1.event_queue.get(timeout=1.0)
            self.assertFalse(first_ev[2])
            with self.assertRaisesRegex(sa.RequestRefused, "canary violation"):
                brk1._handle_open_turn_event(pa, ot1, first_ev)
            self.assertTrue(brk1._slot_closed)
            self.assertTrue(brk1._revoked.is_set())
            self.assertEqual(rev1, [True])
            self.assertIsNone(brk1._async_fault)

        # Row 2: driver error queued BEFORE a canary_hit=True fault MUST still close slot & revoke!
        with self.subTest("driver_error_then_canary"):
            brk2, _, _, rev2 = _make_broker("r2")
            ot2 = _make_ot("s-r3-2")
            brk2._open_turn = ot2
            ot2.event_queue.put(("fault", LiveAcpError("driver pipe closed"), False))
            brk2._on_runner_async_fault(AcpToolFaultError("secret canary hit"), True)
            first_ev = ot2.event_queue.get(timeout=1.0)
            self.assertIsInstance(first_ev[1], LiveAcpError)
            self.assertFalse(first_ev[2])
            with self.assertRaisesRegex(sa.RequestRefused, "canary violation"):
                brk2._handle_open_turn_event(pa, ot2, first_ev)
            self.assertTrue(brk2._slot_closed)
            self.assertTrue(brk2._revoked.is_set())
            self.assertEqual(rev2, [True])
            self.assertIsNone(brk2._async_fault)

        # P3: upstream response that BOTH latches a durable hold AND leaks a secret canary MUST revoke AND keep hold latched!
        with self.subTest("hold_and_canary_both_enforced"):
            brk3, store3, acct3, _ = _make_broker("r3")

            class _Cap:
                def __init__(self):
                    self.buf = bytearray()

                def sendall(self, d):
                    self.buf.extend(d)

            fwd_faults: list[tuple[Exception, bool]] = []
            fwd = object.__new__(sa._InferenceForwardServer)
            fwd._permit_lock = threading.Lock()
            fwd._gate = InferenceGateState(secret_canaries=(b"HOLD_PLUS_CANARY_SECRET_99",))
            fwd._clock = time.monotonic
            fwd._on_fault = lambda exc, hit: fwd_faults.append((exc, hit))
            vbody = json.dumps({"model": "m1", "project": "p1", "request": {"contents": [{"role": "user", "parts": [{"text": "hi"}]}]}}).encode()
            req = SimpleNamespace(authorization=b"Bearer tok-12345", body=vbody)
            rec_both = InferenceForwardReceipt(
                200, b'data: {"text":"HOLD_PLUS_CANARY_SECRET_99"}\r\n\r\n', True, "STOP", 10, 90_000, 0, 90_010, False,
                canonical_sse=b'data: {"text":"HOLD_PLUS_CANARY_SECRET_99"}\r\n\r\n',
            )
            permit_both = TurnPermit(expected_model="m1")
            accountant = sa._GoogleStepAccountant(brk3, pa, "m1")
            claim_fn, settle_fn = accountant.open_call(70_000, permit=permit_both)
            fwd.set_turn(permit_both, claim_fn, settle_fn=settle_fn)
            cap = _Cap()
            try:
                with patch.object(
                    sa, "exchange_inference_sse",
                    side_effect=lambda **kw: (kw["deliver"](lambda: None), rec_both)[1],
                ):
                    fwd._handle_inference_call(cap, req)
            finally:
                accountant.close_call(completed=False)
            self.assertTrue(bytes(cap.buf).startswith(b"HTTP/1.1 403"))
            self.assertNotIn(b"HOLD_PLUS_CANARY_SECRET_99", bytes(cap.buf))
            self.assertTrue(fwd_faults and fwd_faults[-1][1])
            insp = store3.inspect_account(acct3)
            self.assertTrue(insp.held)
            self.assertEqual(insp.reason, "overage_hold")
            # Also cover latched_reason with _on_fault=None (no canary): still refuses 403 cleanly.
            fwd._on_fault = None
            fwd.set_turn(TurnPermit(expected_model="m1"), lambda _wc, s: s(), settle_fn=lambda _r: "overage_hold")
            cap_nf = _Cap()
            rec_clean = InferenceForwardReceipt(200, b"data: {}\r\n\r\n", True, "STOP", 10, 5, 0, 15, False, canonical_sse=b"data: {}\r\n\r\n")
            with patch.object(sa, "exchange_inference_sse", return_value=rec_clean):
                fwd._handle_inference_call(cap_nf, req)
            self.assertTrue(bytes(cap_nf.buf).startswith(b"HTTP/1.1 403"))

    @staticmethod
    def _send_framed_responses_raw(
        handle, token: str, prompt_text: str, *, model: str, port: int, relay_mod, request_length,
    ) -> bytes:
        raw_body = json.dumps({
            "model": model,
            "tool_choice": "none",
            "stream": True,
            "store": False,
            "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": prompt_text}]}],
        }).encode("utf-8")
        req = (
            f"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
            f"Authorization: Bearer {token}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(raw_body)}\r\nConnection: close\r\n\r\n"
        ).encode("ascii") + raw_body
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(5.0)
            sock.connect(str(handle.relay_paths.provider_socket))
            sock.sendall(relay_mod.PROOF_PREFIX + handle.job.relay_proof + request_length.pack(len(req)) + req)
            buf = bytearray()
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                buf.extend(chunk)
            return bytes(buf)
        finally:
            sock.close()

    def _assert_watcher_disconnect_race(
        self,
        *,
        google_adapter,
        pref_personal,
        budget_personal,
        slot_w,
        send_fn,
        send_raw_fn,
        reg_lock: threading.Lock,
        reg_status: dict[str, object],
        active_personal_reg: object,
        holder_calls: list[tuple[str, Path, str]],
        revoked_slots: list[int],
    ) -> None:
        with reg_lock:
            reg_status["personal"] = active_personal_reg
        budget_personal._used = 0
        slot_dir_p2 = self.root / "slot-gp-watch"
        slot_dir_p2.mkdir(mode=0o700)
        revoked_p2_ev = threading.Event()
        peer_in_handler = threading.Event()

        def _on_revoke_p2(idx: int) -> None:
            revoked_slots.append(idx)
            revoked_p2_ev.set()

        with google_adapter.open_slot(
            pref_personal,
            slot_index=2,
            slot_root=slot_dir_p2,
            port=8414,
            worker_token="tok-gp2",
            acknowledged_exposure_digest=None,
            on_revoke=_on_revoke_p2,
            request_budget=budget_personal,
        ) as slot_p2:
            slot_p2.activate_route()
            orig_read = slot_p2.broker._read_peer_request

            def _gated_read(peer):
                peer_in_handler.set()
                revoked_p2_ev.wait(timeout=5.0)
                return orig_read(peer)

            slot_p2.broker._read_peer_request = _gated_read
            calls_before = len(holder_calls)
            outcome: dict[str, object] = {}

            def _run_client() -> None:
                try:
                    outcome["raw"] = send_raw_fn(slot_p2, "tok-gp2", "after watcher disconnect", port=8414)
                except OSError as exc:
                    outcome["oserror"] = exc

            client_thread = threading.Thread(target=_run_client, daemon=True)
            try:
                client_thread.start()
                self.assertTrue(peer_in_handler.wait(timeout=5.0))
                with reg_lock:
                    reg_status["personal"] = None
                self.assertTrue(revoked_p2_ev.wait(timeout=5.0))
                client_thread.join(timeout=5.0)
                self.assertFalse(client_thread.is_alive())
            finally:
                revoked_p2_ev.set()
                slot_p2.broker._read_peer_request = orig_read

            self.assertIn(2, revoked_slots)
            self.assertTrue("oserror" in outcome or outcome.get("raw") == b"")
            self.assertEqual(len(holder_calls), calls_before)

            st_after, body_after = send_fn(slot_p2, "tok-gp2", "after watcher already revoked", port=8414)
            self.assertEqual(st_after, 400)
            self.assertIn(b"slot_closed", body_after)
            self.assertEqual(len(holder_calls), calls_before)

            st_w4, body_w4 = send_fn(slot_w, "tok-gw", "work still alive after watcher disconnect", port=8413)
            self.assertEqual(st_w4, 200)
            self.assertIn(b"holder:work:", body_w4)

    def test_two_enabled_google_accounts_with_gpt_in_one_picker_route_isolate_and_filter(self):
        from oc_google import session_adapter as sa
        from oc_google.live_acp_client import LiveAcpTurnResult
        from oc_google.metadata_destination import InferenceForwardReceipt
        from oc_google.registration import Phase
        from oc_openai.session_adapter import build_openai_provider_entry
        from oc_openai.session_broker import REQUEST_LENGTH, relay_mod as _relay_mod
        from oc_providers.catalog import (
            build_multi_provider_opencode_config,
            plan_interactive_launch,
        )
        from oc_providers.config import LaunchDefaults, ProviderConfig
        from oc_providers.contracts import (
            InstancePreflight,
            ProviderInstanceSpec,
            ReadinessState,
        )
        from oc_providers.launch_limits import LaunchBudgetCoordinator
        from oc_providers.ordinary_holds import OrdinaryHoldStore

        hold_state = self.root / "two-acct-holds"
        hold_state.mkdir(mode=0o700)
        hold_store = OrdinaryHoldStore(hold_state, "google", sandbox_root=self.root / "opencode-sandbox")
        hold_store.load_or_create_scope_key()

        prof_p = self.root / "prof-personal"
        prof_w = self.root / "prof-work"
        prof_p.mkdir(mode=0o700)
        prof_w.mkdir(mode=0o700)
        acct_p = "1" * 64
        acct_w = "2" * 64
        build_digest = "a" * 64
        profiles = {
            "personal": sa.GoogleProfileSnapshot(
                label="personal", generation="gen-pers", build_digest=build_digest,
                models=("gemini-2.5-pro", "gemini-2.5-flash"),
                profile_dir=prof_p, account_hold_key=acct_p,
            ),
            "work": sa.GoogleProfileSnapshot(
                label="work", generation="gen-work", build_digest=build_digest,
                models=("gemini-2.5-pro",),
                profile_dir=prof_w, account_hold_key=acct_w,
            ),
        }
        reg_lock = threading.Lock()
        active_personal_reg = SimpleNamespace(
            generation="gen-pers", phase=Phase.COLD_RETIREMENT_OBSERVED, build_digest=build_digest,
        )
        reg_status: dict[str, object] = {
            "personal": active_personal_reg,
            "work": SimpleNamespace(
                generation="gen-work", phase=Phase.COLD_RETIREMENT_OBSERVED, build_digest=build_digest,
            ),
        }
        watch_sees_active: set[int] = set()

        def _status_checker(label: str):
            with reg_lock:
                if label == "personal" and threading.get_ident() in watch_sees_active:
                    return active_personal_reg
                return reg_status.get(label)

        holder_calls: list[tuple[str, Path, str]] = []
        missing_usage_labels: set[str] = set()

        class _IsolatedHolderRunner:
            def __init__(self, snap: sa.GoogleProfileSnapshot):
                self._snap = snap
                self._n = 0

            def new_session(self, *, deadline):
                del deadline
                self._n += 1
                return f"sid-{self._snap.label}-{self._n}"

            def run_turn(self, *, session_id, model, prompt_text, deadline, cancel_event, claim_budget, on_receipt=None):
                del deadline, cancel_event, on_receipt
                holder_calls.append((self._snap.label, self._snap.profile_dir, model))
                claim_budget(20_000)
                if self._snap.label in missing_usage_labels:
                    rec = InferenceForwardReceipt(200, b"", True, "STOP", None, None, None, None, False)
                else:
                    rec = InferenceForwardReceipt(200, b"", True, "STOP", 40, 10, 0, 50, False)
                return LiveAcpTurnResult(text=f"holder:{self._snap.label}:{session_id}", receipt=rec)

            def close(self):
                pass

        class _MinimalOpenAIAdapter:
            kind = "openai"
            requires_prepared_grant = False

            def is_qualified(self, auth_mode: str, placement: str) -> bool:
                return auth_mode == "subscription" and placement == "sandbox"

            def discover_instances(self):
                return (ProviderInstanceSpec(kind="openai", label="personal", enabled=True, auth_mode="subscription"),)

            def preflight_instance(self, spec: ProviderInstanceSpec) -> InstancePreflight:
                return InstancePreflight(
                    spec=spec,
                    readiness=ReadinessState.READY,
                    models=("gpt-5.4",),
                )

            def provider_config_entry(self, preflight, *, port, worker_token, display_label=None, proof_hardened=False):
                del proof_hardened
                return build_openai_provider_entry(
                    label=display_label or preflight.spec.label,
                    port=port,
                    worker_token=worker_token,
                    models=preflight.models,
                )

        google_adapter = sa.GoogleSessionAdapter(
            profile_loader=lambda: profiles,
            runner_factory=_IsolatedHolderRunner,
            status_checker=_status_checker,
            expected_build_digest=lambda: build_digest,
            hold_state_dir=hold_state,
        )
        adapters = {"openai": _MinimalOpenAIAdapter(), "google": google_adapter}

        cfg = ProviderConfig(
            instances=(
                ProviderInstanceSpec(kind="openai", label="personal", enabled=True, auth_mode="subscription"),
                ProviderInstanceSpec(kind="google", label="personal", enabled=True, auth_mode="subscription"),
                ProviderInstanceSpec(kind="google", label="work", enabled=True, auth_mode="subscription"),
            ),
            provider_defaults={},
            launch=LaunchDefaults(),
        )

        class _Term:
            def attended(self): return True
            def write(self, _t): pass
            def error(self, _t): pass
            def confirm(self, _p): return True
            def choose(self, _p, _opts): return 0

        # 1. One launch with GPT + two enabled Google accounts -> separate picker rows with configured names.
        plan = plan_interactive_launch(
            instance_name="default", cwd="project", provider_filter="",
            cli_ui_mode="default", config=cfg, adapters=adapters, terminal=_Term(),
        )
        self.assertEqual(
            [item.spec.scoped_id for item in plan.admitted],
            ["openai--personal", "google--personal", "google--work"],
        )
        opencode_cfg = build_multi_provider_opencode_config(
            plan=plan,
            adapters=adapters,
            slot_ports={"openai--personal": 8411, "google--personal": 8412, "google--work": 8413},
            slot_tokens={"openai--personal": "tok-oai", "google--personal": "tok-gp", "google--work": "tok-gw"},
        )
        providers = opencode_cfg["providers"]
        self.assertIn("google/personal", providers["google--personal"]["name"])
        self.assertIn("(work)", providers["google--work"]["name"])
        self.assertIn("openai/personal", providers["openai--personal"]["name"])
        expected_picker_models = {
            "openai--personal": {"gpt-5.4": "GPT-5.4 - openai/personal"},
            "google--personal": {
                "gemini-2.5-pro": "Gemini 2.5 Pro - google/personal",
                "gemini-2.5-flash": "Gemini 2.5 Flash - google/personal",
            },
            "google--work": {"gemini-2.5-pro": "Gemini 2.5 Pro - work"},
        }
        self.assertEqual(
            {
                provider_id: {model_id: model["name"] for model_id, model in entry["models"].items()}
                for provider_id, entry in providers.items()
            },
            expected_picker_models,
        )

        # 2. Separate holders, folders, budgets, and registrations; per-row routing + isolation.
        coord = LaunchBudgetCoordinator()
        budget_p = coord.budget_for(
            "google--personal", "google/personal",
            max_requests=len(expected_picker_models["google--personal"]), max_concurrent=1,
        )
        budget_w = coord.budget_for("google--work", "google/work", max_requests=5, max_concurrent=1)
        slot_dir_p = self.root / "slot-gp"
        slot_dir_w = self.root / "slot-gw"
        slot_dir_p.mkdir(mode=0o700)
        slot_dir_w.mkdir(mode=0o700)
        pref_by_id = {item.spec.scoped_id: item for item in plan.admitted}

        def _send_raw(handle, token, prompt_text, *, port, model="gemini-2.5-pro"):
            return self._send_framed_responses_raw(
                handle,
                token,
                prompt_text,
                model=model,
                port=port,
                relay_mod=_relay_mod,
                request_length=REQUEST_LENGTH,
            )

        def _send(handle, token, prompt_text, *, port, model="gemini-2.5-pro"):
            raw = _send_raw(handle, token, prompt_text, port=port, model=model)
            head, _, body = raw.partition(b"\r\n\r\n")
            return int(head.split(b" ", 2)[1]), body

        revoked_slots: list[int] = []
        with google_adapter.open_slot(
            pref_by_id["google--personal"], slot_index=0, slot_root=slot_dir_p, port=8412,
            worker_token="tok-gp", acknowledged_exposure_digest=None,
            on_revoke=revoked_slots.append, request_budget=budget_p,
        ) as slot_p, google_adapter.open_slot(
            pref_by_id["google--work"], slot_index=1, slot_root=slot_dir_w, port=8413,
            worker_token="tok-gw", acknowledged_exposure_digest=None,
            on_revoke=revoked_slots.append, request_budget=budget_w,
        ) as slot_w:
            slot_p.activate_route()
            slot_w.activate_route()
            self.assertNotEqual(slot_p.relay_paths.provider_socket, slot_w.relay_paths.provider_socket)

            for label, profile_dir, slot, token, port, budget, sibling_budget in (
                ("personal", prof_p, slot_p, "tok-gp", 8412, budget_p, budget_w),
                ("work", prof_w, slot_w, "tok-gw", 8413, budget_w, budget_p),
            ):
                for model in expected_picker_models[f"google--{label}"]:
                    with self.subTest(account=label, model=model):
                        calls_before_turn = len(holder_calls)
                        used_before_turn = budget._used
                        sibling_used_before_turn = sibling_budget._used
                        status, body = _send(slot, token, f"hello {label} {model}", port=port, model=model)
                        self.assertEqual(status, 200)
                        self.assertIn(f"holder:{label}:".encode(), body)
                        self.assertEqual(holder_calls[calls_before_turn:], [(label, profile_dir, model)])
                        self.assertEqual(budget._used, used_before_turn + 1)
                        self.assertEqual(sibling_budget._used, sibling_used_before_turn)

            # Cross-account token on work slot is refused with zero extra holder calls.
            calls_before_wrong_token = len(holder_calls)
            st_x, _ = _send(slot_w, "tok-gp", "wrong token", port=8413)
            self.assertEqual(st_x, 401)
            self.assertEqual(len(holder_calls), calls_before_wrong_token)

            # 3. Exhausting google/personal's budget refuses personal while leaving google/work usable.
            st_p2, body_p2 = _send(slot_p, "tok-gp", "over budget", port=8412)
            self.assertEqual(st_p2, 400)
            self.assertIn(b"instance_request_limit_reached", body_p2)
            st_w2, body_w2 = _send(slot_w, "tok-gw", "work still alive", port=8413)
            self.assertEqual(st_w2, 200)
            self.assertIn(b"holder:work:", body_w2)
            self.assertEqual(budget_w._used, 2)

            # 3b. Account-scoped durable hold isolation: 3 consecutive missing-usage answers on google/personal
            #     latch telemetry_missing_hold ONLY on personal (refusing with recover-hold and 0 holder calls),
            #     while google/work remains unheld and usable (200).
            budget_p.max_requests = 10
            budget_p._used = 0
            missing_usage_labels.add("personal")
            for idx in range(3):
                st_mu, _ = _send(slot_p, "tok-gp", f"missing usage {idx}", port=8412)
                self.assertEqual(st_mu, 200)
            missing_usage_labels.discard("personal")
            insp_p = hold_store.inspect_account(acct_p)
            self.assertTrue(insp_p.held)
            self.assertEqual(insp_p.reason, "telemetry_missing_hold")
            self.assertFalse(hold_store.inspect_account(acct_w).held)
            calls_before_held = len(holder_calls)
            st_held, body_held = _send(slot_p, "tok-gp", "blocked while held", port=8412)
            self.assertEqual(st_held, 400)
            self.assertIn(b"recover-hold", body_held)
            self.assertEqual(len(holder_calls), calls_before_held)
            st_w_held, body_w_held = _send(slot_w, "tok-gw", "work usable while personal held", port=8413)
            self.assertEqual(st_w_held, 200)
            self.assertIn(b"holder:work:", body_w_held)

            # 4a. Signing out / disconnecting google/personal (request observes retirement before watcher)
            #     returns 400 slot_closed with zero further holder calls while leaving google/work usable.
            budget_p._used = 0
            budget_p._held_reason = None
            budget_p._coord._held_accounts.clear()
            hold_file_p = hold_state / "ordinary-holds" / acct_p / "ordinary-hold.json"
            if hold_file_p.exists():
                hold_file_p.unlink()
            watch_ident = slot_p.broker._watch_thread.ident
            self.assertIsNotNone(watch_ident)
            calls_before_disconnect = len(holder_calls)
            with reg_lock:
                watch_sees_active.add(watch_ident)
                reg_status["personal"] = None
            try:
                st_p3, body_p3 = _send(slot_p, "tok-gp", "after disconnect", port=8412)
            finally:
                with reg_lock:
                    watch_sees_active.discard(watch_ident)
            self.assertEqual(st_p3, 400)
            self.assertIn(b"slot_closed", body_p3)
            self.assertEqual(len(holder_calls), calls_before_disconnect)
            self.assertIn(0, revoked_slots)
            st_w3, body_w3 = _send(slot_w, "tok-gw", "work still alive after personal disconnect", port=8413)
            self.assertEqual(st_w3, 200)
            self.assertIn(b"holder:work:", body_w3)
            self.assertEqual(budget_w._used, 4)

            # 4b. Watcher observes retirement while a request is already accepted: closes without HTTP reply,
            #     makes zero further holder calls, and leaves google/work usable.
            self._assert_watcher_disconnect_race(
                google_adapter=google_adapter,
                pref_personal=pref_by_id["google--personal"],
                budget_personal=budget_p,
                slot_w=slot_w,
                send_fn=_send,
                send_raw_fn=_send_raw,
                reg_lock=reg_lock,
                reg_status=reg_status,
                active_personal_reg=active_personal_reg,
                holder_calls=holder_calls,
                revoked_slots=revoked_slots,
            )
            self.assertEqual(budget_w._used, 5)

        # 5. --provider google/work leaves ONLY google--work admitted and configured.
        plan_only_work = plan_interactive_launch(
            instance_name="default", cwd="project", provider_filter="google/work",
            cli_ui_mode="default", config=cfg, adapters=adapters, terminal=_Term(),
        )
        self.assertEqual([item.spec.scoped_id for item in plan_only_work.admitted], ["google--work"])
        cfg_only_work = build_multi_provider_opencode_config(
            plan=plan_only_work,
            adapters=adapters,
            slot_ports={"google--work": 8413},
            slot_tokens={"google--work": "tok-gw"},
        )
        self.assertEqual(list(cfg_only_work["providers"].keys()), ["google--work"])
        self.assertIn("(work)", cfg_only_work["providers"]["google--work"]["name"])
        self.assertFalse(hold_store.inspect_account(acct_p).held)
        self.assertFalse(hold_store.inspect_account(acct_w).held)

    def test_google_watcher_shared_busy_budget_immediate_disconnect_esc_and_exception_fail_closed(self):
        import contextlib
        import socket
        from oc_google import session_adapter as sa
        from oc_openai.connection import ConnectionError as OpenAIConnectionError
        from oc_openai.session_broker import SessionPolicy
        from oc_providers.ordinary_holds import OrdinaryHoldStore

        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        tmp.chmod(0o700)
        hold_state = tmp / "hold-state"
        hold_state.mkdir(mode=0o700)
        store = OrdinaryHoldStore(hold_state, "google", sandbox_root=tmp / "sb")
        snap = sa.GoogleProfileSnapshot("personal", "g1", "a" * 64, ("gemini-2.5-pro",), tmp, "c" * 64)

        def _make_broker(name: str, *, require_active, clock_fn=time.monotonic, on_revoke=None):
            lease = SimpleNamespace(
                status=lambda: "active", active=lambda: True, fence=contextlib.nullcontext,
                deadline_ns=time.monotonic_ns() + 60 * 10**9,
            )
            conn = SimpleNamespace(require_active=require_active)
            broker = sa.GoogleTextSessionBroker(
                snapshot=snap,
                runner_factory=lambda _s: None,
                clock=clock_fn,
                socket_path=tmp / f"{name}.sock",
                relay_proof=b"p" * 32,
                worker_token="tok-gw-test",
                lease=lease,
                connection=conn,
                binding=object(),
                models=("gemini-2.5-pro",),
                profile_label="personal",
                expected_port=8401,
                policy=SessionPolicy(
                    ordinary_hold_store=None,
                    account_key="c" * 64,
                    hold_on_ambiguity=False,
                    on_revoke=on_revoke,
                ),
            )
            self.addCleanup(broker.close)
            return broker

        # 1. Short transient busy (< 5s) followed by recovery does NOT revoke GoogleTextSessionBroker.
        now = [100.0]
        state = {"mode": "busy"}

        def _check_short(_binding):
            if state["mode"] == "busy":
                raise OpenAIConnectionError("connection_storage_busy")
            if state["mode"] == "retired":
                raise OpenAIConnectionError("connection_retired")

        b_short = _make_broker("g-short", require_active=_check_short, clock_fn=lambda: now[0])
        ticks = [0]

        def _step_short(_t):
            ticks[0] += 1
            if ticks[0] == 1:
                now[0] = 104.0  # still < 5s busy
            elif ticks[0] == 2:
                state["mode"] = "active"
                now[0] = 106.0  # recovered to active, resets busy timer
            elif ticks[0] == 3:
                state["mode"] = "busy"
                now[0] = 108.0  # fresh busy window (< 5s)
            else:
                b_short._stopped.set()

        with patch.object(b_short._stopped, "wait", side_effect=_step_short):
            b_short._watch_revocation()
        self.assertFalse(b_short._revoked.is_set())

        # 2. Continuous busy >= 5s DOES revoke GoogleTextSessionBroker via shared busy tracker.
        now2 = [200.0]
        b_long = _make_broker(
            "g-long",
            require_active=lambda _b: (_ for _ in ()).throw(OpenAIConnectionError("connection_storage_busy")),
            clock_fn=lambda: now2[0],
        )
        ticks2 = [0]

        def _step_long(_t):
            ticks2[0] += 1
            now2[0] = 200.0 + ticks2[0] * 2.6  # 202.6 -> not yet, 205.2 -> >= 5s -> revoke
            if ticks2[0] > 4:
                b_long._stopped.set()

        with patch.object(b_long._stopped, "wait", side_effect=_step_long):
            b_long._watch_revocation()
        self.assertTrue(b_long._revoked.is_set())

        # 3. Disconnect during an active turn ends it at once (cancels active turn event + revokes).
        disc_revoked = threading.Event()
        disc_state = {"disconnected": False}
        b_disc = _make_broker(
            "g-disc",
            require_active=lambda _b: (_ for _ in ()).throw(OpenAIConnectionError("connection_retired"))
            if disc_state["disconnected"] else None,
            on_revoke=disc_revoked.set,
        )
        active_cancel = threading.Event()
        with b_disc._lock:
            b_disc._cancels[active_cancel] = False
        b_disc.start()
        time.sleep(0.05)
        self.assertFalse(b_disc._revoked.is_set())
        disc_state["disconnected"] = True
        self.assertTrue(disc_revoked.wait(timeout=2.0), "Google disconnect did not revoke promptly")
        self.assertTrue(b_disc._revoked.is_set())
        self.assertTrue(active_cancel.is_set(), "Google disconnect did not cancel active turn")

        # 4. Esc / peer disconnect during an active turn cancels the turn promptly without revoking slot.
        b_esc = _make_broker("g-esc", require_active=lambda _b: None)
        s_client, s_broker = socket.socketpair()
        self.addCleanup(s_client.close)
        self.addCleanup(s_broker.close)
        esc_cancel = threading.Event()
        with b_esc._queue_lock:
            b_esc._active_turn_peer = (s_broker, esc_cancel)
        b_esc.start()
        time.sleep(0.05)
        self.assertFalse(esc_cancel.is_set())
        s_client.close()
        self.assertTrue(esc_cancel.wait(timeout=2.0), "Google Esc/peer close did not cancel active turn")
        self.assertFalse(b_esc._revoked.is_set())

        # 5. Unexpected exception inside GoogleTextSessionBroker watcher thread fails closed and revokes connection.
        boom_revoked = threading.Event()
        b_boom = _make_broker(
            "g-boom",
            require_active=lambda _b: (_ for _ in ()).throw(RuntimeError("unexpected google watcher boom")),
            on_revoke=boom_revoked.set,
        )
        boom_cancel = threading.Event()
        with b_boom._lock:
            b_boom._cancels[boom_cancel] = False
        b_boom.start()
        self.assertTrue(boom_revoked.wait(timeout=2.0), "Google watcher exception failed to invoke on_revoke")
        self.assertTrue(b_boom._revoked.is_set(), "Google watcher exception failed to revoke broker")
        self.assertTrue(boom_cancel.is_set(), "Google watcher exception failed to cancel active turn")


class TestMultiModelPickerRuntimeAndGuardrails(unittest.TestCase):
    """Gate 2 tests for per-model capabilities, P3-1 session lock/re-check, P3-2 limits/tools, and P3-3 errors."""

    def setUp(self):
        global sa, _reg
        from oc_google import registration as _reg_mod, session_adapter as _sa_mod

        sa = _sa_mod
        _reg = _reg_mod

    @staticmethod
    def _post_bytes(body: dict, *, port: int = 8401, token: str = "tok-1") -> bytes:
        raw = json.dumps(body).encode("utf-8")
        return (
            f"POST /v1/responses HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Authorization: Bearer {token}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(raw)}\r\n\r\n"
        ).encode("ascii") + raw

    def test_provider_config_entry_projects_per_model_capabilities_and_limits(self):
        from oc_google.cold_catalog import CatalogModelSpec

        specs = (
            CatalogModelSpec(id="gemini-2.5-pro", tools=True, context_limit=1_048_576, output_limit=65_535),
            CatalogModelSpec(id="gemini-2.5-text", tools=False, context_limit=131_072, output_limit=8_192),
        )
        snap = sa.GoogleProfileSnapshot(
            label="personal",
            generation="g" * 32,
            build_digest=sa.pinned_build_digest(),
            models=("gemini-2.5-pro", "gemini-2.5-text"),
            profile_dir=Path("/tmp/p"),
            account_hold_key="a" * 64,
            model_specs=specs,
        )
        inst = ProviderInstanceSpec(kind="google", label="personal", enabled=True, auth_mode="subscription")
        pf = InstancePreflight(spec=inst, readiness=ReadinessState.READY, models=snap.models, handle=snap)
        adapter = sa.GoogleSessionAdapter(profile_loader=lambda: {"personal": snap})

        cfg = adapter.provider_config_entry(pf, port=8401, worker_token="tok-1")
        self.assertTrue(cfg["models"]["gemini-2.5-pro"]["capabilities"]["tools"])
        self.assertEqual(cfg["models"]["gemini-2.5-pro"]["limit"], {"context": 1_048_576, "output": 65_535})
        self.assertFalse(cfg["models"]["gemini-2.5-text"]["capabilities"]["tools"])
        self.assertEqual(cfg["models"]["gemini-2.5-text"]["limit"], {"context": 131_072, "output": 8_192})

        cfg_hardened = adapter.provider_config_entry(pf, port=8401, worker_token="tok-1", proof_hardened=True)
        self.assertFalse(cfg_hardened["models"]["gemini-2.5-pro"]["capabilities"]["tools"])
        self.assertFalse(cfg_hardened["models"]["gemini-2.5-text"]["capabilities"]["tools"])

    def test_p3_2_text_only_model_refuses_tools_choice_previous_response_id_and_tool_items(self):
        from oc_google.cold_catalog import CatalogModelSpec

        specs = (
            CatalogModelSpec(id="gemini-2.5-pro", tools=True, context_limit=1_048_576, output_limit=65_535),
            CatalogModelSpec(id="gemini-2.5-text", tools=False, context_limit=131_072, output_limit=8_192),
        )
        snap = sa.GoogleProfileSnapshot(
            label="personal",
            generation="g" * 32,
            build_digest=sa.pinned_build_digest(),
            models=("gemini-2.5-pro", "gemini-2.5-text"),
            profile_dir=Path("/tmp/p"),
            account_hold_key="a" * 64,
            model_specs=specs,
        )
        tool_decl = [{"type": "function", "name": "read_file", "parameters": {"type": "object", "properties": {}}}]
        for label, payload in (
            ("tools_list", {"model": "gemini-2.5-text", "tools": tool_decl, "input": [{"role": "user", "content": "hi"}]}),
            ("tool_choice_auto", {"model": "gemini-2.5-text", "tool_choice": "auto", "input": [{"role": "user", "content": "hi"}]}),
            ("tool_choice_required", {"model": "gemini-2.5-text", "tool_choice": "required", "input": [{"role": "user", "content": "hi"}]}),
            ("previous_response_id", {"model": "gemini-2.5-text", "previous_response_id": "resp_1", "input": [{"role": "user", "content": "hi"}]}),
            ("prior_function_call", {
                "model": "gemini-2.5-text",
                "input": [
                    {"type": "function_call", "call_id": "c1", "name": "read_file", "arguments": "{}"},
                    {"type": "function_call_output", "call_id": "c1", "output": "ok"},
                ],
            }),
        ):
            with self.subTest(case=label):
                raw = self._post_bytes(payload)
                with self.assertRaises(sa.RequestRefused) as ctx:
                    sa.parse_google_responses_request(
                        raw,
                        expected_token="tok-1",
                        allowed_models=frozenset(snap.models),
                        expected_port=8401,
                        allow_tools=True,
                        model_tools_supported=lambda m: snap.spec_for_model(m).tools,
                    )
                self.assertEqual(ctx.exception.status, 400)
                self.assertEqual(ctx.exception.code, "tools_unsupported_for_model")

        # Plain text turn with tool_choice="none" succeeds on text-only model; previous_response_id on
        # tool-capable model still fails as invalid_request.
        ok_raw = self._post_bytes({"model": "gemini-2.5-text", "tool_choice": "none", "input": [{"role": "user", "content": "hi"}]})
        parsed = sa.parse_google_responses_request(
            ok_raw,
            expected_token="tok-1",
            allowed_models=frozenset(snap.models),
            expected_port=8401,
            allow_tools=True,
            model_tools_supported=lambda m: snap.spec_for_model(m).tools,
        )
        self.assertFalse(parsed.tools_active)
        bad_prev_pro = self._post_bytes({"model": "gemini-2.5-pro", "previous_response_id": "resp_1", "input": [{"role": "user", "content": "hi"}]})
        with self.assertRaises(sa.RequestRefused) as ctx_pro:
            sa.parse_google_responses_request(
                bad_prev_pro,
                expected_token="tok-1",
                allowed_models=frozenset(snap.models),
                expected_port=8401,
                allow_tools=True,
                model_tools_supported=lambda m: snap.spec_for_model(m).tools,
            )
        self.assertEqual(ctx_pro.exception.code, "invalid_request")

    def test_p3_2_effective_output_limit_threaded_across_budget_and_permit(self):
        from oc_google.cold_catalog import CatalogModelSpec

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        root.chmod(0o700)
        specs = (CatalogModelSpec(id="gemini-small", tools=True, context_limit=131_072, output_limit=4_096),)
        snap = sa.GoogleProfileSnapshot(
            label="personal",
            generation="g" * 32,
            build_digest=sa.pinned_build_digest(),
            models=("gemini-small",),
            profile_dir=root,
            account_hold_key="a" * 64,
            model_specs=specs,
        )
        seen_attempts: list[int] = []
        seen_claims: list[int] = []
        seen_permits: list[int] = []

        class _TrackingBudget(sa._DefaultLaunchBudget):
            @contextmanager
            def attempt(self, *, worst_case_units: int, attempts: int = 1):
                seen_attempts.append(worst_case_units)
                with super().attempt(worst_case_units=worst_case_units, attempts=attempts) as st:
                    yield st

            def claim_before_write(self, state, *, worst_case_input, worst_case_output, attempts=1, claim_id=None):
                seen_claims.append(worst_case_output)
                return super().claim_before_write(
                    state,
                    worst_case_input=worst_case_input,
                    worst_case_output=worst_case_output,
                    attempts=attempts,
                    claim_id=claim_id,
                )

        class _FakeRunner:
            def new_session(self, *, deadline, tools=()):
                return "sess-1"

            def run_turn(self, *, session_id, model, prompt_text, deadline, cancel_event, claim_budget, on_receipt=None, max_output_tokens=65535):
                seen_permits.append(max_output_tokens)
                claim_budget(100, lambda: None)
                rec = sa.InferenceForwardReceipt(200, b"data: {}\r\n\r\n", True, "STOP", 50, 20, 0, 70, False, canonical_sse=b"data: {}\r\n\r\n")
                if on_receipt:
                    on_receipt(rec)
                return sa.LiveAcpTurnResult(text="hello", receipt=rec)

            def close(self):
                pass

        job = sa._SessionJob(root / "slot", "inc_small")
        (root / "slot").mkdir(mode=0o700)
        job.prepare(config_payload=None)
        job.activate()
        self.addCleanup(job.revoke)
        conn = sa._GoogleSlotConnection(
            snap,
            status_checker=lambda _l: sa._SnapshotRegStatus(snap.generation, _reg.Phase.COLD_RETIREMENT_OBSERVED, snap.build_digest),
        )
        budget = _TrackingBudget()
        broker = sa.GoogleTextSessionBroker(
            snapshot=snap,
            runner_factory=lambda _s: _FakeRunner(),
            request_budget=budget,
            socket_path=job.provider_socket,
            relay_proof=job.relay_proof,
            worker_token="tok-1",
            lease=job.lease,
            connection=conn,
            binding=snap,
            models=snap.models,
            profile_label="personal",
            expected_port=8401,
        )
        self.addCleanup(broker.close)
        pa, pb = socket.socketpair()
        self.addCleanup(pa.close)
        self.addCleanup(pb.close)
        raw = self._post_bytes({"model": "gemini-small", "input": [{"role": "user", "content": "hi"}]})
        with patch.object(broker, "_read_peer_request", return_value=raw):
            broker._handle_peer(pa)
        resp = pb.recv(8192)
        self.assertIn(b"HTTP/1.1 200 OK", resp)
        self.assertEqual(seen_claims, [4_096])
        self.assertEqual(seen_permits, [4_096])
        self.assertTrue(seen_attempts and seen_attempts[0] < 30_000)

        # Verify _make_tools_permit also threads effective_output_limit.
        ot = sa._OpenTurn(
            runner=_FakeRunner(), session_id="s", model="gemini-small", session_binding=("", "", "", "", ""),
            instructions_sha256="", tools_fingerprint="", active_tools=(), prior_items=(), turn_items_log=[],
            driver=None, pending_call=None, event_queue=sa.queue.Queue(),
        )
        self.assertEqual(broker._make_tools_permit(ot).max_output_tokens, 4_096)

    def test_p3_3_active_model_invalidation_acp_rejection_and_typed_redacted_refusals(self):
        from oc_google.live_acp_client import AcpModelRejectedError, AcpUpstreamError, LiveAcpClient, LiveAcpError, _verify_turn_receipt

        # 1. LiveAcpClient.set_model raises AcpModelRejectedError on well-formed JSON-RPC error or unconfirmed model,
        # and LiveAcpError on malformed error object.
        r_in, w_in = os.pipe()
        r_out, w_out = os.pipe()
        self.addCleanup(lambda: [os.close(fd) for fd in (r_in, w_in, r_out, w_out)])
        fake_proc = SimpleNamespace(stdin=SimpleNamespace(fileno=lambda: w_in), stdout=SimpleNamespace(fileno=lambda: r_out))
        client = LiveAcpClient(fake_proc)

        os.write(w_out, b'{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"unknown model"}}\n')
        with self.assertRaises(AcpModelRejectedError):
            client.set_model("s1", "gemini-bad", deadline=time.monotonic() + 5.0)

        os.write(w_out, b'{"jsonrpc":"2.0","id":2,"result":{"currentValue":"gemini-other"}}\n')
        with self.assertRaises(AcpModelRejectedError):
            client.set_model("s1", "gemini-bad", deadline=time.monotonic() + 5.0)

        os.write(w_out, b'{"jsonrpc":"2.0","id":3,"error":"malformed"}\n')
        with self.assertRaises(LiveAcpError) as bad_err:
            client.set_model("s1", "gemini-bad", deadline=time.monotonic() + 5.0)
        self.assertNotIsInstance(bad_err.exception, AcpModelRejectedError)

        # 2. _LiveAgyProcessRunner._select_model tracks and invalidates _active_model on ANY error.
        runner_obj = object.__new__(sa._LiveAgyProcessRunner)
        runner_obj._active_model = None
        runner_obj._client = Mock()
        runner_obj._select_model("s1", "gemini-2.5-pro", deadline=time.monotonic() + 5.0)
        self.assertEqual(runner_obj._active_model, "gemini-2.5-pro")
        runner_obj._client.set_model.side_effect = AcpModelRejectedError("no")
        with self.assertRaises(AcpModelRejectedError):
            runner_obj._select_model("s1", "gemini-missing", deadline=time.monotonic() + 5.0)
        self.assertIsNone(runner_obj._active_model)

        # 3. _verify_turn_receipt attaches status and error_status to AcpUpstreamError.
        p = sa.TurnPermit(expected_model="gemini-2.5-pro")
        p.receipt = sa.InferenceForwardReceipt(
            403, b'{"error":{"status":"PERMISSION_DENIED","message":"SECRET_TEXT"}}', False, None, None, None, None, None,
            False, False, b"", upstream_error_status="PERMISSION_DENIED",
        )
        with self.assertRaises(AcpUpstreamError) as up_err:
            _verify_turn_receipt(p)
        self.assertEqual(up_err.exception.status, 403)
        self.assertEqual(up_err.exception.error_status, "PERMISSION_DENIED")

        # 4. Broker maps AcpModelRejectedError WITHOUT retiring runner, and maps 403/404/429/400 redacted codes.
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        root.chmod(0o700)
        snap = sa.GoogleProfileSnapshot(
            label="personal", generation="g" * 32, build_digest=sa.pinned_build_digest(),
            models=("gemini-2.5-pro",), profile_dir=root, account_hold_key="a" * 64,
        )
        job = sa._SessionJob(root / "slot", "inc_err")
        (root / "slot").mkdir(mode=0o700)
        job.prepare(config_payload=None)
        job.activate()
        self.addCleanup(job.revoke)
        conn = sa._GoogleSlotConnection(
            snap,
            status_checker=lambda _l: sa._SnapshotRegStatus(snap.generation, _reg.Phase.COLD_RETIREMENT_OBSERVED, snap.build_digest),
        )
        closed_count = [0]

        class _RejectingRunner:
            def __init__(self):
                self.err: Exception = AcpModelRejectedError("model unavailable")

            def new_session(self, *, deadline, tools=()):
                return "sess-1"

            def run_turn(self, **_kw):
                raise self.err

            def close(self):
                closed_count[0] += 1

        fake_runner = _RejectingRunner()
        broker = sa.GoogleTextSessionBroker(
            snapshot=snap,
            runner_factory=lambda _s: fake_runner,
            socket_path=job.provider_socket,
            relay_proof=job.relay_proof,
            worker_token="tok-1",
            lease=job.lease,
            connection=conn,
            binding=snap,
            models=snap.models,
            profile_label="personal",
            expected_port=8401,
        )
        self.addCleanup(broker.close)

        def _send_one() -> bytes:
            pa, pb = socket.socketpair()
            raw = self._post_bytes({"model": "gemini-2.5-pro", "input": [{"role": "user", "content": "hi"}]})
            try:
                with patch.object(broker, "_read_peer_request", return_value=raw):
                    broker._handle_peer(pa)
                return pb.recv(8192)
            finally:
                pa.close()
                pb.close()

        # AcpModelRejectedError -> google_model_unavailable, runner stays alive!
        reply_unavail = _send_one()
        self.assertIn(b"google_model_unavailable", reply_unavail)
        self.assertEqual(closed_count[0], 0)
        self.assertIs(broker._runner, fake_runner)

        # 403, 404, 429, 400 -> typed redacted codes, zero raw upstream error.message!
        for exc, expected_code in (
            (AcpUpstreamError("SECRET_403_RAW", status=403, error_status="PERMISSION_DENIED"), b"google_model_entitlement_refused"),
            (AcpUpstreamError("SECRET_404_RAW", status=404, error_status="NOT_FOUND"), b"google_model_not_found"),
            (AcpUpstreamError("SECRET_429_RAW", status=429, error_status="RESOURCE_EXHAUSTED"), b"google_rate_limited"),
            (AcpUpstreamError("SECRET_400_RAW", status=400, error_status="INVALID_ARGUMENT"), b"google_request_refused"),
        ):
            fake_runner.err = exc
            reply = _send_one()
            self.assertIn(expected_code, reply)
            self.assertNotIn(b"SECRET_", reply)

        # Tool request 400 wording distinguishes tool request vs text request.
        mapped_tool = broker._map_upstream_refusal(
            AcpUpstreamError("x", status=400, error_status="INVALID_ARGUMENT"),
            model="gemini-2.5-pro",
            tools_active=True,
        )
        self.assertIsNotNone(mapped_tool)
        self.assertIn("tool request", mapped_tool.message)

    def test_p3_1_open_slot_acquires_shared_session_lock_and_rechecks_custody_and_catalog(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            root.chmod(0o700)
            state_dir = root / "state"
            state_dir.mkdir(mode=0o700)
            key = "f" * 64
            snap = sa.GoogleProfileSnapshot(
                label="personal",
                generation="g" * 32,
                build_digest=sa.pinned_build_digest(),
                models=("gemini-2.5-pro",),
                profile_dir=root,
                account_hold_key=key,
            )
            inst = ProviderInstanceSpec(kind="google", label="personal", enabled=True, auth_mode="subscription")
            pf = InstancePreflight(spec=inst, readiness=ReadinessState.READY, models=snap.models, handle=snap)
            adapter = sa.GoogleSessionAdapter(
                profile_loader=lambda: {"personal": snap},
                runner_factory=lambda _s: Mock(),
                hold_state_dir=state_dir,
            )

            # 1. Holding LOCK_EX blocks open_slot with google_account_busy.
            with _reg.google_account_session_lock(key, shared=False, state_dir=state_dir):
                with self.assertRaises(ProviderIntegrityError) as busy_err:
                    with adapter.open_slot(
                        pf, slot_index=0, slot_root=root / "s1", port=8401, worker_token="tok-1",
                        acknowledged_exposure_digest=None, on_revoke=lambda _i: None,
                        request_budget=sa._DefaultLaunchBudget(),
                    ):
                        pass
                self.assertEqual(busy_err.exception.code, "google_account_busy")

            # 2. While open_slot is active, it holds LOCK_SH, blocking LOCK_EX refresh/disconnect.
            with adapter.open_slot(
                pf, slot_index=0, slot_root=root / "s2", port=8401, worker_token="tok-1",
                acknowledged_exposure_digest=None, on_revoke=lambda _i: None,
                request_budget=sa._DefaultLaunchBudget(),
            ):
                with self.assertRaises(_reg.AccountSessionBusy):
                    with _reg.google_account_session_lock(key, shared=False, state_dir=state_dir):
                        pass

            # 3. Post-lock re-verification catches changed catalog or lingering custody fail-closed!
            real_adapter = sa.GoogleSessionAdapter(hold_state_dir=state_dir)
            st_ok = _reg.RegistrationStatus("personal", "r" * 32, snap.generation, _reg.Phase.COLD_RETIREMENT_OBSERVED, snap.build_digest, key)
            with (
                patch.object(_reg.RegistrationJournal, "status", return_value=st_ok),
                patch.object(_reg.RegistrationJournal, "read_historical_catalog", return_value=_reg.HistoricalGoogleCatalog(("gemini-other",), version=3)),
                self.assertRaises(ProviderIntegrityError) as chg_err,
            ):
                real_adapter._verify_slot_catalog_after_lock(snap)
            self.assertEqual(chg_err.exception.code, "google_catalog_changed")

            with (
                patch.object(_reg.RegistrationJournal, "status", side_effect=_reg.RegistrationUnavailable("interrupted cold")),
                self.assertRaises(ProviderIntegrityError) as cust_err,
            ):
                real_adapter._verify_slot_catalog_after_lock(snap)
            self.assertEqual(cust_err.exception.code, "google_catalog_changed")

            # 4. preflight_instance returns NEEDS_VERIFY (not DISCONNECTED) for an existing unready/empty v3 profile.
            with (
                patch.object(_reg.RegistrationJournal, "list_labels", return_value=_reg.LabelInventory(("personal",), (), ())),
                patch.object(sa, "_default_profile_loader", return_value={}),
                patch.object(_reg.RegistrationJournal, "status", return_value=st_ok),
            ):
                res_pf = sa.GoogleSessionAdapter(hold_state_dir=state_dir).preflight_instance(inst)
            self.assertEqual(res_pf.readiness, ReadinessState.NEEDS_VERIFY)

            # 5. Cover remaining adapter/broker/parser edge branches cleanly.
            with patch.object(_reg.RegistrationJournal, "status", side_effect=_reg.RegistrationUnavailable("bad")):
                self.assertTrue(sa.GoogleSessionAdapter._label_exists_but_unready("personal"))
            with (
                patch.object(_reg.RegistrationJournal, "status", return_value=None),
                self.assertRaises(ProviderIntegrityError) as miss_err,
            ):
                real_adapter._verify_slot_catalog_after_lock(snap)
            self.assertEqual(miss_err.exception.code, "google_catalog_changed")
            # Happy-path _acquire_slot_session_lock on _default_profile_loader passes post-lock verification.
            with (
                patch.object(_reg.RegistrationJournal, "status", return_value=st_ok),
                patch.object(_reg.RegistrationJournal, "read_historical_catalog", return_value=_reg.HistoricalGoogleCatalog(("gemini-2.5-pro",), version=3)),
            ):
                with real_adapter._acquire_slot_session_lock(snap, discovery_only=False):
                    pass
            with (
                patch.object(sa, "google_account_session_lock", side_effect=_reg.RegistrationUnavailable("lock fail")),
                self.assertRaises(ProviderIntegrityError) as lk_err,
            ):
                with real_adapter._acquire_slot_session_lock(snap, discovery_only=False):
                    pass
            self.assertEqual(lk_err.exception.code, "google_session_lock_unavailable")

            # Non-dict JSON body & non-list input on text-only model.
            raw_arr = (
                b"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8401\r\nAuthorization: Bearer tok-1\r\n"
                b"Content-Type: application/json\r\nContent-Length: 2\r\n\r\n[]"
            )
            with self.assertRaises(sa.RequestRefused) as arr_err:
                sa.parse_google_responses_request(raw_arr, expected_token="tok-1", allowed_models=frozenset({"m"}), expected_port=8401)
            self.assertEqual(arr_err.exception.code, "invalid_request")
            sa._refuse_tools_for_text_only_model({"model": "m", "input": "not-a-list"}, "m")

            # _model_spec(None), _raise_step_exception mapped refusals, and tool-turn AcpModelRejectedError / 404.
            from oc_google.live_acp_client import AcpModelRejectedError, AcpUpstreamError

            job = sa._SessionJob(root / "slot_edges", "inc_e")
            (root / "slot_edges").mkdir(mode=0o700)
            job.prepare(config_payload=None)
            job.activate()
            conn = sa._GoogleSlotConnection(
                snap, status_checker=lambda _l: sa._SnapshotRegStatus(snap.generation, _reg.Phase.COLD_RETIREMENT_OBSERVED, snap.build_digest),
            )
            tool_runner = Mock()
            tool_runner.new_session.return_value = "s1"
            brk = sa.GoogleTextSessionBroker(
                snapshot=snap, runner_factory=lambda _s: tool_runner, socket_path=job.provider_socket,
                relay_proof=job.relay_proof, worker_token="tok-1", lease=job.lease, connection=conn,
                binding=snap, models=snap.models, profile_label="personal", expected_port=8401,
            )
            pa, pb = socket.socketpair()
            try:
                self.assertEqual(brk._model_spec(None).id, "")
                with self.assertRaises(sa.RequestRefused) as r_mod:
                    brk._raise_step_exception(Mock(), tool_runner, AcpModelRejectedError("no"), canary_hit=False, model="gemini-2.5-pro")
                self.assertEqual(r_mod.exception.code, "google_model_unavailable")
                with self.assertRaises(sa.RequestRefused) as r_403:
                    brk._raise_step_exception(Mock(), tool_runner, AcpUpstreamError("no", status=403), canary_hit=False, model="gemini-2.5-pro")
                self.assertEqual(r_403.exception.code, "google_model_entitlement_refused")

                parsed_tool = sa._ParsedGoogleRequest(
                    route="responses", model="gemini-2.5-pro", newest_text="hi",
                    active_tools=(sa.McpToolSpec(name="read_file", description="d", input_schema={"type": "object"}),),
                )
                tool_runner.start_tool_turn.side_effect = AcpModelRejectedError("no")
                with self.assertRaises(sa.RequestRefused) as st_mod:
                    brk._start_new_tool_turn(pa, parsed_tool, sa.threading.Event())
                self.assertEqual(st_mod.exception.code, "google_model_unavailable")
                tool_runner.start_tool_turn.side_effect = AcpUpstreamError("no", status=404)
                with self.assertRaises(sa.RequestRefused) as st_404:
                    brk._start_new_tool_turn(pa, parsed_tool, sa.threading.Event())
                self.assertEqual(st_404.exception.code, "google_model_not_found")

                ot = sa._OpenTurn(
                    runner=tool_runner, session_id="s1", model="gemini-2.5-pro", session_binding=("", "", "", "", ""),
                    instructions_sha256="", tools_fingerprint="", active_tools=parsed_tool.active_tools,
                    prior_items=(), turn_items_log=[], driver=Mock(), pending_call=None, event_queue=sa.queue.Queue(),
                )
                consumed = SimpleNamespace(result_text="", is_error=False, resume_event=sa.threading.Event())
                tool_out = sa._TrailingToolOutput(call_id="c1", output="ok")
                with (
                    patch.object(brk, "_wait_open_turn_event", side_effect=AcpUpstreamError("no", status=429)),
                    self.assertRaises(sa.RequestRefused) as res_429,
                ):
                    brk._resume_upstream_tool_step(pa, ot, consumed, tool_out, sa.threading.Event())
                self.assertEqual(res_429.exception.code, "google_rate_limited")
            finally:
                pa.close()
                pb.close()
                brk.close()
                job.revoke()

    def test_r2_unmapped_upstream_canary_port_scrub_and_rejected_model_cleanup(self):
        from contextlib import nullcontext
        from oc_google.live_acp_client import AcpModelRejectedError, AcpUpstreamError
        from oc_google.mcp_bridge import VirtualMcpBridgeServer

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        root.chmod(0o700)
        snap = sa.GoogleProfileSnapshot(
            label="personal",
            generation="g" * 32,
            build_digest=sa.pinned_build_digest(),
            models=("gemini-2.5-pro", "gemini-2.5-flash"),
            profile_dir=root,
            account_hold_key="a" * 64,
        )
        conn = sa._GoogleSlotConnection(
            snap,
            status_checker=lambda _l: sa._SnapshotRegStatus(snap.generation, _reg.Phase.COLD_RETIREMENT_OBSERVED, snap.build_digest),
        )

        def _make_broker(name: str, factory):
            slot_dir = root / name
            slot_dir.mkdir(mode=0o700)
            job = sa._SessionJob(slot_dir, f"inc_{name}")
            job.prepare(config_payload=None)
            job.activate()
            self.addCleanup(job.revoke)
            brk = sa.GoogleTextSessionBroker(
                snapshot=snap,
                runner_factory=factory,
                socket_path=job.provider_socket,
                relay_proof=job.relay_proof,
                worker_token="tok-1",
                lease=job.lease,
                connection=conn,
                binding=snap,
                models=snap.models,
                profile_label="personal",
                expected_port=8401,
            )
            self.addCleanup(brk.close)
            return brk

        def _post(brk, body: dict) -> bytes:
            pa, pb = socket.socketpair()
            raw = self._post_bytes(body)
            try:
                with patch.object(brk, "_read_peer_request", return_value=raw):
                    brk._handle_peer(pa)
                return pb.recv(16384)
            finally:
                pa.close()
                pb.close()

        # 1. P1-2 (text-only + tool turns): unmapped AcpUpstreamError scrubs mcp_port AND triggers canary fault!
        secret_canary = b"CANARY-TOKEN-XYZ-99999"
        mcp_port_val = 43219

        class _PortAndCanaryRunner:
            def __init__(self, err_factory):
                self._err_factory = err_factory
                self.closed = 0

            def canaries(self):
                return (secret_canary,)

            def mcp_port(self):
                return mcp_port_val

            def new_session(self, *, deadline, tools=()):
                return "sess-p12"

            def run_turn(self, **_kw):
                raise self._err_factory()

            def start_tool_turn(self, **_kw):
                raise self._err_factory()

            def set_step_turn(self, *_a, **_kw):
                pass

            def revoke_mcp_session(self):
                pass

            def close(self):
                self.closed += 1

        # Text-only: mcp_port scrubbed
        brk_tp = _make_broker(
            "tp", lambda _s: _PortAndCanaryRunner(lambda: AcpUpstreamError(f"http://127.0.0.1:{mcp_port_val}/mcp err"))
        )
        rep_tp = _post(brk_tp, {"model": "gemini-2.5-pro", "input": [{"role": "user", "content": "hi"}]})
        self.assertIn(b"google_turn_failed", rep_tp)
        self.assertNotIn(str(mcp_port_val).encode("ascii"), rep_tp)

        # Text-only: secret canary closes slot without echoing canary!
        brk_tc = _make_broker(
            "tc", lambda _s: _PortAndCanaryRunner(lambda: AcpUpstreamError(f"leaked {secret_canary.decode()}"))
        )
        rep_tc = _post(brk_tc, {"model": "gemini-2.5-pro", "input": [{"role": "user", "content": "hi"}]})
        self.assertIn(b"slot_closed", rep_tc)
        self.assertNotIn(secret_canary, rep_tc)
        self.assertTrue(brk_tc._slot_closed)

        tool_def = [{"type": "function", "name": "read_file", "description": "d", "parameters": {"type": "object"}}]
        # Tool turn: mcp_port scrubbed
        brk_mp = _make_broker(
            "mp", lambda _s: _PortAndCanaryRunner(lambda: AcpUpstreamError(f"http://127.0.0.1:{mcp_port_val}/mcp boom"))
        )
        rep_mp = _post(brk_mp, {"model": "gemini-2.5-pro", "tools": tool_def, "input": [{"role": "user", "content": "hi"}]})
        self.assertIn(b"google_turn_failed", rep_mp)
        self.assertNotIn(str(mcp_port_val).encode("ascii"), rep_mp)

        # Tool turn: secret canary closes slot without echoing canary!
        brk_mc = _make_broker(
            "mc", lambda _s: _PortAndCanaryRunner(lambda: AcpUpstreamError(f"leaked {secret_canary.decode()}"))
        )
        rep_mc = _post(brk_mc, {"model": "gemini-2.5-pro", "tools": tool_def, "input": [{"role": "user", "content": "hi"}]})
        self.assertIn(b"slot_closed", rep_mc)
        self.assertNotIn(secret_canary, rep_mc)
        self.assertTrue(brk_mc._slot_closed)

        # 2. Security P2-1 + General P2-1: start_tool_turn on real _LiveAgyProcessRunner + VirtualMcpBridgeServer
        #    rejecting model leaves MCP bridge revoked (tool call refused!), _on_tool_call_cb None, _main_session_id None,
        #    keeps runner alive, and next turn on working model sends the WHOLE conversation!
        bridge_sock = root / "mcp.sock"
        bridge = VirtualMcpBridgeServer(
            sock_path=bridge_sock,
            on_tool_call=lambda _p: None,
            on_fault=lambda _f: None,
            canary_fn=lambda: (),
            peer_admitter=lambda _conn, **_kw: nullcontext(SimpleNamespace(active=lambda: True)),
        )
        bridge.bind_cgroup(b"/test")
        self.addCleanup(bridge.close)

        live_runner = object.__new__(sa._LiveAgyProcessRunner)
        live_runner._closed = False
        live_runner._root = None
        live_runner._service_cm = None
        live_runner._service = None
        live_runner._mcp_port = 41234
        live_runner._mcp_bridge = bridge
        live_runner._gate = Mock(canaries=Mock(return_value=()))
        live_runner._forwarder = Mock()
        live_runner._tool_call_lock = sa.threading.Lock()
        live_runner._on_tool_call_cb = None
        live_runner._active_model = None
        seen_prompts: list[str] = []
        seen_sessions: list[str] = []
        sess_counter = [0]
        captured_tokens: list[str] = []

        def _fake_new_session(*, deadline, mcp_url=None, mcp_token=None, mcp_max_output_bytes=None):
            del deadline, mcp_url, mcp_max_output_bytes
            sess_counter[0] += 1
            sid = f"sid-{sess_counter[0]}"
            seen_sessions.append(sid)
            if mcp_token:
                captured_tokens.append(mcp_token)
            return sid

        def _fake_set_model(sid, model, *, deadline):
            del sid, deadline
            if model == "gemini-2.5-flash":
                raise AcpModelRejectedError("model rejected")

        live_runner._client = Mock(
            new_session=Mock(side_effect=_fake_new_session),
            set_model=Mock(side_effect=_fake_set_model),
            allocate_request_id=Mock(return_value=7),
        )

        # Also cover start_prompt exception clearing _on_tool_call_cb = None on _LiveAgyProcessRunner.start_tool_turn.
        live_runner._client.start_prompt = Mock(side_effect=RuntimeError("prompt fail"))
        with (
            patch.object(sa, "AcpTurnDriver", return_value=Mock(stop=Mock(), join=Mock())),
            self.assertRaisesRegex(RuntimeError, "prompt fail"),
        ):
            live_runner.start_tool_turn(
                session_id="s-err",
                model="gemini-2.5-pro",
                prompt_text="hi",
                deadline=time.monotonic() + 5.0,
                permit=sa.TurnPermit(expected_model="gemini-2.5-pro"),
                claim_budget=lambda *_a, **_kw: None,
                settle_fn=lambda *_a, **_kw: None,
                arm_fn=lambda *_a, **_kw: None,
                on_driver_ready=lambda _d: None,
                on_tool_call=lambda _p: None,
                on_complete=lambda _t: None,
                on_fault=lambda _e: None,
                on_before_resource_deny=lambda: None,
            )
        self.assertIsNone(live_runner._on_tool_call_cb)

        def _fake_start_prompt(sid, prompt_text, *, deadline, req_id):
            del sid, deadline, req_id
            seen_prompts.append(prompt_text)

        live_runner._client.start_prompt = Mock(side_effect=_fake_start_prompt)

        brk_p21 = _make_broker("p21", lambda _s: live_runner)
        prior_hist = [
            {"role": "user", "content": "EARLIER_USER_MSG"},
            {"role": "assistant", "content": "EARLIER_ASST_MSG"},
            {"role": "user", "content": "NEW_TOOL_TURN"},
        ]
        rep_rej = _post(brk_p21, {"model": "gemini-2.5-flash", "tools": tool_def, "input": prior_hist})
        self.assertIn(b"google_model_unavailable", rep_rej)
        self.assertIs(brk_p21._runner, live_runner)
        self.assertFalse(live_runner._closed)
        self.assertIsNone(live_runner._on_tool_call_cb)
        self.assertIsNone(brk_p21._main_session_id)
        self.assertIsNone(brk_p21._committed_fingerprint)
        # Tool call against the revoked MCP bridge MUST be refused (401 / revoked)!
        self.assertEqual(len(captured_tokens), 1)
        rejected_tok = captured_tokens[0]
        mcp_body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}}).encode()
        mcp_req = (
            f"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:41234\r\nAuthorization: Bearer {rejected_tok}\r\n"
            f"Content-Type: application/json\r\nContent-Length: {len(mcp_body)}\r\nConnection: close\r\n\r\n"
        ).encode() + mcp_body
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as ms:
            ms.settimeout(3.0)
            ms.connect(str(bridge_sock))
            ms.sendall(mcp_req)
            mcp_resp = ms.recv(4096)
        self.assertTrue(mcp_resp.startswith(b"HTTP/1.1 401") or b"403" in mcp_resp[:20], f"Unexpected MCP reply: {mcp_resp!r}")

        # Next turn on working model opens a fresh session and sends the WHOLE conversation!
        def _fake_complete_prompt(sid, prompt_text, *, deadline, req_id):
            del sid, deadline, req_id
            seen_prompts.append(prompt_text)
            ot_now = brk_p21._open_turn
            assert ot_now is not None
            ot_now.sse_receipt = sa.InferenceForwardReceipt(200, b"", True, "STOP", 10, 5, 0, 15, False)
            ot_now.event_queue.put(("complete", "tool-turn-ok"))

        live_runner._client.start_prompt = Mock(side_effect=_fake_complete_prompt)
        with patch.object(sa, "AcpTurnDriver", return_value=Mock(stop=Mock(), join=Mock(), request_cancel=Mock(return_value=True))):
            rep_ok = _post(brk_p21, {"model": "gemini-2.5-pro", "tools": tool_def, "input": prior_hist})
        self.assertIn(b"HTTP/1.1 200 OK", rep_ok)
        self.assertIn(b"tool-turn-ok", rep_ok)
        self.assertEqual(len(seen_sessions), 2)
        self.assertEqual(len(seen_prompts), 1)
        self.assertIn("EARLIER_USER_MSG", seen_prompts[0])
        self.assertIn("EARLIER_ASST_MSG", seen_prompts[0])
        self.assertIn("NEW_TOOL_TURN", seen_prompts[0])

        # 3. General P2-1 (text-only fresh-session AcpModelRejectedError): stale _committed_fingerprint is cleared!
        txt_prompts: list[str] = []
        txt_sessions: list[str] = []

        class _TextRolloverRunner:
            def __init__(self):
                self.n = 0
                self.closed = 0

            def new_session(self, *, deadline, tools=()):
                del deadline, tools
                self.n += 1
                sid = f"ts-{self.n}"
                txt_sessions.append(sid)
                return sid

            def run_turn(self, *, session_id, model, prompt_text, deadline, cancel_event, claim_budget, on_receipt=None, max_output_tokens=65535):
                del session_id, deadline, cancel_event, max_output_tokens
                if model == "gemini-2.5-flash":
                    raise AcpModelRejectedError("flash rejected")
                txt_prompts.append(prompt_text)
                claim_budget(100, lambda: None)
                rec = sa.InferenceForwardReceipt(200, b"", True, "STOP", 10, 5, 0, 15, False)
                if on_receipt:
                    on_receipt(rec)
                return sa.LiveAcpTurnResult(text=f"reply-{len(txt_prompts)}", receipt=rec)

            def close(self):
                self.closed += 1

        txt_runner = _TextRolloverRunner()
        brk_txt = _make_broker("txtp21", lambda _s: txt_runner)
        # Turn 1 commits history on ts-1.
        r1 = _post(brk_txt, {"model": "gemini-2.5-pro", "input": [{"role": "user", "content": "TURN_ONE"}]})
        self.assertIn(b"HTTP/1.1 200 OK", r1)
        self.assertIsNotNone(brk_txt._committed_fingerprint)
        # Force wire-budget rollover (reuse=False) on Turn 2 with rejected model!
        brk_txt._committed_prompt_bytes = 500_000
        hist2 = [
            {"role": "user", "content": "TURN_ONE"},
            {"role": "assistant", "content": "reply-1"},
            {"role": "user", "content": "TURN_TWO"},
        ]
        r2 = _post(brk_txt, {"model": "gemini-2.5-flash", "input": hist2})
        self.assertIn(b"google_model_unavailable", r2)
        self.assertEqual(txt_runner.closed, 0)
        self.assertIsNone(brk_txt._main_session_id)
        self.assertIsNone(brk_txt._committed_fingerprint)
        # Turn 3 on working model MUST open a fresh session and send the WHOLE conversation (including TURN_ONE)!
        r3 = _post(brk_txt, {"model": "gemini-2.5-pro", "input": hist2})
        self.assertIn(b"HTTP/1.1 200 OK", r3)
        self.assertEqual(len(txt_sessions), 3)
        self.assertIn("TURN_ONE", txt_prompts[-1])
        self.assertIn("reply-1", txt_prompts[-1])
        self.assertIn("TURN_TWO", txt_prompts[-1])
        # Turn 4 with reuse=True hitting AcpModelRejectedError preserves the committed ts-3 session!
        hist4 = hist2 + [
            {"role": "assistant", "content": "reply-2"},
            {"role": "user", "content": "TURN_FOUR"},
        ]
        r4 = _post(brk_txt, {"model": "gemini-2.5-flash", "input": hist4})
        self.assertIn(b"google_model_unavailable", r4)
        self.assertEqual(brk_txt._main_session_id, "ts-3")

    def test_verify_slot_catalog_after_lock_refuses_revoked_registration(self):
        from oc_google import registration as _reg
        from oc_providers.contracts import ProviderIntegrityError

        snap = sa.GoogleProfileSnapshot(
            label="personal",
            generation="1" * 32,
            build_digest="a" * 64,
            models=("gemini-2.5-flash",),
            profile_dir=Path("/tmp/unused-profile"),
            account_hold_key="e" * 64,
            record_mtime_ns=100,
        )
        st = _reg.RegistrationStatus(
            "personal", "r" * 32, "1" * 32, _reg.Phase.COLD_RETIREMENT_OBSERVED, "a" * 64, "e" * 64, record_mtime_ns=100,
        )
        adapter = sa.GoogleSessionAdapter(hold_state_dir=Path("/tmp/unused-state"))
        revoked = SimpleNamespace(state="revoked", trigger_label="work")
        with (
            patch.object(_reg.RegistrationJournal, "status", return_value=st),
            patch.object(sa, "is_registration_revoked", return_value=revoked),
            self.assertRaises(ProviderIntegrityError) as err,
        ):
            adapter._verify_slot_catalog_after_lock(snap)
        self.assertEqual(err.exception.code, "google_account_revoked")


class GoogleNeedsVerifyDetailTests(unittest.TestCase):
    def test_all_google_needs_verify_causes_have_closed_plain_english_details(self):
        import types
        from oc_google.session_adapter import GoogleProfileSnapshot, GoogleSessionAdapter
        from oc_google.text_adapter import SyntheticGooglePolicy, SyntheticGoogleProfile, SyntheticGoogleTextAdapter
        from oc_providers.contracts import ProviderInstanceSpec, ReadinessState
        from oc_providers.ordinary_holds import OrdinaryHoldLockBusyError, OrdinaryHoldStore

        spec = ProviderInstanceSpec(kind="google", label="personal", enabled=True, auth_mode="subscription")
        with tempfile.TemporaryDirectory(dir=Path.home().resolve()) as tmp:
            state = Path(tmp)
            os.chmod(state, 0o700)

            adapter_default = GoogleSessionAdapter(hold_state_dir=state)
            with patch("oc_google.session_adapter.RegistrationJournal.list_labels", side_effect=OSError("boom")):
                pf = adapter_default.preflight_instance(spec)
            self.assertIs(pf.readiness, ReadinessState.NEEDS_VERIFY)
            self.assertIn("registration_store_unavailable", pf.route_policy)
            self.assertIn("oc-sandbox google status", pf.route_policy)

            adapter_load = GoogleSessionAdapter(
                profile_loader=lambda: (_ for _ in ()).throw(OSError("bad")), hold_state_dir=state,
            )
            pf_load = adapter_load.preflight_instance(spec)
            self.assertIs(pf_load.readiness, ReadinessState.NEEDS_VERIFY)
            self.assertIn("profile_load_failed", pf_load.route_policy)
            self.assertIn("oc-sandbox google status", pf_load.route_policy)

            snap_old = GoogleProfileSnapshot(
                label="personal", generation="gen-1", profile_dir=state / "p",
                build_digest="a" * 64, models=("gemini-2.5-pro",), account_hold_key="1" * 64,
            )
            pf_digest = GoogleSessionAdapter(
                profile_loader=lambda: {"personal": snap_old},
                expected_build_digest=lambda: "b" * 64, hold_state_dir=state,
            ).preflight_instance(spec)
            self.assertIs(pf_digest.readiness, ReadinessState.NEEDS_VERIFY)
            self.assertIn("build_digest_mismatch", pf_digest.route_policy)
            self.assertIn("oc-sandbox google connect personal", pf_digest.route_policy)

            snap_empty = GoogleProfileSnapshot(
                label="personal", generation="gen-1", profile_dir=state / "p",
                build_digest="b" * 64, models=(), account_hold_key="1" * 64,
            )
            pf_empty = GoogleSessionAdapter(
                profile_loader=lambda: {"personal": snap_empty},
                expected_build_digest=lambda: "b" * 64, hold_state_dir=state,
            ).preflight_instance(spec)
            self.assertIs(pf_empty.readiness, ReadinessState.NEEDS_VERIFY)
            self.assertIn("empty_model_catalog", pf_empty.route_policy)
            self.assertIn("oc-sandbox google connect personal", pf_empty.route_policy)

            snap_key = GoogleProfileSnapshot(
                label="personal", generation="gen-1", profile_dir=state / "p",
                build_digest="b" * 64, models=("gemini-2.5-pro",), account_hold_key="",
            )
            pf_key = GoogleSessionAdapter(
                profile_loader=lambda: {"personal": snap_key},
                expected_build_digest=lambda: "b" * 64, hold_state_dir=state,
            ).preflight_instance(spec)
            self.assertIs(pf_key.readiness, ReadinessState.NEEDS_VERIFY)
            self.assertIn("invalid_account_hold_key", pf_key.route_policy)
            self.assertIn("reconnect needed", pf_key.route_policy)

            snap_ok = GoogleProfileSnapshot(
                label="personal", generation="gen-1", profile_dir=state / "p",
                build_digest="b" * 64, models=("gemini-2.5-pro",), account_hold_key="1" * 64,
            )
            adapter_busy = GoogleSessionAdapter(
                profile_loader=lambda: {"personal": snap_ok},
                expected_build_digest=lambda: "b" * 64, hold_state_dir=state,
            )
            with patch.object(OrdinaryHoldStore, "inspect_account", side_effect=OrdinaryHoldLockBusyError("busy")):
                pf_busy = adapter_busy.preflight_instance(spec)
            self.assertIs(pf_busy.readiness, ReadinessState.NEEDS_VERIFY)
            self.assertIn("hold_lock_busy", pf_busy.route_policy)
            self.assertIn("try again", pf_busy.route_policy)

            fake_store = types.SimpleNamespace(
                inspect_account=lambda k: (_ for _ in ()).throw(OrdinaryHoldLockBusyError("busy")),
            )
            text_adapter = SyntheticGoogleTextAdapter(
                profiles=(
                    SyntheticGoogleProfile(
                        label="personal", generation="g1", selection_epoch="e1",
                        models=("gemini-2.5-pro",), account_key="1" * 64,
                    ),
                ),
                policy=SyntheticGooglePolicy(
                    selected=lambda: "personal", config_digest="c" * 64, instructions_digest="d" * 64,
                    output_limit=1024, receipt_dir=state, config_current=lambda: True,
                    profile_current=lambda p: True, launch_approved=lambda: True,
                    open_peer=lambda *a, **kw: None, ordinary_hold_store=fake_store,
                ),
            )
            pf_text = text_adapter.preflight_instance(spec)
            self.assertIs(pf_text.readiness, ReadinessState.NEEDS_VERIFY)
            self.assertIn("hold_lock_busy", pf_text.route_policy)
            self.assertIn("try again", pf_text.route_policy)

            from oc_providers.catalog import LaunchRefusedError, plan_interactive_launch
            from oc_providers.config import LaunchDefaults, ProviderConfig

            with (
                patch("oc_google.session_adapter.RegistrationJournal.list_labels", return_value=types.SimpleNamespace(valid=())),
                patch.object(GoogleSessionAdapter, "_label_exists_but_unready", return_value=True),
            ):
                pf_inc = adapter_default.preflight_instance(spec)
                self.assertIs(pf_inc.readiness, ReadinessState.NEEDS_VERIFY)
                self.assertIn("registration_incomplete", pf_inc.route_policy)
                self.assertIn("is not finished", pf_inc.route_policy)
                self.assertIn("oc-sandbox google status", pf_inc.route_policy)
                self.assertNotIn("google connect", pf_inc.route_policy)

                pcfg = ProviderConfig(
                    instances=(spec,),
                    provider_defaults={"google": "personal"},
                    launch=LaunchDefaults(default_provider=("google", "personal"), default_model="gemini-2.5-pro"),
                )
                with self.assertRaises(LaunchRefusedError) as launch_err:
                    plan_interactive_launch(
                        instance_name="default",
                        cwd="app",
                        provider_filter="google/personal",
                        cli_ui_mode="full",
                        config=pcfg,
                        adapters={"google": adapter_default},
                        terminal=types.SimpleNamespace(attended=lambda: False, confirm=lambda _p: False),
                    )
                launch_msg = str(launch_err.exception)
                self.assertIn("registration_incomplete", launch_msg)
                self.assertIn("is not finished", launch_msg)
                self.assertIn("oc-sandbox google status", launch_msg)

                pf_inc_bad = adapter_default.preflight_instance(
                    ProviderInstanceSpec(kind="google", label="bad;rm", enabled=True, auth_mode="subscription"),
                )
                self.assertIn("registration_incomplete", pf_inc_bad.route_policy)
                self.assertIn("<label>", pf_inc_bad.route_policy)
                self.assertNotIn("bad;rm", pf_inc_bad.route_policy)

        bad_spec = ProviderInstanceSpec(kind="google", label="bad;rm", enabled=True, auth_mode="subscription")
        bad_snap = GoogleProfileSnapshot(
            label="bad;rm",
            profile_dir=Path("/tmp"),
            generation="g" * 32,
            build_digest="other",
            models=("gemini-2.5-pro",),
            account_hold_key="a" * 64,
        )
        bad_adapter = GoogleSessionAdapter(
            profile_loader=lambda: {"bad;rm": bad_snap},
            expected_build_digest=lambda: "expected",
        )
        pf_bad = bad_adapter.preflight_instance(bad_spec)
        self.assertIn("oc-sandbox google connect <label>", pf_bad.route_policy)
        self.assertNotIn("bad;rm", pf_bad.route_policy)


if __name__ == "__main__":
    unittest.main()
