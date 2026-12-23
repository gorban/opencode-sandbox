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


if __name__ == "__main__":
    unittest.main()
