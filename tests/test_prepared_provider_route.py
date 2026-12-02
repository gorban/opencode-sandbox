"""Offline contracts for shared named-provider admission and original-worker handoff."""

from array import array
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from hashlib import sha256
import os
import socket
from threading import Event, Lock
import time
import unittest
from unittest.mock import patch

from oc_providers.catalog import (
    APPROVED_OPENCODE_PACKAGES_BY_KIND,
    ResolvedLaunchPlan,
    expected_provider_display_name,
)
from oc_providers.contracts import (
    ActiveBinding,
    ExposureHoldSummary,
    InstancePreflight,
    ProviderInstanceSpec,
    ProviderIntegrityError,
    ReadinessState,
)
from oc_providers.prepared_route import (
    PreparedRouteBinding,
    build_prepared_worker_config,
    PreparedRouteGrant,
    PreparedRouteGrantRef,
    project_prepared_route,
)
from oc_providers import worker_handoff
from oc_providers.worker_handoff import (
    WorkerHandoffError,
    WorkerHandoffBinding,
    receive_original_worker,
    send_original_worker,
)


def ready(kind, label, models, exposure_hold=None):
    return InstancePreflight(
        spec=ProviderInstanceSpec(kind, label, True, "subscription"),
        readiness=ReadinessState.READY,
        models=models,
        exposure_hold=exposure_hold,
        route_policy="synthetic",
    )


class _GrantFixture:
    def setUp(self):
        self.binding = PreparedRouteBinding(
            registration=ActiveBinding("google", "lineage", "generation", "home", "epoch"),
            auth_mode="subscription", model="shared", route_policy="synthetic", worker_incarnation="worker-a", turn="turn-a",
            config_digest="a" * 64, placement_digest="b" * 64, exposure_digest=None,
        )
        self.current = self.binding
        self.stop = Event()
        self.grant = PreparedRouteGrant(
            self.binding, fence=Lock(), pending_stop=self.stop,
            current_binding=self.current_binding, deadline=time.monotonic() + 5,
        )
        self.request_digest = sha256(b"synthetic request").hexdigest()

    def current_binding(self):
        if isinstance(self.current, BaseException):
            raise self.current
        return self.current


class PreparedRouteTests(_GrantFixture, unittest.TestCase):
    def test_exact_selected_model_only_in_worker_plan(self):
        hold = ExposureHoldSummary("sibling-hold", 1, 1, "c" * 64)
        catalog = (
            ready("google", "home", ("shared", "extra")),
            ready("google", "team", ("shared",), exposure_hold=hold),
            ready("claude", "home", ("opus",)),
            ready("openai", "home", ("gpt",)),
        )
        discovery = {
            ("google--home", "extra"), ("google--team", "shared"),
            ("claude--home", "opus"), ("openai--home", "gpt"),
        }
        for mode in ("full", "mini"):
            with self.subTest(mode=mode):
                plan = ResolvedLaunchPlan(
                    catalog, (), {hold.scope_id: hold.digest}, "google--home", "shared", mode, "cli",
                )
                projection = project_prepared_route(plan, self.binding)
                self.assertEqual(projection.worker_plan.admitted, (replace(catalog[0], models=("shared",)),))
                self.assertEqual(projection.worker_plan.acknowledged_digests, {})
                self.assertEqual(projection.worker_plan.ui_mode, mode)
                self.assertEqual({(r.scoped_provider_id, r.upstream_model_id) for r in projection.discovery}, discovery)

    def test_model_label_epoch_generation_and_instance_are_exact(self):
        mismatched = (
            replace(self.binding, model="extra"),
            replace(self.binding, turn="turn-b"),
            replace(self.binding, worker_incarnation="worker-b"),
            replace(self.binding, registration=replace(self.binding.registration, label="team")),
            replace(self.binding, registration=replace(self.binding.registration, selection_epoch="epoch-b")),
            replace(self.binding, registration=replace(self.binding.registration, generation="generation-b")),
        )
        for binding in mismatched:
            with self.subTest(binding=binding):
                with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_refused"):
                    self.grant.require_prepared(self.grant.reference, binding)
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_refused"):
            self.grant.require_prepared(PreparedRouteGrantRef("different"), self.binding)
        self.grant.require_prepared(self.grant.reference, self.binding)

    def test_record_before_the_only_dispatch(self):
        events = []

        def send():
            self.assertEqual(events, [(self.binding, self.request_digest)])
            events.append("send")
            return "ok"

        def dispatch():
            return self.grant.dispatch_once(
                self.grant.reference, self.binding, self.request_digest,
                record_possibly_sent=lambda *args: events.append(args), write=send,
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(dispatch) for _ in range(2)]
        outcomes = []
        for future in futures:
            try:
                outcomes.append(future.result())
            except ProviderIntegrityError as exc:
                outcomes.append(exc.code)
        self.assertCountEqual(outcomes, ["ok", "prepared_route_refused"])
        self.assertEqual(events, [(self.binding, self.request_digest), "send"])

    def test_stop_during_claim_is_sticky_and_prevents_upstream(self):
        def claim(_binding, _digest):
            self.stop.set()

        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_refused"):
            self.grant.dispatch_once(
                self.grant.reference, self.binding, self.request_digest,
                record_possibly_sent=claim, write=lambda: self.fail("upstream send"),
            )
        self.stop.clear()
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_refused"):
            self.grant.require_prepared(self.grant.reference, self.binding)

    def test_observed_lineage_drift_permanently_retires_the_grant(self):
        self.current = replace(self.binding, config_digest="e" * 64)
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_refused"):
            self.grant.require_prepared(self.grant.reference, self.binding)
        self.current = self.binding
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_refused"):
            self.grant.require_prepared(self.grant.reference, self.binding)

    def test_verifier_failure_seals_the_grant_and_hides_exception(self):
        effects = []
        refusals = []
        for current in (OSError("private verifier detail"), self.binding):
            self.current = current
            try:
                self.grant.dispatch_once(
                    self.grant.reference, self.binding, self.request_digest,
                    record_possibly_sent=lambda *_: effects.append("claim"),
                    write=lambda: effects.append("write"),
                )
            except Exception as error:
                refusals.append((type(error), str(error)))
        self.assertEqual(effects, [])
        self.assertEqual(refusals, [(ProviderIntegrityError, "prepared_route_refused")] * 2)

    def test_verifier_result_requires_exact_binding_type(self):
        class Impostor:
            def __eq__(self, other):
                return True

        self.current = Impostor()
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_refused"):
            self.grant.require_prepared(self.grant.reference, self.binding)
        self.current = self.binding
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_refused"):
            self.grant.require_prepared(self.grant.reference, self.binding)

    def test_route_policy_must_be_plain_string(self):
        class Policy(str):
            pass

        for policy in (42, Policy("synthetic")):
            with self.subTest(policy=policy):
                with self.assertRaisesRegex(ProviderIntegrityError, "invalid_prepared_route_binding"):
                    replace(self.binding, route_policy=policy)

    def test_slot_and_projection_refuse_changed_preflight_authority(self):
        active = ready("google", "home", ("shared",))
        self.assertEqual(self.grant.for_open_slot(active), self.grant.reference)
        changed = {
            "readiness": replace(active, readiness=ReadinessState.DISCONNECTED),
            "enabled": replace(active, spec=replace(active.spec, enabled=False)),
            "exposure": replace(active, exposure_hold=ExposureHoldSummary("new", 1, 1, "c" * 64)),
        }
        for field, preflight in changed.items():
            plan = ResolvedLaunchPlan((preflight,), (), {}, "google--home", "shared", "full", "cli")
            with self.subTest(field=field, boundary="project"):
                with self.assertRaises(ProviderIntegrityError):
                    self.grant.project_launch(plan)
            with self.subTest(field=field, boundary="open"):
                with self.assertRaises(ProviderIntegrityError):
                    self.grant.for_open_slot(preflight)


class _ConfigAdapter:
    def provider_config_entry(self, item, *, port, worker_token, display_label):
        return {
            "name": expected_provider_display_name(item, display_label),
            "package": sorted(APPROVED_OPENCODE_PACKAGES_BY_KIND[item.spec.kind])[0],
            "settings": {"baseURL": f"http://127.0.0.1:{port}/v1", "apiKey": worker_token},
            "models": {slug: {"name": slug, "limit": {"context": 1000, "output": 100},
                              "capabilities": {"tools": True, "input": ["text", "image"], "output": ["text"]}}
                       for slug in item.models},
        }


class PreparedRouteRefusalTests(_GrantFixture, unittest.TestCase):
    """Each refusal of a prepared grant, and the worker config it allows."""

    hold = ExposureHoldSummary("own-hold", 1, 0, "c" * 64)

    def plan(self, *admitted, acknowledged=None, model="shared"):
        return ResolvedLaunchPlan(admitted, (), acknowledged or {}, "google--home", model, "full", "cli")

    def test_worker_config_keeps_one_model_with_tools_and_snapshots_off(self):
        projection = project_prepared_route(self.plan(ready("google", "home", ("shared", "extra"))), self.binding)
        payload = build_prepared_worker_config(
            projection, {"google": _ConfigAdapter()}, {"google--home": 8401}, {"google--home": "tok"})
        self.assertEqual(payload["model"], "google--home/shared")
        self.assertEqual(list(payload["providers"]["google--home"]["models"]), ["shared"])
        self.assertEqual(payload["providers"]["google--home"]["models"]["shared"]["capabilities"],
                         {"tools": False, "input": ["text"], "output": ["text"]})
        self.assertEqual((payload["snapshots"], payload["plugins"], "mcp" in payload),
                         (False, ["-opencode.tool.*"], False))

    def test_own_exposure_hold_must_be_the_one_acknowledged_and_bound(self):
        held = ready("google", "home", ("shared",), exposure_hold=self.hold)
        bound = replace(self.binding, exposure_digest=self.hold.digest)
        projection = project_prepared_route(self.plan(held, acknowledged={"own-hold": self.hold.digest}), bound)
        self.assertEqual(projection.worker_plan.acknowledged_digests, {"own-hold": self.hold.digest})
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_exposure_mismatch"):
            project_prepared_route(self.plan(held), bound)
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_exposure_mismatch"):
            project_prepared_route(self.plan(ready("google", "home", ("shared",))), bound)

    def test_projection_refuses_another_initial_model(self):
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_selection_mismatch"):
            project_prepared_route(self.plan(ready("google", "home", ("shared", "extra")), model="extra"),
                                   self.binding)

    def test_slot_reference_needs_the_one_bound_model(self):
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_selection_mismatch"):
            self.grant.for_open_slot(ready("google", "home", ("shared", "extra")))

    def test_grant_needs_a_binding_and_a_finite_future_deadline(self):
        for binding, deadline in ((self.binding, time.monotonic() - 1), (self.binding, float("nan")),
                                  (object(), time.monotonic() + 5)):
            with self.subTest(deadline=deadline), \
                    self.assertRaisesRegex(ProviderIntegrityError, "invalid_prepared_route_grant"):
                PreparedRouteGrant(binding, fence=Lock(), pending_stop=self.stop,
                                   current_binding=self.current_binding, deadline=deadline)

    def test_config_digest_must_match_and_a_mismatch_retires_the_grant(self):
        self.grant.require_config_digest("a" * 64)
        for digest in (None, "d" * 64):
            with self.subTest(digest=digest), \
                    self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_config_mismatch"):
                self.grant.require_config_digest(digest)
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_refused"):
            self.grant.require_prepared(self.grant.reference, self.binding)

    def test_interrupted_verification_retires_the_grant_and_propagates(self):
        self.current = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.grant.require_prepared(self.grant.reference, self.binding)
        self.current = self.binding
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_refused"):
            self.grant.require_prepared(self.grant.reference, self.binding)

    def test_dispatch_refuses_a_malformed_request_digest_and_retire_seals(self):
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_request_digest"):
            self.grant.dispatch_once(self.grant.reference, self.binding, "not-a-digest",
                                     record_possibly_sent=lambda *_: self.fail("claimed"),
                                     write=lambda: self.fail("sent"))
        self.grant.require_prepared(self.grant.reference, self.binding)
        self.grant.retire()
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_refused"):
            self.grant.require_prepared(self.grant.reference, self.binding)


class _HandoffFixture:
    def setUp(self):
        self.receiver, self.relay = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.addCleanup(self.receiver.close)
        self.addCleanup(self.relay.close)
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(self.listener.close)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        endpoint = self.listener.getsockname()
        self.worker = socket.create_connection(endpoint, timeout=2)
        self.addCleanup(self.worker.close)
        self.accepted, _ = self.listener.accept()
        self.addCleanup(self.accepted.close)
        self.binding = WorkerHandoffBinding("google--home", "worker-a", "relay-a", endpoint[1])
        self.key = b"f" * 32
        self.peer = (os.getpid(), os.getuid(), os.getgid())
        self.deadline = time.monotonic() + 3

    def receive(self):
        return receive_original_worker(
            self.receiver, self.binding, self.key, relay_credentials=self.peer, deadline=self.deadline,
        )


class WorkerHandoffTests(_HandoffFixture, unittest.TestCase):
    def test_transferred_descriptor_is_the_original_worker_stream(self):
        request = b"synthetic request bytes"
        response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        self.worker.sendall(request)
        with ThreadPoolExecutor(max_workers=1) as pool:
            relayed = pool.submit(
                send_original_worker, self.relay, self.accepted, self.binding, self.key, deadline=self.deadline,
            )
            with self.receive() as client:
                relayed.result()
                self.assertEqual(self.accepted.fileno(), -1)
                self.assertFalse(os.get_inheritable(client.fileno()))
                self.assertEqual(client.recv(len(request)), request)
                self.assertEqual(client.send(response), len(response))
        with self.worker.makefile("rb") as output:
            self.assertEqual(output.read(), response)

    def test_wrong_credential_despite_expected_socket_type(self):
        self.peer = (self.peer[0] + 1, *self.peer[1:])
        with self.assertRaisesRegex(WorkerHandoffError, "worker_handoff_relay_identity"):
            self.receive()

    def test_challenge_proof_cannot_cross_routes(self):
        sibling = replace(self.binding, scoped_id="google--team")
        with ThreadPoolExecutor(max_workers=1) as pool:
            relayed = pool.submit(
                send_original_worker, self.relay, self.accepted, sibling, self.key, deadline=self.deadline,
            )
            with self.assertRaisesRegex(WorkerHandoffError, "worker_handoff_proof"):
                self.receive()
            relayed.result()

    def test_extra_descriptors_refused_and_closed(self):
        before = len(os.listdir("/proc/self/fd"))

        def relay_extra_descriptors():
            self.relay.recv(32)
            descriptors = array("i", [self.accepted.fileno()] * 4)
            self.relay.sendmsg([b"x" * 32], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, descriptors)])

        with ThreadPoolExecutor(max_workers=1) as pool:
            relayed = pool.submit(relay_extra_descriptors)
            with self.assertRaisesRegex(WorkerHandoffError, "worker_handoff_ancillary"):
                self.receive()
            relayed.result()
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)



class _ShortSocket(socket.socket):
    """A real control socket whose writes report fewer bytes than asked."""

    short = frozenset()

    def send(self, data, *args):
        return 0 if "send" in self.short else super().send(data, *args)

    def sendmsg(self, buffers, *args):
        return 0 if "sendmsg" in self.short else super().sendmsg(buffers, *args)


def _short(sock, *operations):
    wrapped = _ShortSocket(fileno=os.dup(sock.fileno()))
    wrapped.short = frozenset(operations)
    return wrapped


class WorkerHandoffRefusalTests(_HandoffFixture, unittest.TestCase):
    """Each way a transfer can fail closes what it holds and names the step."""

    def relay_by_hand(self, receipt):
        challenge = self.relay.recv(32)
        proof = worker_handoff._frame(self.key, challenge, self.binding, self.accepted.getpeername())
        rights = (socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [self.accepted.fileno()]))
        self.relay.sendmsg([proof], [rights])
        self.relay.send(receipt)

    def test_control_must_be_a_seqpacket_socket_with_a_full_key(self):
        stream_a, stream_b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(stream_a.close)
        self.addCleanup(stream_b.close)
        for control, key in ((self.receiver, b"short"), (self.receiver, "f" * 32), (stream_a, self.key)):
            with self.subTest(key=key), self.assertRaisesRegex(WorkerHandoffError, "worker_handoff_control"):
                receive_original_worker(control, self.binding, key, relay_credentials=self.peer, deadline=self.deadline)

    def test_an_expired_deadline_stops_before_any_write(self):
        self.deadline = time.monotonic() - 1
        with self.assertRaisesRegex(TimeoutError, "expired"):
            self.receive()

    def connection(self, source="127.0.0.1"):
        """A fresh accepted worker stream and a fresh control pair with the challenge queued."""
        worker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(worker.close)
        worker.bind((source, 0))
        worker.connect(self.listener.getsockname())
        accepted, _ = self.listener.accept()
        self.addCleanup(accepted.close)
        receiver, relay = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.addCleanup(receiver.close)
        self.addCleanup(relay.close)
        receiver.send(b"c" * 32)
        return accepted, relay

    def test_a_worker_on_another_port_or_address_is_refused_by_the_relay(self):
        accepted, relay = self.connection()
        moved = replace(self.binding, listening_port=self.binding.listening_port + 1)
        with self.assertRaisesRegex(WorkerHandoffError, "worker_handoff_socket"):
            send_original_worker(relay, accepted, moved, self.key, deadline=self.deadline)
        accepted, relay = self.connection("127.0.0.2")
        with self.assertRaisesRegex(WorkerHandoffError, "worker_handoff_peer"):
            send_original_worker(relay, accepted, self.binding, self.key, deadline=self.deadline)

    def test_short_writes_are_refused_on_both_sides(self):
        receiver = _short(self.receiver, "send")
        self.addCleanup(receiver.close)
        with self.assertRaisesRegex(WorkerHandoffError, "worker_handoff_incomplete"):
            receive_original_worker(receiver, self.binding, self.key,
                                    relay_credentials=self.peer, deadline=self.deadline)
        for operation in ("sendmsg", "send"):
            accepted, relay = self.connection()
            relay = _short(relay, operation)
            self.addCleanup(relay.close)
            with self.subTest(operation=operation), \
                    self.assertRaisesRegex(WorkerHandoffError, "worker_handoff_incomplete"):
                send_original_worker(relay, accepted, self.binding, self.key, deadline=self.deadline)

    def test_credentials_instead_of_a_descriptor_are_refused(self):
        self.receiver.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)

        def relay_without_rights():
            self.relay.recv(32)
            self.relay.send(b"x" * 32)

        with ThreadPoolExecutor(max_workers=1) as pool:
            relayed = pool.submit(relay_without_rights)
            with self.assertRaisesRegex(WorkerHandoffError, "worker_handoff_ancillary"):
                self.receive()
            relayed.result()

    def test_a_receipt_other_than_the_close_marker_is_refused(self):
        before = len(os.listdir("/proc/self/fd"))
        with ThreadPoolExecutor(max_workers=1) as pool:
            relayed = pool.submit(self.relay_by_hand, b"X")
            with self.assertRaisesRegex(WorkerHandoffError, "worker_handoff_unclean_transfer"):
                self.receive()
            relayed.result()
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)

    def test_a_descriptor_that_cannot_become_a_socket_is_closed(self):
        before = len(os.listdir("/proc/self/fd"))
        with ThreadPoolExecutor(max_workers=1) as pool:
            relayed = pool.submit(self.relay_by_hand, b"C")
            with patch.object(worker_handoff.socket, "socket", side_effect=OSError("no socket")), \
                    self.assertRaisesRegex(OSError, "no socket"):
                self.receive()
            relayed.result()
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)


if __name__ == "__main__":
    unittest.main()
