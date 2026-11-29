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

from oc_providers.catalog import ResolvedLaunchPlan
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
    PreparedRouteGrant,
    PreparedRouteGrantRef,
    project_prepared_route,
)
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


class PreparedRouteTests(unittest.TestCase):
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
        if isinstance(self.current, Exception):
            raise self.current
        return self.current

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


class WorkerHandoffTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
