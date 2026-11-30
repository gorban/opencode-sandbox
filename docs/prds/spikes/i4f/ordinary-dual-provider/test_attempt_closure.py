"""Exercise V1 closure with literal synthetic evidence and the existing stock checker."""

import ast
import builtins
from contextlib import ExitStack
from dataclasses import fields, is_dataclass, replace
from errno import EACCES, ECONNREFUSED, EHOSTUNREACH, EINPROGRESS, EINTR
from hashlib import sha256
import os
from pathlib import Path
import socket
import subprocess
from typing import Union, cast
import unittest
from unittest.mock import patch
from uuid import UUID

import check_fake_pair as stock_fixture
import attempt_closure as closure
from fake_pair_probe import CaptureInconclusive, PickerRefused, StockExit
from submit_witness import ClockScope


SHA = "a" * 64
TCP = closure.SocketClass("AF_INET", "SOCK_STREAM")
CONTROL = closure.SocketClass("AF_UNIX", "SOCK_SEQPACKET")
CHALLENGE = b"synthetic-challenge".ljust(32, b"-")
PROOF = b"synthetic-proof".ljust(32, b"-")
LIFETIME = closure.Span(75, 975)
WINDOW = closure.Span(55, 1100)
CAPTURE = closure.Endpoint("127.0.0.1", stock_fixture.CAPTURE_PORT)
INACTIVE = closure.Endpoint("127.0.0.1", 8402)
ALPHA = closure.Endpoint("127.0.0.1", 50001)
BETA = closure.Endpoint("127.0.0.1", 50002)
PEER = closure.PeerTarget("isolated-fake-peer", closure.Endpoint("192.0.2.7", 5443))
WIRE = stock_fixture._scripted_body(stock_fixture.GOOGLE.model_id, stock_fixture._WIRE_TEXT)


def bracket(point):
    return closure.ClockBracket(stock_fixture.sample(point - 3), stock_fixture.sample(point + 3),
                                _interval(point))


def _interval(point):
    sample = stock_fixture.sample(point)
    return stock_fixture.RealtimeInterval(sample.realtime_before_ns, sample.realtime_after_ns)


def producer(index, identifier=None):
    return closure.Producer(identifier or f"observer-{index}", index + 700, 800 + index,
                            (1, index), SHA, "synthetic-v1")


def cover(policy, source, events=(), operations=frozenset()):
    count = len(events)
    roles = tuple(closure.CoveredRole(item.actor, tuple(cap for cap in item.enabled
                                                        if cap.operation in operations))
                  for item in policy.roles)
    return closure.CoverageV1(
        policy.epoch, source, roles, policy.window, 1 if count else None, count + 1 if count else None,
        count, 0, 0, 0, 0,
    )


def role(actor, index, *, lifetime=LIFETIME, enabled=(), starting=(), dynamic=()):
    return closure.RolePolicy(actor, lifetime, tuple(closure.Capability(op, TCP) for op in enabled),
                              starting, dynamic, closure.ContainmentPin(producer(10 + index), SHA))


def fd(number, cookie, netns, local=None, remote=None):
    return closure.SocketFd(number, closure.SocketId(cookie, cookie + 2000, netns), TCP, 6, local, remote)


def rule(action, origin=None):
    return closure.LifecycleRule(action, TCP, origin)


def actor(name, number, netns):
    return closure.Actor(name, number, number + 10000, 1000, netns)


def stock_actor(pins):
    stock = pins.stock
    return closure.Actor("stock", stock.pid, stock.start, 1000, stock.namespace)


def event(epoch, at, action, holder, descriptor=None, *, origin=None, handoff=None, invocation=None, control=None):
    return closure.SocketEventV1(epoch, 0, at, action, holder, descriptor, origin, handoff, invocation, control)


def sequenced(records):
    return tuple(replace(record, sequence=index) for index, record in enumerate(records, 1))


def fixture_policy(pins, mode, roles, *, calibration=None, capture=None):
    epoch = closure.Epoch("fake-pair-case", pins.stock.scope, pins.stock.epoch)
    return closure.MonitorPolicyV1(
        epoch, pins, mode, WINDOW, roles, producer(1, pins.observer), producer(2), producer(3),
        producer(4), producer(5), producer(6), PEER, calibration, capture,
    )


def clock_evidence(policy, attempts, packets):
    calls = tuple(closure.AttemptClockV1(event.site.invocation, bracket(event.site.entry.first),
                                         bracket(event.site.exit.first)) for event in attempts)
    syns = tuple(closure.PacketClockV1(
        event.flow_token, bracket(event.first_syn.first),
        bracket(event.completed.at.first) if event.completed is not None else None,
    ) for event in packets)
    exit_proof = None
    if policy.mode == "prepared":
        exit_proof = StockExit(policy.pins.stock, stock_fixture.sample(LIFETIME.last))
    return closure.ClockEvidenceV1(policy.epoch, policy.clock, policy.window, calls, syns, exit_proof)


def batch_for(policy, *, attempts=(), writes=(), events=(), packets=(), failures=(), capture=None):
    starting = tuple(closure.FdCensus(item.actor, item.starting) for item in policy.roles)
    final = tuple(closure.FdCensus(item.actor, ()) for item in policy.roles)
    events = sequenced(events)
    inventory = closure.SocketInventoryV1(cover(policy, policy.inventory, events), starting, events, final)
    contained = tuple(closure.ContainmentV1(
        policy.epoch, item.actor, item.containment, policy.window, item.enabled,
        item.containment.policy_sha256, item.starting,
    ) for item in policy.roles)
    return closure.ObservationBatchV1(
        cover(policy, policy.attempts, attempts, closure._DESTINATION), sequenced(attempts),
        cover(policy, policy.writes, writes, closure._WRITES), sequenced(writes),
        inventory, cover(policy, policy.packets, packets), sequenced(packets), contained, failures,
        closure.PeerBytesV1(cover(policy, policy.peer), policy.peer_target, 0),
        clock_evidence(policy, attempts, packets), capture,
    )


def call(epoch, who, descriptor, operation, token, enter, leave):
    return closure.CallSite(epoch, who, descriptor.number, descriptor.socket, operation, token,
                            closure.Span(enter, enter), closure.Span(leave, leave))


def connect(epoch, who, descriptor, token, enter, leave, destination, errno=0):
    site = call(epoch, who, descriptor, "connect", token, enter, leave)
    return closure.RawAttemptV1(0, site, "native", TCP, 6, destination, -1 if errno else 0, errno)


def write(epoch, who, descriptor, token, enter, leave, data):
    site = call(epoch, who, descriptor, "write", token, enter, leave)
    return closure.SocketWriteV1(0, site, descriptor.local, descriptor.remote, None,
                                 len(data), len(data), len(data), 0, data)


def packet(epoch, who, descriptor, token, syn):
    return closure.PacketV1(epoch, 0, who, descriptor.socket, descriptor.local, descriptor.remote,
                             token, closure.Span(syn, syn))


def discovery(fixture):
    pins = fixture.pins().discovery
    stock = stock_actor(pins)
    policy = fixture_policy(pins, "discovery", (role(stock, 1, enabled=("connect", "write")),))
    return policy, batch_for(policy, events=(event(policy.epoch, LIFETIME.last, "retire", stock),))


def calibration(fixture, *, with_syn=False):
    base = fixture.pins().discovery
    scope = ClockScope(UUID(int=777), base.stock.scope.boot_id, base.stock.scope.time_namespace)
    pins = fixture.pinned(replace(base.stock, scope=scope, epoch=91), 2)
    stock = stock_actor(pins)
    stock_role = role(stock, 1, enabled=("connect",), dynamic=(rule("create"), rule("assign"), rule("close")))
    policy = fixture_policy(pins, "calibration", (stock_role,), calibration=closure.CalibrationPin(INACTIVE, (stock,)))
    epoch = policy.epoch
    descriptor = fd(3, 100, stock.netns)
    connected = replace(descriptor, local=ALPHA, remote=INACTIVE)
    attempt = connect(epoch, stock, descriptor, "control-call", 500, 530, INACTIVE,
                      errno=ECONNREFUSED if with_syn else EACCES)
    events = [event(epoch, 480, "create", stock, descriptor)]
    if with_syn:
        events.append(event(epoch, 505, "assign", stock, connected))
    events.extend((event(epoch, 540, "close", stock, connected if with_syn else descriptor),
                   event(epoch, LIFETIME.last, "retire", stock)))
    failure = closure.LocalFailureV1(epoch, stock_role.containment.producer, attempt.site, INACTIVE,
                                     attempt.errno, stock_role.containment.policy_sha256)
    return policy, batch_for(
        policy, attempts=(attempt,), events=events,
        packets=(packet(epoch, stock, connected, "control-syn", 510),) if with_syn else (),
        failures=() if with_syn else (failure,),
    )


def prepared(fixture):
    pins = fixture.pins().prepared
    stock = stock_actor(pins)
    relay, owner = actor("relay", 225, stock.netns), actor("owner", 226, "owner-netns")
    listener = fd(10, 501, stock.netns, CAPTURE)
    relay_control = closure.SocketFd(20, closure.SocketId(551, 2551, relay.netns), CONTROL, 0)
    owner_control = closure.SocketFd(21, closure.SocketId(552, 2552, owner.netns), CONTROL, 0)
    relay_policy = role(relay, 2, lifetime=closure.Span(70, 980), starting=(listener, relay_control),
                        dynamic=(rule("accept", relay), rule(closure._ENQUEUE), rule("close"),
                                 closure.LifecycleRule("close", CONTROL)))
    owner_policy = role(owner, 3, lifetime=closure.Span(65, 990), starting=(owner_control,),
                        dynamic=(rule(closure._INSTALL, relay), rule("close"), closure.LifecycleRule("close", CONTROL)))
    roles = (
        role(stock, 1, enabled=("connect", "write"), dynamic=(rule("create"), rule("assign"), rule("close"))),
        replace(relay_policy, enabled=tuple(closure.Capability(op, CONTROL)
                                            for op in ("send", "sendto", "sendmsg"))),
        replace(owner_policy, enabled=tuple(closure.Capability(op, CONTROL) for op in ("send", "sendto"))),
    )
    ingress = fixture.ingress(stock_fixture.GOOGLE, WIRE)
    credentials = closure.PeerCredentials(relay.pid, relay.uid, 1000)
    control = closure.ControlPin(owner_control, relay_control, credentials, closure.Span(565, 601))
    pin = closure.CapturePin(relay, owner, ingress.binding, control)
    policy = fixture_policy(pins, "prepared", roles, capture=pin)
    epoch = policy.epoch
    first = fd(3, 101, stock.netns)
    second = fd(4, 102, stock.netns)
    worker_alpha = replace(first, local=ALPHA, remote=CAPTURE)
    worker_beta = replace(second, local=BETA, remote=CAPTURE)
    accepted = fd(11, 502, stock.netns, CAPTURE, ALPHA)
    received = replace(accepted, number=12)
    handoff = "relay-owner-handoff"
    events = (
        event(epoch, 390, "create", stock, first),
        event(epoch, 505, "assign", stock, worker_alpha),
        event(epoch, 520, "accept", relay, accepted, origin=closure.FdOrigin(relay, listener.number)),
        event(epoch, 578, closure._ENQUEUE, relay, accepted, handoff=handoff, invocation="proof-call",
              control=relay_control),
        event(epoch, 590, "close", relay, accepted),
        event(epoch, 592, closure._INSTALL, owner, received, origin=closure.FdOrigin(relay, accepted.number),
              handoff=handoff, invocation="proof-call", control=owner_control),
        event(epoch, 705, "close", owner, received),
        event(epoch, 850, "create", stock, second),
        event(epoch, 905, "assign", stock, worker_beta),
        event(epoch, 930, "close", stock, worker_alpha),
        event(epoch, 940, "close", stock, worker_beta),
        event(epoch, 950, "close", relay, listener),
        event(epoch, 960, "close", relay, relay_control),
        event(epoch, 965, "close", owner, owner_control),
        event(epoch, LIFETIME.last, "retire", stock),
        event(epoch, 980, "retire", relay),
        event(epoch, 990, "retire", owner),
    )
    accepted_proof = closure.AcceptedFdReadbackV1(epoch, relay, accepted, 525, handoff, ingress.binding,
                                                 "fixture-1")
    owner_proof = closure.OwnerFdReadbackV1(epoch, owner, received, 595, handoff, ingress.binding, "fixture-1")
    frame = ingress.head + ingress.body
    frame_proof = closure.FrameReadbackV1(owner_proof, closure.Span(605, 700), len(frame), sha256(frame).hexdigest())
    challenge = write(epoch, owner, owner_control, "challenge-call", 567, 572, CHALLENGE)
    proof = write(epoch, relay, relay_control, "proof-call", 575, 584, PROOF)
    closed = write(epoch, relay, relay_control, "close-call", 591, 593, b"C")
    rights = closure.AncillaryV1("SOL_SOCKET", "SCM_RIGHTS", (accepted,))
    control_writes = (
        replace(challenge, site=replace(challenge.site, operation="send")),
        replace(proof, site=replace(proof.site, operation="sendmsg"), ancillary=(rights,)),
        replace(closed, site=replace(closed.site, operation="send")),
    )
    invocations = tuple(record.site.invocation for record in control_writes)
    transferred = closure.ReturnedHandoffV1(owner_proof, control, invocations, sha256(CHALLENGE).hexdigest(),
                                            sha256(PROOF).hexdigest())
    capture = closure.CaptureEvidenceV1(accepted_proof, owner_proof, frame_proof, ingress, transferred)
    batch = batch_for(
        policy, attempts=(connect(epoch, stock, first, "a-call", 500, 515, CAPTURE),
                          connect(epoch, stock, second, "b-call", 900, 920, CAPTURE)),
        writes=(write(epoch, stock, worker_alpha, "write-head", 530, 540, ingress.head),
                write(epoch, stock, worker_alpha, "write-body", 550, 560, ingress.body), *control_writes),
        events=events, packets=(packet(epoch, stock, worker_alpha, "fixture-1", 510),
                                packet(epoch, stock, worker_beta, "fixture-2", 910)),
        capture=capture,
    )
    return policy, batch


def replace_batch(batch: closure.ObservationBatchV1, **changes: object) -> closure.ObservationBatchV1:
    return replace(batch, **changes)


def alias_socket(policy: closure.MonitorPolicyV1, batch: closure.ObservationBatchV1,
                 source: closure.SocketId, replacement: closure.SocketId
                 ) -> tuple[closure.MonitorPolicyV1, closure.ObservationBatchV1]:
    def rewrite(value):
        if isinstance(value, closure.SocketId):
            return replacement if value == source else value
        if isinstance(value, tuple):
            return tuple(rewrite(item) for item in value)
        if is_dataclass(value):
            return replace(value, **{item.name: rewrite(getattr(value, item.name)) for item in fields(value)})
        return value

    return cast(closure.MonitorPolicyV1, rewrite(policy)), cast(closure.ObservationBatchV1, rewrite(batch))


def replace_stream(policy: closure.MonitorPolicyV1, batch: closure.ObservationBatchV1,
                   stream: str, records) -> closure.ObservationBatchV1:
    records = sequenced(records)
    if stream == "inventory":
        coverage = cover(policy, policy.inventory, records)
        return replace(batch, inventory=replace(batch.inventory, events=records, coverage=coverage))
    items = {
        "attempts": ("attempt_coverage", policy.attempts, closure._DESTINATION),
        "writes": ("write_coverage", policy.writes, closure._WRITES),
        "packets": ("packet_coverage", policy.packets, ()),
    }
    key, producer_pin, operations = items[stream]
    changed = replace(batch, **{stream: records, key: cover(policy, producer_pin, records, operations)})
    return replace(changed, clocks=clock_evidence(policy, changed.attempts, changed.packets))


class AttemptClosureTests(unittest.TestCase):
    def setUp(self):
        self.fixture = stock_fixture.ScriptedFullChecks()
        self.fixture.setUp()
        self.policy, self.batch = prepared(self.fixture)

    def refuses(self, code, *, policy=None, batch=None):
        policy = self.policy if policy is None else policy
        batch = self.batch if batch is None else batch
        with self.assertRaises(closure.ClosureRefused) as refusal:
            closure.reconcile(policy, batch)
        self.assertEqual(refusal.exception.args, (code,))

    def test_empty_discovery_is_bound_and_has_no_activity(self):
        policy, batch = discovery(self.fixture)
        result = closure.reconcile(policy, batch)
        self.assertEqual(result.epoch, policy.epoch)
        self.assertEqual((result.ledger.attempts, result.ledger.peer_bytes, result.ledger.peer_attempts), ((), 0, 0))
        self.assertTrue(result.ledger.no_forward_inventory)
        self.assertEqual((result.attempts.count, result.writes.count, result.packets.count), (0, 0, 0))
        self.assertEqual(result.socket_inventory.count, 1)

    def test_prepared_two_flows_digest_and_entry_not_return_projection(self):
        result = closure.reconcile(self.policy, self.batch)
        self.assertEqual(result, closure.reconcile(self.policy, self.batch))
        self.assertEqual((result.attempts.count, result.writes.count, result.packets.count), (2, 5, 2))
        alpha, beta = result.ledger.attempts
        self.assertEqual((alpha.transport, beta.transport), (self.fixture.alpha, self.fixture.beta))
        self.assertEqual(alpha.connect, _interval(500))
        self.assertEqual(alpha.first_syn, _interval(510))
        self.assertGreater(self.batch.clocks.calls[0].exit.realtime.earliest_ns, alpha.first_syn.latest_ns)
        self.assertNotIn("snow", repr(result))
        self.assertNotIn("snow", repr(self.batch.capture))
        self.assertNotIn("snow", repr(self.batch.writes))

    def test_calibration_refuses_replay_into_discovery_and_never_has_ledger(self):
        for with_syn in (False, True):
            with self.subTest(with_syn=with_syn):
                policy, batch = calibration(self.fixture, with_syn=with_syn)
                result = closure.reconcile(policy, batch)
                self.assertEqual(result.mode, "calibration")
                self.assertIsNone(result.ledger)
                self.assertEqual((result.attempts.count, result.packets.count), (1, int(with_syn)))
                discovery_policy, _ = discovery(self.fixture)
                self.refuses("containment", policy=discovery_policy, batch=batch)

    def test_stock_existing_composer_checks_observer_and_enter(self):
        discovery_policy, discovery_batch = discovery(self.fixture)
        discovery_ledger = closure.reconcile(discovery_policy, discovery_batch).ledger
        prepared_ledger = closure.reconcile(self.policy, self.batch).ledger
        pins = self.fixture.pins()
        timing = self.fixture.timing()
        observed = self.fixture.observed(pins, timing, old_ledger=discovery_ledger, new_ledger=prepared_ledger)
        receipt = self.fixture.capture(timing=timing, observed=observed)
        self.assertEqual(receipt.flow_token, "fixture-1")
        altered = replace(timing, observer="wrong-observer")
        with self.assertRaisesRegex(PickerRefused, "differs from the pinned observer"):
            self.fixture.capture(timing=altered, observed=observed)

        first = self.batch.attempts[0]
        early = replace(first, site=replace(first.site, entry=closure.Span(410, 410)))
        first_syn = replace(self.batch.packets[0], first_syn=closure.Span(420, 420))
        events = tuple(replace(item, at=415) if item.action == "assign" and item.at == 505 else item
                       for item in self.batch.inventory.events)
        attempts = early, self.batch.attempts[1]
        packets = first_syn, self.batch.packets[1]
        early_batch = replace_batch(
            self.batch, attempts=attempts, packets=packets,
            inventory=replace(self.batch.inventory, events=events),
            clocks=clock_evidence(self.policy, attempts, packets),
        )
        ledger = closure.reconcile(self.policy, early_batch).ledger
        early_flow = replace(timing.pending[0], timing=replace(
            timing.pending[0].timing, connect=ledger.attempts[0].connect, first_syn=ledger.attempts[0].first_syn,
        ))
        with self.assertRaisesRegex(CaptureInconclusive, "traffic overlaps the submit write"):
            self.fixture.capture(timing=replace(timing, pending=(early_flow,)),
                                 observed=replace(observed, prepared_ledger=ledger))

    def test_coverage_requires_each_expected_actor_and_capability(self):
        original = self.batch.attempt_coverage
        stock = original.roles[0]
        extra = closure.Capability("sendto", TCP)
        for roles in (original.roles[:-1], (*original.roles, stock),
                      (replace(stock, enabled=()), *original.roles[1:]),
                      (replace(stock, enabled=(*stock.enabled, extra)), *original.roles[1:])):
            with self.subTest(roles=roles):
                self.refuses("coverage", batch=replace(self.batch, attempt_coverage=replace(original, roles=roles)))
        self.refuses("shape", batch=replace(self.batch, write_coverage=None))

    def test_containment_must_account_for_closed_universe_and_starting_fds(self):
        first, second, third = self.batch.containment
        for proofs in ((first, second), (first, replace(second, starting=()), third),
                       (replace(first, enabled=()), second, third),
                       (replace(first, readback_sha256="b" * 64), second, third),
                       (replace(first, epoch=replace(self.policy.epoch, case="other")), second, third)):
            with self.subTest(proofs=proofs):
                self.refuses("containment", batch=replace(self.batch, containment=proofs))

    def test_producer_and_output_aliases_refuse_even_with_different_labels(self):
        policy = self.policy
        stock = policy.roles[0]
        for source in (replace(policy.writes, pid=stock.actor.pid),
                       replace(policy.writes, pid=policy.attempts.pid),
                       replace(policy.writes, output=policy.attempts.output),
                       replace(policy.writes, identifier=policy.attempts.identifier)):
            with self.subTest(source=source):
                self.refuses("policy", policy=replace(policy, writes=source))
        role_with_output = replace(stock, outputs=(policy.attempts.output,))
        self.refuses("policy", policy=replace(policy, roles=(role_with_output, *policy.roles[1:])))
        pin = replace(stock.containment, producer=replace(stock.containment.producer, output=policy.clock.output))
        self.refuses("policy", policy=replace(policy, roles=(replace(stock, containment=pin), *policy.roles[1:])))

    def test_all_four_streams_require_contiguous_independent_sequences(self):
        for stream in ("attempts", "writes", "inventory", "packets"):
            for sequence in (0, 2, 7):
                with self.subTest(stream=stream, sequence=sequence):
                    if stream == "inventory":
                        events = self.batch.inventory.events
                        altered = replace(self.batch, inventory=replace(
                            self.batch.inventory, events=(replace(events[0], sequence=sequence), *events[1:]),
                        ))
                    else:
                        events = getattr(self.batch, stream)
                        altered = replace(self.batch, **{stream: (replace(events[0], sequence=sequence), *events[1:])})
                    self.refuses("sequence", batch=altered)

    def test_every_loss_counter_and_arm_retirement_bound_is_required(self):
        for field in ("lost", "drop", "refusal", "residual"):
            with self.subTest(field=field):
                broken = replace(self.batch.write_coverage, **{field: 1})
                self.refuses("coverage", batch=replace(self.batch, write_coverage=broken))
        for window in (closure.Span(75, 1100), closure.Span(55, 970)):
            with self.subTest(window=window):
                broken = replace(self.batch.packet_coverage, window=window)
                self.refuses("coverage", batch=replace(self.batch, packet_coverage=broken))

    def test_peer_witness_scope_and_zero_are_independent_of_attempts(self):
        for policy, batch in ((self.policy, self.batch), discovery(self.fixture)):
            for peer in (replace(batch.peer, bytes_seen=1), replace(batch.peer, target=replace(PEER, netns="other")),
                         replace(batch.peer, coverage=replace(batch.peer.coverage, producer=policy.attempts))):
                changed = replace_batch(batch, peer=peer)
                with self.subTest(mode=policy.mode, peer=peer), self.assertRaises(closure.ClosureRefused):
                    closure.reconcile(policy, changed)

    def test_quiescent_inherited_socket_requires_expected_census(self):
        policy, batch = discovery(self.fixture)
        stock = policy.roles[0].actor
        descriptor = fd(10, 901, stock.netns, ALPHA, PEER.endpoint)
        initial = closure.FdCensus(stock, (descriptor,))
        self.refuses("inventory", policy=policy, batch=replace(batch, inventory=replace(
            batch.inventory, starting=(initial,),
        )))
        for inventories in ({"starting": ()}, {"final": ()}, {"final": (initial,)}):
            with self.subTest(changed=inventories):
                self.refuses("inventory", policy=policy, batch=replace(
                    batch, inventory=replace(batch.inventory, **inventories),
                ))

    def test_distinct_sockets_cannot_reuse_cookie_or_inode_across_namespaces(self):
        owner = self.policy.capture.control.owner.socket
        relay = self.policy.capture.control.relay.socket
        second = self.batch.packets[1].socket
        cases = (
            (relay, replace(relay, cookie=owner.cookie)),
            (relay, replace(relay, inode=owner.inode)),
            (second, replace(second, cookie=owner.cookie, inode=owner.inode)),
        )
        for source, replacement in cases:
            with self.subTest(source=source, replacement=replacement):
                policy, batch = alias_socket(self.policy, self.batch, source, replacement)
                self.refuses("inventory", policy=policy, batch=batch)

    def test_inventoried_initial_socket_can_be_retired_under_pinned_disposition(self):
        policy, _ = discovery(self.fixture)
        stock = policy.roles[0]
        original = fd(3, 441, stock.actor.netns, ALPHA, CAPTURE)
        stock = replace(stock, starting=(original,), retirement_closes=True)
        policy = replace(policy, roles=(stock,))
        batch = batch_for(policy, events=(event(policy.epoch, LIFETIME.last, "retire", stock.actor),))
        final = (closure.FdCensus(stock.actor, (original,)),)
        batch = replace_batch(batch, inventory=replace(batch.inventory, final=final))
        self.assertEqual(closure.reconcile(policy, batch).ledger.attempts, ())
        self.refuses("inventory", policy=replace(policy, roles=(replace(stock, retirement_closes=False),)), batch=batch)

    def test_unauthorized_transfers_and_duplicates_refuse(self):
        events = self.batch.inventory.events
        accepted = events[2].descriptor
        relay = self.policy.capture.relay
        installed = next(item for item in events if item.action == closure._INSTALL)
        for altered in (replace(installed, origin=closure.FdOrigin(self.policy.roles[0].actor, 3)),
                        replace(installed, handoff=None),
                        event(self.policy.epoch, 530, "duplicate", relay, replace(accepted, number=88),
                              origin=closure.FdOrigin(relay, accepted.number))):
            with self.subTest(event=altered.action, at=altered.at):
                ordered = tuple(sorted((*(item for item in events if item != installed), altered),
                                       key=lambda item: item.at))
                self.refuses("inventory", batch=replace_stream(self.policy, self.batch, "inventory", ordered))

    def test_ownership_must_cover_whole_call_even_if_fd_is_reused(self):
        events = list(self.batch.inventory.events)
        old = events[1].descriptor
        changed = replace(old, socket=closure.SocketId(404, 2404, old.socket.netns))
        stock = self.policy.roles[0].actor
        events = [item for item in events if not (item.action == "close" and item.descriptor == old)]
        events.extend((event(self.policy.epoch, 535, "close", stock, old),
                       event(self.policy.epoch, 537, "create", stock, changed),
                       event(self.policy.epoch, 930, "close", stock, changed)))
        events = tuple(sorted(events, key=lambda item: item.at))
        self.refuses("ownership", batch=replace_stream(self.policy, self.batch, "inventory", events))
        first, second = self.batch.attempts
        after_close = replace(first, site=replace(first.site, exit=closure.Span(935, 935)))
        self.refuses("ownership", batch=replace_stream(self.policy, self.batch, "attempts", (after_close, second)))

    def test_wrong_epoch_namespace_packet_direction_or_token_refuse(self):
        first, second = self.batch.packets
        for code, packet in (
            ("sequence", replace(first, epoch=replace(first.epoch, generation=11))),
            ("packet", replace(first, local=first.remote, remote=first.local)),
            ("packet", replace(first, socket=replace(first.socket, netns="other-netns"))),
            ("frame", replace(first, flow_token="unbound-flow-token")),
        ):
            with self.subTest(code=code):
                self.refuses(code, batch=replace_stream(self.policy, self.batch, "packets", (packet, second)))

    def test_unmatched_nonblocking_and_terminal_errors_cannot_use_no_syn(self):
        first, second = self.batch.attempts
        for errno in (EINTR, EINPROGRESS, ECONNREFUSED, EHOSTUNREACH):
            with self.subTest(errno=errno):
                changed = replace(first, errno=errno, result=-1)
                batch = replace_stream(self.policy, self.batch, "attempts", (changed, second))
                batch = replace_stream(self.policy, batch, "packets", (batch.packets[1],))
                self.refuses("local-failure", batch=batch)

    def test_nonblocking_requires_bracketed_and_correlated_completion(self):
        first, second = self.batch.attempts
        first = replace(first, errno=EINPROGRESS, result=-1)
        first_packet, second_packet = self.batch.packets
        batch = replace_stream(self.policy, self.batch, "attempts", (first, second))
        self.refuses("packet", batch=batch)
        completed = closure.CompletionV1(first_packet.actor, first_packet.socket, first_packet.flow_token,
                                         "completion", closure.Span(525, 525))
        first_packet = replace(first_packet, completed=completed)
        valid = replace_stream(self.policy, batch, "packets", (first_packet, second_packet))
        self.assertEqual(closure.reconcile(self.policy, valid).ledger.attempts[0].connect, _interval(500))
        for bad in (replace(completed, at=closure.Span(509, 509)), replace(completed, flow_token="other")):
            with self.subTest(completion=bad):
                altered = replace_stream(self.policy, batch, "packets", (replace(first_packet, completed=bad),
                                                                         second_packet))
                self.refuses("packet", batch=altered)

    def test_packet_bijection_refuses_orphan_and_reused_packets(self):
        first, second = self.batch.packets
        for packets in ((first, first), (first, replace(second, flow_token=first.flow_token)),
                        (first, second, replace(first, socket=replace(first.socket, cookie=908),
                                                flow_token="orphan", local=closure.Endpoint("127.0.0.1", 50003)))):
            with self.subTest(length=len(packets)):
                self.refuses("packet", batch=replace_stream(self.policy, self.batch, "packets", packets))

    def test_clock_bounds_use_wider_offset_envelope_and_reject_crossings(self):
        clocks = self.batch.clocks
        first, second = clocks.calls
        entry = first.entry
        earlier, later = stock_fixture.sample(495), stock_fixture.sample(505)
        before = replace(earlier, realtime_before_ns=earlier.realtime_before_ns - 1)
        after = replace(later, realtime_after_ns=later.realtime_after_ns + 1)
        wide = stock_fixture.RealtimeInterval(entry.realtime.earliest_ns - 1, entry.realtime.latest_ns + 1)
        candidate = replace(entry, before=before, after=after, realtime=wide)
        updated = replace_batch(self.batch, clocks=replace(clocks, calls=(replace(first, entry=candidate), second)))
        self.assertEqual(closure.reconcile(self.policy, updated).ledger.attempts[0].connect, wide)
        syn = clocks.packets[0].syn.realtime
        spans_return = stock_fixture.RealtimeInterval(wide.earliest_ns, first.exit.realtime.latest_ns)
        for entry in (replace(candidate, realtime=entry.realtime), replace(candidate, realtime=spans_return),
                      replace(candidate, realtime=syn), replace(candidate, after=candidate.before)):
            with self.subTest(entry=entry):
                altered = replace(self.batch, clocks=replace(clocks, calls=(replace(first, entry=entry), second)))
                self.refuses("clock", batch=altered)

    def test_clock_source_and_records_cannot_be_inferred_from_raw_streams(self):
        clock = self.batch.clocks
        for altered in (replace(clock, producer=self.policy.attempts), replace(clock, calls=clock.calls[1:]),
                        replace(clock, packets=(*clock.packets, clock.packets[0])),
                        replace(clock, epoch=replace(clock.epoch, clock=replace(clock.epoch.clock, boot_id=UUID(int=9))))):
            with self.subTest(source=altered.producer.identifier):
                self.refuses("clock", batch=replace(self.batch, clocks=altered))

    def test_every_bracket_sample_must_be_inside_the_clock_producer_window(self):
        clocks = self.batch.clocks
        first, second = clocks.calls
        syn, other = clocks.packets
        entry = replace(first.entry, before=stock_fixture.sample(54))
        exit_sample = replace(second.exit, after=stock_fixture.sample(1101))
        packet_syn = replace(syn.syn, before=stock_fixture.sample(54))
        for name, changed in (
            ("entry", replace(clocks, calls=(replace(first, entry=entry), second))),
            ("exit", replace(clocks, calls=(first, replace(second, exit=exit_sample)))),
            ("syn", replace(clocks, packets=(replace(syn, syn=packet_syn), other))),
        ):
            with self.subTest(bracket=name):
                self.refuses("clock", batch=replace(self.batch, clocks=changed))

    def test_completion_bracket_closes_inside_the_clock_producer_window(self):
        first, second = self.batch.attempts
        pending = replace(first, errno=EINPROGRESS, result=-1)
        batch = replace_stream(self.policy, self.batch, "attempts", (pending, second))
        packet, other = batch.packets
        completed = closure.CompletionV1(packet.actor, packet.socket, packet.flow_token,
                                         "completion", closure.Span(525, 525))
        batch = replace_stream(self.policy, batch, "packets", (replace(packet, completed=completed), other))
        self.assertEqual(closure.reconcile(self.policy, batch).packets.count, 2)
        first_clock, second_clock = batch.clocks.packets
        late_sample = replace(first_clock.completion, after=stock_fixture.sample(1101))
        clocks = replace(batch.clocks, packets=(replace(first_clock, completion=late_sample), second_clock))
        self.refuses("clock", batch=replace(batch, clocks=clocks))

    def test_stock_exit_allows_later_retirement_but_no_later_process_event(self):
        clocks = self.batch.clocks
        after_last_close = replace(clocks, stock_exit=StockExit(self.policy.pins.stock, stock_fixture.sample(945)))
        batch = replace_batch(self.batch, clocks=after_last_close)
        self.assertEqual(closure.reconcile(self.policy, batch).attempts.count, 2)
        before_last_close = replace(clocks, stock_exit=StockExit(self.policy.pins.stock, stock_fixture.sample(935)))
        self.refuses("timing", batch=replace(self.batch, clocks=before_last_close))
        at_last_close = replace(clocks, stock_exit=StockExit(self.policy.pins.stock, stock_fixture.sample(940)))
        self.refuses("timing", batch=replace_batch(self.batch, clocks=at_last_close))

    def test_nonempty_stock_retirement_census_must_align_with_exit(self):
        stock = replace(self.policy.roles[0], retirement_closes=True)
        policy = cast(closure.MonitorPolicyV1, replace(self.policy, roles=(stock, *self.policy.roles[1:])))
        events = self.batch.inventory.events
        last_close = next(item for item in events if item.actor == stock.actor and item.at == 940)
        batch = replace_stream(policy, self.batch, "inventory", tuple(item for item in events if item != last_close))
        census = replace(batch.inventory.final[0], sockets=(last_close.descriptor,))
        batch = replace_batch(batch, inventory=replace(batch.inventory, final=(census, *batch.inventory.final[1:])))
        self.assertEqual(closure.reconcile(policy, batch).attempts.count, 2)

        earlier_exit = StockExit(policy.pins.stock, stock_fixture.sample(945))
        self.refuses("timing", policy=policy,
                     batch=replace_batch(batch, clocks=replace(batch.clocks, stock_exit=earlier_exit)))

    def test_write_stream_must_reconstruct_exact_frame_in_causal_order(self):
        head, body = self.batch.writes[:2]
        other = self.batch.packets[1]
        for code, writes in (
            ("frame", ()),
            ("frame", (head,)),
            ("write", (body, head)),
            ("write", (head, replace(body, site=replace(body.site, entry=closure.Span(539, 539))))),
            ("frame", (head, replace(body, accepted=b"x" * len(body.accepted)))),
            ("write", (head, replace(body, actual_written=len(body.accepted) - 1,
                                     result=len(body.accepted) - 1, accepted=body.accepted[:-1]))),
            ("write", (head, replace(body, actual_written=0, result=-1, errno=EINTR, accepted=b""))),
            ("invocation", (head, body, body)),
            ("frame", (head, body, replace(body, site=replace(body.site, invocation="extra", entry=closure.Span(565, 565),
                                                             exit=closure.Span(575, 575))))),
            ("write", (head, replace(body, site=replace(body.site, fd=4, socket=other.socket,
                                                        entry=closure.Span(920, 920), exit=closure.Span(922, 922)),
                                     local=other.local, remote=other.remote))),
        ):
            with self.subTest(code=code, count=len(writes)):
                self.refuses(code, batch=replace_stream(self.policy, self.batch, "writes",
                                                       (*writes, *self.batch.writes[2:])))

    def test_dual_purpose_attempt_and_write_stay_separately_visible(self):
        policy, batch = calibration(self.fixture)
        enabled = (closure.Capability("sendto", TCP),)
        stock = replace(policy.roles[0], enabled=enabled)
        policy = replace(policy, roles=(stock,))
        attempt = batch.attempts[0]
        site = replace(attempt.site, operation="sendto")
        attempt = replace(attempt, site=site)
        failure = replace(batch.local_failures[0], site=site)
        data = closure.SocketWriteV1(1, site, None, None, INACTIVE, 1, 0, -1, EACCES, b"")
        observed = batch_for(policy, attempts=(attempt,), writes=(data,), events=batch.inventory.events,
                             failures=(failure,))
        # This mode still refuses either operation as calibration. The paired
        # batch reaches that gate, while a missing or mismatched half cannot.
        self.refuses("calibration", policy=policy, batch=observed)
        for altered in ((), (replace(data, site=replace(site, invocation="unrelated-call")),)):
            with self.subTest(size=len(altered)):
                self.refuses("invocation", policy=policy, batch=replace_stream(policy, observed, "writes", altered))

    def with_control_writes(self, writes):
        return replace_stream(self.policy, self.batch, "writes", (*self.batch.writes[:2], *writes))

    def test_preconnected_control_writes_are_private_and_in_the_exhaustive_receipt(self):
        challenge, proof, closed = self.batch.writes[2:]
        sendto_challenge = replace(challenge, site=replace(challenge.site, operation="sendto"))
        sendto_closed = replace(closed, site=replace(closed.site, operation="sendto"))
        observed = self.with_control_writes((sendto_challenge, proof, sendto_closed))
        result = closure.reconcile(self.policy, observed)
        self.assertEqual((result.attempts.count, result.writes.count, result.packets.count), (2, 5, 2))
        self.assertEqual(len(result.ledger.attempts), 2)
        metadata = closure._encoded((self.policy, observed))
        for private in (CHALLENGE, PROOF):
            with self.subTest(length=len(private)):
                self.assertNotIn(private, metadata)
                self.assertNotIn(private.decode("ascii"), repr(observed))
                self.assertNotIn(private.decode("ascii"), repr(result))
                self.assertIn(sha256(private).hexdigest().encode("ascii"), metadata)

    def test_control_frames_require_exact_count_length_order_and_success(self):
        challenge, proof, closed = self.batch.writes[2:]
        short = replace(challenge, requested_len=33)
        wrong_challenge = replace(challenge, accepted=b"x" * 32)
        wrong_proof = replace(proof, accepted=b"x" * 32)
        wrong_receipt = replace(closed, accepted=b"X")
        extra_failure = replace(closed, site=replace(closed.site, invocation="unexpected-try"),
                                result=-1, errno=EINTR, actual_written=0, accepted=b"")
        for name, code, writes in (
            ("missing", "control", (challenge, closed)),
            ("duplicate", "capacity", (challenge, proof, proof, closed)),
            ("reordered", "control", (proof, challenge, closed)),
            ("failed retry", "control", (challenge, proof, closed, extra_failure)),
            ("short", "control", (short, proof, closed)),
            ("challenge", "control", (wrong_challenge, proof, closed)),
            ("proof", "control", (challenge, wrong_proof, closed)),
            ("close indicator", "control", (challenge, proof, wrong_receipt)),
        ):
            with self.subTest(case=name):
                self.refuses(code, batch=self.with_control_writes(writes))

    def test_control_requires_exact_peer_credentials_and_preconnected_endpoints(self):
        capture = self.batch.capture
        handoff = capture.handoff
        pin = handoff.control
        credentials = pin.relay_credentials
        for label in ("pid", "uid", "gid"):
            with self.subTest(credential=label):
                altered = replace(credentials, **{label: getattr(credentials, label) + 1})
                receipt = replace(handoff, control=replace(pin, relay_credentials=altered))
                self.refuses("control", batch=replace(self.batch, capture=replace(capture, handoff=receipt)))
        swapped = replace(handoff, control=replace(pin, relay=pin.owner, owner=pin.relay))
        self.refuses("control", batch=replace(self.batch, capture=replace(capture, handoff=swapped)))
        challenge, proof, closed = self.batch.writes[2:]
        misplaced = replace(challenge, site=replace(challenge.site, actor=self.policy.capture.relay,
                                                    fd=pin.relay.number, socket=pin.relay.socket))
        self.refuses("control", batch=self.with_control_writes((misplaced, proof, closed)))

    def test_control_endpoint_cannot_alias_peer_incarnation_across_namespaces(self):
        original = self.policy.capture.control
        socket = replace(original.relay.socket, netns=original.owner.socket.netns)
        endpoint = replace(original.owner, socket=socket)
        pin = replace(original, owner=endpoint)
        owner = replace(self.policy.roles[2], starting=(endpoint,))
        policy = replace(self.policy, roles=(*self.policy.roles[:2], owner),
                         capture=replace(self.policy.capture, control=pin))
        evidence = self.batch.capture
        evidence = replace(evidence, handoff=replace(evidence.handoff, control=pin))
        events = tuple(replace(item,
                               descriptor=endpoint if item.descriptor == original.owner else item.descriptor,
                               control=endpoint if item.control == original.owner else item.control)
                       for item in self.batch.inventory.events)
        writes = tuple(replace(record, site=replace(record.site, socket=socket))
                       if record.site.socket == original.owner.socket else record for record in self.batch.writes)
        batch = batch_for(policy, attempts=self.batch.attempts, writes=writes, events=events,
                          packets=self.batch.packets, capture=evidence)
        self.refuses("inventory", policy=policy, batch=batch)

    def test_control_endpoint_must_close_after_the_pinned_window(self):
        owner = self.policy.capture.control.owner
        events = tuple(replace(item, at=597) if item.descriptor == owner else item
                       for item in self.batch.inventory.events)
        events = tuple(sorted(events, key=lambda item: item.at))
        self.refuses("control", batch=replace_stream(self.policy, self.batch, "inventory", events))

    def test_control_proof_carries_only_the_exact_accepted_tcp_descriptor(self):
        challenge, proof, closed = self.batch.writes[2:]
        message = proof.ancillary[0]
        descriptor = message.descriptors[0]
        wrong_source = replace(message, descriptors=(self.batch.capture.owner.descriptor,))
        extra_fd = replace(message, descriptors=(descriptor, descriptor))
        extra_message = replace(message, kind="SCM_CREDENTIALS")
        for name, writes in (
            ("challenge ancillary", (replace(challenge, ancillary=(message,)), proof, closed)),
            ("missing rights", (challenge, replace(proof, ancillary=()), closed)),
            ("wrong descriptor", (challenge, replace(proof, ancillary=(wrong_source,)), closed)),
            ("extra descriptor", (challenge, replace(proof, ancillary=(extra_fd,)), closed)),
            ("extra message", (challenge, replace(proof, ancillary=(message, extra_message)), closed)),
            ("receipt ancillary", (challenge, proof, replace(closed, ancillary=(message,)))),
        ):
            with self.subTest(case=name):
                self.refuses("control", batch=self.with_control_writes(writes))

    def with_events(self, records):
        ordered = tuple(sorted(records, key=lambda item: item.at))
        return replace_stream(self.policy, self.batch, "inventory", ordered)

    def test_rights_can_install_during_sendmsg_or_after_sender_close(self):
        for tick in (580, 592, 594):
            with self.subTest(install_at=tick):
                events = tuple(replace(item, at=tick) if item.action == closure._INSTALL else item
                               for item in self.batch.inventory.events)
                result = closure.reconcile(self.policy, self.with_events(events))
                self.assertEqual(result.writes.count, 5)

    def test_rights_enqueue_is_inside_proof_call_and_precedes_owner_install(self):
        events = self.batch.inventory.events
        queued = next(item for item in events if item.action == closure._ENQUEUE)
        installed = next(item for item in events if item.action == closure._INSTALL)
        for tick in (574, 575, 584):
            with self.subTest(enqueue_at=tick):
                changed = tuple(replace(item, at=tick) if item == queued else item for item in events)
                self.refuses("control", batch=self.with_events(changed))
        for tick in (577, 578):
            with self.subTest(install_at=tick):
                changed = tuple(replace(item, at=tick) if item == installed else item for item in events)
                self.refuses("inventory", batch=self.with_events(changed))
        after_relay_close = tuple(replace(item, at=591) if item == queued else item for item in events)
        self.refuses("inventory", batch=self.with_events(after_relay_close))

    def test_rights_queue_requires_one_exact_enqueue_and_install(self):
        events = self.batch.inventory.events
        queued = next(item for item in events if item.action == closure._ENQUEUE)
        installed = next(item for item in events if item.action == closure._INSTALL)
        for name, changed in (
            ("missing enqueue", tuple(item for item in events if item != queued)),
            ("missing install", tuple(item for item in events if item != installed)),
            ("duplicate enqueue", (*events, replace(queued, at=579))),
            ("duplicate install", (*events, replace(installed, at=594))),
            ("missing invocation", tuple(replace(item, invocation=None) if item == queued else item for item in events)),
            ("different invocation", tuple(replace(item, invocation="another-frame") if item == installed else item
                                           for item in events)),
            ("wrong rights socket", tuple(replace(item, descriptor=replace(item.descriptor,
                                                                         socket=queued.control.socket))
                                         if item == installed else item for item in events)),
            ("wrong control", tuple(replace(item, control=queued.control) if item == installed else item
                                    for item in events)),
        ):
            with self.subTest(case=name):
                self.refuses("inventory", batch=self.with_events(changed))

        changed = tuple(replace(item, invocation="different-proof") if item in (queued, installed) else item
                        for item in events)
        self.refuses("control", batch=self.with_events(changed))

    def test_ordinary_duplication_still_requires_owned_fd(self):
        relay = self.policy.roles[1]
        relay = replace(relay, dynamic=(*relay.dynamic, rule("duplicate", relay.actor)))
        policy = replace(self.policy, roles=(self.policy.roles[0], relay, self.policy.roles[2]))
        descriptor = self.batch.capture.accepted.descriptor
        duplicate = event(policy.epoch, 594, "duplicate", relay.actor, replace(descriptor, number=99),
                          origin=closure.FdOrigin(relay.actor, descriptor.number))
        altered = self.with_events((*self.batch.inventory.events, duplicate))
        self.refuses("inventory", policy=policy, batch=altered)

    def test_close_receipt_follows_sender_close_and_precedes_owner_return(self):
        challenge, proof, closed = self.batch.writes[2:]
        for name, frame, tick in (("before relay close", "entry", 589), ("after owner return", "exit", 596)):
            with self.subTest(case=name):
                delayed = replace(closed, site=replace(closed.site, **{frame: closure.Span(tick, tick)}))
                self.refuses("control", batch=self.with_control_writes((challenge, proof, delayed)))

    def test_dynamic_unix_connect_is_outside_the_control_exception(self):
        owner = self.policy.capture.owner
        descriptor = self.policy.capture.control.owner
        site = call(self.policy.epoch, owner, descriptor, "connect", "unexpected-local-connect", 540, 545)
        attempt = closure.RawAttemptV1(0, site, "native", CONTROL, 0, closure.Endpoint("local-fixture", 0), 0, 0)
        altered = replace_stream(self.policy, self.batch, "attempts", (*self.batch.attempts, attempt))
        self.refuses("operation", batch=altered)
        role = self.policy.roles[2]
        capability = closure.Capability("connect", CONTROL)
        enabled = replace(role, enabled=(*role.enabled, capability))
        policy = replace(self.policy, roles=(*self.policy.roles[:2], enabled))
        self.refuses("policy", policy=policy)

    def test_control_budget_admits_exactly_65_bytes_with_maximum_worker_frame(self):
        head, body, *control_writes = self.batch.writes
        evidence = self.batch.capture
        ingress = replace(evidence.ingress, head=b"h" * closure._MAX_SCRIPTED_HEAD,
                          body=b"b" * closure._MAX_SCRIPTED_BODY)
        frame = ingress.head + ingress.body
        readback = replace(evidence.frame, length=len(frame), sha256=sha256(frame).hexdigest())
        evidence = replace(evidence, ingress=ingress, frame=readback)
        worker = tuple(replace(record, accepted=payload, requested_len=len(payload), actual_written=len(payload),
                               result=len(payload)) for record, payload in ((head, ingress.head), (body, ingress.body)))
        writes = (*worker, *control_writes)
        batch = replace_stream(self.policy, self.batch, "writes", writes)
        batch = replace_batch(batch, capture=evidence)
        self.assertEqual(closure.reconcile(self.policy, batch).writes.count, 5)
        oversized = replace(control_writes[0], accepted=CHALLENGE + b"!")
        batch = replace(batch, writes=(*worker, oversized, *control_writes[1:]))
        self.refuses("capacity", batch=batch)

        with patch.object(closure, "sha256", wraps=sha256) as digest:
            self.refuses("capacity", batch=self.with_control_writes((oversized, *control_writes[1:])))
        digest.assert_not_called()

    def test_unknown_socket_and_offtarget_or_late_write_refuse(self):
        head, body = self.batch.writes[:2]
        attempts = (
            ("ownership", replace(body, site=replace(body.site, socket=replace(body.site.socket, cookie=708)))),
            ("write", replace(body, local=closure.Endpoint("127.0.0.1", 50006))),
            ("write", replace(body, destination=PEER.endpoint)),
        )
        for code, altered in attempts:
            with self.subTest(code=code):
                self.refuses(code, batch=replace(self.batch, writes=(head, altered, *self.batch.writes[2:])))
        clock = replace(self.batch.clocks, stock_exit=StockExit(self.policy.pins.stock, stock_fixture.sample(916)))
        self.refuses("timing", batch=replace(self.batch, clocks=clock))

    def test_frame_identity_requires_original_fd_and_authenticated_handoff(self):
        evidence = self.batch.capture
        owner = evidence.owner
        accepted = evidence.accepted
        for code, capture in (
            ("frame", None),
            ("shape", replace(evidence, accepted=None)),
            ("shape", replace(evidence, owner=None)),
            ("handoff", replace(evidence, owner=replace(owner, handoff="detached-handoff"))),
            ("handoff", replace(evidence, owner=replace(owner, flow_token="other"))),
            ("handoff", replace(evidence, accepted=replace(accepted, descriptor=replace(
                accepted.descriptor, remote=CAPTURE,
            )))),
            ("handoff", replace(evidence, accepted=replace(accepted, descriptor=replace(
                accepted.descriptor, socket=self.batch.packets[0].socket,
            )))),
            ("frame", replace(evidence, frame=replace(evidence.frame, owner=replace(owner, at=owner.at + 1)))),
            ("frame", replace(evidence, frame=replace(evidence.frame, sha256=SHA))),
        ):
            with self.subTest(code=code):
                self.refuses(code, batch=replace(self.batch, capture=capture))

    def test_owner_readback_must_follow_relay_accepted_copy_close(self):
        events = tuple(replace(item, at=580) if item.action == closure._INSTALL else item
                       for item in self.batch.inventory.events)
        batch = self.with_events(events)
        evidence = batch.capture
        for tick in (589, 590):
            with self.subTest(readback_at=tick):
                owner = replace(evidence.owner, at=tick)
                frame = replace(evidence.frame, owner=owner)
                handoff = replace(evidence.handoff, returned=owner)
                altered = replace(evidence, owner=owner, frame=frame, handoff=handoff)
                self.refuses("handoff", batch=replace(batch, capture=altered))

    def test_prepared_never_projects_away_unexpected_attempts(self):
        first, second = self.batch.attempts
        for code, changed in (
            ("attempt", replace(first, category=closure.SocketClass("AF_INET6", "SOCK_STREAM"))),
            ("attempt", replace(first, category=closure.SocketClass("AF_INET", "SOCK_DGRAM"))),
            ("attempt", replace(first, protocol=132)),
            ("operation", replace(first, site=replace(first.site, operation="io_uring_enter:CONNECT"))),
            ("packet", replace(first, destination=PEER.endpoint)),
            ("ownership", replace(first, site=replace(first.site, actor=self.policy.capture.relay))),
            ("prepared", replace(first, result=-1, errno=ECONNREFUSED)),
        ):
            with self.subTest(code=code):
                self.refuses(code, batch=replace_stream(self.policy, self.batch, "attempts", (changed, second)))
        retry = replace(first, site=replace(first.site, invocation="retry"))
        self.refuses("local-failure", batch=replace_stream(self.policy, self.batch, "attempts", (first, second, retry)))

    def test_discovery_rejects_valid_but_unexpected_socket_data(self):
        policy, _ = discovery(self.fixture)
        stock = policy.roles[0].actor
        descriptor = fd(3, 700, stock.netns, ALPHA, CAPTURE)
        role_pin = replace(policy.roles[0], starting=(descriptor,), dynamic=(rule("close"),))
        policy = replace(policy, roles=(role_pin,))
        batch = batch_for(
            policy, writes=(write(policy.epoch, stock, descriptor, "data-on-open-fd", 350, 400, b"synthetic"),),
            events=(event(policy.epoch, 500, "close", stock, descriptor),
                    event(policy.epoch, LIFETIME.last, "retire", stock)),
        )
        self.refuses("discovery", policy=policy, batch=batch)

    def test_refuses_non_builtin_shape_and_bool_for_int_without_coercion(self):
        class Trap:
            def __eq__(self, _other):
                raise AssertionError("unexpected comparison")

            def __repr__(self):
                raise AssertionError("unexpected representation")

        class BytesSubclass(bytes):
            pass

        self.refuses("shape", batch=replace(self.batch, attempts=(Trap(),)))
        self.refuses("shape", batch=replace(self.batch, attempt_coverage=replace(self.batch.attempt_coverage, count=True)))
        altered = replace(self.batch.writes[0], accepted=BytesSubclass(b"synthetic"))
        self.refuses("shape", batch=replace(self.batch, writes=(altered,)))

    def test_legacy_union_shape_accepts_exact_member_types(self):
        shape = Union[closure.SocketId, None]
        closure._check_shape(None, shape)
        closure._check_shape(self.policy.capture.control.owner.socket, shape)
        with self.assertRaises(closure.ClosureRefused):
            closure._check_shape("not-a-socket", shape)

    def test_exact_uuid_with_malformed_storage_is_refused(self):
        for declared in (True, -1, 1 << 128):
            with self.subTest(field_value=declared):
                malformed = object.__new__(UUID)
                object.__setattr__(malformed, "int", declared)
                clock = replace(self.policy.epoch.clock, generation=malformed)
                policy = replace(self.policy, epoch=replace(self.policy.epoch, clock=clock))
                self.refuses("shape", policy=policy)

    def test_caps_aggregate_censuses_and_private_bytes_before_processing(self):
        census = self.batch.inventory.starting
        first = self.batch.inventory.events[0].descriptor
        added = tuple(replace(first, number=index) for index in range(33))
        oversized = (replace(census[0], sockets=added), replace(census[1], sockets=added), census[2])
        for field in ("starting", "final"):
            with self.subTest(census=field):
                self.refuses("capacity", batch=replace(self.batch, inventory=replace(
                    self.batch.inventory, **{field: oversized},
                )))
        head, body = self.batch.writes[:2]
        too_large = closure._PRIVATE_LIMIT // 2 + 1
        self.refuses("capacity", batch=replace(self.batch, writes=(
            replace(head, accepted=b"x" * too_large), replace(body, accepted=b"y" * too_large),
        )))
        for field, length in (("head", closure._MAX_SCRIPTED_HEAD + 1), ("body", closure._MAX_SCRIPTED_BODY + 1)):
            with self.subTest(field=field):
                capture = self.batch.capture
                ingress = replace(capture.ingress, **{field: b"x" * length})
                self.refuses("capacity", batch=replace(self.batch, capture=replace(capture, ingress=ingress)))

    def test_raw_and_canonical_metadata_have_separate_caps(self):
        attempt = self.batch.attempts[0]
        self.refuses("shape", batch=replace(self.batch, attempts=(attempt,) * 65))
        stock = self.policy.roles[0]
        capabilities = tuple(closure.Capability(f"synthetic-{'x' * 73}-{index}", TCP) for index in range(64))
        covered = replace(self.batch.attempt_coverage.roles[0], enabled=capabilities)
        many_bounded_roles = replace(self.batch.attempt_coverage, roles=(covered,) * 32)
        self.refuses("capacity", batch=replace(self.batch, attempt_coverage=many_bounded_roles))
        oversized = replace(stock, enabled=(*capabilities, capabilities[0]))
        self.refuses("shape", policy=replace(self.policy, roles=(oversized, *self.policy.roles[1:])))

    def test_metadata_limit_stops_traversal_before_later_private_payload_hashes(self):
        capabilities = tuple(closure.Capability(f"synthetic-{'x' * 73}-{index}", TCP) for index in range(64))
        role = replace(self.batch.attempt_coverage.roles[0], enabled=capabilities)
        coverage = replace(self.batch.attempt_coverage, roles=(role,) * 32)
        with patch.object(closure, "sha256", wraps=sha256) as digest:
            self.refuses("capacity", batch=replace(self.batch, attempt_coverage=coverage))
        digest.assert_not_called()

    def test_runtime_has_no_effect_calls_and_transitive_io_is_unreachable(self):
        tree = ast.parse(Path(closure.__file__).read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module)
        self.assertEqual(imported, {
            "dataclasses", "errno", "hashlib", "ipaddress", "json", "re", "types", "typing", "uuid",
            "fake_pair_probe", "oc_providers.worker_handoff", "submit_witness",
        })
        blocked = {"open", "socket", "Popen", "system", "read_text", "write_text", "monotonic", "getenv", "connect"}
        calls = {node.func.id if isinstance(node.func, ast.Name) else getattr(node.func, "attr", None)
                 for node in ast.walk(tree) if isinstance(node, ast.Call)}
        self.assertFalse(calls & blocked)
        with ExitStack() as stack:
            for module, attribute in ((builtins, "open"), (os, "open"), (os, "read"), (os, "write"),
                                      (socket, "socket"), (subprocess, "Popen")):
                stack.enter_context(patch.object(module, attribute, side_effect=AssertionError("unexpected I/O")))
            result = closure.reconcile(self.policy, self.batch)
            self.assertEqual(result.writes.count, 5)
            self.refuses("peer", batch=replace(self.batch, peer=replace(self.batch.peer, bytes_seen=1)))


if __name__ == "__main__":
    unittest.main()
