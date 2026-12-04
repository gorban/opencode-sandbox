"""Exercise attempt closure with literal synthetic evidence and the existing stock checker."""

import ast
import builtins
from contextlib import ExitStack
from dataclasses import fields, is_dataclass, replace
from errno import EACCES, ECONNREFUSED, EHOSTUNREACH, EINPROGRESS, EINTR
from hashlib import sha256
import os
from pathlib import Path
import socket
import stat
import subprocess
import traceback
from typing import Union, cast
import unittest
from unittest.mock import patch
from uuid import UUID

# The fixture establishes the repository and stock-envelope import paths.
import check_fake_pair as stock_fixture
import attempt_closure as closure
import claude_single_frame as claude
import test_prepared_provider_route as prepared_fixture
from fake_pair_probe import CaptureInconclusive, PickerRefused, StockExit
from fake_pair_wire import CapturedFrame
from submit_witness import ClockScope


SHA = "a" * 64
_UNEXPECTED_IO = "unexpected I/O"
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


def prepared(fixture, *, ingress=None, one_flow=False, owner_close_ns=705):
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
    if ingress is None:
        ingress = fixture.ingress(stock_fixture.GOOGLE, WIRE)
    credentials = closure.PeerCredentials(relay.pid, relay.uid, 1000)
    control = closure.ControlPin(owner_control, relay_control, credentials, closure.Span(565, 601))
    pin = closure.CapturePin(relay, owner, ingress.binding, control)
    policy = fixture_policy(pins, "prepared", roles, capture=pin)
    epoch = policy.epoch
    first = fd(3, 101, stock.netns)
    worker_alpha = replace(first, local=ALPHA, remote=CAPTURE)
    accepted = fd(11, 502, stock.netns, CAPTURE, ALPHA)
    received = replace(accepted, number=12)
    handoff = "relay-owner-handoff"
    events = [
        event(epoch, 390, "create", stock, first),
        event(epoch, 505, "assign", stock, worker_alpha),
        event(epoch, 520, "accept", relay, accepted, origin=closure.FdOrigin(relay, listener.number)),
        event(epoch, 578, closure._ENQUEUE, relay, accepted, handoff=handoff, invocation="proof-call",
              control=relay_control),
        event(epoch, 590, "close", relay, accepted),
        event(epoch, 592, closure._INSTALL, owner, received, origin=closure.FdOrigin(relay, accepted.number),
              handoff=handoff, invocation="proof-call", control=owner_control),
        event(epoch, owner_close_ns, "close", owner, received),
        event(epoch, 930, "close", stock, worker_alpha),
        event(epoch, 950, "close", relay, listener),
        event(epoch, 960, "close", relay, relay_control),
        event(epoch, 965, "close", owner, owner_control),
        event(epoch, LIFETIME.last, "retire", stock),
        event(epoch, 980, "retire", relay),
        event(epoch, 990, "retire", owner),
    ]
    attempts = [connect(epoch, stock, first, "a-call", 500, 515, CAPTURE)]
    packets = [packet(epoch, stock, worker_alpha, "fixture-1", 510)]
    if not one_flow:
        second = fd(4, 102, stock.netns)
        worker_beta = replace(second, local=BETA, remote=CAPTURE)
        events.extend((event(epoch, 850, "create", stock, second), event(epoch, 905, "assign", stock, worker_beta),
                       event(epoch, 940, "close", stock, worker_beta)))
        attempts.append(connect(epoch, stock, second, "b-call", 900, 920, CAPTURE))
        packets.append(packet(epoch, stock, worker_beta, "fixture-2", 910))
    events.sort(key=lambda item: item.at)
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
        policy, attempts=tuple(attempts),
        writes=(write(epoch, stock, worker_alpha, "write-head", 530, 540, ingress.head),
                write(epoch, stock, worker_alpha, "write-body", 550, 560, ingress.body), *control_writes),
        events=tuple(events), packets=tuple(packets),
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
            "dataclasses", "errno", "hashlib", "ipaddress", "json", "re", "stat", "types", "typing", "uuid",
            "fake_pair_probe", "oc_providers.worker_handoff", "submit_witness",
        })
        blocked = {"open", "socket", "Popen", "system", "read_text", "write_text", "monotonic", "getenv", "connect"}
        calls = {node.func.id if isinstance(node.func, ast.Name) else getattr(node.func, "attr", None)
                 for node in ast.walk(tree) if isinstance(node, ast.Call)}
        self.assertFalse(calls & blocked)
        with ExitStack() as stack:
            for module, attribute in ((builtins, "open"), (os, "open"), (os, "read"), (os, "write"),
                                      (socket, "socket"), (subprocess, "Popen")):
                stack.enter_context(patch.object(module, attribute, side_effect=AssertionError(_UNEXPECTED_IO)))
            result = closure.reconcile(self.policy, self.batch)
            self.assertEqual(result.writes.count, 5)
            self.refuses("peer", batch=replace(self.batch, peer=replace(self.batch.peer, bytes_seen=1)))


def dynamic_prepared(fixture, *, ingress=None, one_flow=False, owner_close_ns=705):
    old_policy, old_batch = prepared(fixture, ingress=ingress, one_flow=one_flow, owner_close_ns=owner_close_ns)
    capture = old_policy.capture
    control = capture.control
    stock, relay, owner = old_policy.roles
    listener = closure.SocketFd(22, closure.SocketId(553, 2553, owner.actor.netns), CONTROL, 0)
    cap = closure.Capability("connect", CONTROL)
    extra_relay = tuple(closure.LifecycleRule(action, CONTROL) for action in ("create", "assign"))
    roles = (
        stock,
        replace(relay, starting=(relay.starting[0],), enabled=(*relay.enabled, cap),
                dynamic=(*relay.dynamic, *extra_relay)),
        replace(owner, starting=(listener,),
                dynamic=(*owner.dynamic, closure.LifecycleRule("accept", CONTROL, owner.actor))),
    )
    common = replace(old_policy, roles=roles)
    epoch = common.epoch
    when = call(epoch, relay.actor, control.relay, "connect", "unix-call", 533, 540)
    destination = b"/run/oc-fixture.sock\x00"
    connect_record = closure.UnixAttemptV2(2, when, "native", CONTROL, 0, destination, 23, 0, 0)
    events = (
        event(epoch, 527, "create", relay.actor, control.relay),
        event(epoch, 537, "accept", owner.actor, control.owner, origin=closure.FdOrigin(owner.actor, listener.number)),
        event(epoch, 543, "assign", relay.actor, control.relay),
        event(epoch, 560, "close", owner.actor, listener),
    )
    ordered = tuple(sorted((*old_batch.inventory.events, *events), key=lambda item: item.at))
    observed = batch_for(common, attempts=old_batch.attempts, writes=old_batch.writes, events=ordered,
                         packets=old_batch.packets, capture=old_batch.capture)

    path = b"/private-case/owner.sock\x00"
    mount = closure.UnixMount(12, 16, closure.VfsIdentity(8, 17, 25001), closure.VfsIdentity(8, 17, 25002))
    label = closure.UnixLabels(
        b"system_u:system_r:container_t:s0:c101,c102",
        b"system_u:object_r:container_file_t:s0:c101,c102",
        b"system_u:system_r:fixture_peer_t:s0:c101,c102",
    )
    stock_label = b"system_u:system_r:container_t:s0:c201,c202"
    custody_source = producer(8)
    expected = closure.UnixControlPin(custody_source, listener, mount, path, label, stock_label)
    listener_state = closure.UnixFdState(listener, path, None)
    relay_before = closure.UnixFdState(control.relay, None, None)
    earlier = closure.UnixPathReadback(
        510, owner.actor, relay.actor, mount, path, destination, listener_state,
        mount.socket_file, mount.socket_file, closure.UnixDiagnosticVfs((8 << 20) | 17, 25002),
        owner.actor.uid, stat.S_IFDIR | 0o700, owner.actor.uid, stat.S_IFSOCK | 0o600,
        stat.S_IFSOCK | 0o600, 1, label.relay_mount, True, True, True,
        ("ro", "nosuid", "nodev", "noexec"),
    )
    peer_readback = closure.UnixPeerReadback(
        550, owner.actor, relay.actor, closure.UnixFdState(control.owner, path, None),
        closure.UnixFdState(control.relay, None, path), control.relay.socket, control.owner.socket,
        control.relay_credentials, label,
    )
    retired = closure.UnixPathRetirement(558, 999, mount.owner_parent, mount.owner_mount_id, mount.socket_file, True)
    custody = closure.UnixCustodyV2(
        epoch, common.window, custody_source, earlier, closure.UnixClientReadback(530, relay.actor, relay_before),
        replace(earlier, at=549), replace(earlier, at=556), peer_readback,
        closure.StockControlReadback(480, stock.actor, stock_label, False, False), retired,
    )
    schema, mode = "attempt-closure-v2", "dynamic-prepared"
    peer = closure.PeerActivityV2(common.peer, epoch, common.window, 0, 0)
    batch = closure.DynamicBatchV2(schema, mode, observed, connect_record, custody, peer)
    return closure.DynamicPolicyV2(schema, mode, common, expected), with_unix_attempt(batch, connect_record)


def with_unix_attempt(batch, connect_record):
    """Rebuild sequencing and clocks so semantic mutations reach reconciliation."""
    observed = batch.common
    native_tcp = observed.attempts
    first = connect_record.sequence - 1
    raw = sequenced((*native_tcp[:first], connect_record, *native_tcp[first:]))
    calls = tuple(
        closure.AttemptClockV1(item.site.invocation, bracket(item.site.entry.first), bracket(item.site.exit.last))
        for item in raw
    )
    coverage = replace(observed.attempt_coverage, count=len(raw), first_seq=1, next_seq=len(raw) + 1)
    clocks = replace(observed.clocks, calls=calls)
    common = replace(observed, attempts=tuple(item for item in raw if type(item) is closure.RawAttemptV1),
                     attempt_coverage=coverage, clocks=clocks)
    return replace(batch, common=common, connect=connect_record)


def late_unix_control(policy, batch):
    common, observed = policy.common, batch.common
    stock, relay, owner = common.roles
    roles = (stock, replace(relay, lifetime=replace(relay.lifetime, last=1080)),
             replace(owner, lifetime=replace(owner.lifetime, last=1090)))
    control = replace(common.capture.control, window=closure.Span(1035, 1065))
    common = replace(common, roles=roles, capture=replace(common.capture, control=control))
    event_times = {
        527: 987, 537: 1000, 543: 1007, 560: 1030, 578: 1049, 590: 1055, 592: 1057, 705: 1075,
        960: 1076, 965: 1077, 980: 1080, 990: 1090,
    }
    events = tuple(replace(item, at=event_times.get(item.at, item.at)) for item in observed.inventory.events)
    events = tuple(sorted(events, key=lambda item: item.at))
    observed = replace_stream(common, observed, "inventory", events)

    control_times = {"challenge-call": (1040, 1043), "proof-call": (1046, 1052), "close-call": (1056, 1058)}
    writes = []
    for record in observed.writes:
        site = record.site
        if site.invocation in control_times:
            enter, leave = control_times[site.invocation]
            site = replace(site, entry=closure.Span(enter, enter), exit=closure.Span(leave, leave))
        writes.append(replace(record, site=site))
    observed = replace_stream(common, observed, "writes", tuple(writes))
    capture = observed.capture
    received = replace(capture.owner, at=1060)
    handoff = replace(capture.handoff, returned=received, control=control)
    frame = replace(capture.frame, owner=received, captured=closure.Span(1061, 1070))
    observed = replace(observed, capture=replace(capture, owner=received, frame=frame, handoff=handoff))

    custody = batch.custody
    custody = replace(
        custody, before=replace(custody.before, at=980), client_before=replace(custody.client_before, at=991),
        during=replace(custody.during, at=1011), before_unlink=replace(custody.before_unlink, at=1020),
        peer=replace(custody.peer, at=1016),
        retirement=replace(custody.retirement, unlinked_at=1025, absent_at=1095),
    )
    site = replace(batch.connect.site, entry=closure.Span(995, 995), exit=closure.Span(1003, 1003))
    connect_record = replace(batch.connect, site=site)
    return replace(policy, common=common), with_unix_attempt(replace(batch, common=observed, custody=custody), connect_record)


class DynamicAttemptClosureTests(unittest.TestCase):
    def setUp(self):
        self.fixture = stock_fixture.ScriptedFullChecks()
        self.fixture.setUp()
        self.policy, self.batch = dynamic_prepared(self.fixture)

    def refuses(self, code, *, policy=None, batch=None):
        with self.assertRaises(closure.ClosureRefused) as refusal:
            closure.reconcile_dynamic_prepared(
                self.policy if policy is None else policy, self.batch if batch is None else batch,
            )
        self.assertEqual(refusal.exception.args, (code,))

    def test_dynamic_accepted_during_connect_projects_the_two_original_tcp_flows(self):
        with self.assertRaisesRegex(closure.ClosureRefused, "^policy$"):
            closure.reconcile(self.policy.common, self.batch.common)
        result = closure.reconcile_dynamic_prepared(self.policy, self.batch)
        self.assertEqual((result.schema, result.mode), ("attempt-closure-v2", "dynamic-prepared"))
        self.assertEqual((result.attempts.count, result.packets.count, result.writes.count), (3, 2, 5))
        old_policy, old_batch = prepared(self.fixture)
        previous = closure.reconcile(old_policy, old_batch)
        self.assertEqual(result.ledger, previous.ledger)
        self.assertNotEqual(result.attempts.sha256, previous.attempts.sha256)
        self.assertTrue(result.ledger.no_forward_inventory)
        self.assertEqual(result, closure.reconcile_dynamic_prepared(self.policy, self.batch))
        for private in ("private-case", "fixture_peer_t", "oc-fixture.sock"):
            for data in (self.policy, self.batch, result):
                with self.subTest(private=private, data_type=type(data)):
                    self.assertNotIn(private, repr(data))

    def test_schema_and_legacy_boundaries(self):
        self.refuses("schema", policy=replace(self.policy, schema="unknown"))
        self.refuses("schema", batch=replace(self.batch, mode="prepared"))
        self.refuses("shape", policy=self.policy.common)
        self.refuses("shape", batch=self.batch.common)
        with self.assertRaisesRegex(closure.ClosureRefused, "^shape$"):
            closure.reconcile(self.policy, self.batch)

    def test_only_exact_native_path_bytes_length_and_success(self):
        attempt = self.batch.connect
        changes = (
            {"sun_path": b"/run/oc-fixture.sock"}, {"sun_path": attempt.sun_path + b"x"},
            {"sun_path": b"\x00run/oc-fixture.sock"}, {"sun_path": b"run/oc-fixture.sock\x00"},
            {"sun_path": b"/run//oc-fixture.sock\x00"}, {"addrlen": 22}, {"addrlen": 24},
            {"result": -1, "errno": closure.EINPROGRESS}, {"result": -1, "errno": closure.EACCES},
            {"syscall_family": "io_uring"}, {"protocol": 6},
            {"site": replace(attempt.site, actor=self.policy.common.roles[0].actor)},
        )
        for change in changes:
            with self.subTest(change=change):
                self.refuses("unix-connect", batch=with_unix_attempt(self.batch, replace(attempt, **change)))

    def test_control_connect_remains_in_coverage_and_clocks(self):
        observed = self.batch.common
        fewer = replace(observed.attempt_coverage, count=2, next_seq=3)
        self.refuses("sequence", batch=replace(self.batch, common=replace(observed, attempt_coverage=fewer)))
        calls = tuple(item for item in observed.clocks.calls if item.invocation != self.batch.connect.site.invocation)
        clocks = replace(observed.clocks, calls=calls)
        self.refuses("clock", batch=replace(self.batch, common=replace(observed, clocks=clocks)))
        duplicate = replace(self.batch.connect, site=replace(self.batch.connect.site, invocation="a-call"))
        self.refuses("clock", batch=with_unix_attempt(self.batch, duplicate))
        self.refuses("shape", batch=replace(self.batch, connect=None))

    def test_extra_attempt_local_failure_and_synthetic_syn_do_not_qualify(self):
        observed = self.batch.common
        extra = replace(observed.attempts[1], site=replace(observed.attempts[1].site, invocation="retry"))
        retries = replace(observed, attempts=(*observed.attempts, extra))
        self.refuses("unix-connect", batch=with_unix_attempt(replace(self.batch, common=retries), self.batch.connect))
        failure = closure.LocalFailureV1(
            self.policy.common.epoch, self.policy.common.attempts, self.batch.connect.site, CAPTURE, closure.EACCES, SHA,
        )
        self.refuses("unix-connect", batch=replace(self.batch, common=replace(observed, local_failures=(failure,))))
        forged_syn = replace(observed.packets[-1], socket=self.batch.connect.site.socket, flow_token="forged-unix-syn")
        packets = replace_stream(self.policy.common, observed, "packets", (*observed.packets, forged_syn))
        forged = with_unix_attempt(replace(self.batch, common=packets), self.batch.connect)
        self.refuses("packet", batch=forged)

    def test_independent_custody_source_and_epoch_are_mandatory(self):
        pin, custody = self.policy.control, self.batch.custody
        for source in (
            replace(pin.producer, identifier=self.policy.common.attempts.identifier),
            replace(pin.producer, pid=self.policy.common.roles[0].actor.pid),
            replace(pin.producer, pid=self.policy.common.clock.pid),
            replace(pin.producer, output=self.policy.common.inventory.output),
        ):
            with self.subTest(source=source):
                self.refuses("policy", policy=replace(self.policy, control=replace(pin, producer=source)))
        self.refuses("unix-custody", batch=replace(
            self.batch, custody=replace(custody, producer=replace(pin.producer, source_sha256="e" * 64)),
        ))
        self.refuses("unix-custody", batch=replace(
            self.batch, custody=replace(custody, epoch=replace(custody.epoch, generation=99)),
        ))

    def test_path_custody_checks_all_three_held_readbacks(self):
        custody = self.batch.custody
        for readback_name in ("before", "during", "before_unlink"):
            readback = getattr(custody, readback_name)
            changes = (
                {"owner_path": b"/other-case/owner.sock\x00"},
                {"relay_path": b"/other.sock\x00"},
                {"mount": replace(readback.mount, relay_mount_id=readback.mount.relay_mount_id + 1)},
                {"bound_vfs": replace(readback.bound_vfs, inode=readback.listener.descriptor.socket.inode)},
                {"bound_vfs": replace(readback.bound_vfs, device=(8 << 8) | 17)},
                {"owner_file": replace(readback.owner_file, inode=readback.owner_file.inode + 1)},
                {"relay_file": replace(readback.relay_file, inode=readback.relay_file.inode + 1)},
                {"parent_mode": stat.S_IFDIR | 0o755}, {"parent_mode": stat.S_IFREG | 0o700},
                {"socket_mode": stat.S_IFREG | 0o600}, {"relay_mode": stat.S_IFREG | 0o600},
                {"socket_nlink": 2}, {"no_other_writer": False},
                {"parent_nofollow": False}, {"single_file_mount": False},
                {"mount_label": self.policy.control.labels.owner_peer},
                {"restrictions": ("rw", "nosuid", "nodev", "noexec")},
            )
            for change in changes:
                with self.subTest(readback=readback_name, change=change):
                    mutated = replace(custody, **{readback_name: replace(readback, **change)})
                    self.refuses("unix-path", batch=replace(self.batch, custody=mutated))

    def test_owner_path_bounds_and_unambiguous_diagnostic_identity(self):
        pin = self.policy.control
        for invalid in (
            b"relative/owner.sock\x00", b"/private//owner.sock\x00", b"/private/../owner.sock\x00",
            b"/private/./owner.sock\x00", b"/private\x00hidden/owner.sock\x00",
            b"/" + b"x" * 100 + b"/owner.sock\x00",
        ):
            with self.subTest(path=invalid):
                self.refuses("unix-policy", policy=replace(self.policy, control=replace(pin, owner_path=invalid)))
        mount = replace(pin.mount, socket_file=replace(pin.mount.socket_file, inode=2**32 + 25002))
        self.refuses("unix-policy", policy=replace(self.policy, control=replace(pin, mount=mount)))
        mount = replace(pin.mount, relay_mount_id=pin.mount.owner_mount_id)
        self.refuses("unix-policy", policy=replace(self.policy, control=replace(pin, mount=mount)))

    def test_each_peer_identity_join_is_exact(self):
        custody = self.batch.custody
        peer = custody.peer
        changes = (
            {"owner": replace(peer.owner, start=peer.owner.start + 1)},
            {"relay": replace(peer.relay, pid=peer.relay.pid + 1)},
            {"relay_credentials": replace(peer.relay_credentials, gid=peer.relay_credentials.gid + 1)},
            {"owner_peer": replace(peer.owner_peer, cookie=peer.owner_peer.cookie + 1)},
            {"relay_peer": replace(peer.relay_peer, netns="other-netns")},
            {"owner_fd": replace(peer.owner_fd, remote=b"/unexpected.sock\x00")},
            {"relay_fd": replace(peer.relay_fd, remote=self.batch.connect.sun_path)},
        )
        for change in changes:
            with self.subTest(change=change):
                self.refuses("unix-peer", batch=replace(self.batch, custody=replace(custody, peer=replace(peer, **change))))
        initialized = replace(custody.client_before, state=replace(custody.client_before.state, remote=peer.relay_fd.remote))
        self.refuses("unix-client", batch=replace(self.batch, custody=replace(custody, client_before=initialized)))

    def test_labels_match_full_context_and_disjoint_mcs(self):
        custody = self.batch.custody
        labels = custody.peer.labels
        for name in ("relay_process", "relay_mount", "owner_peer"):
            label = getattr(labels, name).replace(b"system_u", b"other_u")
            peer = replace(custody.peer, labels=replace(labels, **{name: label}))
            with self.subTest(label=name):
                self.refuses("unix-peer", batch=replace(self.batch, custody=replace(custody, peer=peer)))
        pin = self.policy.control
        overlap = pin.stock_label.replace(b"c201", b"c101")
        self.refuses("unix-labels", policy=replace(self.policy, control=replace(pin, stock_label=overlap)))

    def test_stock_identity_label_mount_and_fd_denial_are_independently_checked(self):
        custody = self.batch.custody
        stock = custody.stock
        changes = (
            {"stock": replace(stock.stock, uid=stock.stock.uid + 1)},
            {"label": stock.label.replace(b"system_u", b"other_u")},
            {"has_socket_mount": True},
            {"has_control_fd": True},
        )
        for change in changes:
            with self.subTest(change=change):
                readback = replace(stock, **change)
                self.refuses("stock-control", batch=replace(self.batch, custody=replace(custody, stock=readback)))

    def test_late_unix_ready_requires_live_stock_evidence_before_actual_exit(self):
        policy, batch = late_unix_control(self.policy, self.batch)
        custody = batch.custody
        stock_exit = batch.common.clocks.stock_exit.clock.monotonic_ns
        self.assertLess(custody.stock.at, stock_exit)
        self.assertLess(stock_exit, batch.connect.site.entry.first)
        self.assertLess(batch.connect.site.exit.last, custody.peer.at)
        result = closure.reconcile_dynamic_prepared(policy, batch)
        self.assertEqual((result.attempts.count, len(result.ledger.attempts)), (3, 2))
        for invalid in (stock_exit, custody.peer.at):
            with self.subTest(at=invalid):
                readback = replace(custody.stock, at=invalid)
                self.refuses("stock-control-time", policy=policy,
                             batch=replace(batch, custody=replace(custody, stock=readback)))

    def test_path_readback_requires_relay_start_strictly_before_observation(self):
        common = self.policy.common
        stock, relay, owner = common.roles
        before = self.batch.custody.before.at
        def with_relay_start(start):
            live_relay = replace(relay, lifetime=replace(relay.lifetime, first=start))
            return replace(self.policy, common=replace(common, roles=(stock, live_relay, owner)))

        for start in (before + 1, before):
            with self.subTest(relay_start=start):
                self.refuses("unix-path-time", policy=with_relay_start(start))
        result = closure.reconcile_dynamic_prepared(with_relay_start(before - 1), self.batch)
        self.assertEqual(result.attempts.count, 3)

    def test_later_mount_readbacks_remain_inside_relay_lifetime(self):
        custody = self.batch.custody
        last = self.policy.common.roles[1].lifetime.last
        for name in ("during", "before_unlink"):
            for at in (last, last + 1):
                with self.subTest(readback=name, at=at):
                    readback = replace(getattr(custody, name), at=at)
                    batch = replace(self.batch, custody=replace(custody, **{name: readback}))
                    self.refuses("unix-path-time", batch=batch)

    def test_accept_setup_retirement_and_peer_time_bounds(self):
        custody = self.batch.custody
        attempt = self.batch.connect
        too_late = replace(attempt, site=replace(attempt.site, entry=closure.Span(538, 538), exit=closure.Span(542, 542)))
        self.refuses("unix-connect-time", batch=with_unix_attempt(self.batch, too_late))
        too_early = replace(custody.client_before, at=526)
        self.refuses("ownership", batch=replace(self.batch, custody=replace(custody, client_before=too_early)))
        during_connect = replace(custody.during, at=539)
        self.refuses("unix-path-time", batch=replace(self.batch, custody=replace(custody, during=during_connect)))
        after_challenge = replace(custody.peer, at=568)
        self.refuses("unix-peer-time", batch=replace(self.batch, custody=replace(custody, peer=after_challenge)))
        for retired in (replace(custody.retirement, absent_at=989), replace(custody.retirement, absent=False),
                        replace(custody.retirement, removed=custody.retirement.parent)):
            with self.subTest(retired=retired):
                self.refuses("unix-retirement", batch=replace(self.batch, custody=replace(custody, retirement=retired)))

    def test_control_close_and_accept_origin_come_from_independent_inventory(self):
        common = self.batch.common
        for name, change, code in (
            ("close", None, "unix-inventory"),
            ("accept", replace(next(item for item in common.inventory.events if item.at == 537),
                               origin=closure.FdOrigin(self.policy.common.capture.owner, 23)), "inventory"),
        ):
            selected = 560 if name == "close" else 537
            events = tuple(item if item.at != selected else change for item in common.inventory.events)
            changed = replace_stream(self.policy.common, common, "inventory",
                                     tuple(item for item in events if item is not None))
            with self.subTest(name=name):
                self.refuses(code, batch=replace(self.batch, common=changed))

    def test_extra_socket_and_control_transfer_cannot_enter_the_capture(self):
        policy, common = self.policy.common, self.batch.common
        stock, relay, owner = policy.roles
        idle_socket = fd(39, 777, stock.actor.netns)
        events = (
            *common.inventory.events,
            event(policy.epoch, 395, "create", stock.actor, idle_socket),
            event(policy.epoch, 935, "close", stock.actor, idle_socket),
        )
        changed = replace_stream(policy, common, "inventory", tuple(sorted(events, key=lambda item: item.at)))
        self.refuses("inventory", batch=replace(self.batch, common=changed))

        control = policy.capture.control
        passed = replace(control.relay, number=99)
        alias = event(policy.epoch, 554, "transfer", owner.actor, passed,
                      origin=closure.FdOrigin(relay.actor, control.relay.number), handoff="unapproved")
        events = tuple(sorted((*common.inventory.events, alias), key=lambda item: item.at))
        changed = replace_stream(policy, common, "inventory", events)
        self.refuses("unix-inventory", batch=replace(self.batch, common=changed))

    def test_tcp_listener_requires_exactly_one_held_descriptor(self):
        common, policy = self.batch.common, self.policy.common
        stock, relay, owner = policy.roles
        listener = relay.starting[0]
        alias = replace(listener, number=99)
        aliased_relay = replace(relay, starting=(listener, alias))
        policy = replace(policy, roles=(stock, aliased_relay, owner))
        starting = tuple(replace(item, sockets=aliased_relay.starting) if item.actor == relay.actor else item
                         for item in common.inventory.starting)
        proofs = tuple(replace(item, starting=aliased_relay.starting) if item.actor == relay.actor else item
                       for item in common.containment)
        inventory = replace(common.inventory, starting=starting)
        common = replace(common, inventory=inventory, containment=proofs)
        events = (*inventory.events, event(policy.epoch, 951, "close", relay.actor, alias))
        observed = replace_stream(policy, common, "inventory", tuple(sorted(events, key=lambda item: item.at)))
        self.refuses("inventory", policy=replace(self.policy, common=policy), batch=replace(self.batch, common=observed))

    def test_each_stock_connect_requires_exactly_one_descriptor_lifetime(self):
        common, policy = self.batch.common, self.policy.common
        stock, relay, owner = policy.roles
        duplicate = closure.LifecycleRule("duplicate", TCP, stock.actor)
        stock_role = replace(stock, dynamic=(*stock.dynamic, duplicate))
        policy = replace(policy, roles=(stock_role, relay, owner))
        for assign_at, duplicate_at, close_at in ((505, 506, 934), (905, 906, 941)):
            origin = next(item.descriptor for item in common.inventory.events if item.at == assign_at)
            alias = replace(origin, number=99)
            source = closure.FdOrigin(stock.actor, origin.number)
            events = (
                *common.inventory.events,
                event(policy.epoch, duplicate_at, "duplicate", stock.actor, alias, origin=source),
                event(policy.epoch, close_at, "close", stock.actor, alias),
            )
            observed = replace_stream(policy, common, "inventory", tuple(sorted(events, key=lambda item: item.at)))
            with self.subTest(assign_at=assign_at):
                self.refuses("inventory", policy=replace(self.policy, common=policy),
                             batch=replace(self.batch, common=observed))

    def test_owner_namespace_must_stay_outside_stock_and_relay_namespace(self):
        capture = self.policy.common.capture
        owner, relay = capture.owner, capture.relay

        def rebound(value):
            if value == owner:
                return replace(owner, netns=relay.netns)
            if type(value) is closure.SocketId and value.netns == owner.netns:
                return replace(value, netns=relay.netns)
            if type(value) is tuple:
                return tuple(rebound(item) for item in value)
            if is_dataclass(value):
                return replace(value, **{item.name: rebound(getattr(value, item.name)) for item in fields(value)})
            return value

        policy = cast(closure.DynamicPolicyV2, rebound(self.policy))
        batch = cast(closure.DynamicBatchV2, rebound(self.batch))
        self.refuses("unix-policy", policy=policy, batch=batch)

    def test_unix_socket_cannot_alias_tcp_cookie_or_inode(self):
        common = self.batch.common
        listener = self.policy.control.listener
        stock_socket = common.attempts[0].site.socket
        for attribute in ("cookie", "inode"):
            with self.subTest(attribute=attribute):
                colliding_id = replace(listener.socket, **{attribute: getattr(stock_socket, attribute)})
                nested_policy, nested_batch = alias_socket(self.policy, self.batch, listener.socket, colliding_id)
                self.refuses("inventory", policy=nested_policy, batch=nested_batch)

    def test_outbound_write_cannot_pass_as_captured_worker_body(self):
        common = self.batch.common
        sent = common.writes[0]
        original = common.capture.owner
        outside = replace(
            sent,
            site=call(self.policy.common.epoch, original.actor, original.descriptor, "write", "owner-outbound", 620, 622),
            local=original.descriptor.local,
            remote=original.descriptor.remote,
        )
        owner = self.policy.common.roles[-1]
        approved = replace(owner, enabled=(*owner.enabled, closure.Capability("write", TCP)))
        policy = replace(self.policy.common, roles=(*self.policy.common.roles[:-1], approved))
        contained = replace(common.containment[-1], enabled=approved.enabled)
        common = replace(common, containment=(*common.containment[:-1], contained),
                         attempt_coverage=cover(policy, policy.attempts, common.attempts, closure._DESTINATION))
        common = replace_stream(policy, common, "writes", (*common.writes, outside))
        batch = with_unix_attempt(replace(self.batch, common=common), self.batch.connect)
        self.refuses("write", policy=replace(self.policy, common=policy), batch=batch)

    def test_entry_point_only_uses_supplied_observations(self):
        with ExitStack() as stack:
            for module, attribute in ((builtins, "open"), (os, "open"), (os, "read"), (os, "write"),
                                      (socket, "socket"), (subprocess, "Popen")):
                stack.enter_context(patch.object(module, attribute, side_effect=AssertionError(_UNEXPECTED_IO)))
            result = closure.reconcile_dynamic_prepared(self.policy, self.batch)
            self.assertEqual(result.attempts.count, 3)

    def test_peer_counts_refuse_activity(self):
        peer = self.batch.peer
        for changed in (replace(peer, attempts=1), replace(peer, accepts=1),
                        replace(peer, producer=self.policy.control.producer)):
            with self.subTest(peer=changed):
                self.refuses("peer", batch=replace(self.batch, peer=changed))
        common = replace(self.batch.common, peer=replace(self.batch.common.peer, bytes_seen=1))
        self.refuses("peer", batch=replace(self.batch, common=common))


class ClaudeSingleFrameTests(unittest.TestCase):
    transfer_id = "relay-owner-handoff"
    expected_port = stock_fixture.CAPTURE_PORT

    def make_request(self, stock_source, mode, boot_ns, wire):
        fixture = prepared_fixture.OrdinaryFirstWorkerRequestTests()
        collected, held, selection, approval = fixture.make_case("claude", prepared_fixture.DiscoveryUiMode(mode))
        generation = stock_source.pins().prepared
        binding = replace(approval.binding, worker_incarnation=generation.worker_incarnation)
        approval = replace(approval, binding=binding)
        case = prepared_fixture._ComposerCase(collected, held, selection)
        boot_id = str(stock_source.stock.scope.boot_id)
        case.now = replace(case.now, nanoseconds=boot_ns, boot_id=boot_id)
        case.pins = replace(case.pins, cutoff=replace(case.now, nanoseconds=boot_ns + 200))
        composer = prepared_fixture.composer
        case.opening = composer._Opening(composer._Observation(selection, case.pins, case.now))
        case.arm()
        case.replace_prompt(fixture.prompt.encode())
        case.session.enter(case.owner, case.enter_event())
        submission = case.session.take_submission(case.owner)
        target = prepared_fixture.FirstWorkerTextTarget(
            self.expected_port, "synthetic-bearer", sha256(fixture.instructions.encode()).hexdigest(), 512,
        )
        approved = prepared_fixture.ApprovedFirstWorkerTurn(
            approval, selection, submission.row, submission.draft.digest, self.transfer_id, target,
        )
        raw = fixture.wire(fixture.request_body(), port=self.expected_port) if wire is None else wire
        observed = prepared_fixture.ObservedFirstWorkerRequest(
            approval.request_id, approval.event_id, binding, self.transfer_id, sha256(raw).hexdigest(),
        )
        return raw, submission, approved, observed

    def make_frame(self, *, mode="full", disposition="peer_eof", boot_ns=10, later=False, wire=None,
                   owner_close_ns=705):
        stock_source = stock_fixture.ScriptedFullChecks()
        stock_source.setUp()
        raw, submission, approved, observed = self.make_request(stock_source, mode, boot_ns, wire)
        head, delimiter, body = raw.partition(b"\r\n\r\n")
        head += delimiter
        ingress = stock_source.ingress(stock_fixture.GOOGLE, body, head=head)
        handoff = replace(ingress.binding, scoped_id=approved.approval.binding.scoped_id)
        policy, batch = dynamic_prepared(
            stock_source, ingress=replace(ingress, binding=handoff), one_flow=True, owner_close_ns=owner_close_ns,
        )
        capture = batch.common.capture
        stream = stock_fixture.UserStream(len(head), len(raw), sha256(body).hexdigest(), sha256(raw).hexdigest())
        flow = stock_source.flow(ingress.flow_token, stock_source.alpha, 500, user=stream)
        submit = stock_source.timing(
            pending=() if later else (flow,), later=(flow,) if later else (),
            exit_clock=batch.common.clocks.stock_exit.clock,
        )
        if later:
            submit = replace(submit, receipt=stock_fixture.sample(470))
        frontend = claude._Frontend(
            policy.common.epoch, mode, stock_source.stock, sha256(b"launcher").hexdigest(),
            sha256(b"image").hexdigest(), sha256(b"observed discovery configuration").hexdigest(),
            approved.approval.binding.config_digest, sha256(f"{mode} pane".encode()).hexdigest(),
        )
        parent_source = producer(20, "parent-arm-observer")
        stream_source = producer(21, "stream-end-observer")
        parent = self.make_parent(frontend, parent_source, submission, approved, observed, handoff, submit.arm)
        pins = claude.ClaudeSingleFramePins(
            frontend, submission, approved, handoff, self.transfer_id, policy, parent_source, stream_source,
            parent.scope.boot_id, parent.scope.resume_epoch, submit.observer, ingress.flow_token, capture.owner.actor,
            capture.owner.descriptor, stock_source.alpha, "read",
        )
        boundary = self.make_boundary(policy, batch, pins, stream, disposition)
        evidence = claude.ClaudeSingleFrameEvidence(
            replace(frontend), claude._ClaudeCapturedBytes(head, body), observed, batch, submit, parent, boundary,
        )
        return pins, evidence

    def make_parent(self, frontend, source, submission, approved, observed, handoff, arm):
        moment = submission.submitted_at
        scope = claude._ParentScope(
            moment.boot_id, moment.resume_epoch, frontend.stock,
        )
        commit = claude._ParentCommit(
            submission, approved, moment, observed.request_id, observed.event_id, observed.transfer_id, 11,
        )
        lower, upper = stock_fixture.sample(80), stock_fixture.sample(90)
        checkpoints = (
            claude._ParentCheckpoint("before_commit", 10, lower, frontend.epoch, source, scope, commit),
            claude._ParentCheckpoint("after_commit", 12, upper, frontend.epoch, source, scope, commit),
            claude._ParentCheckpoint("arm", 13, arm, frontend.epoch, source, scope, commit),
        )
        continuous = claude._ParentArmContinuity(
            frontend.epoch, source, scope, replace(scope), closure.Span(76, 105), 10, 14, 4, 0, 0, 0, 0,
            commit, checkpoints,
        )
        return claude._ParentBeforeArm(
            frontend.epoch, source, scope, submission, approved, moment, observed.binding,
            handoff, observed.request_id, observed.event_id, observed.transfer_id,
            lower, upper, arm, 10, 12, 13, continuous,
        )

    def make_boundary(self, policy, batch, pins, stream, disposition):
        owner = batch.common.capture.owner
        owner_close = next(record for record in batch.common.inventory.events
                           if record.action == "close" and record.actor == owner.actor
                           and record.descriptor == owner.descriptor)
        eof = disposition == "peer_eof"
        span = closure.Span(701, 703) if eof else closure.Span(owner_close.at, owner_close.at)
        ending = claude._Ending(
            policy.common.epoch, 1, pins.stream_producer, owner.actor, owner.descriptor, pins.flow_token,
            pins.transfer_id, span, disposition, pins.read_operation if eof else "close", 0,
        )
        roles = (closure.CoveredRole(owner.actor, (closure.Capability(pins.read_operation, TCP),
                                                   closure.Capability("close", TCP))),)
        coverage = closure.CoverageV1(
            policy.common.epoch, pins.stream_producer, roles, policy.common.window, 1, 2, 1, 0, 0, 0, 0,
        )
        return claude.ClaudeFrameBoundary(
            owner, stream, ending, coverage, owner_close.at, owner_close.sequence, stream.body_end, 0, 0, 0, 0,
        )

    def assert_refused(self, pins, evidence):
        with self.assertRaisesRegex(claude.ClaudeSingleFrameRefused, "^claude_single_frame_refused$") as caught:
            claude.verify_claude_single_frame(pins, evidence)
        self.assertTrue(caught.exception.__suppress_context__)
        return caught.exception

    def test_full_eof_and_mini_owner_close_with_distinct_clock_domains(self):
        cases = (
            ("full", "peer_eof", 10, False, 705),
            ("mini", "owner_close", 2_000_000_000_000_000_000, True, 976),
        )
        for mode, disposition, parent_time, later, owner_close in cases:
            with self.subTest(mode=mode):
                pins, evidence = self.make_frame(
                    mode=mode, disposition=disposition, boot_ns=parent_time, later=later, owner_close_ns=owner_close,
                )
                result = closure._reconcile_dynamic_single_flow(pins.policy, evidence.batch)
                with ExitStack() as stack:
                    for module, attribute in ((builtins, "open"), (os, "open"), (os, "read"), (os, "write"),
                                              (socket, "socket"), (subprocess, "Popen")):
                        stack.enter_context(patch.object(module, attribute, side_effect=AssertionError(_UNEXPECTED_IO)))
                    receipt = claude.verify_claude_single_frame(pins, evidence)
                self.assertEqual((receipt.frontend, receipt.case, receipt.disposition),
                                 (mode, pins.frontend.epoch.case, disposition))
                self.assertEqual((receipt.tcp_flows, receipt.control_flows), (1, 1))
                self.assertEqual(receipt.request_sha256, evidence.observed.request_sha256)
                self.assertEqual(receipt.body_sha256, sha256(evidence.captured.body).hexdigest())
                self.assertEqual((receipt.body_start, receipt.body_end),
                                 (len(evidence.captured.head), len(evidence.captured.head + evidence.captured.body)))
                self.assertEqual(receipt.closure_sha256, result.closure.metadata_sha256)
                self.assertEqual((result.owner_closed_ns, result.owner_close_sequence),
                                 (owner_close, evidence.boundary.owner_close_sequence))
                self.assertNotEqual(result.owner_close_sequence, evidence.boundary.ending.sequence)

    def test_legacy_and_private_dynamic_entries_keep_opposite_cardinality(self):
        fixture = stock_fixture.ScriptedFullChecks()
        fixture.setUp()
        policy, batch = dynamic_prepared(fixture)
        self.assertEqual(len(closure.reconcile_dynamic_prepared(policy, batch).ledger.attempts), 2)
        with self.assertRaises(closure.ClosureRefused):
            closure._reconcile_dynamic_single_flow(policy, batch)
        pins, evidence = self.make_frame()
        with self.assertRaises(closure.ClosureRefused):
            closure.reconcile_dynamic_prepared(pins.policy, evidence.batch)

    def test_frontend_and_first_request_identity_cannot_cross(self):
        pins, evidence = self.make_frame(mode="mini")
        for change in (
            {"mode": "full"}, {"image_sha256": "9" * 64}, {"launcher_sha256": "9" * 64},
            {"pane_receipt_sha256": None}, {"prepared_config_sha256": "9" * 64},
            {"discovery_config_sha256": pins.approved.selection.context.display_digest},
        ):
            with self.subTest(frontend=tuple(change)):
                self.assert_refused(pins, replace(evidence, frontend=replace(evidence.frontend, **change)))
        wrong_mode = replace(evidence.frontend, mode="full")
        self.assert_refused(replace(pins, frontend=wrong_mode), replace(evidence, frontend=wrong_mode))
        observed = evidence.observed
        binding = observed.binding
        for change in (
            {"request_id": "crossed-request"}, {"event_id": "crossed-event"}, {"transfer_id": "crossed-transfer"},
            {"request_sha256": "9" * 64}, {"binding": replace(binding, placement_digest="9" * 64)},
            {"binding": replace(binding, registration=replace(binding.registration, provider="google"))},
            {"binding": replace(binding, registration=replace(binding.registration, label="other-profile"))},
            {"binding": replace(binding, model="other-model")},
        ):
            with self.subTest(request=change):
                self.assert_refused(pins, replace(evidence, observed=replace(observed, **change)))
        target = replace(pins.approved.target, port=self.expected_port + 1)
        with patch.object(claude, "verify_ordinary_first_request") as decode:
            self.assert_refused(replace(pins, approved=replace(pins.approved, target=target)), evidence)
            decode.assert_not_called()

    def test_independently_matched_transport_does_not_excuse_request_grammar(self):
        fixture = prepared_fixture.OrdinaryFirstWorkerRequestTests()
        original = fixture.request_body()
        changes = (
            (original, {"token": b"changed-token"}), (original, {"route": b"POST /v1/chat/completions"}),
            ({**original, "instructions": "changed instructions"}, {}),
            ({**original, "max_output_tokens": 511}, {}), (fixture.request_body(fixture.prompt.strip()), {}),
            ({**original, "tools": []}, {}), ({**original, "previous_response_id": "previous"}, {}),
            (b"{", {}),
        )
        for index, (body, options) in enumerate(changes):
            with self.subTest(case=index):
                wire = fixture.wire(body, port=self.expected_port, **options)
                pins, evidence = self.make_frame(wire=wire)
                self.assert_refused(pins, evidence)

    def test_frame_carriers_and_worker_writes_are_capped_before_decoding(self):
        pins, evidence = self.make_frame()
        head, body = evidence.captured.head, evidence.captured.body
        shifted = replace(evidence.captured, head=head[:-1], body=head[-1:] + body)
        self.assertEqual(shifted.head + shifted.body, head + body)
        with patch.object(claude, "verify_ordinary_first_request") as decode, \
                patch.object(closure, "_reconcile_dynamic") as reconcile:
            for captured in (
                replace(evidence.captured, head=head.replace(b"POST", b"HEAD")), replace(evidence.captured, body=b"{}"),
                shifted, replace(evidence.captured, head=b"x" * (16 * 1024 - 3) + b"\r\n\r\n"),
                replace(evidence.captured, body=b"x" * (32 * 1024 - len(head) + 1)),
                replace(evidence.captured, body=bytearray(body)),
            ):
                self.assert_refused(pins, replace(evidence, captured=captured))
            common = evidence.batch.common
            first, second, *control = common.writes
            too_long = replace(second, accepted=b"x" * (32 * 1024 - len(first.accepted) + 1))
            for write_record in (too_long, replace(second, accepted=bytearray(second.accepted))):
                changed = replace(common, writes=(first, write_record, *control))
                self.assert_refused(pins, replace(evidence, batch=replace(evidence.batch, common=changed)))
            decode.assert_not_called()
            reconcile.assert_not_called()

    def test_wire_limit_accepts_exact_size_and_checks_both_ingress_carriers(self):
        fixture = prepared_fixture.OrdinaryFirstWorkerRequestTests()
        raw = fixture.wire(fixture.request_body(), port=self.expected_port)
        _, _, body = raw.partition(b"\r\n\r\n")
        overhead = len(fixture.wire(b" " * (32 * 1024), port=self.expected_port)) - 32 * 1024
        padding = b" " * (32 * 1024 - overhead - len(body))
        exact = fixture.wire(body + padding, port=self.expected_port)
        self.assertEqual(len(exact), 32 * 1024)
        pins, evidence = self.make_frame(wire=exact)
        self.assertEqual(claude.verify_claude_single_frame(pins, evidence).body_end, len(exact))

        common = evidence.batch.common
        capture = common.capture
        for change in ({"head": b"x" * (16 * 1024 + 1)}, {"body": capture.ingress.body + b"x"},
                       {"relay_closed": False}, {"authenticated": False}):
            with self.subTest(ingress=tuple(change)), patch.object(claude, "verify_ordinary_first_request") as decode:
                modified = replace(common, capture=replace(capture, ingress=replace(capture.ingress, **change)))
                self.assert_refused(pins, replace(evidence, batch=replace(evidence.batch, common=modified)))
                decode.assert_not_called()

    def test_parent_witness_binds_original_objects_and_all_identities(self):
        pins, evidence = self.make_frame()
        parent = evidence.parent
        self.assert_refused(pins, replace(evidence, parent=None))
        self.assert_refused(pins, replace(evidence, parent=object.__new__(claude._ParentBeforeArm)))
        self.assertEqual(replace(parent.submission), parent.submission)
        self.assertEqual(replace(parent.approved), parent.approved)
        for change in (
            {"submission": replace(parent.submission)}, {"approved": replace(parent.approved)},
            {"producer": replace(parent.producer, start=parent.producer.start + 1)},
            {"request_id": "older-request"}, {"event_id": "older-event"}, {"transfer_id": "older-transfer"},
            {"handoff": replace(parent.handoff, relay_incarnation="older-relay")},
            {"binding": replace(parent.binding, config_digest="9" * 64)},
            {"epoch": replace(parent.epoch, case="other-case")},
            {"moment": replace(parent.moment, boot_id=str(UUID(int=9)))},
            {"moment": replace(parent.moment, resume_epoch="different-resume")},
            {"scope": replace(parent.scope, stock=replace(parent.scope.stock, terminal="crossed-terminal"))},
        ):
            with self.subTest(parent=tuple(change)):
                self.assert_refused(pins, replace(evidence, parent=replace(parent, **change)))
        stock = parent.scope.stock
        for change in ({"boot_id": UUID(int=9)}, {"time_namespace": "crossed-clock"}, {"generation": UUID(int=9)}):
            with self.subTest(clock=change):
                crossed = replace(stock, scope=replace(stock.scope, **change))
                scope = replace(parent.scope, stock=crossed)
                self.assert_refused(pins, replace(evidence, parent=replace(parent, scope=scope)))

    def test_parent_clock_bracket_rejects_missing_late_overlap_and_malformed_samples(self):
        pins, evidence = self.make_frame()
        parent = evidence.parent
        lower, upper, arm = parent.lower, parent.upper, parent.arm
        wide = replace(lower)
        object.__setattr__(wide, "realtime_after_ns", lower.realtime_before_ns + 1_000_001)
        for change in (
            {"lower": None}, {"lower": upper}, {"lower": arm},
            {"upper": replace(upper, monotonic_ns=lower.monotonic_ns)},
            {"upper": replace(upper, realtime_before_ns=lower.realtime_after_ns,
                              realtime_after_ns=lower.realtime_after_ns + 1)},
            {"lower": wide}, {"arm": replace(arm, realtime_after_ns=arm.realtime_after_ns + 1)},
            {"lower_seq": parent.upper_seq}, {"upper_seq": parent.arm_seq}, {"arm_seq": parent.continuity.next_seq},
        ):
            with self.subTest(clock=tuple(change)):
                self.assert_refused(pins, replace(evidence, parent=replace(parent, **change)))

    def test_parent_bracket_limits_each_clock_independently(self):
        _, evidence = self.make_frame()
        parent = evidence.parent
        limit = claude.DELIVERY_DEADLINE_NS
        arm = replace(parent.arm, monotonic_ns=parent.lower.monotonic_ns + limit)
        claude._parent_times(replace(parent, arm=arm), arm)
        arm = replace(arm, monotonic_ns=arm.monotonic_ns + 1)
        past_monotonic_limit = replace(parent, arm=arm)
        with self.assertRaises(claude.ClaudeSingleFrameRefused):
            claude._parent_times(past_monotonic_limit, arm)
        start = parent.arm.realtime_after_ns - limit
        lower = replace(parent.lower, realtime_before_ns=start, realtime_after_ns=start + 1)
        claude._parent_times(replace(parent, lower=lower), parent.arm)
        lower = replace(lower, realtime_before_ns=start - 1)
        past_realtime_limit = replace(parent, lower=lower)
        with self.assertRaises(claude.ClaudeSingleFrameRefused):
            claude._parent_times(past_realtime_limit, parent.arm)

    def test_parent_continuity_independently_covers_bracket_and_no_loss(self):
        pins, evidence = self.make_frame()
        parent = evidence.parent
        continuity = parent.continuity
        for change in (
            {"start": replace(continuity.start, resume_epoch="changed-resume")},
            {"end": replace(continuity.end, stock=replace(continuity.end.stock, start=1))},
            {"window": replace(continuity.window, first=parent.lower.monotonic_ns + 1)},
            {"window": replace(continuity.window, last=parent.arm.monotonic_ns - 1)},
            {"first_seq": continuity.first_seq + 1}, {"next_seq": continuity.next_seq + 1}, {"count": True},
            {"lost": 1}, {"drop": 1}, {"refusal": 1}, {"residual": 1},
        ):
            with self.subTest(continuity=tuple(change)):
                self.assert_refused(pins, replace(evidence, parent=replace(parent, continuity=replace(continuity, **change))))

    def test_parent_bracket_requires_exact_producer_samples_and_roles(self):
        pins, evidence = self.make_frame()
        parent = evidence.parent
        continuity = parent.continuity
        before, after, arm = continuity.checkpoints
        changed_lower = stock_fixture.sample(83)
        self.assertTrue(changed_lower.precedes(parent.upper))
        self.assert_refused(pins, replace(evidence, parent=replace(parent, lower=changed_lower)))

        acknowledgement = replace(after, sample=stock_fixture.sample(86))
        self.assertTrue(acknowledgement.sample.precedes(parent.upper))
        # A timestamp that sorts before the summary's upper bound can still be an acknowledgement.
        apparent_bracket = replace(parent, lower=acknowledgement.sample,
                                   continuity=replace(continuity, checkpoints=(acknowledgement, after, arm)))
        self.assert_refused(pins, replace(evidence, parent=apparent_bracket))
        relabelled = replace(acknowledgement, role=before.role)
        relabelled_receipt = replace(continuity, checkpoints=(relabelled, after, arm))
        self.assert_refused(pins, replace(evidence, parent=replace(apparent_bracket, continuity=relabelled_receipt)))

        for checkpoints in ((after, arm), (before, arm), (before, after), (after, before, arm), (before, after, arm, arm)):
            with self.subTest(checkpoints=len(checkpoints)):
                changed = replace(parent, continuity=replace(continuity, checkpoints=checkpoints))
                self.assert_refused(pins, replace(evidence, parent=changed))
        for change in (
            {"role": None}, {"role": after.role}, {"sequence": before.sequence - 1},
            {"sample": changed_lower}, {"epoch": replace(before.epoch, case="crossed-case")},
            {"producer": replace(before.producer, start=before.producer.start + 1)},
            {"scope": replace(before.scope, resume_epoch="crossed-resume")},
            {"commit": replace(before.commit)},
        ):
            with self.subTest(checkpoint=tuple(change)):
                changed = replace(continuity, checkpoints=(replace(before, **change), after, arm))
                self.assert_refused(pins, replace(evidence, parent=replace(parent, continuity=changed)))

    def test_parent_commit_is_original_and_strictly_between_checkpoints(self):
        pins, evidence = self.make_frame()
        parent = evidence.parent
        continuity = parent.continuity
        commit = continuity.commit
        for change in (
            {"submission": replace(commit.submission)}, {"approved": replace(commit.approved)},
            {"moment": replace(commit.moment, nanoseconds=commit.moment.nanoseconds + 1)},
            {"request_id": "older-request"}, {"event_id": "older-event"}, {"transfer_id": "older-transfer"},
            {"sequence": parent.lower_seq}, {"sequence": parent.upper_seq},
            {"sequence": continuity.first_seq - 1}, {"sequence": continuity.next_seq},
        ):
            with self.subTest(commit=change):
                changed = replace(commit, **change)
                checkpoints = tuple(replace(record, commit=changed) for record in continuity.checkpoints)
                attestation = replace(continuity, commit=changed, checkpoints=checkpoints)
                self.assert_refused(pins, replace(evidence, parent=replace(parent, continuity=attestation)))

    def test_terminal_observation_binds_exact_stock_exit_owned_fd_and_close_anchor(self):
        pins, evidence = self.make_frame(owner_close_ns=976)
        boundary = evidence.boundary
        ending = boundary.ending
        for change in (
            {"producer": replace(ending.producer, start=ending.producer.start + 1)},
            {"descriptor": replace(ending.descriptor, number=ending.descriptor.number + 1)},
            {"transfer_id": "crossed-transfer"}, {"flow_token": "crossed-flow"},
            {"span": closure.Span(700, 700)}, {"span": closure.Span(975, 975)},
            {"operation": "peek"}, {"result": -1}, {"result": False}, {"sequence": True},
        ):
            with self.subTest(ending=change):
                self.assert_refused(pins, replace(evidence, boundary=replace(boundary, ending=replace(ending, **change))))
        for change in (
            {"owner": replace(boundary.owner, at=boundary.owner.at + 1)},
            {"owner_closed_ns": boundary.owner_closed_ns - 1}, {"owner_close_sequence": ending.sequence},
            {"earlier_eof": 1}, {"extra_endings": 1}, {"extra_frames": 1}, {"tail_bytes": 1},
            {"seen_end": boundary.seen_end + 1},
        ):
            with self.subTest(boundary=tuple(change)):
                self.assert_refused(pins, replace(evidence, boundary=replace(boundary, **change)))
        altered_exit = replace(evidence.submit.exit, clock=stock_fixture.sample(974))
        self.assert_refused(pins, replace(evidence, submit=replace(evidence.submit, exit=altered_exit)))

    def test_owner_close_window_cannot_omit_eof_or_surplus_observation_coverage(self):
        pins, evidence = self.make_frame(disposition="owner_close")
        boundary = evidence.boundary
        coverage = boundary.coverage
        wrong_role = replace(coverage.roles[0], enabled=(closure.Capability("close", TCP),))
        for change in (
            {"roles": (wrong_role,)}, {"first_seq": 0}, {"next_seq": 3}, {"count": True},
            {"window": replace(coverage.window, last=boundary.owner_closed_ns)}, {"lost": 1}, {"drop": 1},
            {"refusal": 1}, {"residual": 1}, {"producer": pins.policy.common.inventory},
        ):
            with self.subTest(coverage=tuple(change)):
                changed = replace(boundary, coverage=replace(coverage, **change))
                self.assert_refused(pins, replace(evidence, boundary=changed))
        self.assert_refused(pins, replace(evidence, boundary=replace(boundary, earlier_eof=1)))

    def test_seen_end_refuses_untyped_value_before_comparison(self):
        class EqualitySentinel:
            def __eq__(self, other):
                raise AssertionError("untyped stream offset was compared")

        pins, evidence = self.make_frame()
        boundary = replace(evidence.boundary, seen_end=EqualitySentinel())
        self.assert_refused(pins, replace(evidence, boundary=boundary))

    def test_extra_attempts_late_writes_and_crossed_streams_refuse(self):
        pins, evidence = self.make_frame()
        common = evidence.batch.common
        stock_source = stock_fixture.ScriptedFullChecks()
        stock_source.setUp()
        _, second_flow = dynamic_prepared(stock_source, ingress=common.capture.ingress)
        self.assert_refused(pins, replace(evidence, batch=second_flow))
        first, second = second_flow.common.attempts
        failed = replace(second, result=-1, errno=ECONNREFUSED)
        changed = replace(evidence.batch, common=replace(common, attempts=(first, failed)))
        self.assert_refused(pins, replace(evidence, batch=with_unix_attempt(changed, changed.connect)))
        original = common.writes[1]
        late = replace(original, site=replace(original.site, entry=closure.Span(890, 890),
                                             exit=closure.Span(900, 900), invocation="late-write"))
        changed_writes = sorted((common.writes[0], late, *common.writes[2:]), key=lambda write: write.site.entry.first)
        changed = replace_stream(pins.policy.common, common, "writes", tuple(changed_writes))
        self.assert_refused(pins, replace(evidence, batch=replace(evidence.batch, common=changed)))

        initial, = evidence.submit.pending
        for change in (
            {"body_start": initial.first_user.body_start + 1}, {"body_end": initial.first_user.body_end + 1},
            {"stream_sha256": "9" * 64}, {"body_sha256": "9" * 64},
        ):
            with self.subTest(stream=tuple(change)):
                wrong = replace(initial, first_user=replace(initial.first_user, **change))
                self.assert_refused(pins, replace(evidence, submit=replace(evidence.submit, pending=(wrong,))))
        retry = replace(evidence.submit, later=(initial,))
        self.assert_refused(pins, replace(evidence, submit=retry))
        self.assert_refused(pins, replace(evidence, submit=replace(evidence.submit, continuous=False)))

    def test_direct_and_nested_representations_and_causes_redact(self):
        pins, evidence = self.make_frame()
        header, body, parent, internal = "SECRET_HEADER", "SECRET_BODY", "SECRET_PARENT", "SECRET_VALIDATOR"
        captured = claude._ClaudeCapturedBytes(header.encode(), body.encode())
        hidden_commit = replace(evidence.parent.continuity.commit, request_id=parent)
        checkpoint = replace(evidence.parent.continuity.checkpoints[0], commit=hidden_commit)
        hidden = replace(evidence.parent, request_id=parent)
        outer = replace(evidence, captured=captured, parent=hidden)
        receipt = claude.verify_claude_single_frame(pins, evidence)
        records = (
            (captured, "_ClaudeCapturedBytes(<redacted>)"),
            (hidden, "_ParentBeforeArm(<redacted>)"),
            (hidden.scope, "_ParentScope(<redacted>)"),
            (hidden.continuity, "_ParentArmContinuity(<redacted>)"),
            (hidden_commit, "_ParentCommit(<redacted>)"),
            (checkpoint, "_ParentCheckpoint(<redacted>)"),
            (pins.frontend, "_Frontend(<redacted>)"),
            (pins, "ClaudeSingleFramePins(<redacted>)"),
            (outer, "ClaudeSingleFrameEvidence(<redacted>)"),
            (outer.boundary, "ClaudeFrameBoundary(<redacted>)"),
            (outer.boundary.ending, "_Ending(<redacted>)"),
            (receipt, "_Receipt(<redacted>)"),
        )
        for value, expected in records:
            self.assertEqual(repr(value), expected)
            self.assertEqual(str(value), expected)
            kind = type(value)
            original_name = kind.__name__
            try:
                kind.__name__ = "SECRET_RENAMED_CLASS"
                self.assertEqual(repr(value), expected)
                self.assertEqual(str(value), expected)
            finally:
                kind.__name__ = original_name
        values = tuple(value for value, _ in records)
        iterable = [values, CapturedFrame(header.encode(), body.encode())]
        with patch.object(claude, "verify_ordinary_first_request", side_effect=ValueError(internal)):
            try:
                claude.verify_claude_single_frame(pins, evidence)
            except claude.ClaudeSingleFrameRefused as exc:
                iterable.extend((exc, str(exc), traceback.format_exception(exc)))
            else:
                self.fail("expected exact refusal")
        combined = repr(iterable)
        for marker in (header, body, parent, internal):
            self.assertNotIn(marker, combined)

        class ReprSentinel:
            def __repr__(self):
                raise AssertionError("untyped input was formatted")

        self.assert_refused(pins, replace(evidence, captured=ReprSentinel()))
        with (patch.object(claude, "verify_ordinary_first_request", side_effect=KeyboardInterrupt),
              self.assertRaises(KeyboardInterrupt)):
            claude.verify_claude_single_frame(pins, evidence)


if __name__ == "__main__":
    unittest.main()
