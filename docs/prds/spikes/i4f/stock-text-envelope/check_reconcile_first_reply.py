"""Synthetic reply joins. No socket, provider, packet parsing or guest work."""

from dataclasses import replace
from hashlib import sha256
import unittest
from uuid import UUID

import check_reconcile_phase as phase_fixture
from phase_control import Context, ProtocolError
from phase_replay import Replay
from submit_witness import ClockSample
from reconcile_first_reply import (
    MAX_EVENTS, MAX_PACKET_BYTES, Expected, FirstReply, FlowEvidence, FlowKey, FlowPin, IngressPin, PacketEvent,
    PeerEOF, PhaseInputs, ProofValidated, ReplyReceipt, Scope, reconcile_first_reply,
)


REQUEST_HEAD = b"POST /v1/responses HTTP/1.1\r\nContent-Length: 2\r\n\r\n"
REQUEST_BODY = b"{}"
RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
SCOPE_ERROR = "does not match pinned flow scope"
INGRESS_ERROR = "bytes exceed the framed stream"
LATE_INGRESS_ERROR = "complete ingress did not precede FirstReply"
ACK_ERROR = "ACK exceeds observed sequence coverage"


def digest(wire):
    return sha256(wire).digest()


def ingress(head=REQUEST_HEAD, body=REQUEST_BODY):
    return IngressPin(len(head), digest(head), len(body), digest(body))


def packet(ms, *, server=False, offset=0, ack=0, payload=b"", fin=False):
    return PacketEvent(phase_fixture.sample(ms), server, offset, ack, payload, fin)


def wire(first, request=REQUEST_HEAD + REQUEST_BODY, response=RESPONSE, *, ingress_at=None):
    return (
        packet(first - 11 if ingress_at is None else ingress_at, payload=request),
        packet(first, server=True, ack=len(request), payload=response[:12]),
        packet(first + 1, server=True, offset=12, ack=len(request), payload=response[12:]),
        packet(first + 2, offset=len(request), ack=len(response)),
        packet(first + 3, server=True, offset=len(response), ack=len(request), fin=True),
        packet(first + 4, offset=len(request), ack=len(response) + 1, fin=True),
        packet(first + 5, server=True, offset=len(response) + 1, ack=len(request) + 1),
    )


class FirstReplyTests(unittest.TestCase):
    def setUp(self):
        fixture = phase_fixture.CompletedReplayJoinTests()
        fixture.setUp()
        self.phase = PhaseInputs(fixture.replay, fixture.phase, fixture.accepts, (1, 2),
                                 (fixture.first, fixture.second))
        scope = Scope(str(UUID(int=1)), str(UUID(int=2)), "0000000000000003:0000000000000004",
                      "net-ns", "listener-owner")
        pins = tuple(
            FlowPin(FlowKey(scope, flow.identity, ordinal, 10 + ordinal), ingress(),
                    f"proof-{ordinal}", f"reply-{ordinal}", flow.event_ids)
            for ordinal, flow in enumerate(self.phase.flows, 1)
        )
        self.expected = Expected(scope, fixture.deadline, pins)
        self.records = tuple(
            FlowEvidence(
                pin.key, wire(first),
                ProofValidated(pin.key, pin.proof_record, flow.event_ids, flow.proof.at),
                FirstReply(pin.key, pin.reply_record, flow.first_reply.at, 200, len(RESPONSE), digest(RESPONSE)),
                PeerEOF(pin.key, phase_fixture.sample(first + 6)),
            )
            for pin, flow, first in zip(pins, self.phase.flows, (430, 450), strict=True)
        )

    def reconcile(self):
        return reconcile_first_reply(self.expected, self.phase, self.records)

    def refuse(self, reason):
        with self.assertRaisesRegex(ProtocolError, reason):
            self.reconcile()

    def change(self, **fields):
        self.records = (replace(self.records[0], **fields), self.records[1])

    def event(self, index, **fields):
        packets = list(self.records[0].packets)
        packets[index] = replace(packets[index], **fields)
        self.change(packets=tuple(packets))

    def repin_response(self, response):
        self.change(
            first_reply=replace(self.records[0].first_reply, length=len(response), sha256=digest(response)),
            packets=wire(430, response=response),
        )

    def test_two_scoped_replies(self):
        self.assertEqual(self.reconcile(),
                         tuple(ReplyReceipt(i, len(RESPONSE), digest(RESPONSE)) for i in (1, 2)))

    def test_identical_retransmit_and_out_of_order_ranges(self):
        packets = self.records[0].packets
        request = REQUEST_HEAD + REQUEST_BODY
        first = (
            packet(417, offset=20, payload=request[20:]),
            packet(418, payload=request[:20]),
            packet(419, offset=19, payload=request[19:21]),
        )
        retransmit = replace(packets[2], at=phase_fixture.sample(432))
        self.change(packets=(*first, *packets[1:3], retransmit, *packets[3:]))
        self.assertEqual(len(self.reconcile()), 2)

    def test_ingress_tail_arriving_after_first_reply_refused(self):
        request = REQUEST_HEAD + REQUEST_BODY
        packets = wire(430, request=request)
        late = packet(421, offset=len(request) - 1, payload=request[-1:])
        self.change(packets=(replace(packets[0], payload=request[:-1]), late, *packets[1:]))
        self.refuse(LATE_INGRESS_ERROR)

    def test_ingress_monotonic_equality_refused_with_earlier_realtime(self):
        packets = wire(430)
        at = replace(packets[0].at, monotonic_ns=self.phase.flows[0].first_reply.at.monotonic_ns)
        self.change(packets=(replace(packets[0], at=at), *packets[1:]))
        self.refuse(LATE_INGRESS_ERROR)

    def test_earlier_ingress_byte_overlap_cannot_be_hidden_by_later_narrow_sample(self):
        request = REQUEST_HEAD + REQUEST_BODY
        packets = wire(430, request=request)
        broad = ClockSample(419_000_000, 419_000_000, 420_000_000)
        narrow = ClockSample(419_100_000, 419_100_000, 419_100_000)
        first = replace(packets[0], at=broad, payload=request[:-1])
        last = replace(packets[0], at=narrow, offset=len(request) - 1, payload=request[-1:])
        self.change(packets=(first, last, *packets[1:]))
        self.refuse(LATE_INGRESS_ERROR)

    def reorder_server_fin(self, at):
        packets = wire(430)
        fin = replace(packets[4], at=at)
        self.change(packets=(packets[0], fin, *packets[1:4], *packets[5:]))

    def test_server_fin_must_strictly_follow_first_reply_in_both_clocks(self):
        for at in (
            ClockSample(419_500_000, 419_500_000, 419_500_000),
            ClockSample(419_500_000, 419_500_000, 420_100_000),
            ClockSample(420_100_000, 420_000_000, 420_100_000),
        ):
            with self.subTest(at=at):
                self.reorder_server_fin(at)
                self.refuse("server FIN did not follow FirstReply")

    def test_server_fin_after_first_reply_can_arrive_before_reply_payload(self):
        self.reorder_server_fin(phase_fixture.sample(425))
        self.assertEqual(len(self.reconcile()), 2)

    def test_fin_ack_cannot_hide_earlier_wide_necessary_payload(self):
        packets = wire(430)
        broad = ClockSample(433_100_000, 433_100_000, 434_100_000)
        narrow = ClockSample(433_200_000, 433_200_000, 433_200_000)
        late_middle = replace(packets[2], at=broad, payload=packets[2].payload[:-1])
        late_last = replace(packets[2], at=narrow, offset=len(RESPONSE) - 1, payload=RESPONSE[-1:])
        self.change(packets=(*packets[:2], packets[4], late_middle, late_last, *packets[5:]))
        self.refuse("FIN ACK lacks prior complete sequence coverage")

    def test_peer_eof_cannot_hide_earlier_wide_necessary_ingress(self):
        request = REQUEST_HEAD + REQUEST_BODY
        packets = wire(430, request=request)
        broad = ClockSample(419_000_000, 419_000_000, 419_700_000)
        narrow = ClockSample(419_200_000, 419_200_000, 419_200_000)
        eof = ClockSample(419_500_000, 419_500_000, 419_500_000)
        client_fin = packet(418, offset=len(request), fin=True)
        first = replace(packets[0], at=broad, payload=request[:-1])
        last = replace(packets[0], at=narrow, offset=len(request) - 1, payload=request[-1:])
        prior = (client_fin, first, last)
        rest = (*packets[1:5], replace(packets[5], offset=len(request) + 1, fin=False), packets[6])
        self.change(packets=(*prior, *rest), peer_eof=replace(self.records[0].peer_eof, at=eof))
        self.refuse("invalid peer EOF causality")

    def test_late_exact_duplicate_does_not_move_byte_completion(self):
        packets = wire(430)
        late_client_duplicate = replace(packets[0], at=phase_fixture.sample(421))
        broad_near_ack = ClockSample(433_100_000, 433_100_000, 434_100_000)
        late_server_duplicate = replace(packets[2], at=broad_near_ack)
        self.change(packets=(packets[0], late_client_duplicate, *packets[1:5],
                             late_server_duplicate, *packets[5:]))
        self.assertEqual(len(self.reconcile()), 2)

    def test_coherently_rebound_scope_differs_from_completed_replay(self):
        for fields in ({"generation": str(UUID(int=101))}, {"boot": str(UUID(int=102))},
                       {"clock_namespace": "other-time-namespace"}):
            with self.subTest(fields=fields):
                scope = replace(self.expected.scope, **fields)
                pins = tuple(replace(pin, key=replace(pin.key, scope=scope)) for pin in self.expected.flows)
                expected = Expected(scope=scope, deadline=self.expected.deadline, flows=pins)
                records = tuple(
                    replace(record, packet_key=pin.key, proof=replace(record.proof, key=pin.key),
                            first_reply=replace(record.first_reply, key=pin.key),
                            peer_eof=replace(record.peer_eof, key=pin.key))
                    for pin, record in zip(pins, self.records, strict=True)
                )
                with self.assertRaisesRegex(ProtocolError, "reply scope differs from completed replay"):
                    reconcile_first_reply(expected, self.phase, records)

    def test_coherently_relabelled_proof_events_differ_from_independent_pins(self):
        original = self.phase.flows[0]
        substituted = tuple(f"other-{event}" for event in original.event_ids)
        first = replace(original, event_ids=substituted, proof_event_ids=substituted)
        self.phase = replace(self.phase, flows=(first, self.phase.flows[1]))
        self.change(proof=replace(self.records[0].proof, event_ids=substituted))
        self.refuse("proof events differ from independent pins")

    def test_reused_independent_event_pins_are_refused(self):
        left, right = self.expected.flows
        for pin in (replace(left, proof_event_ids=(left.proof_event_ids[0],) * 3),
                    replace(left, proof_event_ids=right.proof_event_ids)):
            with self.subTest(pin=pin):
                expected = Expected(scope=self.expected.scope, deadline=self.expected.deadline,
                                    flows=(pin, right))
                with self.assertRaisesRegex(ProtocolError, "invalid or reused pinned proof event"):
                    reconcile_first_reply(expected, self.phase, self.records)

    def test_other_flow_reply_or_forged_join_key(self):
        original = self.records
        baseline = original[0]
        for key in (original[1].packet_key,
                    replace(baseline.packet_key, accepted_cookie=100),
                    replace(baseline.packet_key, outbound_cookie=100),
                    replace(baseline.packet_key, scope=replace(self.expected.scope, network_namespace="other"))):
            with self.subTest(key=key):
                self.records = original
                self.change(packet_key=key, proof=replace(baseline.proof, key=key),
                            first_reply=replace(baseline.first_reply, key=key),
                            peer_eof=replace(baseline.peer_eof, key=key))
                self.refuse(SCOPE_ERROR)

    def test_wrong_first_reply_record_or_sibling_proof(self):
        original = self.records
        self.change(first_reply=replace(original[0].first_reply, record=original[1].first_reply.record))
        self.refuse("stage provenance")
        self.records = original
        self.change(proof=replace(original[0].proof, event_ids=original[1].proof.event_ids))
        self.refuse("boundary differs")

    def test_coherently_rebound_late_proof_and_simultaneous_reply_payload(self):
        records = self.records
        phase = self.phase
        original = phase.flows[0]
        late_proof = phase.phase.committed_sent
        self.change(proof=replace(records[0].proof, at=late_proof))
        self.phase = replace(phase, flows=(replace(original, proof=replace(original.proof, at=late_proof)),
                                          phase.flows[1]))
        self.refuse("invalid phase causality")
        self.records = records
        at_packet = original.first_server_payload
        self.change(first_reply=replace(records[0].first_reply, at=at_packet))
        self.phase = replace(phase, flows=(replace(original, first_reply=replace(original.first_reply, at=at_packet)),
                                          phase.flows[1]))
        self.refuse("invalid phase causality")

    def test_packet_sample_cannot_replace_phase_sample(self):
        self.event(1, at=phase_fixture.sample(429))
        self.refuse("first server payload differs")

    def test_earlier_monotonic_fin_ack_cannot_pass_with_later_realtime(self):
        ack = phase_fixture.sample(435, monotonic=434_000_000)
        self.event(6, at=ack)
        self.refuse("FIN ACK lacks")

    def test_payload_length_digest_and_status_must_match(self):
        original = self.records
        first_reply = original[0].first_reply
        for fields, error in (({"length": len(RESPONSE) - 1}, INGRESS_ERROR),
                              ({"sha256": digest(b"unrelated")}, "response digest differs"),
                              ({"status": 201}, "invalid first reply metadata")):
            with self.subTest(fields=fields):
                self.records = original
                self.change(first_reply=replace(first_reply, **fields))
                self.refuse(error)

    def test_wrong_or_ambiguous_wire_status_and_repinned_tail(self):
        variants = (
            RESPONSE.replace(b"200 OK", b"201 OK"),
            RESPONSE.replace(b"Content-Length: 2", b"Content-Length: 2\r\nContent-Length: 2"),
            RESPONSE + b"x",
            RESPONSE + RESPONSE,
        )
        for response in variants:
            with self.subTest(length=len(response)):
                self.repin_response(response)
                self.refuse("one complete HTTP 200 frame")

    def test_trailing_client_byte_with_matching_cumulative_ack(self):
        request = REQUEST_HEAD + REQUEST_BODY + b"x"
        self.change(packets=wire(430, request=request))
        self.refuse(INGRESS_ERROR)
        # Even if an observer incorporated the extra byte into its body pin,
        # the original independently framed Content-Length still excludes it.
        pinned = replace(self.expected.flows[0], ingress=ingress(body=REQUEST_BODY + b"x"))
        self.expected = replace(self.expected, flows=(pinned, self.expected.flows[1]))
        self.refuse("one complete HTTP request")

    def test_same_length_request_substitution(self):
        changed = REQUEST_HEAD + b"[]"
        self.change(packets=wire(430, request=changed))
        self.refuse("client bytes differ")

    def test_noncovering_reply_ack(self):
        self.event(5, ack=len(RESPONSE))
        self.refuse("incomplete stream")

    def test_ack_for_unobserved_bytes(self):
        self.event(1, ack=len(REQUEST_HEAD + REQUEST_BODY) + 1)
        self.refuse(ACK_ERROR)

    def test_fin_ack_at_export_boundary(self):
        self.event(6, at=self.phase.phase.export)
        self.refuse("outside ordered capture")

    def test_gap_reset_or_conflicting_retransmit(self):
        original = self.records
        self.event(2, offset=13, payload=RESPONSE[13:])
        self.refuse(ACK_ERROR)
        self.records = original
        self.event(2, reset=True)
        self.refuse("reset packet")
        self.records = original
        self.event(2, offset=11, payload=b"!" + RESPONSE[12:])
        self.refuse("conflicting retransmission")

    def test_new_sequence_bytes_beyond_fin(self):
        packets = self.records[0].packets
        late = replace(packets[-1], payload=b"x")
        self.change(packets=(*packets[:-1], late))
        self.refuse(INGRESS_ERROR)

    def test_unobserved_reverse_fin(self):
        self.event(5, fin=False)
        self.refuse(ACK_ERROR)

    def test_packet_count_and_duplicate_payload_budgets(self):
        initial = self.records[0].packets
        self.change(packets=(initial[0],) * (MAX_EVENTS + 1))
        self.refuse("invalid packet inventory")

        body = b"x" * (64 * 1024)
        head = REQUEST_HEAD.replace(b"Content-Length: 2", b"Content-Length: 65536")
        client = head + body
        pinned = replace(self.expected.flows[0], ingress=ingress(head, body))
        self.expected = replace(self.expected, flows=(pinned, self.expected.flows[1]))
        initial = wire(430, request=client)
        copies = MAX_PACKET_BYTES // len(client) + 1
        self.change(packets=(initial[0],) * copies + initial[1:])
        self.refuse("packet payload budget")

    def test_peer_eof_requires_client_fin(self):
        self.change(peer_eof=replace(self.records[0].peer_eof, at=phase_fixture.sample(434)))
        self.refuse("peer EOF causality")

    def test_unclosed_replay(self):
        fixture = phase_fixture.CompletedReplayJoinTests()
        fixture.setUp()
        context = Context(UUID(int=1), UUID(int=2), 3, 4, UUID(int=5))
        unclosed = Replay(context, startup=fixture.phase.startup,
                          deadline=fixture.deadline.monotonic_ns, shutdown_digest=b"s" * 32)
        self.phase = replace(self.phase, replay=unclosed)
        self.refuse("exchange has not completed")


if __name__ == "__main__":
    unittest.main()
