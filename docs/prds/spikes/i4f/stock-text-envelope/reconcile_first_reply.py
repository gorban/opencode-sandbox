"""Join normalized synthetic reply evidence to the completed stock phase replay."""

from dataclasses import dataclass
from hashlib import sha256
import re

from phase_control import require, uint64, valid_digest
from phase_replay import Replay
from reconcile_phase import (
    AttributedFlow, FlowIdentity, OriginalAccept, PhaseBoundaries, reconcile_phase,
)
from submit_witness import ClockSample, EXPECTED_FLOWS


MAX_HEAD = 16 * 1024
MAX_BODY = 64 * 1024
MAX_EVENTS = 512
MAX_PACKET_BYTES = 2 * 1024 * 1024
END_HEAD = b"\r\n\r\n"
REQUEST_LINE = re.compile(rb"[A-Z]{1,12} [\x21-\x7e]+ HTTP/1\.[01]")
HEADER_NAME = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
CONTENT_LENGTH = re.compile(rb"0|[1-9][0-9]{0,4}")
UNSUPPORTED_REQUEST_HEADERS = frozenset({b"transfer-encoding", b"expect", b"trailer", b"upgrade"})
REPLY_HEAD = re.compile(
    rb"HTTP/1\.1 200 OK\r\nContent-Type: text/event-stream\r\n"
    rb"Content-Length: (0|[1-9][0-9]{0,4})\r\nConnection: close\r\n\r\n"
)


def _token(value: str) -> bool:
    return type(value) is str and 0 < len(value) <= 96


def _clock(value: ClockSample) -> bool:
    return type(value) is ClockSample and all(map(uint64, (
        value.realtime_before_ns, value.monotonic_ns, value.realtime_after_ns,
    )))


@dataclass(frozen=True, slots=True)
class Scope:
    generation: str
    boot: str
    clock_namespace: str
    network_namespace: str
    listener_owner: str

    def __post_init__(self) -> None:
        require(all(map(_token, (self.generation, self.boot, self.clock_namespace,
                                 self.network_namespace, self.listener_owner))), "invalid reply scope")


@dataclass(frozen=True, slots=True)
class FlowKey:
    scope: Scope
    identity: FlowIdentity
    accepted_cookie: int
    outbound_cookie: int

    def __post_init__(self) -> None:
        require(type(self.scope) is Scope and type(self.identity) is FlowIdentity,
                "invalid reply flow identity")
        ordinal, socket, lifetime = self.identity.ordinal, self.identity.socket, self.identity.lifetime
        require(type(ordinal) is int and 1 <= ordinal <= EXPECTED_FLOWS
                and _token(socket) and _token(lifetime), "invalid reply flow identity")
        require(all(uint64(cookie) and cookie > 0 for cookie in (self.accepted_cookie, self.outbound_cookie))
                and self.accepted_cookie != self.outbound_cookie, "invalid reply socket cookies")


@dataclass(frozen=True, slots=True)
class IngressPin:
    head_length: int
    head_sha256: bytes
    body_length: int
    body_sha256: bytes

    def __post_init__(self) -> None:
        require(uint64(self.head_length) and len(END_HEAD) < self.head_length <= MAX_HEAD
                and uint64(self.body_length) and self.body_length <= MAX_BODY
                and valid_digest(self.head_sha256) and valid_digest(self.body_sha256),
                "invalid ingress pin")


@dataclass(frozen=True, slots=True)
class FlowPin:
    key: FlowKey
    ingress: IngressPin
    proof_record: str
    reply_record: str
    proof_event_ids: tuple[str, str, str]


@dataclass(frozen=True, slots=True)
class Expected:
    scope: Scope
    deadline: ClockSample
    flows: tuple[FlowPin, ...]


@dataclass(frozen=True, slots=True)
class ProofValidated:
    key: FlowKey
    record: str
    event_ids: tuple[str, str, str]
    at: ClockSample


@dataclass(frozen=True, slots=True)
class FirstReply:
    key: FlowKey
    record: str
    at: ClockSample
    status: int
    length: int
    sha256: bytes


@dataclass(frozen=True, slots=True)
class PeerEOF:
    key: FlowKey
    at: ClockSample


@dataclass(frozen=True, slots=True)
class PacketEvent:
    at: ClockSample
    server: bool
    offset: int
    ack: int
    payload: bytes
    fin: bool = False
    reset: bool = False


@dataclass(frozen=True, slots=True)
class FlowEvidence:
    packet_key: FlowKey
    packets: tuple[PacketEvent, ...]
    proof: ProofValidated
    first_reply: FirstReply
    peer_eof: PeerEOF


@dataclass(frozen=True, slots=True)
class PhaseInputs:
    replay: Replay
    phase: PhaseBoundaries
    accepts: tuple[OriginalAccept, ...]
    pending: tuple[int, ...]
    flows: tuple[AttributedFlow, ...]


@dataclass(frozen=True, slots=True)
class ReplyReceipt:
    ordinal: int
    length: int
    sha256: bytes


class _Stream:
    def __init__(self, length: int):
        self.data = bytearray(length)
        self._seen = bytearray(length)
        self._frontier = 0
        self.first_data = None
        self.first_offset = None
        self._latest_byte_realtime = -1
        self._latest_byte_monotonic = -1
        self.fin = None
        self._fin_acked = False

    def acknowledge(self, event: PacketEvent) -> None:
        if self.fin is not None and event.ack == len(self.data) + 1:
            # A strictly later covering FIN ACK also covers every payload byte.
            require(self.fin.precedes(event.at) and self.complete_before(event.at),
                    "FIN ACK lacks prior complete sequence coverage")
            self._fin_acked = True
        else:
            require(event.ack <= self._frontier, "ACK exceeds observed sequence coverage")

    def observe(self, event: PacketEvent) -> None:
        end = event.offset + len(event.payload)
        if event.payload or event.fin:
            require(end <= len(self.data), "bytes exceed the framed stream")
        else:
            require(event.offset <= len(self.data) + (self.fin is not None),
                    "invalid packet sequence position")
        if event.payload:
            self._payload(event, end)
        if event.fin:
            require(end == len(self.data), "FIN does not follow the framed stream")
            if self.fin is None:
                self.fin = event.at

    def _payload(self, event: PacketEvent, end: int) -> None:
        if self.first_data is None:
            self.first_data = event.at
            self.first_offset = event.offset
        new_bytes = False
        for offset, byte in enumerate(event.payload, event.offset):
            if self._seen[offset]:
                require(self.data[offset] == byte, "conflicting retransmission")
            else:
                new_bytes = True
                self.data[offset] = byte
                self._seen[offset] = 1
        if new_bytes:
            self._latest_byte_realtime = max(self._latest_byte_realtime, event.at.realtime_after_ns)
            self._latest_byte_monotonic = max(self._latest_byte_monotonic, event.at.monotonic_ns)
        if event.offset <= self._frontier < end:
            while self._frontier < len(self.data) and self._seen[self._frontier]:
                self._frontier += 1

    def complete_before(self, at: ClockSample) -> bool:
        return (self._frontier == len(self.data)
                and self._latest_byte_realtime < at.realtime_before_ns
                and self._latest_byte_monotonic < at.monotonic_ns)

    def closed(self) -> bool:
        return self._fin_acked and self._frontier == len(self.data)


def _event_ids(value: tuple[str, str, str]) -> bool:
    return type(value) is tuple and len(value) == 3 and all(map(_token, value))


def _pins(expected: Expected) -> None:
    require(type(expected) is Expected and type(expected.scope) is Scope and _clock(expected.deadline)
            and type(expected.flows) is tuple and len(expected.flows) == EXPECTED_FLOWS,
            "invalid independent reply pins")
    cookies = set()
    records = set()
    proof_events = set()
    for ordinal, pin in enumerate(expected.flows, 1):
        require(type(pin) is FlowPin and type(pin.key) is FlowKey and type(pin.ingress) is IngressPin
                and pin.key.scope == expected.scope and pin.key.identity.ordinal == ordinal,
                "invalid pinned flow identity")
        pair = (pin.key.accepted_cookie, pin.key.outbound_cookie)
        require(not cookies.intersection(pair), "reused socket cookie")
        cookies.update(pair)
        require(_token(pin.proof_record) and _token(pin.reply_record) and pin.proof_record != pin.reply_record
                and not records.intersection((pin.proof_record, pin.reply_record)), "reused stage record")
        records.update((pin.proof_record, pin.reply_record))
        events = pin.proof_event_ids
        require(_event_ids(events) and len(set(events)) == 3 and not proof_events.intersection(events),
                "invalid or reused pinned proof event")
        proof_events.update(events)


def _bind_replay_scope(scope: Scope, replay: Replay) -> None:
    expected = (scope.generation, scope.boot, scope.clock_namespace)
    for proof in replay.phase_receipt().proofs:
        observed = proof.flow.scope
        require((str(observed.generation), str(observed.boot_id), observed.time_namespace) == expected,
                "reply scope differs from completed replay")


def _stages(pin: FlowPin, flow: AttributedFlow, evidence: FlowEvidence) -> None:
    require(type(evidence) is FlowEvidence and type(evidence.proof) is ProofValidated
            and type(evidence.first_reply) is FirstReply and type(evidence.peer_eof) is PeerEOF,
            "missing typed reply boundary records")
    proof, reply = evidence.proof, evidence.first_reply
    keys = (evidence.packet_key, proof.key, reply.key, evidence.peer_eof.key)
    require(all(type(key) is FlowKey and key == pin.key for key in keys)
            and pin.key.identity == flow.identity, "reply evidence does not match pinned flow scope")
    require(_token(proof.record) and proof.record == pin.proof_record
            and _token(reply.record) and reply.record == pin.reply_record, "reply stage provenance differs")
    require(_event_ids(proof.event_ids) and proof.event_ids == flow.event_ids
            and _clock(proof.at) and proof.at == flow.proof.at
            and _clock(reply.at) and reply.at == flow.first_reply.at,
            "reply boundary differs from phase evidence")
    require(flow.event_ids == pin.proof_event_ids, "proof events differ from independent pins")
    require(type(reply.status) is int and reply.status == 200
            and uint64(reply.length) and 0 < reply.length <= MAX_HEAD + MAX_BODY
            and valid_digest(reply.sha256), "invalid first reply metadata")


def _packet(event: PacketEvent, previous: ClockSample, export: ClockSample) -> None:
    require(type(event) is PacketEvent and type(event.server) is bool and type(event.fin) is bool
            and event.reset is False and uint64(event.offset) and uint64(event.ack)
            and type(event.payload) is bytes and len(event.payload) <= MAX_HEAD + MAX_BODY,
            "malformed or reset packet event")
    require(_clock(event.at) and previous.monotonic_ns <= event.at.monotonic_ns
            and previous.realtime_before_ns <= event.at.realtime_before_ns and event.at.precedes(export),
            "packet timestamp outside ordered capture")


def _check_streams(pin: FlowPin, flow: AttributedFlow, accept: OriginalAccept,
                   export: ClockSample, evidence: FlowEvidence) -> tuple[bytes, bytes]:
    require(type(evidence.packets) is tuple and 0 < len(evidence.packets) <= MAX_EVENTS,
            "invalid packet inventory")
    client = _Stream(pin.ingress.head_length + pin.ingress.body_length)
    server = _Stream(evidence.first_reply.length)
    previous = flow.handshake
    packet_bytes = 0
    for event in evidence.packets:
        _packet(event, previous, export)
        require(flow.handshake.precedes(event.at), "stream event does not follow handshake")
        previous = event.at
        packet_bytes += len(event.payload)
        require(packet_bytes <= MAX_PACKET_BYTES, "packet payload budget exceeded")
        sender, receiver = (server, client) if event.server else (client, server)
        receiver.acknowledge(event)
        sender.observe(event)
    require(client.complete_before(evidence.first_reply.at), "complete ingress did not precede FirstReply")
    require(client.closed() and server.closed(), "incomplete stream or FIN acknowledgement")
    require(evidence.first_reply.at.precedes(server.fin), "server FIN did not follow FirstReply")
    require(server.first_offset == 0 and server.first_data == flow.first_server_payload,
            "first server payload differs from phase evidence")
    eof = evidence.peer_eof.at
    require(_clock(eof) and accept.at.precedes(eof) and client.fin.precedes(eof)
            and client.complete_before(eof) and eof.precedes(export), "invalid peer EOF causality")
    return bytes(client.data), bytes(server.data)


def _ingress(pin: IngressPin, data: bytes) -> None:
    head, body = data[:pin.head_length], data[pin.head_length:]
    require(head.find(END_HEAD) == pin.head_length - len(END_HEAD)
            and sha256(head).digest() == pin.head_sha256
            and sha256(body).digest() == pin.body_sha256, "client bytes differ from pinned ingress")
    request, *lines = head[:-len(END_HEAD)].split(b"\r\n")
    require(REQUEST_LINE.fullmatch(request) is not None, "invalid request start line")
    fields = {}
    for line in lines:
        name, separator, value = line.partition(b":")
        name = name.lower()
        require(separator and HEADER_NAME.fullmatch(name) and name not in fields
                and name not in UNSUPPORTED_REQUEST_HEADERS
                and all(byte == 9 or 32 <= byte <= 126 for byte in value), "invalid request header")
        fields[name] = value.strip(b" \t")
    length = fields.get(b"content-length", b"0")
    require(CONTENT_LENGTH.fullmatch(length) is not None and int(length) == len(body),
            "client stream is not one complete HTTP request")


def _response(reply: FirstReply, data: bytes) -> bytes:
    boundary = data.find(END_HEAD, 0, MAX_HEAD)
    require(boundary >= 0, "response has no bounded HTTP head")
    head_length = boundary + len(END_HEAD)
    match = REPLY_HEAD.fullmatch(data, 0, head_length)
    require(match is not None and int(match[1]) == len(data) - head_length <= MAX_BODY,
            "response is not one complete HTTP 200 frame")
    digest = sha256(data).digest()
    require(digest == reply.sha256, "response digest differs from first reply")
    return digest


def reconcile_first_reply(expected: Expected, phase: PhaseInputs,
                          evidence: tuple[FlowEvidence, ...]) -> tuple[ReplyReceipt, ...]:
    """Verify two scoped, complete, framed exchanges using a completed replay."""
    _pins(expected)
    require(type(phase) is PhaseInputs and type(evidence) is tuple and len(evidence) == EXPECTED_FLOWS,
            "invalid reply evidence inventory")
    reconcile_phase(phase.replay, phase.phase, expected.deadline, phase.accepts, phase.pending, phase.flows)
    _bind_replay_scope(expected.scope, phase.replay)

    receipts = []
    flow_records = zip(expected.flows, phase.flows, phase.accepts, evidence, strict=True)
    for pin, flow, accept, records in flow_records:
        _stages(pin, flow, records)
        request, response = _check_streams(pin, flow, accept, phase.phase.export, records)
        _ingress(pin.ingress, request)
        digest = _response(records.first_reply, response)
        receipts.append(ReplyReceipt(accept.ordinal, len(response), digest))
    return tuple(receipts)
