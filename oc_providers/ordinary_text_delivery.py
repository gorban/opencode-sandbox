"""Route one fixed Full Google or Claude turn back to the original worker stream."""

from contextlib import contextmanager
from dataclasses import dataclass, replace
from enum import Enum, auto
from hashlib import sha256
import math
import os
import secrets
import select
import socket
import struct
import threading
import time
from typing import Callable

from oc_claude.text_protocol import _WIRE_BYTES as _CLAUDE_WIRE_BYTES, NativeText, native_packet, render_stock_reply
from oc_google.text_protocol import MAX_HTTP_BODY, TextReply, response_events
from oc_openai.session_protocol import (
    MAX_INTERACTIVE_HEADER, ReasoningVault, SessionStreamProjector, encode_chunk, sse_response_headers,
)
from oc_openai.session_relay import _parse_content_length

from . import ordinary_active_turn as turn
from . import ordinary_charge_publication as charge
from . import ordinary_charged_candidate as candidate
from . import ordinary_composer as composer
from . import ordinary_exposure_reservation as reserve
from . import ordinary_first_dispatch as dispatch
from . import ordinary_first_request as request
from . import ordinary_text_result as result
from .catalog import DiscoveryInstance, DiscoveryUiMode
from .contracts import ProviderIntegrityError
from .exposure_accounting import PoolBinding, _valid_binding
from .ordinary_composer import _BootMoment, _literal, _time_in_scope, _valid_moment
from .ordinary_first_request import ApprovedFirstWorkerTurn, FirstWorkerTextTarget, ObservedFirstWorkerRequest
from .ordinary_selected_route import _bind_picker_proposal
from .prepared_route import PreparedRouteBinding, PreparedRouteGrant, PreparedRouteGrantRef, _digest, _opaque_id
from .standing_policy_fs import ObjectIdentity
from .standing_policy_records import number
from .worker_handoff import WorkerHandoffBinding

_REFUSAL = "ordinary_text_delivery_refused"
_PROMPT = b"Reply with exactly: ok"
_OK = b"ok"
_TOKENS = "tokens"
_CORRELATION = "3"
_COOKIE = getattr(socket, "SO_COOKIE", 57)
_END = b"\r\n\r\n"
_HEADER_LIMIT = MAX_INTERACTIVE_HEADER + len(_END)
_BAD = select.POLLERR | select.POLLNVAL
_LOCK = type(threading.Lock())
_REPLY_LIMIT = 65536
_CLAUDE_PIPE_BUF = 4096


def _require(condition: bool) -> None:
    if not condition:
        raise ProviderIntegrityError(_REFUSAL)


class _Disposition(Enum):
    UNAVAILABLE = auto()
    POSSIBLE_PREFIX = auto()
    SUBMITTED = auto()


class _Renderer(Enum):
    GOOGLE = auto()
    CLAUDE = auto()


class _Redacted:
    __slots__ = ()

    def __repr__(self) -> str:
        return "Delivery(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _Authority(_Redacted):
    owner_instance: str
    holder: str
    attempt: str
    operation: str
    binding: PreparedRouteBinding
    endpoint_commitment: str
    credential_generation: str
    approval_revision: str
    policy_revision: str
    token_revision: str
    grant_deadline: float
    authorized: bool


@dataclass(frozen=True, slots=True, repr=False)
class _ClaudeNative(_Redacted):
    """Claude evidence the protected owner holds apart from the prepare port."""

    challenge: str
    sdk_sha256: str


@dataclass(frozen=True, slots=True, repr=False)
class _Profile(_Redacted):
    """Provider-specific delivery values, chosen once from the pinned approved binding."""

    provider: str
    correlation: str
    handoffs: tuple[str, ...]
    require_total: bool
    frame_limit: int
    renderer: _Renderer


@dataclass(frozen=True, slots=True, repr=False)
class _Pins(_Redacted):
    dispatch: dispatch._FirstDispatch
    first_pins: dispatch._FirstWritePins
    approval: ApprovedFirstWorkerTurn
    prepared: dispatch._PreparedObservation
    target: FirstWorkerTextTarget
    transfer_id: str
    handoff: WorkerHandoffBinding
    cookie: int
    peer_port: int
    grant: PreparedRouteGrant
    ref: PreparedRouteGrantRef
    grant_deadline: float
    io_deadline: float
    outer_guard: object
    grant_fence: object
    canonical_guard: object
    fence_current: dispatch._FenceFirstWriteCurrent
    stop: threading.Event
    clock: Callable
    expected: _Authority
    session: str
    packet_sha256: str
    application_observer: str
    native_observer: str
    usage_observer: str
    disposal_observer: str
    association: str
    usage_policy: result._UsagePolicy
    observe_submission: Callable
    claude: _ClaudeNative | None


@dataclass(frozen=True, slots=True, repr=False)
class _SubmissionObservation(_Redacted):
    """One protected owner readback of current authority and durable accounting."""

    ordinal: int
    authority: _Authority
    transfer: str
    live: charge._Live
    record: charge._WitnessRecord
    active: ObjectIdentity
    retained: ObjectIdentity
    active_sha256: str


@dataclass(frozen=True, slots=True, repr=False)
class _Sealed(_Redacted):
    """Verified publication facts that every later submission check compares against."""

    run: charge._PublicationRun
    transition: charge._Transition
    computed: candidate._ChargedCandidate
    record: charge._WitnessRecord


@dataclass(frozen=True, slots=True, repr=False)
class _Prepared(_Redacted):
    observed: ObservedFirstWorkerRequest
    native_prompt: dispatch._NativePrompt
    held: dispatch._HeldFirstWrite
    offer: dispatch._FirstWriteOffer
    observed_application: dispatch._ObservedApplication


@dataclass(frozen=True, slots=True, repr=False)
class _Disposal(_Redacted):
    observer: str
    accepted: turn._AcceptedSpend
    operation: str
    transfer_commitment: str
    terminal: turn._Terminal
    observed_at: _BootMoment
    holder_disposed: bool
    provider_peer_disposed: bool
    sibling_request_count: int


@dataclass(frozen=True, slots=True, repr=False)
class _Charge(_Redacted):
    held_charge: candidate._HeldCharge
    usage: candidate._ChargedUsage
    input_count: int
    output_count: int
    transition: charge._Transition
    evidence: charge._PublicationEvidence
    record: charge._WitnessRecord
    pair: charge._PairReadback


@dataclass(frozen=True, slots=True, repr=False)
class _Completion(_Redacted):
    application: result._ApplicationTextResult
    native: result._NativeTextResult
    disposal: _Disposal
    charge: _Charge


@dataclass(frozen=True, slots=True, repr=False)
class _Settlement(_Redacted):
    receipt: dispatch._FirstWriteReceipt
    accepted: turn._AcceptedSpend
    transfer_commitment: str
    terminal: turn._Terminal
    evidence: charge._PublicationEvidence
    active_sha256: str
    lease: charge._Lease
    fds: charge._Descriptors


@dataclass(frozen=True, slots=True, repr=False)
class _State(_Redacted):
    authority: _Authority
    settlement: _Settlement | None
    claimed: bool
    consumed: bool
    retired: bool
    disposition: _Disposition


@dataclass(frozen=True, slots=True, repr=False)
class _Submitted(_Redacted):
    operation: str
    transfer_commitment: str
    witness_commit: str
    cookie: int
    peer_port: int
    byte_count: int
    sha256: str


@dataclass(frozen=True, slots=True, repr=False)
class _Ports(_Redacted):
    prepare: Callable
    accepted_spend: Callable
    observe_turn: Callable
    complete: Callable


def _authority(value):
    _require(type(value) is _Authority and value.authorized is True)
    _require(all(_opaque_id(part) for part in (
        value.owner_instance, value.holder, value.attempt, value.credential_generation,
        value.approval_revision, value.policy_revision, value.token_revision,
    )))
    _require(_digest(value.operation) and _digest(value.endpoint_commitment))
    _require(type(value.grant_deadline) is float and math.isfinite(value.grant_deadline))
    _require(type(value.binding) is PreparedRouteBinding)
    PreparedRouteBinding.__post_init__(value.binding)


def _check_route(pins):
    expected = pins.expected
    binding = expected.binding
    provider = binding.registration.provider
    _require(type(provider) is str and provider in ("google", "claude") and binding.auth_mode == "subscription")
    dispatch._validate_pins(pins.first_pins)
    selection = pins.first_pins.selection
    _require(selection.context.placement.ui_mode is DiscoveryUiMode.FULL)
    kind = selection.target.kind
    _require(type(kind) is str and kind == provider)
    _require(expected.owner_instance == pins.first_pins.owner_instance)
    _require(type(pins.approval) is ApprovedFirstWorkerTurn and type(pins.prepared) is dispatch._PreparedObservation)
    request._validate_target(pins.target)
    request._validate_target(pins.approval.target)
    _require(_opaque_id(pins.transfer_id) and _opaque_id(pins.approval.transfer_id))
    _require(pins.approval.target == pins.target and pins.approval.transfer_id == pins.transfer_id)
    _require(type(pins.grant) is PreparedRouteGrant and type(pins.ref) is PreparedRouteGrantRef
             and pins.grant.reference is pins.ref)


def _check_handoff(pins):
    binding = pins.expected.binding
    handoff = pins.handoff
    _require(type(handoff) is WorkerHandoffBinding)
    _require(type(handoff.scoped_id) is str and handoff.scoped_id == binding.scoped_id
             and _opaque_id(handoff.worker_incarnation) and handoff.worker_incarnation == binding.worker_incarnation
             and _opaque_id(handoff.relay_incarnation))
    _require(all(type(port) is int and 1 <= port <= 65535 for port in (handoff.listening_port, pins.peer_port)))
    _require(type(pins.cookie) is int and 0 < pins.cookie < 2**64)


def _check_policy(policy, require_total: bool):
    # The text result accepts any opaque unit and an optional total. Google reports a total and Claude never does.
    _require(type(policy) is result._UsagePolicy)
    _require(type(policy.units) is str and policy.units == _TOKENS)
    _require(number(policy.max_input) and number(policy.max_output))
    _require(policy.require_total is require_total)


def _claude_id(value) -> bool:
    # A pattern match alone accepts str subclasses; the native identifiers must be plain strings.
    return type(value) is str and dispatch._CLAUDE_NATIVE_ID.fullmatch(value) is not None


def _claude_profile(pins) -> _Profile:
    claude = pins.claude
    _require(type(claude) is _ClaudeNative)
    _require(_claude_id(pins.session) and _claude_id(claude.challenge) and pins.session != claude.challenge)
    _require(_digest(claude.sdk_sha256) and claude.sdk_sha256 != pins.packet_sha256)
    try:
        # The same pure codec the dispatcher seals with; no prepared value enters this recomputation.
        packet = native_packet(
            _literal(_PROMPT), session=pins.session, challenge=claude.challenge, pipe_buf=_CLAUDE_PIPE_BUF,
        )
    except Exception:
        raise ProviderIntegrityError(_REFUSAL) from None
    _require(sha256(packet).hexdigest() == pins.packet_sha256)
    return _Profile(
        "claude", claude.challenge, (claude.sdk_sha256, pins.packet_sha256), False,
        _CLAUDE_WIRE_BYTES, _Renderer.CLAUDE,
    )


def _profile(pins) -> _Profile:
    _require(_digest(pins.packet_sha256))
    if pins.expected.binding.registration.provider == "claude":
        return _claude_profile(pins)
    _require(pins.claude is None)
    return _Profile(
        "google", _CORRELATION, (pins.packet_sha256,), True, _HEADER_LIMIT + MAX_HTTP_BODY, _Renderer.GOOGLE,
    )


def _check_fence(pins, current):
    fence = pins.fence_current
    _require(type(pins.stop) is threading.Event and type(fence) is dispatch._FenceFirstWriteCurrent)
    _require(fence.stop is pins.stop and fence.pid == os.getpid() and fence.thread is threading.current_thread())
    _require(_digest(fence.operation) and type(fence.binding) is PreparedRouteBinding)
    _require(fence.operation == current.operation and fence.binding == current.binding)
    cell = fence.cell
    _require(type(cell) is dispatch._FirstWriteScopeCell and type(cell.state) is dispatch._FirstWriteScopeState)


def _check_ports(pins, ports):
    existing = (ports.prepare, ports.accepted_spend, ports.observe_turn, ports.complete, pins.clock)
    _require(all(callable(port) for port in existing))
    observer = pins.observe_submission
    # The pull port must be its own protected read, never one of the completion or turn ports.
    _require(callable(observer) and all(observer is not port for port in existing))


def _validate_route_inputs(pins, ports, current) -> _Profile:
    if type(pins) is not _Pins:
        from .ordinary_initial_cutover import _BeforeHandoff

        _require(type(pins) is _BeforeHandoff)
    _require(type(ports) is _Ports and type(pins.dispatch) is dispatch._FirstDispatch)
    _authority(pins.expected)
    _authority(current)
    _require(current == pins.expected)
    _check_route(pins)
    profile = _profile(pins)
    _check_policy(pins.usage_policy, profile.require_total)
    _check_ports(pins, ports)
    _require(all(type(v) is float and math.isfinite(v) for v in (pins.io_deadline, pins.grant_deadline)))
    _require(pins.grant_deadline == current.grant_deadline)
    locks = pins.outer_guard, pins.grant_fence, pins.canonical_guard
    _require(all(type(lock) is _LOCK for lock in locks) and len(set(locks)) == 3)
    _check_fence(pins, current)
    observers = pins.application_observer, pins.native_observer, pins.usage_observer, pins.disposal_observer
    _require(all(_opaque_id(key) for key in (*observers, pins.session, pins.association)))
    _require(pins.native_observer not in (pins.application_observer, pins.usage_observer))
    return profile


def _validate_pins(pins, ports, current) -> _Profile:
    _require(type(pins) is _Pins)
    profile = _validate_route_inputs(pins, ports, current)
    _check_handoff(pins)
    return profile


def _check_ready(pins):
    # Inspect only the dispatcher's original pre-capture state. Its own
    # capture transition still checks the submission and route.
    job = pins.dispatch
    job._returned()
    ready = job._state
    _require(not job._active and type(ready) is dispatch._Ready)
    _require(ready.pins is pins.first_pins and ready.prepared is pins.prepared
             and ready.grant is pins.grant and ready.ref is pins.ref)
    request._validate_submission(ready.submission, pins.approval)
    _require(ready.submission.draft.prompt == _PROMPT and ready.submission.selection == ready.pins.selection)
    approved = pins.approval.approval
    request._validate_approval(approved, ready.pins.selection)
    request._validate_plan(approved.plan, ready.pins.selection)
    _require(ready.approved == pins.approval and approved.binding == pins.expected.binding
             and approved.request_id == pins.prepared.request_id and approved.event_id == pins.prepared.event_id)
    return ready


def _transfer(pins, raw):
    job = pins.handoff
    return reserve._commitment("ordinary-initial-worker-stream-v1", [
        job.scoped_id, job.worker_incarnation, job.relay_incarnation,
        pins.prepared.request_id, pins.prepared.event_id, pins.transfer_id,
        pins.target.port, job.listening_port, pins.cookie, pins.peer_port, sha256(raw).hexdigest(),
    ])


def _check_write_owner(pins, held):
    expected = pins.expected
    _require(all(_opaque_id(part) for part in (
        held.owner_instance, held.holder, held.attempt, held.credential_generation,
    )))
    _require(_digest(held.operation) and _digest(held.endpoint_commitment))
    _require(type(held.binding) is PreparedRouteBinding and _valid_moment(held.cutoff))
    PreparedRouteBinding.__post_init__(held.binding)
    _require(held.owner_instance == expected.owner_instance and held.operation == expected.operation
             and held.holder == expected.holder and held.attempt == expected.attempt)
    _require(held.credential_generation == expected.credential_generation
             and held.endpoint_commitment == expected.endpoint_commitment and held.binding == expected.binding)
    _require(held.grant is pins.grant and held.ref is pins.ref and held.stop is pins.stop
             and held.fence_current is pins.fence_current and held.scope_cell is pins.fence_current.cell)
    _require(held.outer_guard is pins.outer_guard and held.grant_fence is pins.grant_fence
             and held.canonical_guard is pins.canonical_guard)
    _require(held.ports.clock is pins.clock and held.cutoff == pins.first_pins.cutoff)


def _check_native(pins, profile, native):
    _require(type(native) is dispatch._NativePrompt)
    if profile.renderer is _Renderer.CLAUDE:
        _require(_claude_id(native.session) and _claude_id(native.challenge))
        _require(native.challenge == profile.correlation)
    else:
        _require(_opaque_id(native.session) and native.challenge is None)
    _require(native.session == pins.session)


def _check_prepared(pins, profile, prepared, transfer):
    _require(type(prepared) is _Prepared and type(prepared.held) is dispatch._HeldFirstWrite)
    held = prepared.held
    _check_write_owner(pins, held)
    observed = prepared.observed_application
    _require(type(observed) is dispatch._ObservedApplication)
    _require(all(_digest(item) and item == transfer for item in (
        held.transfer_commitment, held.body_readback.worker_transfer_commitment,
        held.intent.worker_transfer_commitment, observed.transfer_commitment,
    )))
    _check_native(pins, profile, prepared.native_prompt)
    for handoffs in (held.local_handoffs, observed.local_handoffs):
        _require(type(handoffs) is tuple and all(_digest(item) for item in handoffs))
    # Claude's SDK slot comes from the protected owner's pin, never from the prepare port; both records must match.
    _require(held.local_handoffs == profile.handoffs and observed.local_handoffs == held.local_handoffs)


class _Socket:
    """Borrow one authenticated, exclusive worker socket for this attempt."""

    def __init__(self, peer, pins, frame_limit=_HEADER_LIMIT + MAX_HTTP_BODY):
        _require(type(peer) is socket.socket)
        self._peer = peer
        self._fd = peer.fileno()
        self._pins = pins
        self._frame_limit = frame_limit
        self._deadline = min(pins.io_deadline, pins.grant_deadline)
        self.identity()

    def identity(self):
        peer, fd = self._peer, self._fd
        _require(peer.fileno() == fd >= 0 and not os.get_inheritable(fd))
        _require(not peer.getblocking() and not os.get_blocking(fd))
        _require(peer.getsockopt(socket.SOL_SOCKET, socket.SO_DOMAIN) == socket.AF_INET
                 and peer.getsockopt(socket.SOL_SOCKET, socket.SO_PROTOCOL) == socket.IPPROTO_TCP
                 and peer.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_STREAM
                 and peer.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 0)
        _require(peer.getsockname() == ("127.0.0.1", self._pins.handoff.listening_port)
                 and peer.getpeername() == ("127.0.0.1", self._pins.peer_port))
        cookie, = struct.unpack("=Q", peer.getsockopt(socket.SOL_SOCKET, _COOKIE, 8))
        _require(cookie == self._pins.cookie)

    def check(self, *, final=False):
        self.identity()
        poller = select.poll()
        poller.register(self._fd, select.POLLIN)
        refused = _BAD if final else _BAD | select.POLLHUP
        for _, events in poller.poll(0):
            _require(not events & refused)
        try:
            # A write-side shutdown leaves the response channel usable.
            _require(not self._peer.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT))
        except BlockingIOError:
            pass

    def _wait(self, event, checkpoint):
        poller = select.poll()
        poller.register(self._fd, event)
        while True:
            checkpoint()
            self.identity()
            remaining = int((self._deadline - time.monotonic()) * 1000)
            _require(remaining > 0)
            ready = poller.poll(min(remaining, 50))
            checkpoint()
            if ready:
                _require(not ready[0][1] & (_BAD | select.POLLHUP))
                return

    def _read_into(self, data, limit, checkpoint):
        self._wait(select.POLLIN, checkpoint)
        self.identity()
        chunk = self._peer.recv(limit - len(data), socket.MSG_DONTWAIT)
        _require(bool(chunk))
        data.extend(chunk)
        checkpoint()

    def read(self, checkpoint):
        data = bytearray()
        while _END not in data:
            _require(len(data) < _HEADER_LIMIT)
            self._read_into(data, _HEADER_LIMIT, checkpoint)
        header = bytes(data[:data.index(_END)])
        _require(header.partition(b"\r\n")[0] == b"POST /v1/responses HTTP/1.1")
        length = _parse_content_length(header)
        _require(1 <= length <= MAX_HTTP_BODY)
        limit = len(header) + len(_END) + length
        # Claude bounds the whole frame, separator included, before any further body byte is read.
        _require(limit <= self._frame_limit)
        _require(len(data) <= limit)
        while len(data) < limit:
            self._read_into(data, limit, checkpoint)
        self.check()
        return bytes(data)

    def wait_write(self, checkpoint):
        self._wait(select.POLLOUT, checkpoint)

    def send(self, data):
        return self._peer.send(data, socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)


def _render_google(model, matched):
    usage = matched.usage
    reply = TextReply("ok", usage.input_count, usage.output_count)
    projector = SessionStreamProjector(model=model, local_response_id="resp_local_1", vault=ReasoningVault())
    frames = [sse_response_headers()]
    for event in response_events(reply, model):
        frames.extend(map(encode_chunk, projector.feed(event)))
    frames.extend(map(encode_chunk, projector.finalize()))
    _require(projector.completed_assistant_text == reply.text and projector.streamed_assistant_text == reply.text
             and projector.tool_calls == 0 and projector.usage == (
                 usage.input_count, usage.output_count, usage.total_count,
             ))
    frames.append(b"0\r\n\r\n")
    wire = b"".join(frames)
    _require(len(wire) <= _REPLY_LIMIT)
    return wire


def _render_claude(model, matched):
    usage = matched.usage
    # A fresh host-local ID, never logged, persisted or returned.
    response_id = secrets.token_hex(16)
    try:
        reply = NativeText(_OK.decode(), usage.input_count, usage.output_count, matched.native_terminal.terminal_sha256)
        wire = render_stock_reply(reply, response_id=response_id, model=model)
    except Exception:
        raise ProviderIntegrityError(_REFUSAL) from None
    _require(type(wire) is bytes and 0 < len(wire) <= _REPLY_LIMIT)
    return wire


def _render(profile, model, matched):
    if profile.renderer is _Renderer.CLAUDE:
        return _render_claude(model, matched)
    return _render_google(model, matched)


def _verify_accepted(receipt: dispatch._FirstWriteReceipt, accepted: turn._AcceptedSpend) -> None:
    charge._validate_receipt(receipt)
    turn._validate_accepted(accepted)
    key = turn._TurnKey(
        receipt.binding, receipt.owner_instance, receipt.holder, receipt.attempt,
        receipt.grant_commitment, receipt.endpoint_commitment,
    )
    _require(accepted == turn._AcceptedSpend(
        key, receipt.durable_spend_receipt, receipt.first_write_receipt,
        receipt.provider_application_sha256, receipt.accepted_at,
    ))


def _terminal(completion: _Completion) -> turn._Terminal:
    _require(type(completion) is _Completion)
    application = completion.application
    _require(type(application) is result._ApplicationTextResult)
    observed = application.observed
    _require(type(observed) is result._ObservedTextResult)
    terminal = observed.terminal
    _require(type(terminal) is result._TerminalResult)
    value = turn._Terminal(terminal.terminal_id, terminal.terminal_sha256)
    turn._validate_terminal(value)
    return value


def _verify_settlement(settlement: _Settlement, receipt: dispatch._FirstWriteReceipt,
                       accepted: turn._AcceptedSpend, terminal: turn._Terminal, transfer: str) -> None:
    _require(type(settlement) is _Settlement)
    _require(settlement.receipt is receipt)
    turn._validate_accepted(settlement.accepted)
    turn._validate_terminal(settlement.terminal)
    _require(_digest(settlement.transfer_commitment))
    _require((settlement.accepted, settlement.terminal, settlement.transfer_commitment,
              receipt.original_worker_transfer_commitment) == (accepted, terminal, transfer, transfer))


def _verify_fixed_reply(pins: _Pins, profile: _Profile, receipt: dispatch._FirstWriteReceipt,
                        accepted: turn._AcceptedSpend, completion: _Completion, transfer: str,
                        now: _BootMoment) -> result._MatchedTextResult:
    origin = result._HeldTextResultOrigin(
        receipt, receipt.recorded_reservation, accepted, transfer, pins.first_pins.cutoff,
        pins.application_observer, pins.association, pins.native_observer, pins.session,
        profile.correlation, pins.usage_policy, pins.packet_sha256,
    )
    matched = result._match_initial_text_result(origin, completion.application, completion.native, now)
    _require((completion.application.observed.text, completion.native.observed.text,
              matched.text_size, matched.text_sha256) == (_OK, _OK, len(_OK), sha256(_OK).hexdigest()))
    if not profile.require_total:
        # The shared matcher accepts a supplied matching total; Claude's native result never has one.
        _require(completion.application.observed.usage.total_count is None
                 and completion.native.observed.usage.total_count is None)
    return matched


def _verify_disposal(pins: _Pins, receipt: dispatch._FirstWriteReceipt, accepted: turn._AcceptedSpend,
                     terminal: turn._Terminal, completion: _Completion, preconfirm: _BootMoment) -> None:
    disposal = completion.disposal
    _require(type(disposal) is _Disposal)
    turn._validate_accepted(disposal.accepted)
    turn._validate_terminal(disposal.terminal)
    _require(_opaque_id(disposal.observer))
    _require(_digest(disposal.operation))
    _require(_digest(disposal.transfer_commitment))
    _require((disposal.observer, disposal.accepted, disposal.operation,
              disposal.transfer_commitment, disposal.terminal) == (
        pins.disposal_observer, accepted, receipt.operation, receipt.original_worker_transfer_commitment, terminal,
    ))
    _require(disposal.holder_disposed is True)
    _require(disposal.provider_peer_disposed is True)
    _require(type(disposal.sibling_request_count) is int)
    _require(disposal.sibling_request_count == 0)
    cutoff = pins.first_pins.cutoff
    disposed = _time_in_scope(disposal.observed_at, cutoff)
    completed = max(_time_in_scope(completion.application.observed.observed_at, cutoff),
                    _time_in_scope(completion.native.observed.observed_at, cutoff))
    _require(completed <= disposed)
    _require(disposed <= _time_in_scope(preconfirm, cutoff))


def _build_charge(pins: _Pins, receipt: dispatch._FirstWriteReceipt, intent: reserve.ReservationIntent,
                  terminal: turn._Terminal, verified: result._TextUsage,
                  measured: _Charge) -> candidate._ChargedCandidate:
    _require(type(measured) is _Charge)
    held, usage = measured.held_charge, measured.usage
    _require(type(held) is candidate._HeldCharge)
    _require(type(usage) is candidate._ChargedUsage)
    _require(held.receipt is receipt)
    _require(held.recorded is receipt.recorded_reservation)
    _require(held.intent is intent)
    _require(type(measured.input_count) is int)
    _require(type(measured.output_count) is int)
    # Building the candidate validates the usage record's concrete fields before any of them is compared.
    computed = candidate._build_charged_candidate(held, usage)
    _require((measured.input_count, measured.output_count, usage.usage) == (
        verified.input_count, verified.output_count, measured.input_count + measured.output_count,
    ))
    _require((usage.observer, usage.terminal_association, usage.units, usage.attempts,
              usage.terminal_evidence_sha256) == (
        pins.usage_observer, pins.association, _TOKENS, 1, terminal.observation_sha256,
    ))
    return computed


def _validate_evidence(evidence: charge._PublicationEvidence) -> None:
    _require(type(evidence) is charge._PublicationEvidence)
    _require(all(_digest(value) for value in (evidence.operation, evidence.terminal_charge, evidence.witness_commit)))
    _require(type(evidence.after) is PoolBinding and _valid_binding(evidence.after))
    charge._identities((evidence.active, evidence.retained))


def _confirmed_run(window: charge._PublicationWindow, receipt: dispatch._FirstWriteReceipt,
                   settlement: _Settlement) -> charge._PublicationRun:
    # Only the run this invocation's own window kept qualifies; a returned or recovered record never does.
    _require(type(window) is charge._PublicationWindow)
    run = window.confirmed()
    _require(type(run) is charge._PublicationRun and type(run.attempt) is charge._PublicationAttempt)
    _require(run.lease is settlement.lease and run.fds is settlement.fds)
    _require(run.attempt._lease is run.lease and run.attempt._fds is run.fds)
    transition = run.attempt._transition
    _require(type(transition) is charge._Transition and transition.receipt is receipt)
    _require(type(run.committed) is charge._WitnessRecord and run.committed.transition is transition)
    return run


def _verify_publication(measured: _Charge, settlement: _Settlement, run: charge._PublicationRun,
                        computed: candidate._ChargedCandidate, terminal: turn._Terminal) -> charge._Transition:
    transition, record, evidence = run.attempt._transition, measured.record, run.evidence
    for value in (measured.transition, transition):
        charge._validate_transition(value, computed)
    for value in (evidence, measured.evidence, settlement.evidence):
        _validate_evidence(value)
    _require(measured.evidence is evidence and settlement.evidence is evidence)
    _require(measured.transition == transition and transition.receipt is settlement.receipt)
    # A fresh first read of the unresolved witness is what proves this invocation prepared the charge.
    initial = run.initial
    _require(type(initial) is reserve._WitnessHead)
    reserve._check_head(initial)
    _require(initial == transition.prior == measured.held_charge.witness)
    _require(transition.terminal_attribution == terminal.observation_sha256)
    charge._validate_record(run.committed, transition, computed)
    charge._validate_record(record, transition, computed)
    _require(record == run.committed and record.transition.receipt is settlement.receipt)
    history = run.committed.history
    _require(len(history) == 5)
    _require(history[-1].phase is charge._Phase.COMMITTED)
    _require(history[1].inspection == history[3].inspection == run.lease.invocation)
    _require(evidence == charge._PublicationEvidence(
        computed.operation, computed.terminal_charge_commitment, computed.after, history[-1].commit,
        transition.new.identity, transition.old.identity,
    ))
    return transition


def _verify_lease(pins: _Pins, settlement: _Settlement, now: _BootMoment) -> None:
    lease, fds = settlement.lease, settlement.fds
    _require(type(lease) is charge._Lease)
    _require(type(lease.pid) is int)
    _require(lease.pid == os.getpid())
    _require(lease.thread is threading.current_thread())
    _require(_opaque_id(lease.invocation))
    _require(_opaque_id(lease.generation))
    _require(type(lease.owner_uid) is int)
    _require(lease.owner_uid >= 0)
    _require(_valid_moment(lease.cutoff))
    _require(lease.cutoff == pins.first_pins.cutoff)
    _time_in_scope(now, lease.cutoff)
    _require(type(fds) is charge._Descriptors)
    handles = (fds.directory, fds.lock, fds.old, fds.new)
    _require(all(type(fd) is int for fd in handles))
    _require(min(handles) >= 0)
    _require(len(set(handles)) == len(handles))


def _verify_pair(measured: _Charge, settlement: _Settlement, transition: charge._Transition,
                 computed: candidate._ChargedCandidate) -> None:
    pair = measured.pair
    _require(type(pair) is charge._PairReadback)
    _require(pair.lease is settlement.lease)
    _require(charge._readback_identities(pair) == (
        transition.directory, transition.lock, transition.old.identity, transition.new.identity,
    ))
    _require(charge._descriptor_matches(pair, settlement.fds, settlement.lease.owner_uid))
    _require((pair.named_lock, pair.active, pair.stage) == (
        transition.lock, transition.new.identity, transition.old.identity,
    ))
    _require((len(pair.old_bytes), sha256(pair.old_bytes).hexdigest(), charge._last_frame_digest(pair.old_bytes)) == (
        transition.old.size, transition.old.sha256, computed.prior_frame_sha256,
    ))
    _require(pair.new_bytes == computed.base)
    _require(_digest(settlement.active_sha256))
    _require(sha256(pair.new_bytes).hexdigest() == computed.base_sha256 == settlement.active_sha256)


def _verify_completion(pins: _Pins, profile: _Profile, receipt: dispatch._FirstWriteReceipt,
                       accepted: turn._AcceptedSpend,
                       terminal: turn._Terminal, settlement: _Settlement, completion: _Completion,
                       window: charge._PublicationWindow, preconfirm: _BootMoment, now: _BootMoment,
                       intent: reserve.ReservationIntent, transfer: str) -> tuple[result._MatchedTextResult, _Sealed]:
    _require(_terminal(completion) == terminal)
    _verify_settlement(settlement, receipt, accepted, terminal, transfer)
    matched = _verify_fixed_reply(pins, profile, receipt, accepted, completion, transfer, now)
    _verify_disposal(pins, receipt, accepted, terminal, completion, preconfirm)
    measured = completion.charge
    computed = _build_charge(pins, receipt, intent, terminal, matched.usage, measured)
    _verify_lease(pins, settlement, now)
    run = _confirmed_run(window, receipt, settlement)
    transition = _verify_publication(measured, settlement, run, computed, terminal)
    _verify_pair(measured, settlement, transition, computed)
    return matched, _Sealed(run, transition, computed, run.committed)


def _verify_live(live: charge._Live, settlement: _Settlement, before: _BootMoment, after: _BootMoment) -> None:
    _require(type(live) is charge._Live and live.current is True and live.lease is settlement.lease)
    cutoff = settlement.lease.cutoff
    moment = _time_in_scope(live.moment, cutoff)
    _require(_time_in_scope(before, cutoff) <= moment <= _time_in_scope(after, cutoff))


def _verify_observation(observed: _SubmissionObservation, ordinal: int, authority: _Authority,
                        settlement: _Settlement, sealed: _Sealed, before: _BootMoment, after: _BootMoment) -> None:
    """Compare one independent owner readback with the sealed publication, typing every value first."""
    _require(type(observed) is _SubmissionObservation)
    _require(type(observed.ordinal) is int and observed.ordinal == ordinal)
    _verify_live(observed.live, settlement, before, after)
    _authority(observed.authority)
    _require(observed.authority == authority)
    _require(_digest(observed.transfer) and observed.transfer == settlement.transfer_commitment)
    _require(observed.transfer == settlement.receipt.original_worker_transfer_commitment)
    transition = sealed.transition
    _require(type(observed.record) is charge._WitnessRecord)
    charge._validate_record(observed.record, transition, sealed.computed)
    _require(observed.record == sealed.record)
    charge._identities((observed.active, observed.retained))
    _require(observed.active == transition.new.identity and observed.retained == transition.old.identity)
    _require(_digest(observed.active_sha256) and observed.active_sha256 == settlement.active_sha256)


class _InitialWorkerDelivery:
    """Retain the original attempt's one delivery claim and disposition."""

    def __init__(self, pins: _Pins, ports: _Ports, current: _Authority) -> None:
        try:
            profile = _validate_pins(pins, ports, current)
        except Exception:
            # Shared validators raise their own refusal types; construction reports one refusal.
            raise ProviderIntegrityError(_REFUSAL) from None
        self._pins, self._ports, self._profile = pins, ports, profile
        self._state = _State(current, None, False, False, False, _Disposition.UNAVAILABLE)
        self._pid, self._thread = os.getpid(), threading.current_thread()
        self._used = self._running = self._poisoned = False
        self._locked = self._sampling = self._completing = self._observing = False
        self._last_sample = 0
        self._ordinal = 0
        self._view = None
        self._sealed = None

    def __repr__(self) -> str:
        return "_InitialWorkerDelivery(<redacted>)"

    def _same_actor(self) -> bool:
        return os.getpid() == self._pid and threading.current_thread() is self._thread

    def _poison(self) -> None:
        self._poisoned = True
        self._pins.stop.set()

    def _check_actor(self) -> None:
        _require(self._same_actor())
        if self._observing:
            # The submission read is a bounded protected read; any reentry from it poisons delivery.
            self._poison()
            _require(False)

    def _check_live(self) -> None:
        self._check_actor()
        _require(not self._poisoned and not self._pins.stop.is_set())

    def _checkpoint(self) -> _BootMoment:
        self._check_live()
        self._require_before_deadline()
        self._sampling = True
        try:
            moment = self._pins.clock()
        finally:
            if self._same_actor():
                self._sampling = False
        self._check_live()
        sample = _time_in_scope(moment, self._pins.first_pins.cutoff)
        _require(self._last_sample <= sample)
        self._last_sample = sample
        self._require_before_deadline()
        return moment

    def _require_before_deadline(self) -> None:
        _require(time.monotonic() < min(self._pins.grant_deadline, self._pins.io_deadline))

    @contextmanager
    def _own_lock(self, guard):
        try:
            acquired = guard.acquire(blocking=False)
        except BaseException:
            self._poison()
            raise
        if not acquired:
            self._poison()
            _require(False)
        try:
            yield
        finally:
            if self._same_actor():
                try:
                    guard.release()
                except BaseException:
                    self._poison()
                    raise

    @contextmanager
    def _guards(self, *, grant: bool = True, retiring: bool = False):
        self._check_actor()
        if self._locked or self._sampling:
            self._poison()
            _require(False)
        self._locked = True
        try:
            if not retiring:
                self._checkpoint()
            with self._own_lock(self._pins.outer_guard):
                if grant:
                    with self._own_lock(self._pins.grant_fence):
                        yield
                else:
                    yield
        finally:
            if self._same_actor():
                self._locked = False

    def _current(self) -> None:
        self._checkpoint()
        state = self._state
        _require(state.claimed and not state.retired)
        _require(state.authority == self._pins.expected)
        _require(self._pins.fence_current() == self._pins.expected.binding)

    def _claim(self) -> None:
        with self._guards():
            self._checkpoint()
            _require(not self._state.claimed and not self._state.retired)
            self._state = replace(self._state, claimed=True)
            self._current()

    def _settle(self, settlement: _Settlement) -> None:
        self._check_actor()
        _require(self._completing and type(settlement) is _Settlement)
        with self._guards():
            self._current()
            _require(self._state.settlement is None and not self._state.consumed)
            self._state = replace(self._state, settlement=settlement)

    def _invalidate_locked(self) -> None:
        # Retire the local state first, so a corrupt scope cell cannot leave this delivery usable.
        self._state = replace(self._state, retired=True, settlement=None)
        self._sealed = None
        scope = self._pins.fence_current.cell
        if type(scope) is not dispatch._FirstWriteScopeCell or type(scope.state) is not dispatch._FirstWriteScopeState:
            self._poison()
            _require(False)
        scope.state = replace(scope.state, active=False)

    def _invalidate(self) -> None:
        self._check_actor()
        try:
            with self._guards(retiring=True):
                self._poison()
                self._invalidate_locked()
        except BaseException:
            if self._same_actor():
                self._poison()
            raise

    def _update_current(self, authority: _Authority) -> None:
        """Record independently observed authority and retire permanently on drift."""
        self._check_actor()
        with self._guards(retiring=True):
            try:
                _authority(authority)
            except BaseException:
                self._poison()
                self._invalidate_locked()
                raise
            if authority != self._pins.expected:
                self._poison()
                self._invalidate_locked()
            else:
                _require(not self._state.retired)
                self._state = replace(self._state, authority=authority)

    def _begin(self) -> None:
        self._check_actor()
        if self._running:
            self._poison()
        _require(not self._used)
        self._used = self._running = True

    def _close_dispatch(self) -> None:
        pins = self._pins
        state = pins.dispatch._state
        if type(state) not in (dispatch._Ready, dispatch._Sealed):
            return
        _require(pins.dispatch._same_owner() and pins.dispatch._active is False)
        _require(state.pins is pins.first_pins and state.grant is pins.grant and state.ref is pins.ref)
        with self._guards(grant=False, retiring=True):
            self._require_inner_free()
            pins.dispatch.close()

    def _finish(self) -> None:
        try:
            try:
                if self._view is not None:
                    self._view.close()
            finally:
                self._close_dispatch()
        finally:
            with self._guards(retiring=True):
                # Every owning exit retires the delivery and its first-write scope together. Consumption
                # and disposition stay; no deposit or sealed run remains usable.
                self._invalidate_locked()

    def _prepare(self, stream: _Socket, frame: bytes, transfer: str) -> _Prepared:
        self._checkpoint()
        stream.check()
        self._checkpoint()
        prepared = self._ports.prepare(sha256(frame).hexdigest(), transfer)
        self._checkpoint()
        _check_prepared(self._pins, self._profile, prepared, transfer)
        return prepared

    def _observe(self, key: turn._TurnKey, ordinal: int) -> turn._TurnObservation:
        self._current()
        observed = self._ports.observe_turn(key, ordinal)
        self._current()
        return observed

    def _write(
        self, stream: _Socket, ready: dispatch._Ready, frame: bytes, prepared: _Prepared,
    ) -> tuple[dispatch._FirstWriteReceipt, turn._AcceptedSpend]:
        pins = self._pins
        with self._guards(grant=False):
            self._current()
            stream.check()
            _require(_check_ready(pins) is ready)
            self._before_writer()
            pins.dispatch.capture(
                frame, observed=prepared.observed, body_readback=prepared.held.body_readback,
                native_prompt=prepared.native_prompt,
            )
            self._current()
            stream.check()
            self._before_writer()
            receipt = pins.dispatch.write_first(prepared.held, prepared.offer, prepared.observed_application)
            self._check_live()
            with self._own_lock(pins.grant_fence):
                self._current()
                accepted = self._ports.accepted_spend(receipt)
                self._current()
                _verify_accepted(receipt, accepted)
                self._view = turn._open_active_turn(
                    accepted, cutoff=pins.first_pins.cutoff, stop=pins.stop,
                    clock=self._checkpoint, observe=self._observe,
                )
                self._current()
        return receipt, accepted

    def _before_writer(self) -> None:
        self._checkpoint()
        self._require_inner_free()

    def _require_inner_free(self) -> None:
        if self._pins.grant_fence.locked() or self._pins.canonical_guard.locked():
            self._poison()
            _require(False)

    def _complete(
        self, receipt: dispatch._FirstWriteReceipt, accepted: turn._AcceptedSpend,
        prepared: _Prepared, transfer: str,
    ) -> tuple[result._MatchedTextResult, _Settlement]:
        self._checkpoint()
        # This call stack alone creates and seals the window, so no completion return can stand in for it.
        window = charge._PublicationWindow(receipt)
        self._completing = True
        try:
            completion = self._ports.complete(receipt, window)
        finally:
            if self._same_actor():
                self._completing = False
                window.close()
        self._checkpoint()
        terminal = _terminal(completion)
        with self._guards():
            self._current()
            settlement = self._state.settlement
            preconfirm = self._checkpoint()
            self._view.confirm_terminal(accepted.key, terminal)
            self._current()
        now = self._checkpoint()
        matched, sealed = _verify_completion(
            self._pins, self._profile, receipt, accepted, terminal, settlement, completion, window,
            preconfirm, now, prepared.held.intent, transfer,
        )
        with self._guards():
            self._current()
            _require(self._state.settlement is settlement and self._sealed is None)
            self._sealed = sealed
        return matched, settlement

    def _pull(self, settlement: _Settlement) -> None:
        """Read current authority and durable accounting once, under both guards, before the next effect."""
        sealed = self._sealed
        _require(type(sealed) is _Sealed)
        self._ordinal += 1
        ordinal = self._ordinal
        try:
            before = self._checkpoint()
            self._observing = True
            try:
                observed = self._pins.observe_submission(ordinal)
            finally:
                if self._same_actor():
                    self._observing = False
            after = self._checkpoint()
            _require(self._sealed is sealed)
            authority = self._state.authority
            _require(authority == self._pins.expected)
            _verify_observation(observed, ordinal, authority, settlement, sealed, before, after)
        except BaseException:
            # A missing, stale, malformed or throwing read ends delivery like a failed guard.
            if self._same_actor():
                self._poison()
            raise

    def _check_submission(
        self, stream: _Socket, settlement: _Settlement, *, consumed: bool, final: bool = False,
    ) -> None:
        self._current()
        state = self._state
        _require(state.consumed is consumed and state.settlement is settlement)
        stream.check(final=final)
        self._pull(settlement)
        self._current()
        state = self._state
        _require(state.consumed is consumed and state.settlement is settlement)
        stream.identity()

    def _send_slice(
        self, stream: _Socket, settlement: _Settlement, remaining: bytes,
    ) -> int:
        with self._guards():
            self._check_submission(stream, settlement, consumed=True)
            self._state = replace(self._state, disposition=_Disposition.POSSIBLE_PREFIX)
            try:
                count = stream.send(remaining)
            except BlockingIOError:
                return 0
            self._check_actor()
            _require(type(count) is int and 0 < count <= len(remaining))
            return count

    def _submit_original(self, stream: _Socket, wire: bytes, settlement: _Settlement) -> _Submitted:
        with self._guards():
            self._check_submission(stream, settlement, consumed=False)
            self._state = replace(self._state, consumed=True)

        expected = sha256(wire).hexdigest()
        sent = sha256()
        offset = 0
        while offset < len(wire):
            self._checkpoint()
            stream.wait_write(self._checkpoint)
            count = self._send_slice(stream, settlement, wire[offset:])
            sent.update(wire[offset:offset + count])
            offset += count
        with self._guards():
            self._check_submission(stream, settlement, consumed=True, final=True)
            _require(offset == len(wire) and sent.hexdigest() == expected)
            submitted = _Submitted(
                self._pins.expected.operation, settlement.transfer_commitment,
                self._sealed.run.evidence.witness_commit, self._pins.cookie, self._pins.peer_port,
                offset, expected,
            )
            self._state = replace(self._state, disposition=_Disposition.SUBMITTED)
            return submitted

    def _run(self, peer) -> _Submitted:
        pins = self._pins
        ready = _check_ready(pins)
        self._last_sample = ready.sample
        self._claim()
        self._checkpoint()
        stream = _Socket(peer, pins, self._profile.frame_limit)
        frame = stream.read(self._checkpoint)
        self._checkpoint()
        transfer = _transfer(pins, frame)
        prepared = self._prepare(stream, frame, transfer)
        receipt, accepted = self._write(stream, ready, frame, prepared)
        matched, settlement = self._complete(receipt, accepted, prepared, transfer)
        wire = _render(self._profile, pins.expected.binding.model, matched)
        return self._submit_original(stream, wire, settlement)

    def run(self, peer) -> _Submitted:
        self._begin()
        finished = interrupted = False
        try:
            submitted = self._run(peer)
            finished = True
        except dispatch._FirstWriteUncertain:
            raise
        except Exception:
            pass
        except BaseException:
            interrupted = True
            raise
        finally:
            self._cleanup(finished, interrupted)
        if finished:
            return submitted
        raise ProviderIntegrityError(_REFUSAL) from None

    def _cleanup(self, finished: bool, interrupted: bool = False) -> None:
        if not self._same_actor():
            return
        try:
            self._finish()
        except BaseException as error:
            self._poison()
            # An earlier interruption keeps propagating. A cleanup interruption is never masked,
            # while an ordinary cleanup fault after a failure keeps the refusal or uncertainty.
            if not interrupted and (finished or not isinstance(error, Exception)):
                raise
        finally:
            self._running = False


@dataclass(frozen=True, slots=True, repr=False)
class _RouteLoan(_Redacted):
    """The lifecycle owner keeps custody of the worker and peer through response consumption."""

    pins: _Pins
    ports: _Ports
    current: _Authority
    peer: socket.socket


@dataclass(frozen=True, slots=True, repr=False)
class _RoutePorts(_Redacted):
    display: Callable[[composer._Display], composer._DisplayAck]
    edit: Callable[[], composer._Replace | composer._Paste]
    show_draft: Callable[[composer._DraftRender], composer._DraftAck]
    enter: Callable[[], composer._Enter]
    cutover: Callable[[dispatch._FirstDispatch], _RouteLoan]


def _check_pick(collected, held, proposal, approved, pins, instance):
    dispatch._validate_pins(pins)
    display = pins.composer_pins.cutoff
    cutoff = pins.cutoff
    _require((display.domain, display.boot_id, display.resume_epoch)
             == (cutoff.domain, cutoff.boot_id, cutoff.resume_epoch))
    selected = _bind_picker_proposal(
        collected, held=held, proposal=proposal, approved=approved,
        proposal_epoch=pins.composer_pins.proposal_epoch,
    )
    _require(selected == pins.selection)
    # Only the opening owner has the current instance. A catalog row alone
    # cannot establish the authentication mode of its configured subscription.
    _require(type(instance) is DiscoveryInstance and instance.enabled is True)
    _require(type(instance.kind) is str and instance.kind == selected.target.kind
             and type(instance.label) is str and instance.label == selected.target.label)
    _require(type(instance.auth_mode) is str and instance.auth_mode == "subscription")


@contextmanager
def _route_lifetime(close):
    """Preserve a primary interruption, and never turn a cleanup failure into success."""
    try:
        yield
    except BaseException as primary:
        try:
            close()
        except BaseException as error:
            if isinstance(primary, Exception) and not isinstance(error, Exception):
                raise
        raise
    else:
        close()


def _compose_initial(job, collected, held, owner, opening, pins, ports):
    session = composer._open_composer(
        collected, held=held, selection=pins.selection, owner=owner,
        pins=pins.composer_pins, opening=opening,
    )

    def close():
        if owner._same_owner():
            session.close(owner)

    with _route_lifetime(close):
        session.arm(owner, ports.display(session.display(owner)))
        draft = session.edit(owner, ports.edit())
        session.ack_draft(owner, ports.show_draft(draft))
        session.enter(owner, ports.enter())
        job.start(session, owner, pins=pins, collected=collected, held=held)


def _validate_loan(job, started, loan):
    _require(type(loan) is _RouteLoan and type(loan.peer) is socket.socket)
    pins = loan.pins
    _require(type(pins) is _Pins and pins.dispatch is job and pins.first_pins is started.pins)
    # Check the original complete and observation ports before wrapping either.
    _validate_pins(pins, loan.ports, loan.current)
    request._validate_submission(started.submission, pins.approval)
    job._returned()
    _require(job._state is started and not job._active and job._violations == 0)
    _require(not pins.stop.is_set())
    # Construction commits us to guarded cleanup. A busy loan still belongs
    # entirely to the parent and must not be acquired, stopped or invalidated.
    _require(not any(lock.locked() for lock in (pins.outer_guard, pins.grant_fence, pins.canonical_guard)))


def _deliver_loan(job, loan):
    pins = loan.pins

    def complete(receipt, window):
        outcome = loan.ports.complete(receipt, window)
        _require(type(outcome) is tuple and len(outcome) == 2)
        decision, completion = outcome
        _require(type(decision) is _Settlement and type(completion) is _Completion)
        delivery._settle(decision)
        return completion

    adapted = replace(loan.ports, complete=complete)
    delivery = _InitialWorkerDelivery(pins, adapted, loan.current)
    interrupted = False
    try:
        job.ready(approval=pins.approval.approval, prepared=pins.prepared, target=pins.target,
                  transfer_id=pins.transfer_id, grant=pins.grant, ref=pins.ref)
        return delivery.run(loan.peer)
    except BaseException as error:
        interrupted = not isinstance(error, Exception)
        raise
    finally:
        try:
            # _begin sets both flags before run enters its own cleanup region.
            # A completed cleanup leaves only _used set.
            if not delivery._used or delivery._running:
                delivery._cleanup(False, interrupted=interrupted)
        finally:
            del delivery  # Break the callback cycle without retaining the loan.


def _run_initial_text_route(
    *, collected, held, proposal, approved, owner, opening, first_pins, instance,
    require_current, ports: _RoutePorts,
) -> _Submitted:
    """Consume one protected opening and submit one reply under the caller's lifecycle fence.

    The owner supplies an independent current instance and keeps all cutover
    resources until their disposition is known, including on ambiguous returns.
    A successful result proves local submission only.
    """
    try:
        _require(type(owner) is composer._Owner and owner._same_owner() and not owner._active)
        _require(type(ports) is _RoutePorts and all(callable(port) for port in (
            ports.display, ports.edit, ports.show_draft, ports.enter, ports.cutover, require_current,
        )))
        _check_pick(collected, held, proposal, approved, first_pins, instance)
        job = dispatch._FirstDispatch(require_current=require_current)

        def close_started():
            if job._same_owner() and type(job._state) is dispatch._Started:
                job.close()

        with _route_lifetime(close_started):
            _compose_initial(job, collected, held, owner, opening, first_pins, ports)
            job._returned()
            started = job._state
            _require(type(started) is dispatch._Started and started.pins is first_pins)
            _require(started.submission.draft.prompt == _PROMPT)
            loan = ports.cutover(job)
            _validate_loan(job, started, loan)
            return _deliver_loan(job, loan)
    except dispatch._FirstWriteUncertain:
        raise
    except Exception:
        pass
    raise ProviderIntegrityError(_REFUSAL) from None
