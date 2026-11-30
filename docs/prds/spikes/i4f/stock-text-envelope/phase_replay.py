"""Deterministic, memory-backed phase-control and prompt witness replay.

The fixture separately supplies the launch context, samples and clock proofs,
matched flow observations and expected shutdown digest. This module opens no
descriptors and does not establish the provenance of fixture inputs.
"""

from contextlib import contextmanager
from dataclasses import asdict, dataclass
from enum import Enum, auto
from hmac import compare_digest

from phase_control import (
    SUBMIT_BYTE, Body, Context, Export, Operation, ProtocolError, decode, encode,
    frame_size, refuse, require, uint64, valid_digest,
)
from submit_witness import (
    DELIVERY_DEADLINE_NS, EXPECTED_FLOWS, ClockSample, FlowObservation, SubmitBarrier,
    SubmitWrite, WitnessError,
)


class Role(Enum):
    CONTROLLER = auto()
    OBSERVER = auto()


_SENDERS = {
    Operation.ARM: Role.CONTROLLER,
    Operation.ARMED: Role.OBSERVER,
    Operation.SUBMIT: Role.CONTROLLER,
    Operation.COMMITTED: Role.OBSERVER,
    Operation.EXPORT: Role.CONTROLLER,
    Operation.EXPORT_ACK: Role.OBSERVER,
}
_FINAL_MESSAGES = (Operation.EXPORT, Operation.EXPORT_ACK)


def _ordered(*samples: ClockSample) -> bool:
    return all(earlier.precedes(later) for earlier, later in zip(samples, samples[1:]))


def _local_sample(sample: ClockSample, now: int) -> ClockSample:
    require(type(sample) is ClockSample and sample.monotonic_ns == now
            and uint64(sample.realtime_before_ns) and uint64(sample.realtime_after_ns),
            "missing or invalid local clock sample")
    return sample


@dataclass(frozen=True, slots=True)
class AcceptReceipt:
    token: str
    realtime_ns: int
    monotonic_ns: int


@dataclass(frozen=True, slots=True)
class ProofReceipt:
    flow: FlowObservation
    observed_ns: int


@dataclass(frozen=True, slots=True)
class PhaseReceipt:
    startup: ClockSample
    arm: ClockSample
    after_write: ClockSample
    submit_read: ClockSample
    committed_sent_ns: int
    committed_read: ClockSample
    export: ClockSample
    deadline_ns: int
    accepts: tuple[AcceptReceipt, ...]
    pending_tokens: tuple[str, ...]
    proofs: tuple[ProofReceipt, ...]
    qualified_ns: tuple[int, ...]


class Replay:
    """One offline exchange. A refused event prevents every later transition."""

    def __init__(self, context: Context, *, startup: ClockSample, deadline: int, shutdown_digest: bytes):
        require(type(context) is Context and type(startup) is ClockSample, "invalid replay context")
        require(uint64(startup.monotonic_ns) and uint64(deadline) and startup.monotonic_ns < deadline,
                "invalid generation deadline")
        _local_sample(startup, startup.monotonic_ns)
        require(valid_digest(shutdown_digest), "missing independent shutdown digest")
        self._context = context
        self._startup = startup
        self._deadline = deadline
        self._shutdown_digest = shutdown_digest
        self._now = startup.monotonic_ns
        self._barrier = SubmitBarrier(context.clock_scope, str(context.terminal), SUBMIT_BYTE)
        self._turn = Operation.ARM
        self._sent_frame = None
        self._bytes = bytearray()
        self._awaiting_eof = False
        self._failure = None
        self._observer_arm = None
        self._controller_arm = None
        self._armed_receipt = None
        self._local_write = None
        self._observed_write = None
        self._observer_receipt = None
        self._committed_sent_ns = None
        self._controller_receipt = None
        self._submit_continuity = False
        self._export = None
        self._accepts = {}
        self._pending_tokens = ()
        self._proofs = {}
        self._released = {}

    @property
    def ready_for_list_export(self) -> bool:
        return self._turn is None and self._failure is None

    @property
    def qualified_tokens(self) -> tuple[str, ...]:
        require(self._failure is None, self._failure)
        return tuple(token for token in self._accepts if token in self._released)

    def _check_time(self, now: int) -> None:
        require(uint64(now) and self._now <= now <= self._deadline, "invalid time or expired generation deadline")
        self._now = now
        if self._observer_arm is not None and self._observer_receipt is None:
            require(now - self._observer_arm.monotonic_ns <= DELIVERY_DEADLINE_NS,
                    "submit receipt deadline expired")
        if self._controller_arm is not None and self._controller_receipt is None:
            require(now - self._controller_arm.monotonic_ns <= 2 * DELIVERY_DEADLINE_NS,
                    "controller COMMITTED wait expired")
        if self._turn is Operation.COMMITTED and self._sent_frame is None:
            require(now - self._observer_receipt.monotonic_ns <= DELIVERY_DEADLINE_NS,
                    "COMMITTED send deadline expired")

    @contextmanager
    def _event(self, now: int):
        require(self._failure is None, self._failure)
        try:
            require(self._turn is not None, "event after completed exchange")
            self._check_time(now)
            yield
        except (ProtocolError, WitnessError) as error:
            self._failure = str(error)
            raise ProtocolError(self._failure) from None

    def tick(self, now: int) -> None:
        """Test a deadline without pretending the memory pipe delivered data."""
        with self._event(now):
            return

    def abort(self, now: int) -> None:
        """Record failed trusted input or loss of either fixture endpoint."""
        with self._event(now):
            refuse("phase-control endpoint or trusted event failed")

    def send(self, role: Role, operation: Operation, now: int, body: Body = None) -> bytes:
        with self._event(now):
            require(operation is self._turn and role is _SENDERS[self._turn] and self._sent_frame is None,
                    "wrong control send turn or role")
            frame = self._send_frame(operation, now, body)
            self._sent_frame = frame
            return frame

    def _send_frame(self, operation: Operation, now: int, body: Body) -> bytes:
        if operation is Operation.ARMED:
            require(body is None, "ARMED must use the observed arm sample")
            body = self._observer_arm
        elif operation is Operation.SUBMIT:
            return self._send_submit(now, body)
        elif operation is Operation.COMMITTED:
            require(body is None, "COMMITTED must use the original receipt sample")
            self._commit_pending()
            self._committed_sent_ns = now
            body = self._observer_receipt
        elif operation is Operation.EXPORT:
            require(type(body) is Export, "missing controller export proof")
            _local_sample(body.sample, now)
            require(self._controller_receipt.precedes(body.sample), "export does not follow controller receipt")
        return encode(self._context, operation, body)

    def _send_submit(self, now: int, write: SubmitWrite) -> bytes:
        frame = encode(self._context, Operation.SUBMIT, write)
        require(self._armed_receipt.precedes(write.before), "submit write began before verified ARMED receipt")
        require(write.before.precedes(write.after) and write.after.monotonic_ns <= now,
                "invalid local submit clock order")
        self._local_write = write
        return frame

    def receive(self, role: Role, chunk: bytes | None, now: int, *, sample: ClockSample | None = None,
                continuous: bool | None = None) -> None:
        """Supply bytes, EOF (b''), or would-block (None) from the memory pipe.

        ARMED, SUBMIT and COMMITTED take an independently sampled receipt
        and continuity proof on the completed read.
        """
        with self._event(now):
            sender = _SENDERS[self._turn]
            require(role is (Role.OBSERVER if sender is Role.CONTROLLER else Role.CONTROLLER) and self._sent_frame is not None,
                    "wrong control receive turn or role")
            if self._awaiting_eof:
                self._receive_eof(chunk, sample, continuous)
            else:
                self._receive_frame(chunk, now, sample, continuous)

    def _receive_frame(self, chunk: bytes | None, now: int, sample: ClockSample | None,
                       continuous: bool | None) -> None:
        if chunk is not None:
            remaining = frame_size(self._turn) - len(self._bytes)
            require(type(chunk) is bytes and 0 < len(chunk) <= remaining, "invalid frame read or early EOF")
            self._bytes.extend(chunk)
        if len(self._bytes) != frame_size(self._turn):
            require(sample is None and continuous is None, "clock metadata without a complete frame")
            return
        frame = bytes(self._bytes)
        body = decode(self._context, self._turn, frame)
        require(frame == self._sent_frame, "complete control frame differs from current sender")
        self._accept_frame(body, now, sample, continuous)

    def _accept_frame(self, body: Body, now: int, sample: ClockSample | None, continuous: bool | None) -> None:
        if self._turn is Operation.ARM:
            self._accept_arm(sample, now, continuous)
        elif self._turn is Operation.ARMED:
            self._accept_armed(body, sample, now, continuous)
        elif self._turn is Operation.SUBMIT:
            self._accept_submit(body, sample, now, continuous)
        elif self._turn is Operation.COMMITTED:
            self._accept_committed(body, sample, now, continuous)
        else:
            require(sample is None and continuous is None, "unexpected control clock metadata")
            if self._turn is Operation.EXPORT:
                require(body.sample.monotonic_ns <= now, "EXPORT contains a future sample")
                self._export = body
        if self._turn in _FINAL_MESSAGES:
            self._awaiting_eof = True
        else:
            self._advance()

    def _accept_arm(self, sample: ClockSample | None, now: int, continuous: bool | None) -> None:
        require(continuous is None, "unexpected ARM clock metadata")
        arm = _local_sample(sample, now)
        require(self._startup.precedes(arm), "arm does not follow startup")
        self._barrier.arm(arm)
        self._observer_arm = arm

    def _accept_armed(self, arm: ClockSample, sample: ClockSample | None, now: int,
                      continuous: bool | None) -> None:
        receipt = _local_sample(sample, now)
        require(continuous is True and arm.precedes(receipt), "invalid controller ARMED clock order or continuity")
        self._controller_arm = arm
        self._armed_receipt = receipt

    def _accept_submit(self, write: SubmitWrite, sample: ClockSample | None, now: int, continuous: bool) -> None:
        receipt = _local_sample(sample, now)
        require(continuous is True and _ordered(self._observer_arm, write.before, write.after, receipt),
                "invalid observer submit clock order or continuity")
        self._observed_write = write
        self._observer_receipt = receipt
        self._submit_continuity = continuous
        self._pending_tokens = tuple(self._accepts)

    def _accept_committed(self, receipt: ClockSample, sample: ClockSample | None, now: int,
                          continuous: bool) -> None:
        local = _local_sample(sample, now)
        write = self._local_write
        require(continuous is True
                and _ordered(self._controller_arm, self._armed_receipt, write.before, write.after, receipt, local),
                "invalid controller submit clock order or continuity")
        require(receipt.monotonic_ns - self._controller_arm.monotonic_ns <= DELIVERY_DEADLINE_NS,
                "controller rejected submit receipt deadline")
        require(local.monotonic_ns - receipt.monotonic_ns <= DELIVERY_DEADLINE_NS,
                "COMMITTED receipt deadline expired")
        self._controller_receipt = local

    def _receive_eof(self, chunk: bytes | None, sample: ClockSample | None, continuous: bool | None) -> None:
        require(sample is None, "unexpected EOF clock metadata")
        if chunk is None:
            require(continuous is None, "clock proof without EOF")
            return
        require(type(chunk) is bytes and not chunk, "trailing bytes after final control frame")
        if self._turn is Operation.EXPORT:
            self._finish_export(continuous)
        else:
            require(continuous is None, "unexpected EXPORT_ACK clock metadata")
        self._advance()

    def _advance(self) -> None:
        self._turn = None if self._turn is Operation.EXPORT_ACK else Operation(self._turn + 1)
        self._bytes.clear()
        self._sent_frame = None
        self._awaiting_eof = False

    def _prompt_open(self) -> bool:
        return self._observer_arm is not None and (
            self._turn < Operation.EXPORT or (self._turn is Operation.EXPORT and self._sent_frame is None)
        )

    def accept(self, token: str, accepted_realtime_ns: int, now: int) -> None:
        """Record the real accept position before its attributed flow proof arrives."""
        with self._event(now):
            require(self._prompt_open(),
                    "accept outside the prompt barrier")
            require(type(token) is str and token and token not in self._accepts and uint64(accepted_realtime_ns),
                    "invalid or duplicate accepted flow")
            require(len(self._accepts) < EXPECTED_FLOWS, "accepted flow buffer overflow")
            self._accepts[token] = AcceptReceipt(token, accepted_realtime_ns, now)

    def observe(self, flow: FlowObservation, now: int) -> None:
        """Supply separately attributed connect and first-SYN evidence for one accept."""
        with self._event(now):
            require(self._prompt_open() and type(flow) is FlowObservation
                    and type(flow.token) is str and flow.token in self._accepts and flow.token not in self._proofs,
                    "unmatched or duplicate flow proof")
            self._proofs[flow.token] = ProofReceipt(flow, now)
            if self._turn > Operation.COMMITTED or (self._turn is Operation.COMMITTED and self._sent_frame is not None):
                self._release(flow)

    def _release(self, flow: FlowObservation) -> None:
        self._barrier.observe(flow)
        self._qualify(flow.token)

    def _qualify(self, token: str) -> None:
        require(self._observed_write.after.realtime_after_ns < self._accepts[token].realtime_ns,
                "accept not strictly after trusted submit")
        self._released[token] = self._now

    def _commit_pending(self) -> None:
        require(all(token in self._proofs for token in self._pending_tokens), "pending accept lacks attributed proof")
        for token in self._pending_tokens:
            self._barrier.observe(self._proofs[token].flow)
        released = self._barrier.commit(self._observed_write, self._observer_receipt,
                                        clock_continuous=self._submit_continuity)
        for flow in released:
            self._qualify(flow.token)
        for token, proof in self._proofs.items():
            if token not in self._released:
                self._release(proof.flow)

    def _finish_export(self, continuous: bool) -> None:
        export = self._export
        require(compare_digest(export.shutdown_digest, self._shutdown_digest), "shutdown digest mismatch")
        self._barrier.finish(export.sample, clock_continuous=continuous)
        require(all(accept.realtime_ns < export.sample.realtime_before_ns for accept in self._accepts.values()),
                "accept not strictly before export")

    def phase_receipt(self) -> PhaseReceipt:
        """Return the original replay observations only after both EOF gates."""
        require(self.ready_for_list_export, self._failure or "exchange has not completed")
        return PhaseReceipt(
            self._startup, self._observer_arm, self._observed_write.after, self._observer_receipt,
            self._committed_sent_ns, self._controller_receipt, self._export.sample, self._deadline,
            tuple(self._accepts.values()), self._pending_tokens,
            tuple(self._proofs[token] for token in self._accepts),
            tuple(self._released[token] for token in self._accepts),
        )

    def report(self) -> dict:
        """Project archive-shaped phase and accept evidence after both EOF gates."""
        require(self.ready_for_list_export, self._failure or "exchange has not completed")
        markers = (("startup", self._startup), ("prompt-submitted", self._observed_write.after),
                   ("export-only", self._export.sample))
        return {
            "phase_events": [{"phase": phase, **asdict(sample)} for phase, sample in markers],
            "records": [
                {"ordinal": ordinal, "phase": "prompt-submitted", "accepted_realtime_ns": accept.realtime_ns}
                for ordinal, accept in enumerate(self._accepts.values(), 1)
            ],
            "barrier": {
                "armed_receipt": asdict(self._armed_receipt),
                "before": asdict(self._observed_write.before),
                "observer_receipt": asdict(self._observer_receipt),
                "controller_receipt": asdict(self._controller_receipt),
            },
        }
