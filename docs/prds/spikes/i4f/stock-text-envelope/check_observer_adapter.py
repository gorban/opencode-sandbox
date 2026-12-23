"""Exercise the observer adapter with synthetic, independently supplied events."""

from dataclasses import replace
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from uuid import UUID

# Load the shared fixture serializer from this same source tree.
sys.path.insert(0, str(Path(__file__).resolve().parents[5] / "tests/e2e"))

from observer_adapter import (
    Accept, AcceptRef, Attribution, Classified, CommittedEvent, Completion,
    Continuity, Dispatch, EventClock, Listener, ObserverAdapter, PeerEOF, Reply, ReplyWrite,
)
from phase_control import Context, Export, Operation, ProtocolError, decode
from phase_replay import AcceptReceipt, Replay, Role
from reconcile_phase import AttributedFlow, FlowBoundary, FlowIdentity, PhaseBoundaries
from submit_witness import ClockSample, FlowObservation, RealtimeInterval, SubmitWrite


MS = 1_000_000
CONTEXT = Context(UUID(int=1), UUID(int=2), 3, 4, UUID(int=5))
OTHER = replace(CONTEXT, generation=UUID(int=9))
FAILURE_REASON = "synthetic observer generation refused"
FAILURE = f"^{FAILURE_REASON}$"
SHUTDOWN = b"s" * 32


def sample(ms, *, mono=None, width=100):
    tick = ms * MS
    return ClockSample(tick, tick if mono is None else mono * MS, tick + width)


def clock(ms, **kwargs):
    return EventClock(CONTEXT.clock_scope, sample(ms, **kwargs), True)


def digest(data):
    return sha256(data).hexdigest()


def attribution(flow):
    return Attribution(flow.identity, flow.connect, flow.first_syn, flow.handshake, flow.event_ids,
                       flow.proof, flow.proof_event_ids)


class ShortSink(BytesIO):
    def write(self, value):
        return super().write(value[:-1])


class AlteredSink(BytesIO):
    def write(self, value):
        return super().write(bytes([value[0] ^ 1]) + value[1:])


class Fixture:
    def __init__(self, *, swap=False, deadline=sample(800)):
        self.deadline = deadline
        self.phase = PhaseBoundaries(*map(sample, (10, 100, 210, 300, 360, 400, 560, 600)))
        self.context = CONTEXT
        listener = Listener(self.context, "fixture-network", "fixture-listener")
        self.adapter = ObserverAdapter(self.context, listener, startup=self.phase.startup, deadline=deadline,
                                       shutdown_digest=SHUTDOWN)
        self.replay = self.adapter.replay
        self.accepts = tuple(self.make_accept(listener, ordinal, at)
                             for ordinal, at in enumerate((250, 440), 1))
        classes = ("turn", "title") if swap else ("title", "turn")
        self.classes = tuple(Classified(accept.ref, name, 1, digest(b"h"), 0, digest(b""))
                             for accept, name in zip(self.accepts, classes, strict=True))
        self.flows = (
            self.make_flow(0, 220, 230, 240, 320, 380, 385),
            self.make_flow(1, 410, 420, 430, 455, 480, 485),
        )
        self.committed = CommittedEvent(CONTEXT, Role.OBSERVER, Operation.COMMITTED, clock(360))
        self.continuity = Continuity(CONTEXT.clock_scope, True)
        self.sinks = []
        self.role_outputs = []
        self.projection = None
        self.report_calls = 0
        self.list_export_calls = 0
        self.failure = None

    def _close_memory(self):
        for sink in self.sinks:
            sink.close()
        self.sinks.clear()
        self.role_outputs.clear()

    def deliver(self, action, *args, **kwargs):
        if self.failure is not None:
            raise ProtocolError(self.failure)
        try:
            result = action(*args, **kwargs)
        except ProtocolError:
            self.failure = FAILURE_REASON
            self.projection = None
            self._close_memory()
            self.accepts = self.flows = self.classes = ()
            raise
        if type(result) in (Dispatch, Reply):
            self.role_outputs.append(result)
        return result

    def _write(self, expected, sink):
        self.sinks.append(sink)
        written = sink.write(expected)
        observed = sink.getvalue()
        return written, observed, digest(observed)

    @staticmethod
    def make_accept(listener, ordinal, tick):
        token = f"accept-{ordinal}"
        at = clock(tick)
        return Accept(AcceptRef(listener, token, ordinal), "192.0.2.5", 10000 + ordinal,
                      AcceptReceipt(token, at.at.realtime_before_ns + 40, at.at.monotonic_ns), at)

    def make_flow(self, index, connect, syn, handshake, proof, reply, payload):
        accept = self.accepts[index]
        identity = FlowIdentity(accept.ref.ordinal, accept.ref.token, f"outbound-{index}")
        events = tuple(f"{name}-{index}" for name in ("connect", "bind", "syn"))
        return AttributedFlow(identity, sample(connect), sample(syn), sample(handshake), events,
                              FlowBoundary(identity, sample(proof)), events,
                              FlowBoundary(identity, sample(reply)), sample(payload))

    def exchange(self, sender, operation, start, end, body=None, **kwargs):
        receiver = Role.OBSERVER if sender is Role.CONTROLLER else Role.CONTROLLER
        frame = self.deliver(self.replay.send, sender, operation, sample(start).monotonic_ns, body)
        self.deliver(self.replay.receive, receiver, frame, sample(end).monotonic_ns, **kwargs)
        return frame

    def through_submit(self, *, record=None, terminal=None):
        self.exchange(Role.CONTROLLER, Operation.ARM, 20, 100, sample=self.phase.arm)
        self.exchange(Role.OBSERVER, Operation.ARMED, 110, 120, sample=sample(120), continuous=True)
        write = SubmitWrite(self.context.clock_scope, str(terminal or self.context.terminal), b"\r", 1,
                            sample(200), self.phase.after_write)
        submit = self.deliver(self.replay.send, Role.CONTROLLER, Operation.SUBMIT, sample(215).monotonic_ns, write)
        self.deliver(record or self.adapter.record_accept, self.accepts[0])
        self.deliver(self.replay.receive, Role.OBSERVER, submit, self.phase.submit_read.monotonic_ns,
                     sample=self.phase.submit_read, continuous=True)

    def proof(self, index):
        flow = self.flows[index]
        connect = RealtimeInterval(flow.connect.realtime_before_ns, flow.connect.realtime_after_ns)
        syn = RealtimeInterval(flow.first_syn.realtime_before_ns, flow.first_syn.realtime_after_ns)
        return FlowObservation(CONTEXT.clock_scope, self.accepts[index].ref.token, connect, syn)

    def observe(self, index, *, proof=None, observation_clock=None):
        self.deliver(self.adapter.observe, self.accepts[index].ref, attribution(self.flows[index]),
                     proof or self.proof(index), observation_clock or clock((330, 460)[index]))

    def dispatch(self):
        self.through_submit()
        self.observe(0)
        return self.deliver(self.adapter.dispatch_committed, self.committed)

    def completion(self, dispatch, sink=None):
        written, observed, checksum = self._write(dispatch.frame, BytesIO() if sink is None else sink)
        completed = Completion(replace(self.committed, clock=clock(370)), written, observed, checksum)
        self.role_outputs.append(completed)
        return completed

    def full_send(self):
        dispatch = self.dispatch()
        completion = self.completion(dispatch)
        self.deliver(self.adapter.record_committed_send, dispatch, completion)
        return dispatch, completion

    def prepare(self, index, *, accept=None, classified=None, flow=None):
        return self.deliver(self.adapter.prepare, accept or self.accepts[index],
                            flow or attribution(self.flows[index]), classified or self.classes[index])

    def close_records(self, reply, index, *, sink=None, incoming=b""):
        written, _, checksum = self._write(reply.sse, BytesIO() if sink is None else sink)
        peer = BytesIO(incoming)
        self.sinks.append(peer)
        write = ReplyWrite(reply.ref, clock((380, 480)[index]), written, checksum)
        eof = PeerEOF(reply.ref, clock((390, 500)[index]), len(peer.read(1)))
        self.role_outputs.extend((write, eof))
        return write, eof

    def full_turns(self):
        self.full_send()
        self.deliver(self.adapter.complete, *self.close_records(self.prepare(0), 0))
        self.deliver(self.adapter.deliver_committed, clock(400))
        self.deliver(self.adapter.record_accept, self.accepts[1])
        self.observe(1)
        self.deliver(self.adapter.complete, *self.close_records(self.prepare(1), 1))

    def replay_export(self, *, eofs=2, export=None):
        self.exchange(Role.CONTROLLER, Operation.EXPORT, 600, 620, Export(export or self.phase.export, SHUTDOWN))
        if eofs >= 1:
            self.deliver(self.replay.receive, Role.OBSERVER, b"", sample(630).monotonic_ns, continuous=True)
            self.exchange(Role.OBSERVER, Operation.EXPORT_ACK, 640, 650)
        if eofs == 2:
            self.deliver(self.replay.receive, Role.CONTROLLER, b"", sample(680).monotonic_ns)

    def finish(self, **kwargs):
        args = {"phase": self.phase, "continuity": self.continuity, "pending": (1,), "flows": self.flows}
        projection = self.deliver(self.adapter.finish, **(args | kwargs))
        self.projection = projection
        self._report_stub(projection)
        self._list_export_stub(projection)
        self._close_memory()
        return projection

    def _report_stub(self, projection):
        assert projection is self.projection and projection is not None
        self.report_calls += 1

    def _list_export_stub(self, projection):
        assert projection is self.projection and projection is not None
        self.list_export_calls += 1


class ObserverAdapterTests(unittest.TestCase):
    def refuses(self, fixture, call, *args, **kwargs):
        buffers = tuple(fixture.sinks)
        with self.assertRaisesRegex(ProtocolError, FAILURE):
            fixture.deliver(call, *args, **kwargs)
        with self.assertRaisesRegex(ProtocolError, FAILURE):
            fixture.adapter.prepare(None, None, None)
        self.assertEqual(fixture.failure, FAILURE_REASON)
        self.assertIsNone(fixture.projection)
        self.assertEqual(fixture.report_calls, 0)
        self.assertEqual(fixture.list_export_calls, 0)
        self.assertTrue(all(sink.closed for sink in buffers))
        for value in (fixture.sinks, fixture.role_outputs, fixture.accepts, fixture.flows, fixture.classes):
            self.assertFalse(value)
        for name in ("_accepts", "_flows", "_proofs", "_qualified", "_prepared", "_completed", "_dispatch",
                     "_completion", "_submit_read", "_controller_read", "_export"):
            self.assertFalse(getattr(fixture.adapter, name))

    def test_two_class_orders_and_withholding_gates(self):
        response_digests = {
            "title": "3be6af3cad34e769faf1472242ea5874adfa8c189e743dd2c7cd81a3774ed72f",
            "turn": "73d178255174d33bff518145d0335121c32e456225b8a209c7b771257b4b5b6f",
        }
        for swap in (False, True):
            with self.subTest(swap=swap):
                f = Fixture(swap=swap)
                f.through_submit()
                f.observe(0)
                self.assertIsNone(f.prepare(0))
                dispatch = f.deliver(f.adapter.dispatch_committed, f.committed)
                self.assertEqual(f.replay.qualified_tokens, ("accept-1",))
                self.assertIsNone(f.prepare(0))
                self.assertEqual(len(dispatch.frame), 84)
                self.assertEqual(dispatch.digest, digest(dispatch.frame))
                self.assertEqual(decode(CONTEXT, Operation.COMMITTED, dispatch.frame), f.phase.submit_read)
                completion = f.completion(dispatch)
                self.assertEqual(completion.sink, dispatch.frame)
                self.assertIsNot(completion.sink, dispatch.frame)
                f.deliver(f.adapter.record_committed_send, dispatch, completion)
                first = f.prepare(0)
                self.assertEqual(first.digest, response_digests[first.classification])
                self.assertEqual(first.byte_count, len(first.sse))
                write, eof = f.close_records(first, 0)
                self.assertEqual(eof.read, 0)
                self.assertEqual(f.sinks[-2].getvalue(), first.sse)
                f.deliver(f.adapter.complete, write, eof)
                self.assertTrue(eof.clock.at.precedes(f.phase.committed_read))
                with patch.object(f.replay, "receive", wraps=f.replay.receive) as receive:
                    f.deliver(f.adapter.deliver_committed, clock(400))
                self.assertIs(receive.call_args.args[1], completion.sink)
                f.deliver(f.adapter.record_accept, f.accepts[1])
                self.assertIsNone(f.prepare(1))
                f.observe(1)
                second = f.prepare(1)
                self.assertEqual(second.digest, response_digests[second.classification])
                self.assertEqual(second.digest, digest(second.sse))
                for reply in (first, second):
                    self.assertNotIn(b"function_call", reply.sse)
                f.deliver(f.adapter.complete, *f.close_records(second, 1))
                f.deliver(f.adapter.begin_export, clock(600))
                self.assertFalse(f.replay.ready_for_list_export)
                f.replay_export()
                result = f.finish()
                self.assertEqual(set(result), {"phase_events", "records"})
                for event, phase, at in zip(result["phase_events"], ("startup", "prompt-submitted", "export-only"),
                                            (f.phase.startup, f.phase.after_write, f.phase.export), strict=True):
                    self.assertEqual(dict(event), {
                        "phase": phase, "realtime_before_ns": at.realtime_before_ns,
                        "monotonic_ns": at.monotonic_ns, "realtime_after_ns": at.realtime_after_ns,
                    })
                for record, accept, request in zip(result["records"], f.accepts, f.classes, strict=True):
                    self.assertEqual(dict(record), {
                        "phase": "prompt-submitted", "ordinal": accept.ref.ordinal, "peer_address": "192.0.2.5",
                        "peer_port": accept.peer_port, "accepted_realtime_ns": accept.receipt.realtime_ns,
                        "class": request.classification, "head_bytes": 1, "body_bytes": 0,
                        "head_sha256": digest(b"h"), "body_sha256": digest(b""), "outcome": "peer-eof",
                    })
                with self.assertRaises(TypeError):
                    result["records"][0]["outcome"] = "changed"
                self.assertEqual((f.report_calls, f.list_export_calls), (1, 1))
                self.assertFalse(f.sinks)
                self.assertFalse(f.role_outputs)
                with self.assertRaisesRegex(ProtocolError, FAILURE):
                    f.finish()
                self.assertEqual((f.report_calls, f.list_export_calls), (1, 1))

    def test_context_binding_includes_a_terminal_only_mismatch(self):
        other_terminal = replace(CONTEXT, terminal=UUID(int=9))
        self.assertEqual(other_terminal.clock_scope, CONTEXT.clock_scope)
        for context in (OTHER, other_terminal):
            with self.subTest(context=context):
                f = Fixture()
                ref = f.accepts[0].ref
                foreign_listener = replace(ref.listener, context=context)
                with self.assertRaisesRegex(ProtocolError, FAILURE):
                    ObserverAdapter(CONTEXT, foreign_listener, startup=f.phase.startup,
                                    deadline=f.deadline, shutdown_digest=SHUTDOWN)
                f.full_send()
                foreign_accept = replace(f.accepts[0], ref=replace(ref, listener=foreign_listener))
                self.assertEqual(foreign_accept.ref.token, ref.token)
                self.refuses(f, f.prepare, 0, accept=foreign_accept)

    def test_foreign_terminal_replay_and_submit_cannot_replace_bound_subject(self):
        f = Fixture()
        foreign_context = replace(CONTEXT, terminal=UUID(int=9))
        self.assertEqual(foreign_context.clock_scope, CONTEXT.clock_scope)
        foreign_replay = Replay(foreign_context, startup=f.phase.startup, deadline=f.deadline.monotonic_ns,
                                shutdown_digest=SHUTDOWN)
        listener = f.accepts[0].ref.listener
        with self.assertRaisesRegex(ProtocolError, FAILURE):
            ObserverAdapter(foreign_replay, listener, startup=f.phase.startup, deadline=f.deadline,
                            shutdown_digest=SHUTDOWN)
        self.assertIs(f.adapter.replay, f.replay)
        with self.assertRaisesRegex(ProtocolError, "^wrong submit identity$"):
            f.through_submit(terminal=foreign_context.terminal)
        with self.assertRaisesRegex(ProtocolError, FAILURE):
            f.finish()
        self.assertEqual(f.failure, FAILURE_REASON)
        self.assertIsNone(f.projection)
        self.assertEqual((f.report_calls, f.list_export_calls), (0, 0))
        self.assertFalse(f.role_outputs)
        self.assertFalse(f.sinks)

    def test_cross_scope_attribution_with_same_token(self):
        f = Fixture()
        f.through_submit()
        bad = replace(f.proof(0), scope=OTHER.clock_scope)
        self.refuses(f, f.observe, 0, proof=bad)

    def test_original_realtime_or_monotonic_substitution(self):
        for field in ("realtime_ns", "monotonic_ns"):
            with self.subTest(field=field):
                f = Fixture()
                f.full_send()
                accept = f.accepts[0]
                changed = replace(accept.receipt, **{field: getattr(accept.receipt, field) + 1})
                altered_clock = accept.clock if field == "realtime_ns" else replace(
                    accept.clock, at=replace(accept.clock.at, monotonic_ns=changed.monotonic_ns))
                self.refuses(f, f.prepare, 0, accept=replace(accept, receipt=changed, clock=altered_clock))

    def test_reordered_or_third_accept(self):
        f = Fixture()
        with self.assertRaisesRegex(ProtocolError, FAILURE):
            f.through_submit(record=lambda _: f.deliver(f.adapter.record_accept, f.accepts[1]))
        f = Fixture()
        f.full_turns()
        third = f.make_accept(f.accepts[0].ref.listener, 3, 550)
        self.refuses(f, f.adapter.record_accept, third)

    def test_duplicate_lifetime_or_source_event(self):
        for reused_event in (False, True):
            with self.subTest(reused_event=reused_event):
                f = Fixture()
                f.full_send()
                f.deliver(f.adapter.deliver_committed, clock(400))
                f.deliver(f.adapter.record_accept, f.accepts[1])
                first, second = f.flows
                if reused_event:
                    events = (first.event_ids[0], *second.event_ids[1:])
                    second = replace(second, event_ids=events, proof_event_ids=events)
                else:
                    identity = replace(second.identity, lifetime=first.identity.lifetime)
                    second = replace(second, identity=identity, proof=replace(second.proof, identity=identity))
                f.flows = (first, second)
                self.refuses(f, f.observe, 1)

    def test_duplicate_class_or_accept_reservation(self):
        f = Fixture()
        f.full_send()
        f.prepare(0)
        self.refuses(f, f.prepare, 0)
        f = Fixture()
        f.full_send()
        f.prepare(0)
        f.deliver(f.adapter.deliver_committed, clock(400))
        f.deliver(f.adapter.record_accept, f.accepts[1])
        f.observe(1)
        self.refuses(f, f.prepare, 1, classified=replace(f.classes[1], classification=f.classes[0].classification))

    def test_invalid_classification_counts_or_digests(self):
        for values in ({"classification": "patch"}, {"head_bytes": 0}, {"head_bytes": 16385},
                       {"body_bytes": True}, {"body_bytes": 65537}, {"head_sha256": "a" * 63},
                       {"body_sha256": "A" * 64}):
            with self.subTest(values=values):
                f = Fixture()
                f.full_send()
                self.refuses(f, f.prepare, 0, classified=replace(f.classes[0], **values))

    def test_wrong_committed_sender_operation_or_phase(self):
        for values in ({"sender": Role.CONTROLLER}, {"operation": Operation.SUBMIT}, {"context": OTHER}):
            with self.subTest(values=values):
                f = Fixture()
                f.through_submit()
                f.observe(0)
                self.refuses(f, f.adapter.dispatch_committed, replace(f.committed, **values))
        f = Fixture()
        self.refuses(f, f.adapter.dispatch_committed, f.committed)

    def test_completion_without_dispatch_and_delivery_without_completion(self):
        f = Fixture()
        dispatch = f.dispatch()
        self.refuses(f, f.adapter.deliver_committed, clock(400))
        absent = Fixture()
        self.refuses(absent, absent.adapter.record_committed_send, dispatch, f.completion(dispatch))

    def test_committed_short_sink_is_refused(self):
        f = Fixture()
        dispatch = f.dispatch()
        sink = ShortSink()
        completion = f.completion(dispatch, sink)
        self.assertEqual(sink.getvalue(), dispatch.frame[:-1])
        self.assertEqual(completion.written, len(sink.getvalue()))
        self.refuses(f, f.adapter.record_committed_send, dispatch, completion)

    def test_committed_altered_sink_is_refused_at_full_length(self):
        f = Fixture()
        dispatch = f.dispatch()
        sink = AlteredSink()
        completion = f.completion(dispatch, sink)
        self.assertEqual(len(sink.getvalue()), len(dispatch.frame))
        self.assertNotEqual(sink.getvalue(), dispatch.frame)
        self.assertEqual(completion.digest, digest(sink.getvalue()))
        self.refuses(f, f.adapter.record_committed_send, dispatch, completion)

    def test_committed_failed_write_or_bad_digest_is_refused(self):
        for changes in ({"written": -1}, {"digest": digest(b"x")}):
            with self.subTest(changes=changes):
                f = Fixture()
                dispatch = f.dispatch()
                completion = replace(f.completion(dispatch), **changes)
                self.refuses(f, f.adapter.record_committed_send, dispatch, completion)

    def test_committed_substituted_dispatch_or_stale_completion_is_refused(self):
        for substitute_dispatch in (False, True):
            with self.subTest(substitute_dispatch=substitute_dispatch):
                f = Fixture()
                dispatch = f.dispatch()
                completion = f.completion(dispatch)
                if substitute_dispatch:
                    dispatch = replace(dispatch, event=replace(dispatch.event, clock=clock(361)))
                else:
                    completion = replace(completion, event=replace(completion.event, clock=clock(360)))
                self.refuses(f, f.adapter.record_committed_send, dispatch, completion)

    def test_committed_duplicate_write_is_refused(self):
        f = Fixture()
        dispatch, completion = f.full_send()
        self.refuses(f, f.adapter.record_committed_send, dispatch, completion)

    def test_mismatched_normalized_dispatch_realtime_or_monotonic(self):
        for sent in (sample(361, mono=360), sample(360, mono=361)):
            with self.subTest(sent=sent):
                f = Fixture()
                f.full_turns()
                f.deliver(f.adapter.begin_export, clock(600))
                f.replay_export()
                self.refuses(f, f.finish, phase=replace(f.phase, committed_sent=sent))

    def test_bypassed_public_qualification_time_cannot_supply_independent_bracket(self):
        f = Fixture()
        f.full_send()
        f.deliver(f.adapter.complete, *f.close_records(f.prepare(0), 0))
        f.deliver(f.adapter.deliver_committed, clock(400))
        f.deliver(f.adapter.record_accept, f.accepts[1])
        f.replay.observe(f.proof(1), sample(470).monotonic_ns)
        self.assertIn("accept-2", f.replay.qualified_tokens)
        self.assertIsNone(f.prepare(1))
        self.refuses(f, f.adapter.begin_export, clock(600))

    def _refuses_substituted_replay_receipt(self, *, realtime_offset, monotonic_offset):
        f = Fixture()
        original_accept = f.replay.accept

        def substituted_receipt(token, realtime, now):
            original_accept(token, realtime + realtime_offset, now + monotonic_offset)

        # The altered realtime remains in the original bracket. The
        # replay sees the same tokens and otherwise completes normally.
        with patch.object(f.replay, "accept", side_effect=substituted_receipt):
            f.full_turns()
        f.deliver(f.adapter.begin_export, clock(600))
        f.replay_export()
        self.assertTrue(f.replay.ready_for_list_export)
        self.refuses(f, f.finish)

    def test_replay_receipt_uses_exact_original_accept_values(self):
        with self.subTest(field="realtime"):
            self._refuses_substituted_replay_receipt(realtime_offset=1, monotonic_offset=0)
        with self.subTest(field="monotonic"):
            self._refuses_substituted_replay_receipt(realtime_offset=0, monotonic_offset=1)

    def test_replay_qualification_must_match_independent_invocation_sample(self):
        f = Fixture()
        original_observe = f.replay.observe

        def delayed_observe(observed, now):
            original_observe(observed, now + 1)

        with patch.object(f.replay, "observe", side_effect=delayed_observe):
            f.full_turns()
        f.deliver(f.adapter.begin_export, clock(600))
        f.replay_export()
        self.assertEqual(f.replay.phase_receipt().qualified_ns[1], sample(460).monotonic_ns + 1)
        self.refuses(f, f.finish)

    def test_pending_proof_delivery_cannot_overlap_dispatch_in_realtime(self):
        f = Fixture()
        f.through_submit()
        f.observe(0, observation_clock=clock(360, mono=330))
        self.refuses(f, f.adapter.dispatch_committed, f.committed)

    def test_reply_short_sink_is_refused(self):
        f = Fixture()
        f.full_send()
        reply = f.prepare(0)
        sink = ShortSink()
        write, eof = f.close_records(reply, 0, sink=sink)
        self.assertEqual(sink.getvalue(), reply.sse[:-1])
        self.assertEqual(write.written, len(sink.getvalue()))
        self.refuses(f, f.adapter.complete, write, eof)

    def test_reply_altered_sink_is_refused_at_full_length(self):
        f = Fixture()
        f.full_send()
        reply = f.prepare(0)
        sink = AlteredSink()
        write, eof = f.close_records(reply, 0, sink=sink)
        self.assertEqual(write.written, reply.byte_count)
        self.assertEqual(write.digest, digest(sink.getvalue()))
        self.assertNotEqual(write.digest, reply.digest)
        self.refuses(f, f.adapter.complete, write, eof)

    def test_peer_trailing_byte_is_refused_even_if_next_read_is_empty(self):
        f = Fixture()
        f.full_send()
        write, eof = f.close_records(f.prepare(0), 0, incoming=b"x")
        self.assertEqual(eof.read, 1)
        self.assertEqual(f.sinks[-1].read(1), b"")
        self.refuses(f, f.adapter.complete, write, eof)

    def test_missing_or_foreign_peer_eof_is_refused(self):
        for foreign in (False, True):
            with self.subTest(foreign=foreign):
                f = Fixture()
                f.full_send()
                write, eof = f.close_records(f.prepare(0), 0)
                invalid_eof = replace(eof, ref=f.accepts[1].ref) if foreign else None
                self.refuses(f, f.adapter.complete, write, invalid_eof)

    def test_repeated_peer_eof_is_refused(self):
        f = Fixture()
        f.full_send()
        write, eof = f.close_records(f.prepare(0), 0)
        f.deliver(f.adapter.complete, write, eof)
        self.refuses(f, f.adapter.complete, write, eof)

    def test_each_reply_prerequisite_is_independently_ordered(self):
        # The pending proof qualifies at dispatch. The later proof can be the
        # last prerequisite, and can disagree in either clock domain.
        for index, write_tick, mono in ((0, 370, 380), (0, 380, 370), (1, 460, 480), (1, 480, 460)):
            with self.subTest(index=index, write_tick=write_tick, mono=mono):
                f = Fixture()
                f.full_send()
                if index:
                    f.deliver(f.adapter.deliver_committed, clock(400))
                    f.deliver(f.adapter.record_accept, f.accepts[1])
                    f.observe(1)
                write, eof = f.close_records(f.prepare(index), index)
                self.refuses(f, f.adapter.complete, replace(write, clock=clock(write_tick, mono=mono)), eof)

    def test_eof_overlaps_write_in_either_domain(self):
        for bad in (clock(380, mono=390), clock(390, mono=380)):
            with self.subTest(bad=bad):
                f = Fixture()
                f.full_send()
                write, eof = f.close_records(f.prepare(0), 0)
                self.refuses(f, f.adapter.complete, write, replace(eof, clock=bad))

    def test_eof_or_reply_does_not_precede_export(self):
        for bad in (clock(500, mono=600), clock(600, mono=500), clock(479, mono=600), clock(600, mono=479)):
            with self.subTest(bad=bad):
                f = Fixture()
                f.full_turns()
                self.refuses(f, f.adapter.begin_export, bad)

    def test_expiry_in_either_domain(self):
        for bad in (clock(800, mono=700), clock(700, mono=801)):
            with self.subTest(bad=bad):
                f = Fixture()
                f.full_turns()
                self.refuses(f, f.adapter.begin_export, bad)

    def test_per_event_clock_scope_and_continuity(self):
        for bad in (replace(clock(370), continuous=False), replace(clock(370), scope=OTHER.clock_scope)):
            with self.subTest(bad=bad):
                f = Fixture()
                dispatch = f.dispatch()
                completion = f.completion(dispatch)
                self.refuses(f, f.adapter.record_committed_send, dispatch,
                             replace(completion, event=replace(completion.event, clock=bad)))

    def test_requires_both_replay_eofs_and_final_scope_continuity(self):
        for eofs in (0, 1, 2):
            with self.subTest(eofs=eofs):
                f = Fixture()
                f.full_turns()
                f.deliver(f.adapter.begin_export, clock(600))
                f.replay_export(eofs=eofs)
                self.refuses(f, f.finish, continuity=f.continuity if eofs < 2 else replace(
                    f.continuity, scope=OTHER.clock_scope))
        f = Fixture()
        f.full_turns()
        f.deliver(f.adapter.begin_export, clock(600))
        f.replay_export()
        self.refuses(f, f.finish, continuity=replace(f.continuity, through_final_eofs=False))

    def test_ready_replay_cannot_authorize_stubs_after_late_adapter_refusal(self):
        f = Fixture()
        f.full_turns()
        f.deliver(f.adapter.begin_export, clock(600))
        f.replay_export()
        self.assertTrue(f.replay.ready_for_list_export)
        raw_report = f.replay.report()
        self.assertEqual(len(raw_report["records"]), 2)
        buffers = tuple(f.sinks)
        self.assertEqual(len(buffers), 5)
        self.assertTrue(f.role_outputs)
        substituted = sample(299, mono=360)
        self.assertEqual(substituted.monotonic_ns, f.replay.phase_receipt().committed_sent_ns)
        self.assertFalse(f.phase.submit_read.precedes(substituted))
        phase = replace(f.phase, committed_sent=substituted)
        self.refuses(f, f.finish, phase=phase)
        self.refuses(f, f.finish)
        self.assertTrue(all(sink.closed for sink in buffers))
        self.assertTrue(f.replay.ready_for_list_export)
        self.assertEqual(f.replay.report(), raw_report)

    def test_prepare_and_complete_are_frozen_after_export(self):
        for completing in (False, True):
            with self.subTest(completing=completing):
                f = Fixture()
                f.full_turns()
                f.deliver(f.adapter.begin_export, clock(600))
                if completing:
                    write = ReplyWrite(f.accepts[0].ref, clock(610), 1, digest(b"x"))
                    eof = PeerEOF(write.ref, clock(620), 0)
                    self.refuses(f, f.adapter.complete, write, eof)
                else:
                    self.refuses(f, f.prepare, 0)

    def test_first_reply_independent_payload_and_export_receipt_parity(self):
        for kind in ("reply", "payload", "export"):
            with self.subTest(kind=kind):
                f = Fixture()
                f.full_turns()
                f.deliver(f.adapter.begin_export, clock(600))
                f.replay_export(export=sample(600, width=200) if kind == "export" else None)
                first, second = f.flows
                if kind == "reply":
                    first = replace(first, first_reply=replace(first.first_reply, at=sample(381)))
                if kind == "payload":
                    first = replace(first, first_server_payload=sample(379))
                self.refuses(f, f.finish, flows=(first, second))


if __name__ == "__main__":
    unittest.main()
