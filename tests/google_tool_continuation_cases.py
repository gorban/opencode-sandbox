"""One-read continuation cases loaded by the registered Google adapter suite."""

from dataclasses import replace
from hashlib import sha256
import json
import unittest

from oc_google.text_turn import GoogleTextBinding
from oc_google.tool_continuation import (
    ContinuationRefused, Evidence, EvidenceKind, ToolContinuation, TurnBinding, TurnState, WorkerTransfer,
)


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def digest(value):
    return sha256(value).hexdigest()


READ = {"type": "function", "name": "read", "parameters": {"type": "object"}}
PROMPT = {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Read the marker."}]}
BINDING = TurnBinding(
    route=GoogleTextBinding("google--fixture", "fixture-gemini", "slot", "profile", "epoch", "a" * 64),
    worker="worker-generation", acp_endpoint="acp-peer", mcp_endpoint="mcp-peer", acp_session="native-session",
    stock_session="ses_stock", deadline=10.0, instructions_digest=digest(b"fixture instructions"),
    output_limit=256, initial_tools_digest=digest(wire([READ])), successor_tools_digest=digest(wire([])),
    worker_path="/workspace/marker.txt", expected_output="fixture marker", call_id="abc-123", item_id="fc_local_1",
)
FIRST = WorkerTransfer(BINDING.worker, "descriptor-1")
SECOND = WorkerTransfer(BINDING.worker, "descriptor-2")
CALL = {"type": "function_call", "id": BINDING.item_id, "call_id": BINDING.call_id,
        "name": "read", "arguments": '{"path":"/workspace/marker.txt"}'}
OUTPUT = {"type": "function_call_output", "call_id": BINDING.call_id, "output": BINDING.expected_output}
MCP = {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "read", "arguments": {"path": "marker.txt"}}}
CHUNK = {"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": BINDING.acp_session,
         "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "Finished."}}}}
END = {"jsonrpc": "2.0", "id": 3, "result": {"stopReason": "end_turn",
       "usage": {"inputTokens": 4, "outputTokens": 2, "totalTokens": 6}}}


def body(history, tools, **changes):
    return wire({
        "model": BINDING.route.model, "input": history, "instructions": "fixture instructions", "stream": True,
        "store": False, "prompt_cache_key": "ses_stock", "include": ["reasoning.encrypted_content"],
        "max_output_tokens": 256, "tools": tools, **changes,
    })


INITIAL = body([PROMPT], [READ])
CONTINUATION = body([PROMPT, CALL, OUTPUT], [])


class ToolContinuationTests(unittest.TestCase):
    def setUp(self):
        self.now = 0.0
        self.live = True
        self.claims = []

    def claim(self, ticket):
        self.claims.append(ticket)
        return True

    def turn(self, binding=BINDING, **kwargs):
        return ToolContinuation(binding, **{
            "current": lambda _: self.live, "claim_prompt": self.claim, "clock": lambda: self.now, **kwargs,
        })

    def started(self, turn):
        prompt = turn.begin(INITIAL, FIRST)
        turn.confirm_prompt(Evidence(EvidenceKind.PROMPT_WRITTEN, prompt.ticket))
        return prompt

    def pending(self, turn):
        self.started(turn)
        return turn.prepare_tool(wire(MCP) + b"\n", BINDING.mcp_endpoint)

    def submitted(self, turn):
        ticket = self.pending(turn)
        delivery = turn.authorize_tool(Evidence(EvidenceKind.TOOL_PENDING, ticket))
        turn.confirm_tool(Evidence(EvidenceKind.TOOL_WRITTEN, ticket))
        return delivery

    def eligible(self, turn):
        tool = self.submitted(turn)
        turn.enable_continuation(Evidence(EvidenceKind.TOOL_SUBMITTED, tool.ticket))
        return tool

    def result_written(self, turn):
        self.eligible(turn)
        result = turn.consume_result(CONTINUATION, SECOND)
        turn.confirm_result(Evidence(EvidenceKind.RESULT_WRITTEN, result.ticket))
        return result

    def terminal(self, turn):
        self.result_written(turn)
        turn.accept_acp_frame(wire(CHUNK) + b"\n", BINDING.acp_endpoint)
        turn.accept_acp_frame(wire(END) + b"\n", BINDING.acp_endpoint)
        return turn.prepare_text()

    def test_two_original_descriptors_one_prompt_one_result(self):
        turn = self.turn()
        prompt = self.started(turn)
        self.assertEqual(prompt.destination, BINDING.acp_endpoint)
        self.assertEqual(json.loads(prompt.payload)["params"]["prompt"][0]["text"], "Read the marker.")
        ticket = turn.prepare_tool(wire(MCP) + b"\n", BINDING.mcp_endpoint)
        tool = turn.authorize_tool(Evidence(EvidenceKind.TOOL_PENDING, ticket))
        self.assertEqual(tool.destination, FIRST.identity)
        self.assertIn(b'event: response.function_call_arguments.done\n', tool.payload)
        self.assertTrue(tool.payload.endswith(b"0\r\n\r\n"))
        turn.confirm_tool(Evidence(EvidenceKind.TOOL_WRITTEN, ticket))
        turn.enable_continuation(Evidence(EvidenceKind.TOOL_SUBMITTED, ticket))
        result = turn.consume_result(CONTINUATION, SECOND)
        self.assertEqual(result.destination, BINDING.mcp_endpoint)
        self.assertEqual(json.loads(result.payload), {
            "jsonrpc": "2.0", "id": 9, "result": {
                "content": [{"type": "text", "text": BINDING.expected_output}], "isError": False,
            },
        })
        turn.confirm_result(Evidence(EvidenceKind.RESULT_WRITTEN, result.ticket))
        turn.accept_acp_frame(wire(CHUNK) + b"\n", BINDING.acp_endpoint)
        turn.accept_acp_frame(wire(END) + b"\n", BINDING.acp_endpoint)
        final, usage = turn.prepare_text()
        self.assertEqual(usage, (4, 2))
        text = turn.authorize_text(Evidence(EvidenceKind.USAGE_SETTLED, final))
        self.assertEqual(text.destination, SECOND.identity)
        self.assertIn(b"Finished.", text.payload)
        turn.confirm_text(Evidence(EvidenceKind.TEXT_WRITTEN, text.ticket))
        self.assertIs(turn.state, TurnState.TEXT_DELIVERED)
        self.assertEqual(self.claims, [prompt.ticket])
        turn.cancel()
        self.assertIs(turn.state, TurnState.TEXT_DELIVERED)

    def test_invalid_initial_requests_never_claim(self):
        for raw, transfer in (
            (None, FIRST), (b"x" * (32 * 1024 + 1), FIRST), (b"", FIRST), (b"[]", FIRST),
            (b'{"input":null,"input":null}', FIRST), (INITIAL, object()),
            (INITIAL, WorkerTransfer("wrong", FIRST.identity)),
            (INITIAL, replace(FIRST, identity="bad id")),
            (body([PROMPT], [READ], extra=True), FIRST),
            (body([PROMPT], [READ], model="wrong"), FIRST),
            (body([PROMPT], [READ], prompt_cache_key="ses_other"), FIRST),
            (body([PROMPT], [{"name": "shell"}]), FIRST),
            (body([PROMPT], []), FIRST),
            (body([PROMPT], [{}]), FIRST),
            (body([PROMPT], [READ], input=[]), FIRST),
            (body([{"type": "message", "role": "assistant", "content": PROMPT["content"]}], [READ]), FIRST),
            (body([{**PROMPT, "content": [{"type": "input_text", "text": "a\x00"}]}], [READ]), FIRST),
            (body([{**PROMPT, "content": [{"type": "input_text", "text": " "}]}], [READ]), FIRST),
        ):
            with self.subTest(raw=repr(raw)[:80]):
                turn = self.turn()
                with self.assertRaises(ContinuationRefused):
                    turn.begin(raw, transfer)
                self.assertIs(turn.state, TurnState.FAILED)
        self.assertEqual(self.claims, [])

    def test_invalid_mcp_frames_do_not_expose_a_worker_operation(self):
        for raw, peer in (
            (None, BINDING.mcp_endpoint), (b" " * 4097, BINDING.mcp_endpoint),
            (wire(MCP), BINDING.mcp_endpoint), (b"\n" + wire(MCP) + b"\n", BINDING.mcp_endpoint),
            (wire({**MCP, "id": True}) + b"\n", BINDING.mcp_endpoint),
            (wire({**MCP, "id": 2**31}) + b"\n", BINDING.mcp_endpoint),
            (wire({**MCP, "extra": None}) + b"\n", BINDING.mcp_endpoint),
            (wire({**MCP, "method": "tools/list"}) + b"\n", BINDING.mcp_endpoint),
            (wire({**MCP, "params": {"name": "read", "arguments": {"path": "/outside"}}}) + b"\n", BINDING.mcp_endpoint),
            (wire(MCP) + b"\n", "wrong-peer"),
        ):
            with self.subTest(raw=repr(raw)[:80], peer=peer):
                turn = self.turn()
                self.started(turn)
                with self.assertRaises(ContinuationRefused):
                    turn.prepare_tool(raw, peer)
                self.assertIs(turn.state, TurnState.UNCERTAIN)

    def test_only_exact_continuation_from_a_new_transfer_can_resume_mcp(self):
        for raw, transfer in (
            (CONTINUATION, FIRST),
            (CONTINUATION, replace(SECOND, worker="replacement")),
            (body([PROMPT, CALL, {**OUTPUT, "output": True}], []), SECOND),
            (body([PROMPT, CALL, {**OUTPUT, "output": "different"}], []), SECOND),
            (body([PROMPT, CALL, {**OUTPUT, "call_id": "other"}], []), SECOND),
            (body([PROMPT, CALL, {**OUTPUT, "extra": True}], []), SECOND),
            (body([PROMPT, CALL, []], []), SECOND),
            (body([PROMPT, CALL, OUTPUT], [READ]), SECOND),
            (body([PROMPT, {**CALL, "arguments": "{}"}, OUTPUT], []), SECOND),
            (body([PROMPT, CALL, OUTPUT, PROMPT], []), SECOND),
            (body([PROMPT, CALL, OUTPUT], [], prompt_cache_key="ses_other"), SECOND),
        ):
            turn = self.turn()
            self.eligible(turn)
            with self.subTest(raw=raw, transfer=transfer), self.assertRaises(ContinuationRefused):
                turn.consume_result(raw, transfer)
            self.assertIs(turn.state, TurnState.UNCERTAIN)

    def test_premature_early_and_late_records_hold_the_turn(self):
        for state in (self.started, self.pending, self.eligible, self.result_written):
            turn = self.turn()
            state(turn)
            with self.subTest(state=state.__name__), self.assertRaises(ContinuationRefused):
                if state == self.result_written:
                    turn.accept_acp_frame(wire(CHUNK) + b"\n", "wrong-peer")
                else:
                    turn.accept_acp_frame(wire(END) + b"\n", BINDING.acp_endpoint)
            self.assertIs(turn.state, TurnState.UNCERTAIN)

        for raw in (None, b"x" * 12_289, wire(CHUNK), b"\n" + wire(CHUNK) + b"\n",
                    wire({**END, "id": 9}) + b"\n", wire({**CHUNK, "method": "fs/read"}) + b"\n"):
            turn = self.turn()
            self.result_written(turn)
            with self.subTest(raw=repr(raw)[:80]), self.assertRaises(ContinuationRefused):
                turn.accept_acp_frame(raw, BINDING.acp_endpoint)
            self.assertIs(turn.state, TurnState.UNCERTAIN)

        turn = self.turn()
        self.terminal(turn)
        with self.assertRaises(ContinuationRefused):
            turn.accept_acp_frame(wire(CHUNK) + b"\n", BINDING.acp_endpoint)
        self.assertIs(turn.state, TurnState.UNCERTAIN)

    def test_partial_delivery_cannot_rearm_the_effect(self):
        for phase, target, proof in (
            (self.started, "confirm_prompt", Evidence(EvidenceKind.PROMPT_WRITTEN, "second")),
            (self.pending, "authorize_tool", Evidence(EvidenceKind.TOOL_PENDING, "partial")),
            (self.pending, "confirm_tool", Evidence(EvidenceKind.TOOL_WRITTEN, "not-authorized")),
            (self.submitted, "enable_continuation", Evidence(EvidenceKind.TOOL_WRITTEN, "no-durable-record")),
            (self.result_written, "authorize_text", Evidence(EvidenceKind.USAGE_SETTLED, "not-settled")),
            (self.terminal, "authorize_text", Evidence(EvidenceKind.USAGE_SETTLED, "wrong-usage")),
        ):
            turn = self.turn()
            phase(turn)
            with self.subTest(target=target), self.assertRaises(ContinuationRefused):
                getattr(turn, target)(proof)
            self.assertIs(turn.state, TurnState.UNCERTAIN)
            with self.assertRaises(ContinuationRefused):
                turn.begin(INITIAL, FIRST)
            self.assertIs(turn.state, TurnState.UNCERTAIN)

    def test_owner_loss_and_interrupt_are_sticky(self):
        turn = self.turn()
        turn.cancel()
        self.assertIs(turn.state, TurnState.FAILED)
        with self.assertRaises(ContinuationRefused):
            turn.begin(INITIAL, FIRST)
        self.assertFalse(self.claims)

        turn = self.turn()
        final, _ = self.terminal(turn)
        turn.authorize_text(Evidence(EvidenceKind.USAGE_SETTLED, final))
        self.now = BINDING.deadline
        with self.assertRaises(ContinuationRefused):
            turn.confirm_text(Evidence(EvidenceKind.TEXT_WRITTEN, final))
        self.assertIs(turn.state, TurnState.UNCERTAIN)

        def interrupt(_):
            raise KeyboardInterrupt()

        self.now = 0.0
        turn = self.turn(claim_prompt=interrupt)
        with self.assertRaises(KeyboardInterrupt):
            turn.begin(INITIAL, FIRST)
        self.assertIs(turn.state, TurnState.UNCERTAIN)

    def test_invalid_static_bindings_do_not_claim_the_prompt(self):
        for binding in (
            replace(BINDING, call_id="invalid call"),
            replace(BINDING, item_id="invalid-item"),
            replace(BINDING, call_id=BINDING.item_id),
            replace(BINDING, worker_path=""),
            replace(BINDING, expected_output="bad\x00marker"),
        ):
            with self.subTest(binding=binding):
                turn = self.turn(binding)
                with self.assertRaises(ContinuationRefused):
                    turn.begin(INITIAL, FIRST)
                self.assertIs(turn.state, TurnState.FAILED)
        self.assertFalse(self.claims)

    def test_expected_output_must_fit_encoded_mcp_reply_before_claim(self):
        # 4,095 UTF-8 bytes but 8,190 ASCII-escaped bytes before the MCP envelope.
        turn = self.turn(replace(BINDING, expected_output="界" * 1365))
        with self.assertRaises(ContinuationRefused):
            turn.begin(INITIAL, FIRST)
        self.assertIs(turn.state, TurnState.FAILED)
        self.assertFalse(self.claims)

    def test_caught_reentry_still_retires_the_outer_step(self):
        def nested(_):
            with self.assertRaises(ContinuationRefused):
                turn.begin(INITIAL, FIRST)
            return True

        for callback, terminal in (("current", TurnState.FAILED), ("claim_prompt", TurnState.UNCERTAIN)):
            with self.subTest(callback=callback):
                turn = self.turn(**{callback: nested})
                with self.assertRaises(ContinuationRefused):
                    turn.begin(INITIAL, FIRST)
                self.assertIs(turn.state, terminal)
        self.assertFalse(self.claims)

    def test_acp_frame_cap_and_empty_terminal_refuse_at_intake(self):
        terminal = wire(END) + b"\n"
        delta = wire(CHUNK) + b"\n"
        for prior, raw in ((0, terminal), (16, delta)):
            with self.subTest(prior=prior):
                turn = self.turn()
                self.result_written(turn)
                for _ in range(prior):
                    turn.accept_acp_frame(delta, BINDING.acp_endpoint)
                with self.assertRaises(ContinuationRefused):
                    turn.accept_acp_frame(raw, BINDING.acp_endpoint)
                self.assertIs(turn.state, TurnState.UNCERTAIN)

        turn = self.turn()
        self.result_written(turn)
        for _ in range(16):
            turn.accept_acp_frame(delta, BINDING.acp_endpoint)
        turn.accept_acp_frame(terminal, BINDING.acp_endpoint)
        _ticket, usage = turn.prepare_text()
        self.assertEqual(usage, (4, 2))
