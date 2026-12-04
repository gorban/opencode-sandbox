"""One-read continuation cases loaded by the registered Google adapter suite."""

from dataclasses import replace
from hashlib import sha256
import json
import socket
import traceback
import unittest
from unittest.mock import patch

from oc_google.text_protocol import MAX_HTTP_BODY
from oc_google.text_turn import GoogleTextBinding
from oc_google.tool_continuation import (
    ContinuationRefused, Evidence, EvidenceKind, ToolContinuation, TurnBinding, TurnState, WorkerTransfer,
)
from oc_openai.session_protocol import MAX_INTERACTIVE_HEADER
from oc_providers import ordinary_gemini_tool_ingress as ingress
from oc_providers.contracts import ActiveBinding, ProviderIntegrityError
from oc_providers.ordinary_composer import _BootMoment
from oc_providers.prepared_route import PreparedRouteBinding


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
STOCK_END = b"0\r\n\r\n"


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

    @staticmethod
    def stock_rosters():
        initial_other = {"name": "other", "type": "function", "description": "initial source roster",
                         "parameters": {"type": "object", "additionalProperties": False}}
        successor_other = {**initial_other, "description": "successor source roster"}
        return (initial_other, READ), (READ, successor_other)

    @staticmethod
    def roster_manifest(phase, roster):
        shape = "absent" if roster is None else "present" if roster else "empty"
        records = tuple(ingress._Declaration(tool["name"], tool["type"], digest(wire(tool))) for tool in roster or ())
        return ingress._HopManifest(phase, shape, records)

    @staticmethod
    def fixture_manifest_digest(manifest):
        def hop(value):
            return [value.phase, value.shape, [[item.name, item.kind, item.digest] for item in value.declarations]]

        canonical = wire([1, manifest.build_sha256, manifest.config_sha256, manifest.approved_read_sha256,
                          hop(manifest.initial), hop(manifest.successor)])
        return digest(b"oc-sandbox:ordinary-gemini-tools-manifest:v1\0" + canonical)

    def projection_inputs(self, rosters=None, *, binding=BINDING):
        initial, successor = self.stock_rosters() if rosters is None else rosters
        registration = ActiveBinding("google", "registration", binding.route.profile_generation,
                                     "fixture", binding.route.selection_epoch)
        approval = PreparedRouteBinding(
            registration, "subscription", binding.route.model, "policy", binding.route.incarnation, "turn",
            binding.route.config_digest, "b" * 64, None,
        )
        manifest = ingress._Manifest(
            "a" * 64, approval.config_digest, self.roster_manifest("initial", initial),
            self.roster_manifest("successor", successor), digest(wire(READ)),
        )
        scope = ingress._Scope(
            approval, "request", "event", digest(PROMPT["content"][0]["text"].encode()), "owner", "attempt",
            binding.worker, manifest.build_sha256, self.fixture_manifest_digest(manifest), binding,
            _BootMoment(500, "boot", "resume"),
        )
        return scope, manifest

    @staticmethod
    def observed_transfer(scope, phase, raw, *, body_start=142):
        first = phase == "initial"
        transfer = ingress._ExpectedTransfer(
            phase, scope, FIRST.identity if first else SECOND.identity, f"{phase}-attachment", f"{phase}-frame",
            "ingress-producer", f"{phase}-observation",
        )
        observed = ingress._ObservedTransfer(
            phase, scope, transfer.transfer_id, transfer.attachment_id, transfer.frame_id, transfer.producer_id,
            transfer.observation_id, digest(b"H" * body_start + raw), body_start + len(raw), digest(raw), body_start,
            len(raw), True, replace(scope.cutoff, nanoseconds=100 if first else 300),
        )
        return transfer, observed

    def project_fixture_initial(self, raw, scope, manifest):
        transfer, observed = self.observed_transfer(scope, "initial", raw)
        return ingress.project_initial(raw, scope=scope, manifest=manifest, transfer=transfer, observed=observed)

    @staticmethod
    def record_tool_submission(initial, ticket, chunks):
        delivered = sha256()
        received = 0
        for chunk in chunks:
            delivered.update(chunk)
            received += len(chunk)
        first = initial.observed
        return ingress._ObservedToolSubmission(
            initial.scope, "submission-producer", "submission-observation", first.transfer_id, first.attachment_id,
            first.frame_id, first.frame_sha256, first.body_sha256, initial.projected_sha256,
            delivered.hexdigest(), received, bool(chunks and chunks[-1] == STOCK_END), False,
            Evidence(EvidenceKind.TOOL_SUBMITTED, ticket), replace(initial.scope.cutoff, nanoseconds=200),
        )

    def accepted_initial(self, initial, tool, *, recorded_chunks=None):
        first = initial.observed
        expected_producer, expected_observation = "submission-producer", "submission-observation"
        delivery = ingress._DeliveryCommitment(
            first.transfer_id, first.attachment_id, tool.ticket, len(tool.payload), digest(tool.payload),
        )
        if recorded_chunks is None:
            boundary = len(tool.payload) - len(STOCK_END)
            recorded_chunks = (tool.payload[:500], tool.payload[500:boundary], tool.payload[boundary:])
        observed = self.record_tool_submission(initial, tool.ticket, recorded_chunks)
        return ingress._AcceptedInitial(initial, delivery, observed, expected_producer, expected_observation)

    def projection_predecessor(self, rosters=None):
        rosters = self.stock_rosters() if rosters is None else rosters
        scope, manifest = self.projection_inputs(rosters)
        initial = self.project_fixture_initial(body([PROMPT], rosters[0]), scope, manifest)
        tool = self.eligible(self.turn())
        return initial, self.accepted_initial(initial, tool)

    def project_fixture_successor(self, raw, initial, accepted, **changes):
        scope = initial.scope
        transfer, observed = self.observed_transfer(scope, "successor", raw)
        values = dict(scope=scope, manifest=initial.manifest, transfer=transfer,
                      observed=observed, initial=initial, accepted=accepted)
        return ingress.project_successor(raw, **(values | changes))

    def assert_projection_refused(self, action, *args, **kwargs):
        with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_gemini_tool_ingress_refused$"):
            action(*args, **kwargs)

    def test_ingress_projection_feeds_unchanged_codec_one_read_and_one_result(self):
        rosters = self.stock_rosters()
        scope, manifest = self.projection_inputs(rosters)
        first_raw = body([PROMPT], rosters[0])
        final_raw = body([PROMPT, CALL, OUTPUT], rosters[1])
        with patch.object(socket, "socket", side_effect=AssertionError("unexpected socket")):
            initial = self.project_fixture_initial(first_raw, scope, manifest)
            self.assertFalse(self.claims)
            turn = self.turn()
            prompt = turn.begin(initial.projected_body, WorkerTransfer(scope.worker, initial.observed.transfer_id))
            turn.confirm_prompt(Evidence(EvidenceKind.PROMPT_WRITTEN, prompt.ticket))
            ticket = turn.prepare_tool(wire(MCP) + b"\n", BINDING.mcp_endpoint)
            tool = turn.authorize_tool(Evidence(EvidenceKind.TOOL_PENDING, ticket))
            self.assertEqual(tool.destination, initial.observed.transfer_id)
            self.assertEqual(tool.ticket, "22637f8302efc5b3d21c19615ac56209b7d62084cbcf7e5513384c795aa3dcdb")
            self.assertEqual(len(tool.payload), 1604)
            self.assertEqual(digest(tool.payload), "d572f51dcbdd392c462040aba8dd00221027220f20ec878c8cb6e7a3e11aab59")
            self.assertTrue(tool.payload.endswith(STOCK_END))
            accepted = self.accepted_initial(initial, tool)
            self.assertTrue(accepted.observed.complete)
            self.assertEqual((accepted.observed.delivery_length, accepted.observed.delivery_sha256),
                             (accepted.delivery.payload_length, accepted.delivery.payload_sha256))
            turn.confirm_tool(Evidence(EvidenceKind.TOOL_WRITTEN, ticket))
            successor = self.project_fixture_successor(final_raw, initial, accepted)
            turn.enable_continuation(accepted.observed.evidence)
            result = turn.consume_result(
                successor.projected_body, WorkerTransfer(scope.worker, successor.observed.transfer_id),
            )
            self.assertEqual(result.destination, BINDING.mcp_endpoint)
            contents = json.loads(result.payload)["result"]["content"]
            self.assertEqual(contents, [{"type": "text", "text": BINDING.expected_output}])
            turn.confirm_result(Evidence(EvidenceKind.RESULT_WRITTEN, result.ticket))
            turn.accept_acp_frame(wire(CHUNK) + b"\n", BINDING.acp_endpoint)
            turn.accept_acp_frame(wire(END) + b"\n", BINDING.acp_endpoint)
            final, usage = turn.prepare_text()
            text = turn.authorize_text(Evidence(EvidenceKind.USAGE_SETTLED, final))
            self.assertEqual(text.destination, successor.observed.transfer_id)
            self.assertEqual(usage, (4, 2))
            turn.confirm_text(Evidence(EvidenceKind.TEXT_WRITTEN, text.ticket))
        self.assertIs(turn.state, TurnState.TEXT_DELIVERED)
        self.assertEqual(self.claims, [prompt.ticket])
        self.assertEqual(initial.projected_body, INITIAL)
        self.assertEqual(successor.projected_body, CONTINUATION)
        for original, projection in ((first_raw, initial), (final_raw, successor)):
            self.assertIs(projection.scope, scope)
            self.assertIs(projection.manifest, manifest)
            self.assertEqual(projection.observed.body_sha256, digest(original))
            self.assertEqual(projection.projected_sha256, digest(projection.projected_body))
            self.assertNotEqual(projection.observed.frame_sha256, projection.observed.body_sha256)
            self.assertNotEqual(projection.observed.body_sha256, projection.projected_sha256)

    def test_ingress_allows_independently_pinned_absent_or_empty_successor_and_equal_hash_roles(self):
        for roster in (None, ()):
            with self.subTest(roster=roster):
                initial, accepted = self.projection_predecessor(((READ,), roster))
                self.assertEqual(initial.observed.body_sha256, initial.projected_sha256)
                value = json.loads(CONTINUATION)
                if roster is None:
                    del value["tools"]
                final_raw = wire(value)
                projected = self.project_fixture_successor(final_raw, initial, accepted)
                self.assertEqual(projected.projected_body, CONTINUATION)
                self.assertEqual(projected.observed.body_sha256 == projected.projected_sha256, roster == ())

    def test_ingress_manifest_pins_the_known_vector_and_every_ordered_field(self):
        _, manifest = self.projection_inputs(((READ,), ()))
        manifest = replace(manifest, config_sha256="b" * 64)
        reference = "1a46f06e174376f26a394c4f16e97973055a7dc5b158dcb928b875a966a44886"
        self.assertEqual(self.fixture_manifest_digest(manifest), reference)
        self.assertEqual(ingress._manifest_digest(manifest), reference)
        scope, manifest = self.projection_inputs()
        raw = body([PROMPT], self.stock_rosters()[0])
        for changes in (
            {"build_sha256": "9" * 64}, {"config_sha256": "9" * 64}, {"approved_read_sha256": "9" * 64},
            {"initial": replace(manifest.initial, phase="successor")}, {"initial": replace(manifest.initial, shape="empty")},
            {"successor": replace(manifest.successor, declarations=tuple(reversed(manifest.successor.declarations)))},
        ):
            with self.subTest(manifest=tuple(changes)):
                self.assert_projection_refused(self.project_fixture_initial, raw, scope, replace(manifest, **changes))
        self.assertFalse(self.claims)

    def test_ingress_refuses_crossed_or_malformed_first_scope(self):
        scope, manifest = self.projection_inputs()
        raw = body([PROMPT], self.stock_rosters()[0])
        transfer, seen = self.observed_transfer(scope, "initial", raw)
        route = scope.route
        changed_routes = (
            replace(route, registration=replace(route.registration, provider="claude")),
            replace(route, registration=replace(route.registration, label="another")),
            replace(route, registration=replace(route.registration, generation="another")),
            replace(route, registration=replace(route.registration, selection_epoch="another")),
            replace(route, model="other-model"), replace(route, auth_mode="api_key"),
            replace(route, route_policy="with spaces"), replace(route, worker_incarnation="another"),
            replace(route, config_digest="9" * 64),
        )
        for changed in changed_routes:
            with self.subTest(route=changed):
                # Rebind the evidence scope so equality cannot conceal the cross-layer route refusal.
                altered = replace(scope, route=changed)
                self.assert_projection_refused(
                    ingress.project_initial, raw, scope=altered, manifest=manifest,
                    transfer=replace(transfer, scope=altered), observed=replace(seen, scope=altered),
                )
        for changes in (
            {"owner": "different-owner"}, {"attempt": "other-attempt"}, {"request_id": "other-request"},
            {"event_id": "other-event"}, {"route": replace(route, placement_digest="9" * 64)},
            {"route": replace(route, exposure_digest="9" * 64)}, {"route": replace(route, turn="another")},
            {"turn_binding": replace(scope.turn_binding, stock_session="ses_other")},
        ):
            with self.subTest(scope=changes):
                self.assert_projection_refused(
                    ingress.project_initial, raw, scope=replace(scope, **changes), manifest=manifest,
                    transfer=transfer, observed=seen,
                )
        self.assert_projection_refused(self.project_fixture_initial, raw, replace(scope, approved_prompt_sha256=""), manifest)
        self.assert_projection_refused(
            ingress.project_initial, raw, scope=object.__new__(ingress._Scope), manifest=manifest,
            transfer=transfer, observed=seen,
        )
        self.assertFalse(self.claims)

    def test_ingress_raw_prompt_bytes_require_separate_composer_approval(self):
        rosters = self.stock_rosters()
        scope, manifest = self.projection_inputs(rosters)
        changed = {**PROMPT, "content": [{"type": "input_text", "text": "Read the marker. "}]}
        for raw, current in (
            (body([changed], rosters[0]), scope),
            (body([PROMPT], rosters[0]), replace(scope, approved_prompt_sha256="9" * 64)),
            (body([CALL], rosters[0]), scope),
        ):
            self.assert_projection_refused(self.project_fixture_initial, raw, current, manifest)
        self.assertFalse(self.claims)

    def test_ingress_original_transfer_and_body_extent_match_independent_receipt(self):
        scope, manifest = self.projection_inputs()
        raw = body([PROMPT], self.stock_rosters()[0])
        transfer, seen = self.observed_transfer(scope, "initial", raw)
        changes = (
            {"phase": "successor"}, {"scope": replace(scope, attempt="wrong-attempt")}, {"transfer_id": SECOND.identity},
            {"attachment_id": "other-attachment"}, {"frame_id": "other-frame"}, {"observation_id": "other-observation"},
            {"producer_id": "other-producer"}, {"frame_sha256": "missing"}, {"body_sha256": seen.frame_sha256},
            {"frame_length": True}, {"frame_length": seen.frame_length + 1}, {"body_start": True},
            {"body_length": True}, {"body_length": seen.body_length + 1}, {"body_complete": 1}, {"body_complete": False},
            {"at": replace(seen.at, boot_id="foreign-boot")}, {"at": replace(seen.at, resume_epoch="foreign-resume")},
            {"at": replace(seen.at, domain="CLOCK_MONOTONIC")}, {"at": replace(seen.at, nanoseconds=True)},
            {"at": scope.cutoff}, {"at": object.__new__(_BootMoment)},
        )
        for change in changes:
            with self.subTest(observed=tuple(change)):
                self.assert_projection_refused(
                    ingress.project_initial, raw, scope=scope, manifest=manifest,
                    transfer=transfer, observed=replace(seen, **change),
                )
        for replacement in (object.__new__(ingress._ExpectedTransfer), replace(transfer, phase="successor")):
            self.assert_projection_refused(
                ingress.project_initial, raw, scope=scope, manifest=manifest, transfer=replacement, observed=seen,
            )
        for body_start in (4, MAX_INTERACTIVE_HEADER + 5):
            expected, wrong = self.observed_transfer(scope, "initial", raw, body_start=body_start)
            self.assert_projection_refused(
                ingress.project_initial, raw, scope=scope, manifest=manifest, transfer=expected, observed=wrong,
            )
        self.assertFalse(self.claims)

    def test_ingress_manifest_rejects_wrong_complete_inventories_with_correct_raw_hashes(self):
        initial_tools, _ = self.stock_rosters()
        scope, manifest = self.projection_inputs()
        other, read = initial_tools
        altered = {**other, "description": "different description", "parameters": {"type": "object"}}
        variants = (
            (), (read,), (other, read, read), (read, other), (altered, read),
            (other, {**read, "description": "changed approved read"}),
            ({**other, "type": "not-function"}, read), ({**other, "name": True}, read),
            ({**other, "name": "additional"}, other, read), ([], read), None,
        )
        for tools in variants:
            with self.subTest(tools=tools):
                self.assert_projection_refused(self.project_fixture_initial, body([PROMPT], tools), scope, manifest)
        without_tools = json.loads(body([PROMPT], initial_tools))
        del without_tools["tools"]
        self.assert_projection_refused(self.project_fixture_initial, wire(without_tools), scope, manifest)
        self.assertFalse(self.claims)

    def test_ingress_declared_shape_pins_and_tool_digests_cannot_be_rebound_by_request(self):
        initial_tools, _ = self.stock_rosters()
        raw = body([PROMPT], initial_tools)
        for binding in (replace(BINDING, initial_tools_digest="9" * 64),
                        replace(BINDING, successor_tools_digest="9" * 64)):
            scope, manifest = self.projection_inputs(binding=binding)
            self.assert_projection_refused(self.project_fixture_initial, raw, scope, manifest)
        scope, manifest = self.projection_inputs()
        for changed in (
            replace(manifest, approved_read_sha256="9" * 64),
            replace(manifest, initial=self.roster_manifest("initial", (initial_tools[0],))),
            replace(manifest, initial=self.roster_manifest("initial", (READ, READ))),
            replace(manifest, successor=replace(manifest.successor, shape="absent")),
            replace(manifest, initial=replace(manifest.initial, declarations=(object.__new__(ingress._Declaration),))),
        ):
            # An independently supplied digest of an invalid manifest should still be insufficient.
            declarations = changed.initial.declarations
            if any(not hasattr(item, "name") for item in declarations):
                altered_scope = scope
            else:
                altered_scope = replace(scope, manifest_sha256=self.fixture_manifest_digest(changed))
            self.assert_projection_refused(self.project_fixture_initial, raw, altered_scope, changed)
        self.assertFalse(self.claims)

    def test_ingress_intake_rejects_equal_parsed_values_without_original_byte_custody(self):
        scope, manifest = self.projection_inputs()
        original = body([PROMPT], self.stock_rosters()[0])
        # Use a spacing-only change of exactly the same byte length and valid JSON.
        original_with_space = original[:-1] + b" }"
        alternate = b" " + original
        transfer, seen = self.observed_transfer(scope, "initial", original_with_space)
        self.assertEqual(json.loads(original_with_space), json.loads(alternate))
        self.assertEqual(len(original_with_space), len(alternate))
        self.assert_projection_refused(
            ingress.project_initial, alternate, scope=scope, manifest=manifest, transfer=transfer, observed=seen,
        )
        self.assert_projection_refused(
            ingress.project_initial, INITIAL, scope=scope, manifest=manifest, transfer=transfer, observed=seen,
        )
        self.assertFalse(self.claims)

    def test_successor_refuses_any_reused_original_identity_even_with_matching_expected_slot(self):
        raw = body([PROMPT, CALL, OUTPUT], self.stock_rosters()[1])
        initial, accepted = self.projection_predecessor()
        transfer, seen = self.observed_transfer(initial.scope, "successor", raw)
        for field in ("transfer_id", "attachment_id", "frame_id", "observation_id"):
            with self.subTest(reused=field):
                change = {field: getattr(initial.observed, field)}
                self.assert_projection_refused(
                    self.project_fixture_successor, raw, initial, accepted,
                    transfer=replace(transfer, **change), observed=replace(seen, **change),
                )
        used_submission = {"observation_id": accepted.observation_id}
        self.assert_projection_refused(
            self.project_fixture_successor, raw, initial, accepted, transfer=replace(transfer, **used_submission),
            observed=replace(seen, **used_submission),
        )
        self.assert_projection_refused(
            self.project_fixture_successor, raw, initial, accepted, observed=initial.observed,
        )
        self.assert_projection_refused(
            self.project_fixture_successor, raw, initial, accepted, observed=replace(seen, at=accepted.observed.accepted_at),
        )
        self.assert_projection_refused(self.project_fixture_successor, raw, initial, None)

    def test_successor_requires_each_complete_delivery_join_and_exact_counts(self):
        raw = body([PROMPT, CALL, OUTPUT], self.stock_rosters()[1])
        initial, accepted = self.projection_predecessor()
        observed = accepted.observed
        for change in (
            {"producer_id": "wrong-submission-producer"}, {"observation_id": "wrong-submission-observation"},
            {"scope": replace(initial.scope, attempt="wrong-attempt")}, {"transfer_id": SECOND.identity},
            {"attachment_id": "successor-attachment"}, {"frame_id": "wrong-first-frame"},
            {"frame_sha256": "9" * 64}, {"body_sha256": observed.projected_sha256},
            {"projected_sha256": observed.body_sha256}, {"delivery_sha256": "9" * 64},
            {"delivery_length": observed.delivery_length - 5}, {"delivery_length": True},
            {"complete": 1}, {"complete": False}, {"uncertain": 0}, {"uncertain": True},
            {"evidence": replace(observed.evidence, kind=EvidenceKind.TOOL_WRITTEN)},
            {"evidence": replace(observed.evidence, ticket="9" * 64)},
            {"accepted_at": initial.observed.at}, {"accepted_at": replace(observed.accepted_at, boot_id="wrong-boot")},
        ):
            with self.subTest(submission=tuple(change)):
                wrong = replace(observed, **change)
                self.assert_projection_refused(self.project_fixture_successor, raw, initial, replace(accepted, observed=wrong))
        absent_fields = replace(accepted, observed=object.__new__(ingress._ObservedToolSubmission))
        self.assert_projection_refused(self.project_fixture_successor, raw, initial, absent_fields)
        for change in (
            {"transfer_id": SECOND.identity}, {"attachment_id": "successor-attachment"},
            {"payload_sha256": "9" * 64}, {"payload_length": accepted.delivery.payload_length - 5},
            {"payload_length": True}, {"ticket": "9" * 64},
        ):
            with self.subTest(delivery=tuple(change)):
                wrong = replace(accepted, delivery=replace(accepted.delivery, **change))
                self.assert_projection_refused(self.project_fixture_successor, raw, initial, wrong)
        for count in (1, 65536, 0, 65537, True):
            recorder = replace(observed, delivery_length=count)
            commitment = replace(accepted.delivery, payload_length=count)
            matched = replace(accepted, observed=recorder, delivery=commitment)
            if type(count) is int and 1 <= count <= 65536:
                self.assertEqual(self.project_fixture_successor(raw, initial, matched).projected_body, CONTINUATION)
            else:
                self.assert_projection_refused(self.project_fixture_successor, raw, initial, matched)

    def test_successor_rejects_separately_recorded_truncation_and_ordered_payload_mutation(self):
        rosters = self.stock_rosters()
        scope, manifest = self.projection_inputs(rosters)
        initial = self.project_fixture_initial(body([PROMPT], rosters[0]), scope, manifest)
        turn = self.turn()
        ticket = self.pending(turn)
        tool = turn.authorize_tool(Evidence(EvidenceKind.TOOL_PENDING, ticket))
        payload_prefix = tool.payload[:-len(STOCK_END)]
        self.assertEqual(tool.payload[-len(STOCK_END):], STOCK_END)
        truncated = self.accepted_initial(initial, tool, recorded_chunks=(payload_prefix[:500], payload_prefix[500:]))
        self.assertFalse(truncated.observed.complete)
        self.assertEqual(truncated.observed.delivery_length, 1599)
        self.assertEqual(
            truncated.observed.delivery_sha256, "ade1ecd16eefc841f007222473a4409a0db2f1f2a3fc89d47225f692f65d6180",
        )
        reordered = self.accepted_initial(initial, tool, recorded_chunks=(payload_prefix[500:], payload_prefix[:500], STOCK_END))
        self.assertTrue(reordered.observed.complete)
        self.assertEqual(reordered.observed.delivery_length, reordered.delivery.payload_length)
        self.assertNotEqual(reordered.observed.delivery_sha256, reordered.delivery.payload_sha256)
        raw = body([PROMPT, CALL, OUTPUT], rosters[1])
        with patch.object(turn, "consume_result", wraps=turn.consume_result) as consume:
            for recorded in (truncated, reordered):
                self.assert_projection_refused(self.project_fixture_successor, raw, initial, recorded)
            consume.assert_not_called()
        self.assertIs(turn.state, TurnState.TOOL_PENDING)

    def test_successor_revalidates_retained_initial_body_and_approved_prompt(self):
        raw = body([PROMPT, CALL, OUTPUT], self.stock_rosters()[1])
        initial, accepted = self.projection_predecessor()
        crossed_prompt = {**PROMPT, "content": [{"type": "input_text", "text": "Replacement prompt"}]}
        for body_case in (b"not JSON", body([crossed_prompt], [READ]), body([PROMPT], []),
                          b" " + initial.projected_body, b"x" * (MAX_HTTP_BODY + 1)):
            with self.subTest(length=len(body_case)):
                forged = replace(initial, projected_body=body_case, projected_sha256=digest(body_case))
                seen = replace(accepted.observed, projected_sha256=forged.projected_sha256)
                self.assert_projection_refused(
                    self.project_fixture_successor, raw, forged, replace(accepted, initial=forged, observed=seen),
                )
        for change in ({"phase": "successor"}, {"projected_sha256": "9" * 64},
                       {"projected_body": bytearray(initial.projected_body)}):
            forged = replace(initial, **change)
            self.assert_projection_refused(self.project_fixture_successor, raw, forged, replace(accepted, initial=forged))
        self.assert_projection_refused(
            self.project_fixture_successor, raw, initial, replace(accepted, initial=replace(initial)),
        )

    def test_projected_non_tool_fields_are_unchanged_and_wrong_history_still_refuses_in_codec(self):
        rosters = self.stock_rosters()
        initial, accepted = self.projection_predecessor(rosters)
        cases = (
            [PROMPT, {**CALL, "call_id": "crossed-call"}, OUTPUT],
            [PROMPT, CALL, {**OUTPUT, "output": "changed-result"}],
        )
        for history in cases:
            with self.subTest(history=history):
                raw = body(history, rosters[1])
                projected = self.project_fixture_successor(raw, initial, accepted)
                self.assertEqual(projected.projected_body, body(history, []))
                turn = self.turn()
                self.eligible(turn)
                with self.assertRaises(ContinuationRefused):
                    turn.consume_result(projected.projected_body, SECOND)
                self.assertIs(turn.state, TurnState.UNCERTAIN)
        valid = self.project_fixture_successor(body([PROMPT, CALL, OUTPUT], rosters[1]), initial, accepted)
        turn = self.turn()
        self.eligible(turn)
        self.live = False
        with self.assertRaises(ContinuationRefused):
            turn.consume_result(valid.projected_body, SECOND)
        self.assertIs(turn.state, TurnState.UNCERTAIN)

    def test_ingress_rejects_malformed_strict_json_inside_correctly_attributed_frames(self):
        scope, manifest = self.projection_inputs()
        raw = body([PROMPT], self.stock_rosters()[0])
        sentinel = b'"description":"initial source roster"'
        self.assertIn(sentinel, raw)
        replacements = (
            b'"description":"\xff"', b'"description":"\\ud800"', b'"description":NaN',
            b'"description":Infinity', b'"description":1.5', b'"description":1e0',
            b'"description":"same","description":"same"', b'"\\ud800":"bad-key"',
        )
        malformed = tuple(raw.replace(sentinel, bad) for bad in replacements)
        for item in (*malformed, b"\xef\xbb\xbf" + raw, raw + b"{}", b"[]", b"{}", raw[:-1]):
            with self.subTest(wire=digest(item)):
                self.assert_projection_refused(self.project_fixture_initial, item, scope, manifest)
        changed = json.loads(raw)
        changed["extra"] = True
        self.assert_projection_refused(self.project_fixture_initial, wire(changed), scope, manifest)
        self.assertFalse(self.claims)

    def test_ingress_raw_byte_and_body_start_boundaries_are_checked_before_decode(self):
        scope, manifest = self.projection_inputs()
        raw = body([PROMPT], self.stock_rosters()[0])
        exact = raw + b" " * (MAX_HTTP_BODY - len(raw))
        for offset in (5, MAX_INTERACTIVE_HEADER + 4):
            transfer, seen = self.observed_transfer(scope, "initial", exact, body_start=offset)
            result = ingress.project_initial(exact, scope=scope, manifest=manifest, transfer=transfer, observed=seen)
            self.assertEqual(result.projected_body, INITIAL)
        with patch.object(ingress, "_decode") as decode:
            for bad in (exact + b" ", b"", bytearray(raw)):
                transfer, seen = self.observed_transfer(scope, "initial", bad)
                self.assert_projection_refused(
                    ingress.project_initial, bad, scope=scope, manifest=manifest, transfer=transfer, observed=seen,
                )
            decode.assert_not_called()

    def test_ingress_projected_byte_cap_includes_ascii_encoding_expansion(self):
        read_roster = ((READ,), ())
        overhead = len(body([PROMPT], [READ], instructions=""))
        non_ascii, extra = divmod(MAX_HTTP_BODY - overhead, 6)
        exact = "\N{LATIN SMALL LETTER E WITH ACUTE}" * non_ascii + "x" * extra
        for instructions in (exact, exact + "x"):
            binding = replace(BINDING, instructions_digest=digest(instructions.encode("utf-8")))
            scope, manifest = self.projection_inputs(read_roster, binding=binding)
            json_body = json.loads(body([PROMPT], [READ], instructions=instructions))
            raw = json.dumps(json_body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            self.assertLess(len(raw), MAX_HTTP_BODY)
            if instructions == exact:
                projected = self.project_fixture_initial(raw, scope, manifest)
                self.assertEqual(len(projected.projected_body), MAX_HTTP_BODY)
            else:
                self.assert_projection_refused(self.project_fixture_initial, raw, scope, manifest)

    def test_ingress_depth_and_signed_number_limits_with_attributed_declarations(self):
        self.assertEqual(ingress._parse_int("-9223372036854775808"), -(2**63))
        self.assertEqual(ingress._parse_int("9223372036854775807"), 2**63 - 1)
        for token in ("-9223372036854775809", "9223372036854775808", "-" + "1" * 20):
            self.assert_projection_refused(ingress._parse_int, token)
        with patch.object(ingress, "int", create=True, side_effect=AssertionError("oversize token was converted")):
            self.assert_projection_refused(ingress._parse_int, "-" + "1" * 20)
        other, read = self.stock_rosters()[0]
        for nested_count in (12, 13):
            nested = 0
            for _ in range(nested_count):
                nested = [nested]
            declaration = {**other, "parameters": {"nested": nested}}
            roster = (declaration, read)
            scope, manifest = self.projection_inputs((roster, ()))
            raw = body([PROMPT], roster)
            if nested_count == 12:
                self.assertEqual(self.project_fixture_initial(raw, scope, manifest).projected_body, INITIAL)
            else:
                self.assert_projection_refused(self.project_fixture_initial, raw, scope, manifest)

    @staticmethod
    def count_json_nodes(value):
        if type(value) is dict:
            return 1 + sum(1 + ToolContinuationTests.count_json_nodes(child) for child in value.values())
        if type(value) is list:
            return 1 + sum(ToolContinuationTests.count_json_nodes(child) for child in value)
        return 1

    def test_ingress_exact_node_and_inventory_counts_do_not_come_from_historical_roster(self):
        other, read = self.stock_rosters()[0]
        template = {**other, "parameters": {"nodes": []}}
        remaining = 4096 - self.count_json_nodes(json.loads(body([PROMPT], (template, read))))
        for count in (remaining, remaining + 1):
            declaration = {**template, "parameters": {"nodes": [0] * count}}
            roster = (declaration, read)
            scope, manifest = self.projection_inputs((roster, ()))
            raw = body([PROMPT], roster)
            if count == remaining:
                self.assertEqual(self.project_fixture_initial(raw, scope, manifest).projected_body, INITIAL)
            else:
                self.assert_projection_refused(self.project_fixture_initial, raw, scope, manifest)
        for count in (64, 65):
            roster = (*(dict(other, name=f"tool-{index}") for index in range(count - 1)), read)
            scope, manifest = self.projection_inputs((roster, ()))
            raw = body([PROMPT], roster)
            if count == 64:
                self.assertEqual(self.project_fixture_initial(raw, scope, manifest).projected_body, INITIAL)
            else:
                self.assert_projection_refused(self.project_fixture_initial, raw, scope, manifest)

    def test_ingress_fixed_representations_and_cause_free_refusal_preserve_interruptions(self):
        initial, accepted = self.projection_predecessor()
        scope = initial.scope
        manifest = initial.manifest
        stock_raw = body([PROMPT], self.stock_rosters()[0])
        transfer, seen = self.observed_transfer(scope, "initial", stock_raw)
        records = (
            (scope, "_Scope(<redacted>)"), (manifest, "_Manifest(<redacted>)"),
            (manifest.initial, "_HopManifest(<redacted>)"), (manifest.initial.declarations[0], "_Declaration(<redacted>)"),
            (transfer, "_ExpectedTransfer(<redacted>)"), (seen, "_ObservedTransfer(<redacted>)"),
            (initial, "_Projection(<redacted>)"), (accepted, "_AcceptedInitial(<redacted>)"),
            (accepted.delivery, "_DeliveryCommitment(<redacted>)"),
            (accepted.observed, "_ObservedToolSubmission(<redacted>)"),
        )
        for record, expected in records:
            self.assertEqual(repr(record), expected)
            self.assertEqual(str(record), expected)
        masked = repr(tuple(record for record, _ in records))
        self.assertNotIn(PROMPT["content"][0]["text"], masked)
        self.assertNotIn(seen.frame_sha256, masked)
        diagnostic = "PRIVATE_DECODER_DETAIL"
        with patch.object(ingress, "_decode", side_effect=ValueError(diagnostic)):
            try:
                self.project_fixture_initial(stock_raw, scope, manifest)
            except ProviderIntegrityError as caught:
                self.assertTrue(caught.__suppress_context__)
                self.assertEqual(str(caught), "ordinary_gemini_tool_ingress_refused")
                self.assertNotIn(diagnostic, "".join(traceback.format_exception(caught)))
            else:
                self.fail("expected fixed refusal")
        final_raw = body([PROMPT, CALL, OUTPUT], self.stock_rosters()[1])
        interruption = KeyboardInterrupt("keep original object")
        with patch.object(ingress, "_decode", side_effect=interruption):
            with self.assertRaises(KeyboardInterrupt) as caught:
                self.project_fixture_initial(stock_raw, scope, manifest)
            self.assertIs(caught.exception, interruption)
            with self.assertRaises(KeyboardInterrupt) as caught:
                self.project_fixture_successor(final_raw, initial, accepted)
            self.assertIs(caught.exception, interruption)
