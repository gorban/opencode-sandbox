"""Exercise the private Claude adapter with real pipes and the pinned #112 child."""

import ast
import builtins
from contextlib import ExitStack
import fcntl
from dataclasses import replace
from hashlib import sha256
import json
import mmap
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import tempfile
from threading import Event, Thread
import time
import traceback
from typing import cast
import unittest
from unittest.mock import patch

from e2e import claude_named_text_launcher as launcher
from e2e.claude_named_text_launcher import FixtureTurn
from oc_claude import text_turn
from oc_claude import tool_continuation as read_turn
from oc_claude.agent_text_envelope import AgentTextRefused
from oc_claude.session_adapter import ClaudeTextAdapter
from oc_claude.text_protocol import NativeText, TextWireError
from oc_claude.text_turn import RetirementWitness, StockRequestTarget, TurnRefused, WriteWitness
from oc_providers.catalog import ResolvedLaunchPlan
from oc_providers.contracts import (
    ActiveBinding, ExposureHoldSummary, InstancePreflight, ProviderInstanceSpec, ProviderIntegrityError, ReadinessState,
)
from oc_providers.ordinary_composer import _BootMoment
from oc_providers.prepared_route import PreparedRouteBinding, build_prepared_worker_config, project_prepared_route


def checkpoint():
    return None


class ClaudeReadContinuationTests(unittest.TestCase):
    marker_path = "marker.txt"
    tool_name = "read"
    native_name = "mcp__opencode__read"
    text = "1: café marker\n\t"
    max_inner_id = 2**31 - 1
    wire_failure = "^Claude read continuation refused\\.$"

    def setUp(self):
        registration = ActiveBinding("claude", "reg", "gen", "label", "epoch")
        route = PreparedRouteBinding(
            registration, "subscription", "model", "policy", "worker", "turn", "a" * 64, "b" * 64, None,
        )
        self.cutoff = _BootMoment(90, "boot", "resume")
        self.scope = read_turn._ReadScope(
            route, "owner", "attempt", "lifetime", "native-conv", "stock-conv", "native-endpoint", "stock-endpoint",
            self.cutoff,
        )
        self.initial = read_turn._InitialUser(self.scope, "initial-witness", "initial-obs", "d" * 64, self.at(10))
        # The approved file is an opaque identity. The requested path is a separate literal.
        self.pins = read_turn._ReadPins(
            self.scope, self.initial, "e" * 64, self.initial.observer, "native-witness", "stock-witness",
            "effect-witness", "workspace", "file", "c" * 64,
        )
        self.arguments_digest = sha256(b'{"path":"marker.txt"}').hexdigest()
        pre = read_turn._ToolUse(
            self.scope, self.pins.native_observer, "pre-obs", read_turn._ToolUseRole.PRE_TOOL_USE, self.native_name,
            "tool-use", self.arguments_digest, self.at(20),
        )
        assistant = replace(pre, observation="assistant-obs", role=read_turn._ToolUseRole.ASSISTANT_TOOL_USE, at=self.at(30))
        self.native = read_turn._NativeRead(
            self.scope, self.pins.native_observer, "native-obs", self.initial, self.pins.inventory_sha256, "f" * 64,
            "sdk", 1, pre, assistant, self.at(40),
        )

    def at(self, nanoseconds):
        return replace(self.cutoff, nanoseconds=nanoseconds)

    @staticmethod
    def wire(frame):
        return json.dumps(frame, separators=(",", ":"), ensure_ascii=False).encode() + b"\n"

    def read_frame(self, *, outer=None, inner=None, params=None):
        return {
            "type": "control_request", "request_id": self.native.outer_id if outer is None else outer,
            "request": {"subtype": "mcp_message", "server_name": "opencode", "message": {
                "jsonrpc": "2.0", "id": self.native.inner_id if inner is None else inner, "method": "tools/call",
                "params": {"name": self.tool_name, "arguments": {"path": self.marker_path}} if params is None else params,
            }},
        }

    def response_frame(self, *, text=None, outer=None, inner=None, is_error=False):
        return {
            "type": "control_response", "response": {
                "subtype": "success", "request_id": self.native.outer_id if outer is None else outer,
                "response": {"mcp_response": {
                    "jsonrpc": "2.0", "id": self.native.inner_id if inner is None else inner,
                    "result": {"content": [{"type": "text", "text": self.text if text is None else text}],
                               "isError": is_error},
                }},
            },
        }

    def stock_evidence(self, offer, *, text=None, raw=None):
        text = self.text if text is None else text
        raw = self.wire(self.response_frame(text=text)) if raw is None else raw
        delivery = read_turn._StockDelivery(
            self.scope, self.pins.stock_observer, "delivered-obs", offer.offer_sha256, self.tool_name,
            self.native.pre_tool_use.tool_use_id, "stock-operation", self.arguments_digest, True, self.at(50),
        )
        effect = read_turn._ReadEffect(
            self.scope, self.pins.effect_observer, "effect-obs", offer.offer_sha256, delivery.observation,
            delivery.operation, self.tool_name, self.marker_path, self.pins.workspace, self.pins.file,
            self.pins.file_sha256, sha256(text.encode()).hexdigest(), True, 0, 0, True, self.at(60), self.at(70),
        )
        result = read_turn._StockResult(
            self.scope, self.pins.stock_observer, "result-obs", offer.offer_sha256, delivery.observation,
            effect.observation, delivery.operation, sha256(raw).hexdigest(), self.at(80),
        )
        return raw, delivery, effect, result

    def bound_request(self, raw):
        return replace(self.native, wire_sha256=sha256(raw).hexdigest())

    def prepare(self, *, raw=None, native=None):
        machine = read_turn._ClaudeReadContinuation(self.pins)
        raw = self.wire(self.read_frame()) if raw is None else raw
        offer = machine.observe_read(raw, self.bound_request(raw) if native is None else native)
        return machine, offer

    def assert_refused(self, action, *args):
        with self.assertRaisesRegex(read_turn.ClaudeReadContinuationRefused, self.wire_failure):
            action(*args)

    def assert_phase(self, machine, phase, *, poisoned=False):
        self.assertIs(machine._phase, phase)
        self.assertIs(machine._poisoned, poisoned)
        self.assertIs(machine._in_flight, False)
        if phase is not read_turn._Phase.PENDING:
            self.assertIsNone(machine._pending)

    def test_positive_correlation_is_one_shot_and_has_no_runtime_effects(self):
        raw = self.wire(self.read_frame())
        with ExitStack() as stack:
            for module, name in ((builtins, "open"), (os, "open"), (socket, "socket"), (subprocess, "Popen"),
                                 (time, "monotonic")):
                stack.enter_context(patch.object(module, name, side_effect=AssertionError("unexpected runtime effect")))
            machine, offer = self.prepare(raw=raw)
            self.assert_phase(machine, read_turn._Phase.PENDING)
            result_raw, delivery, effect, result = self.stock_evidence(offer)
            receipt = machine.accept_result(result_raw, delivery, effect, result)
        self.assertNotEqual(effect.file_sha256, effect.rendered_text_sha256)
        self.assertEqual(offer, read_turn._OfferCorrelation(
            self.scope, self.initial.observation, self.native.observation, self.native.pre_tool_use.tool_use_id,
            self.native.outer_id, self.native.inner_id, read_turn._offer_digest(self.pins, self.bound_request(raw)),
        ))
        self.assertEqual(receipt, read_turn._PreAccountingReadCorrelation(
            offer, delivery.operation, delivery.observation, effect.observation, result.observation,
            result.wire_sha256, effect.rendered_text_sha256,
        ))
        machine.stop()
        self.assert_refused(machine.observe_read, raw, self.bound_request(raw))
        self.assert_refused(machine.accept_result, result_raw, delivery, effect, result)
        self.assert_phase(machine, read_turn._Phase.CONSUMED)

    def test_offer_digest_matches_frozen_vector_and_every_pin_has_its_own_position(self):
        expected = "5eade9de4c7a1d0dee8e9e24a1810d57789f37a70d44dc5375a9434d392d792a"
        self.assertEqual(read_turn._offer_digest(self.pins, self.native), expected)
        for field, changed in (
            ("initial_observer", "changed-initial"), ("native_observer", "changed-native"),
            ("stock_observer", "changed-stock"), ("effect_observer", "changed-effect"),
            ("workspace", "changed-workspace"), ("file", "changed-file"), ("file_sha256", "9" * 64),
        ):
            with self.subTest(pin=field):
                self.assertNotEqual(read_turn._offer_digest(replace(self.pins, **{field: changed}), self.native), expected)
        paid_route = replace(self.scope.route, exposure_digest="9" * 64)
        for scope in (replace(self.scope, route=paid_route), replace(self.scope, owner="owne", attempt="rattempt")):
            self.assertNotEqual(read_turn._offer_digest(replace(self.pins, scope=scope), self.native), expected)
        self.assertEqual(self.scope.owner + self.scope.attempt, "owne" + "rattempt")

    def test_pins_refuse_invalid_route_original_objects_and_scalar_types(self):
        invalid_route = object.__new__(PreparedRouteBinding)
        google = replace(self.scope.route, registration=replace(self.scope.route.registration, provider="google"))
        api = replace(self.scope.route, auth_mode="api_key")
        unbounded = replace(self.scope.route, route_policy="embedded space")
        bad_scope = (
            {"route": invalid_route}, {"route": google}, {"route": api}, {"route": unbounded}, {"attempt": ""},
            {"cutoff": replace(self.cutoff, nanoseconds=2**63)}, {"cutoff": replace(self.cutoff, nanoseconds=True)},
            {"native_conversation": "\N{SNOWMAN}"},
        )
        for change in bad_scope:
            scope = replace(self.scope, **change)
            with self.subTest(scope=tuple(change)):
                self.assert_refused(read_turn._ClaudeReadContinuation,
                                    replace(self.pins, scope=scope, initial=replace(self.initial, scope=scope)))
        for change in (
            {"initial": replace(self.initial, scope=replace(self.scope))},
            {"initial": replace(self.initial, observer="other-source")},
            {"initial": replace(self.initial, wire_sha256="A" * 64)},
            {"initial": replace(self.initial, at=self.cutoff)},
            {"initial": object.__new__(read_turn._InitialUser)}, {"file": self.marker_path},
            {"inventory_sha256": "short"}, {"effect_observer": False},
        ):
            with self.subTest(pins=tuple(change)):
                self.assert_refused(read_turn._ClaudeReadContinuation, replace(self.pins, **change))
        self.assert_refused(read_turn._ClaudeReadContinuation, object.__new__(read_turn._ReadPins))

    def test_native_receipt_refuses_crossed_source_identity_and_timing(self):
        raw = self.wire(self.read_frame())
        native = self.bound_request(raw)
        cases = (
            {"scope": replace(self.scope)}, {"scope": replace(self.scope, native_lifetime="replacement")},
            {"initial": replace(self.initial)}, {"inventory_sha256": "9" * 64},
            {"wire_sha256": "9" * 64}, {"observer": "wrong-source"}, {"observation": self.initial.observation},
            {"outer_id": "different-sdk"}, {"inner_id": 2}, {"inner_id": True},
            {"at": self.at(30)}, {"at": replace(self.at(40), boot_id="different-boot")},
            {"at": replace(self.at(40), resume_epoch="different-resume")},
            {"at": replace(self.at(40), domain="CLOCK_MONOTONIC")},
        )
        for change in cases:
            machine = read_turn._ClaudeReadContinuation(self.pins)
            with self.subTest(native=tuple(change)):
                self.assert_refused(machine.observe_read, raw, replace(native, **change))
                self.assert_phase(machine, read_turn._Phase.CLOSED)

    def test_native_tool_events_bind_both_roles_names_arguments_and_third_id(self):
        raw = self.wire(self.read_frame())
        native = self.bound_request(raw)
        for field in ("pre_tool_use", "assistant_tool_use"):
            old = getattr(native, field)
            wrong_role = (read_turn._ToolUseRole.ASSISTANT_TOOL_USE if field == "pre_tool_use"
                          else read_turn._ToolUseRole.PRE_TOOL_USE)
            changes = (
                {"tool_use_id": "other-tool-use"}, {"name": "mcp__opencode__write"},
                {"arguments_sha256": "9" * 64}, {"observer": "unapproved-observer"},
                {"scope": replace(self.scope)}, {"role": wrong_role}, {"at": self.initial.at},
            )
            for change in changes:
                with self.subTest(field=field, evidence=tuple(change)):
                    machine = read_turn._ClaudeReadContinuation(self.pins)
                    self.assert_refused(machine.observe_read, raw, replace(native, **{field: replace(old, **change)}))
        machine = read_turn._ClaudeReadContinuation(self.pins)
        reused = replace(native.assistant_tool_use, observation=native.pre_tool_use.observation)
        self.assert_refused(machine.observe_read, raw, replace(native, assistant_tool_use=reused))
        reversed_before = replace(native.pre_tool_use, at=self.at(35))
        machine = read_turn._ClaudeReadContinuation(self.pins)
        machine.observe_read(raw, replace(native, pre_tool_use=reversed_before))
        self.assert_phase(machine, read_turn._Phase.PENDING)

    def test_read_decoder_rejects_unknown_shapes_and_preserves_strict_wire_ids(self):
        frame = self.read_frame()
        request = frame["request"]
        message = request["message"]
        wrong_path = {"name": self.tool_name, "arguments": {"path": "beside.txt"}}
        extra_argument = {"name": self.tool_name, "arguments": {"path": self.marker_path, "limit": 1}}
        cases = (
            {**frame, "type": "user"}, {**frame, "extra": 1}, {**frame, "request_id": "same-role-wrong-sdk"},
            {**frame, "request": {**request, "server_name": "another-server"}},
            {**frame, "request": {**request, "subtype": "hook_callback"}},
            {**frame, "request": {**request, "message": {**message, "jsonrpc": 2.0}}},
            {**frame, "request": {**request, "message": {**message, "method": "tools/list"}}},
            self.read_frame(inner=True), self.read_frame(inner=0), self.read_frame(inner=self.max_inner_id + 1),
            self.read_frame(inner="1"), self.read_frame(inner=2), self.read_frame(params=wrong_path),
            self.read_frame(params=extra_argument), self.read_frame(params={**wrong_path, "name": "write"}),
            self.read_frame(params={"name": self.tool_name, "arguments": {"path": self.marker_path}, "_meta": {}}),
        )
        for sequence, invalid in enumerate(cases):
            with self.subTest(case=sequence):
                raw = self.wire(invalid)
                machine = read_turn._ClaudeReadContinuation(self.pins)
                self.assert_refused(machine.observe_read, raw, self.bound_request(raw))

    def test_response_decoder_rejects_wrong_ids_errors_extra_content_and_controls(self):
        response = self.response_frame()
        envelope = response["response"]
        rpc = envelope["response"]["mcp_response"]
        cases = (
            self.response_frame(outer="wrong-outer"), self.response_frame(inner=2), self.response_frame(inner=True),
            self.response_frame(inner="1"), self.response_frame(is_error=0), self.response_frame(is_error=True),
            {**response, "unexpected": True}, {**response, "type": "user"},
            {**response, "response": {**envelope, "subtype": "error"}},
            {**response, "response": {**envelope, "response": {"mcp_response": {**rpc, "error": {}}}}},
        )
        for sequence, invalid in enumerate(cases):
            with self.subTest(case=sequence):
                self.assert_bad_response(self.wire(invalid))
        for text in ("forbidden\x80", "forbidden\r", "forbidden\x7f"):
            with self.subTest(text=ascii(text)):
                machine, offer = self.prepare()
                self.assert_refused(machine.accept_result, *self.stock_evidence(offer, text=text))
        for blocks in ([], [{"type": "image", "text": self.text}], rpc["result"]["content"] * 2,
                       [{"type": "text", "text": None}]):
            rpc["result"]["content"] = blocks
            self.assert_bad_response(self.wire(response))

    def assert_bad_response(self, raw):
        machine, offer = self.prepare()
        self.assert_refused(machine.accept_result, *self.stock_evidence(offer, raw=raw))
        self.assert_phase(machine, read_turn._Phase.CLOSED)

    def test_wire_precheck_refuses_oversize_nonbytes_framing_and_digests_before_decoder(self):
        request_raw = self.wire(self.read_frame())
        response_raw = self.wire(self.response_frame())
        with patch.object(read_turn, "_decode") as decode:
            for invalid in (
                b"", request_raw[:-1], request_raw + b"\n", b"\xef\xbb\xbf" + request_raw, b" " + request_raw,
                request_raw.replace(b"}\n", b"}\r\n"), request_raw + b"x", b"[]" + b"\n", bytearray(request_raw),
                self.pad_frame(request_raw, 4097),
            ):
                machine = read_turn._ClaudeReadContinuation(self.pins)
                self.assert_refused(machine.observe_read, invalid, self.bound_request(invalid))
            machine = read_turn._ClaudeReadContinuation(self.pins)
            self.assert_refused(machine.observe_read, request_raw, self.native)
            decode.assert_not_called()
        machine, offer = self.prepare()
        with patch.object(read_turn, "_decode") as decode:
            self.assert_refused(machine.accept_result, *self.stock_evidence(offer, raw=self.pad_frame(response_raw, 8193)))
            decode.assert_not_called()
        machine, offer = self.prepare()
        _, delivery, effect, result = self.stock_evidence(offer)
        with patch.object(read_turn, "_decode") as decode:
            self.assert_refused(machine.accept_result, response_raw, delivery, effect, replace(result, wire_sha256="9" * 64))
            decode.assert_not_called()

    @staticmethod
    def pad_frame(raw, length):
        return raw[:-2] + b" " * (length - len(raw)) + raw[-2:]

    def test_exact_frame_and_encoded_text_caps_and_empty_text(self):
        request_raw = self.pad_frame(self.wire(self.read_frame()), 4096)
        for text in ("", "\N{LATIN SMALL LETTER E WITH ACUTE}" * 2048):
            with self.subTest(encoded_bytes=len(text.encode())):
                machine, offer = self.prepare(raw=request_raw)
                response = self.pad_frame(self.wire(self.response_frame(text=text)), 8192)
                receipt = machine.accept_result(*self.stock_evidence(offer, text=text, raw=response))
                self.assertEqual(receipt.rendered_text_sha256, sha256(text.encode()).hexdigest())
        oversized = "\N{LATIN SMALL LETTER E WITH ACUTE}" * 2048 + "x"
        machine, offer = self.prepare()
        self.assert_refused(machine.accept_result, *self.stock_evidence(offer, text=oversized))

    def test_largest_synthetic_inner_request_id_matches_the_same_conversation_result(self):
        self.native = replace(self.native, inner_id=self.max_inner_id)
        machine, offer = self.prepare()
        self.assertEqual(offer.inner_id, self.max_inner_id)
        machine.accept_result(*self.stock_evidence(offer))
        self.assert_phase(machine, read_turn._Phase.CONSUMED)

    def test_strict_json_decoder_refusals_are_cause_free(self):
        raw = self.wire(self.read_frame())
        for badly_encoded in (
            b'{"bad":"\xff"}\n', b'{"bad":"\\ud800"}\n', b'{"bad":NaN}\n', b'{"bad":Infinity}\n',
            b'{"bad":1.0}\n', b'{"bad":1,"bad":2}\n', b'{"bad":' + b"[" * 20 + b"0" + b"]" * 20 + b"}\n",
            b'{"unterminated":}\n',
        ):
            machine = read_turn._ClaudeReadContinuation(self.pins)
            self.assert_refused(machine.observe_read, badly_encoded, self.bound_request(badly_encoded))

        machine = read_turn._ClaudeReadContinuation(self.pins)
        diagnostic = "PRIVATE_DECODER_DIAGNOSTIC"
        with patch.object(read_turn, "_decode", side_effect=AgentTextRefused(diagnostic)):
            try:
                machine.observe_read(raw, self.bound_request(raw))
            except read_turn.ClaudeReadContinuationRefused as caught:
                self.assertEqual(str(caught), "Claude read continuation refused.")
                self.assertTrue(caught.__suppress_context__)
                self.assertNotIn(diagnostic, "".join(traceback.format_exception(caught)))
            else:
                self.fail("expected cause-free restriction")

    def test_stock_delivery_must_name_the_exact_offer_operation_and_third_id(self):
        changes = (
            {"scope": replace(self.scope)}, {"observer": "crossed-stock-observer"},
            {"observation": self.initial.observation}, {"offer_sha256": "9" * 64}, {"name": "write"},
            {"tool_use_id": "another-use"}, {"operation": "different-op"}, {"arguments_sha256": "9" * 64},
            {"complete": False}, {"complete": 1}, {"at": self.native.at},
        )
        for change in changes:
            with self.subTest(delivery=tuple(change)):
                machine, offer = self.prepare()
                raw, delivery, effect, result = self.stock_evidence(offer)
                self.assert_refused(machine.accept_result, raw, replace(delivery, **change), effect, result)
                self.assert_phase(machine, read_turn._Phase.CLOSED)

    def test_observed_read_effect_must_be_complete_confined_and_on_the_exact_file(self):
        changes = (
            {"scope": replace(self.scope)}, {"observer": "crossed-effect-observer"},
            {"observation": self.native.pre_tool_use.observation}, {"offer_sha256": "9" * 64},
            {"delivery_observation": "crossed-delivery"}, {"operation": "crossed-operation"},
            {"name": "write"}, {"requested_path": "another.txt"}, {"resolved_workspace": "another-workspace"},
            {"resolved_file": self.marker_path}, {"file_sha256": "9" * 64},
            {"rendered_text_sha256": "9" * 64}, {"sandbox_only": False}, {"sandbox_only": 1},
            {"denied_effects": 1}, {"denied_effects": False}, {"extra_effects": 1},
            {"extra_effects": False}, {"completed": False}, {"completed": 1},
        )
        for change in changes:
            with self.subTest(effect=tuple(change)):
                machine, offer = self.prepare()
                raw, delivery, effect, result = self.stock_evidence(offer)
                self.assert_refused(machine.accept_result, raw, delivery, replace(effect, **change), result)
                self.assert_phase(machine, read_turn._Phase.CLOSED)

    def test_effect_started_after_delivery_and_finished_before_result(self):
        for change in (
            {"started_at": self.at(45)}, {"started_at": self.at(50)}, {"started_at": self.at(71)},
            {"at": self.at(80)}, {"at": replace(self.at(70), resume_epoch="different-resume")},
        ):
            with self.subTest(effect=change):
                machine, offer = self.prepare()
                raw, delivery, effect, result = self.stock_evidence(offer)
                self.assert_refused(machine.accept_result, raw, delivery, replace(effect, **change), result)
        machine, offer = self.prepare()
        raw, delivery, effect, result = self.stock_evidence(offer)
        machine.accept_result(raw, delivery, replace(effect, started_at=effect.at), result)
        self.assert_phase(machine, read_turn._Phase.CONSUMED)

    def test_stock_result_requires_original_causal_witnesses_and_fresh_cutoff(self):
        changes = (
            {"scope": replace(self.scope)}, {"observer": "crossed-stock-observer"},
            {"observation": self.native.assistant_tool_use.observation}, {"offer_sha256": "9" * 64},
            {"delivery_observation": "other-delivery"}, {"effect_observation": "other-effect"},
            {"operation": "other-operation"}, {"at": self.at(70)}, {"at": self.cutoff},
        )
        for change in changes:
            with self.subTest(result=tuple(change)):
                machine, offer = self.prepare()
                raw, delivery, effect, result = self.stock_evidence(offer)
                self.assert_refused(machine.accept_result, raw, delivery, effect, replace(result, **change))
        machine, offer = self.prepare()
        raw, delivery, effect, result = self.stock_evidence(offer)
        same_id = replace(result, observation=delivery.observation)
        self.assert_refused(machine.accept_result, raw, delivery, effect, same_id)

    def test_replacement_with_identical_wire_ids_cannot_receive_old_read_result(self):
        old_machine, old_offer = self.prepare()
        old_stock = self.stock_evidence(old_offer)
        new_scope = replace(self.scope, native_lifetime="replacement", native_endpoint="other-endpoint")
        initial = replace(self.initial, scope=new_scope)
        pins = replace(self.pins, scope=new_scope, initial=initial)
        pre = replace(self.native.pre_tool_use, scope=new_scope)
        assistant = replace(self.native.assistant_tool_use, scope=new_scope)
        raw = self.wire(self.read_frame())
        native = replace(self.bound_request(raw), scope=new_scope, initial=initial,
                         pre_tool_use=pre, assistant_tool_use=assistant)
        machine = read_turn._ClaudeReadContinuation(pins)
        offer = machine.observe_read(raw, native)
        self.assertEqual((old_offer.outer_id, old_offer.inner_id, old_offer.native_tool_use_id),
                         (offer.outer_id, offer.inner_id, offer.native_tool_use_id))
        self.assertNotEqual(old_offer.offer_sha256, offer.offer_sha256)
        self.assert_refused(machine.accept_result, *old_stock)
        self.assert_phase(machine, read_turn._Phase.CLOSED)
        self.assert_phase(old_machine, read_turn._Phase.PENDING)

    def test_phase_misordering_stop_and_duplicate_proposals_close_only_the_owned_state(self):
        raw = self.wire(self.read_frame())
        stopped = read_turn._ClaudeReadContinuation(self.pins)
        stopped.stop()
        stopped.stop()
        self.assert_refused(stopped.observe_read, raw, self.bound_request(raw))
        self.assert_phase(stopped, read_turn._Phase.CLOSED)

        pending, offer = self.prepare()
        stock = self.stock_evidence(offer)
        self.assert_refused(pending.observe_read, raw, self.bound_request(raw))
        self.assert_refused(pending.accept_result, *stock)
        self.assert_phase(pending, read_turn._Phase.CLOSED)

        pending, offer = self.prepare()
        pending.stop()
        self.assert_refused(pending.accept_result, *self.stock_evidence(offer))
        self.assert_phase(pending, read_turn._Phase.CLOSED)

        empty = read_turn._ClaudeReadContinuation(self.pins)
        self.assert_refused(empty.accept_result, *stock)
        self.assert_refused(empty.observe_read, raw, self.bound_request(raw))
        self.assert_phase(empty, read_turn._Phase.CLOSED)

    def test_foreign_pid_and_thread_refuse_all_operations_without_altering_pending(self):
        machine, offer = self.prepare()
        pending = machine._pending
        raw = self.wire(self.read_frame())
        methods = (
            (machine.observe_read, (raw, self.bound_request(raw))),
            (machine.accept_result, self.stock_evidence(offer)), (machine.stop, ()),
        )
        for method, args in methods:
            with self.subTest(operation=method.__name__):
                with (
                    patch.object(read_turn, "getpid", return_value=os.getpid() + 1),
                    patch.object(read_turn, "current_thread", side_effect=AssertionError("checked thread first")),
                ):
                    self.assert_refused(method, *args)
                with patch.object(read_turn, "current_thread", return_value=object()):
                    self.assert_refused(method, *args)
                self.assert_phase(machine, read_turn._Phase.PENDING)
                self.assertIs(machine._pending, pending)
        machine.accept_result(*self.stock_evidence(offer))
        with patch.object(read_turn, "current_thread", return_value=object()):
            self.assert_refused(machine.stop)
        self.assert_phase(machine, read_turn._Phase.CONSUMED)

    def test_foreign_in_flight_operation_cannot_poison_original_decode(self):
        machine = read_turn._ClaudeReadContinuation(self.pins)
        raw = self.wire(self.read_frame())
        decode = read_turn._decode

        def foreign_stop(unframed):
            with patch.object(read_turn, "current_thread", return_value=object()):
                self.assert_refused(machine.stop)
            self.assertIs(machine._in_flight, True)
            self.assertIs(machine._poisoned, False)
            return decode(unframed)

        with patch.object(read_turn, "_decode", side_effect=foreign_stop):
            machine.observe_read(raw, self.bound_request(raw))
        self.assert_phase(machine, read_turn._Phase.PENDING)

    def test_swallowed_reentry_quarantines_outer_observe_and_accept(self):
        decode = read_turn._decode
        raw = self.wire(self.read_frame())
        receipt = self.bound_request(raw)
        for operation in ("observe_read", "accept_result", "stop"):
            for entering in ("observe_read", "accept_result"):
                with self.subTest(outer=entering, inner=operation):
                    machine = read_turn._ClaudeReadContinuation(self.pins)
                    if entering == "accept_result":
                        offer = machine.observe_read(raw, receipt)
                        outer_args = self.stock_evidence(offer)
                    else:
                        outer_args = (raw, receipt)
                    inner_args = {"observe_read": (raw, receipt), "accept_result": (None, None, None, None), "stop": ()}

                    def reenter(unframed):
                        self.assert_refused(getattr(machine, operation), *inner_args[operation])
                        return decode(unframed)

                    with patch.object(read_turn, "_decode", side_effect=reenter):
                        self.assert_refused(getattr(machine, entering), *outer_args)
                    self.assert_phase(machine, read_turn._Phase.QUARANTINED, poisoned=True)
                    machine.stop()
                    self.assert_refused(machine.observe_read, raw, receipt)
                    self.assert_phase(machine, read_turn._Phase.QUARANTINED, poisoned=True)

    def test_swallowed_reentry_at_stop_cannot_publish_closed_over_quarantine(self):
        machine, _ = self.prepare()
        owner_type = read_turn._ClaudeReadContinuation
        publish = owner_type._publish

        def reenter(state, phase, pending=None):
            self.assertIs(state, machine)
            self.assert_refused(state.stop)
            publish(state, phase, pending)

        with patch.object(owner_type, "_publish", reenter):
            self.assert_refused(machine.stop)
        self.assert_phase(machine, read_turn._Phase.QUARANTINED, poisoned=True)
        machine.stop()
        self.assert_phase(machine, read_turn._Phase.QUARANTINED, poisoned=True)

    def test_swallowed_reentry_after_state_publication_blocks_the_outer_receipt(self):
        raw = self.wire(self.read_frame())
        machine = read_turn._ClaudeReadContinuation(self.pins)
        owner_type = read_turn._ClaudeReadContinuation
        publish = owner_type._publish

        def publish_then_reenter(state, phase, pending=None):
            publish(state, phase, pending)
            self.assert_refused(state.stop)

        with patch.object(owner_type, "_publish", publish_then_reenter):
            self.assert_refused(machine.observe_read, raw, self.bound_request(raw))
        self.assert_phase(machine, read_turn._Phase.QUARANTINED, poisoned=True)

    def test_original_interrupts_escape_with_pending_cleared_and_terminal_quarantine(self):
        raw = self.wire(self.read_frame())
        receipt = self.bound_request(raw)
        for interruption in (KeyboardInterrupt("interrupt"), SystemExit(91)):
            with self.subTest(interruption=type(interruption).__name__):
                empty = read_turn._ClaudeReadContinuation(self.pins)
                pending, offer = self.prepare()
                methods = ((empty, empty.observe_read, (raw, receipt)),
                           (pending, pending.accept_result, self.stock_evidence(offer)))
                for machine, action, args in methods:
                    with patch.object(read_turn, "_decode", side_effect=interruption):
                        with self.assertRaises(type(interruption)) as caught:
                            action(*args)
                    self.assertIs(caught.exception, interruption)
                    machine.stop()
                    self.assertIs(machine._phase, read_turn._Phase.QUARANTINED)
                    self.assertIsNone(machine._pending)
                    self.assertIs(machine._in_flight, False)

    def test_exact_records_redact_nested_text_and_runtime_class_renames(self):
        machine, offer = self.prepare()
        self.assertEqual(repr(machine), "_ClaudeReadContinuation(<redacted>)")
        raw, delivery, effect, result = self.stock_evidence(offer)
        receipt = machine.accept_result(raw, delivery, effect, result)
        records = (
            (self.scope, "_ReadScope(<redacted>)"), (self.pins, "_ReadPins(<redacted>)"),
            (self.initial, "_InitialUser(<redacted>)"), (self.native.pre_tool_use, "_ToolUse(<redacted>)"),
            (self.native, "_NativeRead(<redacted>)"), (offer, "_OfferCorrelation(<redacted>)"),
            (delivery, "_StockDelivery(<redacted>)"), (effect, "_ReadEffect(<redacted>)"),
            (result, "_StockResult(<redacted>)"), (receipt, "_PreAccountingReadCorrelation(<redacted>)"),
        )
        for value, expected in records:
            kind = type(value)
            original_name = kind.__name__
            try:
                kind.__name__ = "PRIVATE_RENAMED"
                self.assertEqual(repr(value), expected)
                self.assertEqual(str(value), expected)
            finally:
                kind.__name__ = original_name
        all_records = repr(tuple(record for record, _ in records))
        self.assertNotIn(self.text, all_records)
        self.assertNotIn(self.scope.native_endpoint, all_records)
        for structure in (object.__new__(read_turn._StockDelivery), object.__new__(read_turn._ReadEffect),
                          object.__new__(read_turn._StockResult)):
            machine, offer = self.prepare()
            raw, delivery, effect, result = self.stock_evidence(offer)
            records = [delivery, effect, result]
            for index, value in enumerate(records):
                if type(value) is type(structure):
                    records[index] = structure
            self.assert_refused(machine.accept_result, raw, *records)


class PrivateClaudeTextTests(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory(prefix="oc-claude-turn-")
        self.addCleanup(private.cleanup)
        self.root = Path(private.name)
        self.route = ClaudeTextAdapter("personal", "claude-fixture")

    def issue(self, *, route=None, deadline=None, generation="generation-1", epoch="epoch-1", exposure="0" * 64):
        route = self.route if route is None else route
        return route.issue_grant(
            self.root, credential_generation=generation, selection_epoch=epoch, exposure_digest=exposure,
            deadline=time.monotonic() + 10 if deadline is None else deadline,
            request_target=StockRequestTarget(
                port=8401, token="fixture-only-token", instructions_digest=sha256(b"fixture instructions").hexdigest(),
                output_limit=1024,
            ),
        )

    def grant(self):
        grant = self.issue()
        self.addCleanup(grant.close)
        return grant

    def record(self, grant, name):
        return self.root / grant.incarnation / name

    def run_child(self, grant, prompt="Summarize this sentence", **kwargs):
        request = self.route.lower_request(self.stock_request(prompt), grant=grant)
        return FixtureTurn(grant.workspace, _grant=grant, **kwargs).run(request)

    def open_stdin_child(self, workspace):
        # The direct child gives the test a readable positive control and a real pinned stdin.
        child = subprocess.Popen(
            ["/usr/bin/cat"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            bufsize=0, env={"PATH": "/usr/bin:/bin"}, cwd=workspace,
        )
        self.addCleanup(child.stdout.close)
        self.addCleanup(child.stdin.close)
        self.addCleanup(child.wait, 3)
        self.addCleanup(child.terminate)
        pidfd = os.pidfd_open(child.pid)
        self.addCleanup(os.close, pidfd)
        return child, pidfd

    def pipe_send(self, grant, child, pidfd, packet=b"one physical prompt\n", *, binding=None,
                  prepare=checkpoint):
        return grant._write_claimed_packet(
            binding=grant.binding if binding is None else binding, fd=child.stdin.fileno(), pid=child.pid,
            pidfd=pidfd, packet=packet, verify=checkpoint, checkpoint=prepare,
        )

    def commit(self, grant, prepare=checkpoint):
        grant.commit_delivery(prepare)

    def test_exact_ordinary_replies_and_same_claim_settlement(self):
        entry = self.route.provider_entry(port=8401, worker_token="fixture-only-token")
        self.assertEqual(self.route.scoped_id, "claude--personal")
        self.assertFalse(entry["models"]["claude-fixture"]["capabilities"]["tools"])
        for message in ("Summarize this sentence", "Describe a notebook"):
            with self.subTest(message=message), self.issue() as grant:
                result = self.run_child(grant, message)
                self.assertEqual(result.reply.text, f"fixture: {message}")
                grant.settle(result.reply, result.retirement, checkpoint)
                self.commit(grant, checkpoint)
                answer = grant.receive()
                self.assertIn(message.encode("ascii"), answer)
                self.assertIsNone(grant.receive())
                claim = self.record(grant, grant.claim_name).read_bytes()
                receipt = json.loads(self.record(grant, grant.settlement_name).read_bytes())
                self.assertEqual(receipt["claim_digest"], sha256(claim).hexdigest())
                self.assertEqual(receipt["terminal_digest"], result.reply.terminal_digest)
                self.assertEqual(receipt["reply_digest"], sha256(answer).hexdigest())
                self.assertEqual(receipt["reply_bytes"], len(answer))
                self.assertEqual(receipt["usage"]["source"], "synthetic")
                self.assertEqual(receipt["retirement"]["pid"], result.retirement.write.child_pid)
                with self.assertRaisesRegex(TurnRefused, "delivery_closed"):
                    self.commit(grant, checkpoint)

    @staticmethod
    def stock_request(prompt, *, token="fixture-only-token", **extra):
        body = {
            "model": "claude-fixture",
            "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": prompt}]}],
            "instructions": "fixture instructions", "max_output_tokens": 1024,
            "include": ["reasoning.encrypted_content"], "prompt_cache_key": "ses_fixture",
            "store": False, "stream": True, **extra,
        }
        payload = json.dumps(body).encode("utf-8")
        return (
            f"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8401\r\n"
            f"Authorization: Bearer {token}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(payload)}\r\n\r\n"
        ).encode("ascii") + payload

    def test_invalid_route_and_tools_refused_before_holder(self):
        grant = self.grant()
        for raw in (
            self.stock_request("hello", tools=[{}]),
            self.stock_request("hello", model="different-model"),
            self.stock_request("hello", token="sibling-token"),
        ):
            with self.subTest(raw=raw), self.assertRaises((TextWireError, ValueError)):
                self.route.lower_request(raw, grant=grant)

    def test_authenticated_request_stays_on_original_route_and_grant(self):
        raw = self.stock_request("Describe a notebook")
        original = self.grant()
        request = self.route.lower_request(raw, grant=original)
        with self.assertRaisesRegex(TurnRefused, "grant_request_already_bound"):
            self.route.lower_request(raw, grant=original)
        forged = replace(request, text="A different request")
        original_turn = FixtureTurn(original.workspace, _grant=original)
        with self.assertRaisesRegex(TurnRefused, "grant_request_mismatch"):
            original_turn.run(forged)
        self.assertFalse(self.record(original, original.claim_name).exists())
        sibling = ClaudeTextAdapter("work", self.route.model)
        for route in (sibling, self.route):
            with self.subTest(route=route), self.issue(route=route) as other:
                if route == sibling:
                    with self.assertRaisesRegex(TurnRefused, "grant_binding_mismatch"):
                        self.route.lower_request(raw, grant=other)
                other_turn = FixtureTurn(other.workspace, _grant=other)
                with self.assertRaisesRegex(TurnRefused, "grant_request_mismatch"):
                    other_turn.run(request)
                self.assertFalse(self.record(other, other.claim_name).exists())
        result = FixtureTurn(original.workspace, _grant=original).run(request)
        self.assertEqual(result.reply.text, "fixture: Describe a notebook")

    def test_cancellation_after_retirement_closes_original_grant(self):
        for settled in (False, True):
            with self.subTest(settled=settled), self.issue() as grant:
                result = self.run_child(grant)
                if settled:
                    grant.settle(result.reply, result.retirement, checkpoint)
                grant.cancel_delivery()
                self.assertTrue(grant.is_set())
                with self.assertRaisesRegex(TurnRefused, "grant_issuer_retired"):
                    grant.settle(result.reply, result.retirement, checkpoint)
                with self.assertRaisesRegex(TurnRefused, "delivery_closed"):
                    self.commit(grant)
                self.assertIsNone(grant.receive())

    def test_mismatched_authority_fails_before_claim(self):
        grant = self.grant()
        child, pidfd = self.open_stdin_child(grant.workspace)
        for field, wrong in (
            ("route", "claude--other"), ("model", "wrong-model"), ("job", "wrong-job"), ("lease", "lease-2"),
            ("credential_generation", "generation-2"), ("selection_epoch", "epoch-2"), ("exposure_digest", "a" * 64),
        ):
            with self.subTest(field=field):
                bad = replace(grant.binding, **{field: wrong})
                with self.assertRaisesRegex(TurnRefused, "grant_binding_mismatch"):
                    self.pipe_send(grant, child, pidfd, binding=bad)
        self.assertFalse(self.record(grant, grant.claim_name).exists())
        self.pipe_send(grant, child, pidfd)
        child.stdin.close()
        self.assertEqual(child.stdout.read(), b"one physical prompt\n")

    def test_same_grant_has_one_physical_write_across_processes(self):
        grant = self.grant()
        child, pidfd = self.open_stdin_child(grant.workspace)
        start_r, start_w = os.pipe()
        actors = []
        try:
            for _ in range(2):
                actor = os.fork()
                if actor == 0:
                    try:
                        os.close(start_w)
                        os.read(start_r, 1)
                        self.pipe_send(grant, child, pidfd)
                    except TurnRefused as error:
                        os._exit(23 if str(error) in {"grant_busy", "grant_spent"} else 1)
                    except BaseException:
                        os._exit(2)
                    os._exit(0)
                actors.append(actor)
            os.write(start_w, b"xx")
        finally:
            os.close(start_r)
            os.close(start_w)
            states = [os.waitstatus_to_exitcode(os.waitpid(actor, 0)[1]) for actor in actors]
        self.assertEqual(sorted(states), [0, 23])
        child.stdin.close()
        self.assertEqual(child.stdout.read(), b"one physical prompt\n")
        self.assertEqual(len(list(self.record(grant, "").glob("*.claim"))), 1)

    def test_killed_writer_cannot_reopen_grant_with_no_claim_file(self):
        grant = self.grant()
        child, pidfd = self.open_stdin_child(grant.workspace)
        actor = os.fork()
        if actor == 0:
            try:
                with patch.object(grant, "_publish", side_effect=lambda *_: os._exit(37)):
                    self.pipe_send(grant, child, pidfd)
            except BaseException:
                os._exit(1)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(actor, 0)[1]), 37)
        self.assertFalse(self.record(grant, grant.claim_name).exists())
        with self.assertRaisesRegex(TurnRefused, "grant_spent"):
            self.pipe_send(grant, child, pidfd)
        child.stdin.close()
        self.assertEqual(child.stdout.read(), b"")

    def test_retired_owner_invalidates_old_fork_with_or_without_claim(self):
        child, child_pidfd = self.open_stdin_child(self.root)
        for mode in ("visible", "partial", "missing"):
            with self.subTest(mode=mode):
                status_r, status_w = os.pipe()
                issuer = os.fork()
                if issuer == 0:
                    try:
                        os.close(status_r)
                        grant = self.issue()
                        if mode == "visible":
                            self.run_child(grant, "prior owner's fixture message")
                        if mode == "partial":
                            self.record(grant, grant.claim_name).write_bytes(b"{")
                        if mode == "missing":
                            self.record(grant, grant.lock_name).unlink()
                            grant.workspace.rmdir()
                            self.record(grant, "").rmdir()
                        survivor = os.fork()
                        if survivor != 0:
                            os._exit(0)
                        try:
                            poll = select.poll()
                            poll.register(grant.writer_descriptors()[2], select.POLLIN)
                            if not poll.poll(3000):
                                os._exit(2)
                            self.pipe_send(grant, child, child_pidfd)
                        except TurnRefused as error:
                            os.write(status_w, str(error).encode("ascii"))
                        os._exit(0)
                    except BaseException:
                        os._exit(1)
                os.close(status_w)
                try:
                    self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(issuer, 0)[1]), 0)
                    self.assertTrue(select.select([status_r], [], [], 4)[0], "retirement audit timed out")
                    self.assertEqual(os.read(status_r, 128), b"grant_issuer_retired")
                finally:
                    os.close(status_r)
        child.stdin.close()
        self.assertEqual(child.stdout.read(), b"")

    def test_fresh_grant_cannot_reissue_old_binding_or_use_its_child(self):
        with self.issue() as old:
            old_child, old_pidfd = self.open_stdin_child(old.workspace)
            old_binding = old.binding
            old_workspace = old.workspace
            self.pipe_send(old, old_child, old_pidfd, b"previous owner's prompt\n")

        with self.assertRaisesRegex(TypeError, "binding"):
            self.route.issue_grant(self.root, binding=old_binding)

        with self.issue() as fresh:
            self.assertNotEqual(fresh.binding.job, old_binding.job)
            self.assertNotEqual(fresh.binding.lease, old_binding.lease)
            self.assertNotEqual(fresh.workspace, old_workspace)
            with self.assertRaisesRegex(TurnRefused, "grant_binding_mismatch"):
                self.pipe_send(fresh, old_child, old_pidfd, binding=old_binding)
            with self.assertRaisesRegex(TurnRefused, "native_workspace_unverified"):
                self.pipe_send(fresh, old_child, old_pidfd)
            self.assertFalse(self.record(fresh, fresh.claim_name).exists())
            child, pidfd = self.open_stdin_child(fresh.workspace)
            self.pipe_send(fresh, child, pidfd, b"fresh job and child\n")
            child.stdin.close()
            self.assertEqual(child.stdout.read(), b"fresh job and child\n")
        old_child.stdin.close()
        self.assertEqual(old_child.stdout.read(), b"previous owner's prompt\n")

    def test_cancellation_while_writer_paused_after_durable_claim(self):
        grant = self.grant()
        child, pidfd = self.open_stdin_child(grant.workspace)
        reached_r, reached_w = os.pipe()
        resume_r, resume_w = os.pipe()
        original = grant._publish
        actor = os.fork()
        if actor == 0:
            def pause_after_publish(*args):
                receipt = original(*args)
                os.write(reached_w, b"x")
                if not select.select([resume_r], [], [], 4)[0]:
                    os._exit(2)
                os.read(resume_r, 1)
                return receipt
            try:
                with patch.object(grant, "_publish", side_effect=pause_after_publish):
                    self.pipe_send(grant, child, pidfd)
            except TurnRefused as error:
                os._exit(0 if str(error) == "grant_issuer_retired" else 1)
            except BaseException:
                os._exit(2)
            os._exit(3)
        try:
            self.assertTrue(select.select([reached_r], [], [], 4)[0], "claim checkpoint missing")
            self.assertEqual(os.read(reached_r, 1), b"x")
            grant.cancel_delivery()
            os.write(resume_w, b"x")
        finally:
            for fd in (reached_r, reached_w, resume_r, resume_w):
                os.close(fd)
            result = os.waitstatus_to_exitcode(os.waitpid(actor, 0)[1])
        self.assertEqual(result, 0)
        self.assertTrue(self.record(grant, grant.claim_name).is_file())
        with self.assertRaises(TurnRefused):
            self.pipe_send(grant, child, pidfd)
        child.stdin.close()
        self.assertEqual(child.stdout.read(), b"")

    def test_cancellation_on_final_claim_readback_refuses_physical_write(self):
        grant = self.grant()
        child, pidfd = self.open_stdin_child(grant.workspace)
        original = grant._read
        claim_reads = 0

        def read_and_cancel(name):
            nonlocal claim_reads
            record = original(name)
            if name == grant.claim_name:
                claim_reads += 1
                if claim_reads == 2:
                    grant.cancel_delivery()
            return record

        with patch.object(grant, "_read", side_effect=read_and_cancel):
            with self.assertRaisesRegex(TurnRefused, "grant_issuer_retired"):
                self.pipe_send(grant, child, pidfd)
        self.assertEqual(claim_reads, 2)
        self.assertTrue(self.record(grant, grant.claim_name).is_file())
        with self.assertRaises(TurnRefused):
            self.pipe_send(grant, child, pidfd)
        child.stdin.close()
        self.assertEqual(child.stdout.read(), b"")

    def test_issuer_cancellation_reaches_holder_before_coordinator_polls(self):
        for cancel in (False, True):
            with (
                self.subTest(cancel=cancel),
                self.issue() as grant,
                mmap.mmap(-1, 4, flags=mmap.MAP_SHARED) as state,
            ):
                claim_checked, resume_holder, dispatch_done, writes = range(len(state))
                issuer_pid = os.getpid()
                read_claim = grant._read
                sample_authority = grant._sample_authority
                read_owner = launcher._read_owner
                emit = text_turn._WRITE
                claim_reads = 0

                def wait_for(index):
                    deadline = time.monotonic() + 2
                    while not state[index]:
                        if time.monotonic() >= deadline:
                            raise AssertionError(f"fixture checkpoint {index} timed out")
                        time.sleep(0.001)

                def pause_writer_after_readback(name):
                    nonlocal claim_reads
                    record = read_claim(name)
                    if os.getpid() != issuer_pid and name == grant.claim_name:
                        claim_reads += 1
                        if claim_reads == 2:
                            state[claim_checked] = 1
                            wait_for(resume_holder)
                    return record

                def coordinate_without_polling(*args):
                    wait_for(claim_checked)
                    if cancel:
                        grant.cancel_delivery()
                    state[resume_holder] = 1
                    # The holder must observe the grant directly before we can close the lifeline.
                    wait_for(dispatch_done)
                    return read_owner(*args)

                def record_refusal(*args):
                    try:
                        return sample_authority(*args)
                    except TurnRefused:
                        if os.getpid() != issuer_pid and state[resume_holder]:
                            state[dispatch_done] = 1
                        raise

                def record_write(fd, packet, size):
                    count = emit(fd, packet, size)
                    if os.getpid() != issuer_pid:
                        state[writes] += int(count == size)
                        state[dispatch_done] = 1
                    return count

                with (
                    patch.object(grant, "_read", side_effect=pause_writer_after_readback),
                    patch.object(grant, "_sample_authority", side_effect=record_refusal),
                    patch.object(launcher, "_read_owner", side_effect=coordinate_without_polling),
                    patch.object(text_turn, "_WRITE", side_effect=record_write),
                ):
                    if cancel:
                        with self.assertRaises((TurnRefused, launcher.FixtureLaunchError)):
                            self.run_child(grant)
                    else:
                        result = self.run_child(grant)
                        self.assertEqual(result.reply.text, "fixture: Summarize this sentence")

                self.assertEqual(state[:3], b"\x01\x01\x01")
                self.assertEqual(state[writes], int(not cancel))
                self.assertTrue(self.record(grant, grant.claim_name).is_file())
                self.assertIsNone(grant.receive())

    def test_authority_loss_during_final_endpoint_check_refuses_write(self):
        for reason in ("expired", "cancelled"):
            lost = Event()
            deadline = time.monotonic() + 10
            with self.subTest(reason=reason), self.issue(deadline=deadline) as grant:
                child, pidfd = self.open_stdin_child(grant.workspace)
                original = grant._pipe_identity
                checks = 0

                def clock():
                    return deadline + 1 if reason == "expired" and lost.is_set() else deadline - 1

                def final_endpoint(*args):
                    nonlocal checks
                    endpoint = original(*args)
                    checks += 1
                    if checks == 2:
                        lost.set()
                        if reason == "cancelled":
                            grant.cancel_delivery()
                    return endpoint

                refusal = "grant_issuer_retired" if reason == "cancelled" else "grant_authority_expired"
                with (
                    patch.object(text_turn.time, "monotonic", side_effect=clock),
                    patch.object(grant, "_pipe_identity", side_effect=final_endpoint),
                    self.assertRaisesRegex(TurnRefused, refusal),
                ):
                    self.pipe_send(grant, child, pidfd)
                self.assertEqual(checks, 2)
                self.assertTrue(self.record(grant, grant.claim_name).exists())
                with self.assertRaisesRegex(TurnRefused, "grant_spent|grant_issuer_retired"):
                    self.pipe_send(grant, child, pidfd)
                child.stdin.close()
                self.assertEqual(child.stdout.read(), b"")

    def test_claim_removed_by_last_preparatory_callback_refuses_write(self):
        grant = self.grant()
        child, pidfd = self.open_stdin_child(grant.workspace)
        claim = self.record(grant, grant.claim_name)
        checks = 0

        def prepare():
            nonlocal checks
            checks += 1
            if checks == 2:
                claim.unlink()

        with self.assertRaisesRegex(TurnRefused, "grant_evidence_unverified"):
            self.pipe_send(grant, child, pidfd, prepare=prepare)
        self.assertEqual(checks, 2)
        self.assertFalse(claim.exists())
        with self.assertRaisesRegex(TurnRefused, "grant_spent"):
            self.pipe_send(grant, child, pidfd)
        child.stdin.close()
        self.assertEqual(child.stdout.read(), b"")

    def test_claim_sync_errors_and_readback_substitution_write_nothing(self):
        original = os.fsync
        for fault in ("file", "directory", "replaced"):
            with self.subTest(fault=fault), self.issue() as grant:
                child, pidfd = self.open_stdin_child(grant.workspace)
                claim = self.record(grant, grant.claim_name)
                def sync(fd):
                    target = Path(os.readlink(f"/proc/self/fd/{fd}"))
                    if fault == "file" and target == claim or fault == "directory" and target == claim.parent:
                        raise OSError("synthetic fsync fault")
                    if fault == "replaced" and target == claim.parent:
                        claim.rename(claim.with_suffix(".held"))
                        claim.write_bytes(b"substituted")
                        claim.chmod(0o600)
                    original(fd)
                with patch.object(text_turn.os, "fsync", side_effect=sync):
                    with self.assertRaises(TurnRefused):
                        self.pipe_send(grant, child, pidfd)
                with self.assertRaisesRegex(TurnRefused, "grant_spent"):
                    self.pipe_send(grant, child, pidfd)
                child.stdin.close()
                self.assertEqual(child.stdout.read(), b"")

    def test_no_retry_after_failed_physical_write(self):
        for status in (-1, 1):
            with self.subTest(status=status), self.issue() as grant:
                child, pidfd = self.open_stdin_child(grant.workspace)
                with patch.object(text_turn, "_WRITE", return_value=status) as write:
                    with self.assertRaisesRegex(TurnRefused, "native_write_uncertain"):
                        self.pipe_send(grant, child, pidfd)
                    with self.assertRaisesRegex(TurnRefused, "grant_spent"):
                        self.pipe_send(grant, child, pidfd)
                self.assertEqual(write.call_count, 1)

    def test_live_child_is_not_retirement_evidence(self):
        grant = self.grant()
        child, pidfd = self.open_stdin_child(grant.workspace)
        written = self.pipe_send(grant, child, pidfd)
        result = NativeText("fake", 1, 1, "b" * 64)
        with self.assertRaisesRegex(TurnRefused, "native_retirement_unverified"):
            grant.confirm_retirement(written, pidfd, result, check_reaped=lambda: True)
        with self.assertRaisesRegex(TurnRefused, "native_retirement_unverified"):
            grant.settle(result, RetirementWitness(written), checkpoint)
        self.assertIsNone(grant.receive())

    def test_retirement_cannot_replace_the_first_reply_commitment(self):
        grant = self.grant()
        child, pidfd = self.open_stdin_child(grant.workspace)
        written = self.pipe_send(grant, child, pidfd)
        child.stdin.close()
        self.assertEqual(child.wait(3), 0)
        first = NativeText("first verified reply", 1, 1, "c" * 64)
        second = NativeText("different reply", 1, 1, "d" * 64)
        retired = grant.confirm_retirement(written, pidfd, first, check_reaped=lambda: child.returncode == 0)
        with self.assertRaisesRegex(TurnRefused, "native_retirement_unverified"):
            grant.confirm_retirement(written, pidfd, second, check_reaped=lambda: child.returncode == 0)
        grant.settle(first, retired, checkpoint)
        self.commit(grant, checkpoint)
        self.assertIn(b"first verified reply", grant.receive())

    def test_wrong_reply_and_retirement_refuse_same_claim_settlement(self):
        grant = self.grant()
        result = self.run_child(grant)
        with self.assertRaisesRegex(TurnRefused, "grant_reply_mismatch"):
            grant.settle(replace(result.reply, terminal_digest="0" * 64), result.retirement, checkpoint)
        bad = RetirementWitness(replace(result.retirement.write, child_pid=0))
        with self.assertRaisesRegex(TurnRefused, "grant_claim_mismatch"):
            grant.settle(result.reply, bad, checkpoint)
        self.assertIsNone(grant.receive())

    def test_settlement_sync_or_replacement_prevents_delivery(self):
        original = os.fsync
        for fault in ("file", "directory", "replaced", "missing"):
            with self.subTest(fault=fault), self.issue() as grant:
                result = self.run_child(grant)
                settlement = self.record(grant, grant.settlement_name)
                def sync(fd):
                    target = Path(os.readlink(f"/proc/self/fd/{fd}"))
                    if fault == "file" and target == settlement or fault == "directory" and target == settlement.parent:
                        raise OSError("synthetic fsync fault")
                    if fault == "replaced" and target == settlement.parent:
                        data = settlement.read_bytes()
                        settlement.rename(settlement.with_suffix(".held"))
                        settlement.write_bytes(data)
                        settlement.chmod(0o600)
                    if fault == "missing" and target == settlement.parent:
                        settlement.unlink()
                    original(fd)
                with patch.object(text_turn.os, "fsync", side_effect=sync):
                    with self.assertRaises(TurnRefused):
                        grant.settle(result.reply, result.retirement, checkpoint)
                with self.assertRaisesRegex(TurnRefused, "grant_settlement_spent"):
                    grant.settle(result.reply, result.retirement, checkpoint)
                with self.assertRaisesRegex(TurnRefused, "delivery_closed"):
                    self.commit(grant, checkpoint)
                self.assertIsNone(grant.receive())

    def test_replaced_settled_record_prevents_handoff_even_with_identical_bytes(self):
        grant = self.grant()
        result = self.run_child(grant)
        grant.settle(result.reply, result.retirement, checkpoint)
        settlement = self.record(grant, grant.settlement_name)
        former = settlement.with_suffix(".original")
        settlement.rename(former)
        settlement.write_bytes(former.read_bytes())
        settlement.chmod(0o600)
        with self.assertRaisesRegex(TurnRefused, "grant_record_unverified"):
            self.commit(grant, checkpoint)
        self.assertIsNone(grant.receive())

    def test_replaced_settlement_after_final_checkpoint_refuses_handoff(self):
        grant = self.grant()
        result = self.run_child(grant)
        grant.settle(result.reply, result.retirement, checkpoint)
        settlement = self.record(grant, grant.settlement_name)

        def replace_on_final_checkpoint():
            former = settlement.with_suffix(".original")
            settlement.rename(former)
            settlement.write_bytes(former.read_bytes())
            settlement.chmod(0o600)

        with self.assertRaisesRegex(TurnRefused, "grant_record_unverified"):
            self.commit(grant, replace_on_final_checkpoint)
        self.assertIsNone(grant.receive())

    def test_preparation_checkpoint_runs_outside_delivery_lock(self):
        grant = self.grant()
        result = self.run_child(grant)
        grant.settle(result.reply, result.retirement, checkpoint)

        def prepare():
            # A preparation callback that waits for owner cancellation must not hold this lock.
            acquired = grant._delivery_gate.acquire(blocking=False)
            if acquired:
                grant._delivery_gate.release()
            self.assertTrue(acquired)

        self.commit(grant, prepare)
        self.assertIn(b"fixture: Summarize this sentence", grant.receive())

    def test_expiry_during_final_settlement_check_prevents_handoff(self):
        deadline = time.monotonic() + 10
        grant = self.issue(deadline=deadline)
        self.addCleanup(grant.close)
        result = self.run_child(grant)
        grant.settle(result.reply, result.retirement, checkpoint)
        original = grant._verify_settlement
        checks = 0

        def clock():
            return deadline + 1 if checks >= 2 else deadline - 1

        def verify_and_expire(pending):
            nonlocal checks
            original(pending)
            checks += 1

        with (
            patch.object(text_turn.time, "monotonic", side_effect=clock),
            patch.object(grant, "_verify_settlement", side_effect=verify_and_expire),
            self.assertRaisesRegex(TurnRefused, "grant_authority_expired"),
        ):
            self.commit(grant)
        self.assertEqual(checks, 2)
        self.assertIsNone(grant.receive())
        with self.assertRaisesRegex(TurnRefused, "delivery_closed"):
            self.commit(grant)

    def _assert_session_oc_claude_registration(self, session_src: str) -> None:
        tree = ast.parse(session_src)
        for node in ast.walk(tree):
            names = (
                [value.name for value in node.names] if isinstance(node, ast.Import)
                else [node.module or ""] if isinstance(node, ast.ImportFrom) else []
            )
            self.assertTrue(all(name.split(".")[0] != "oc_claude" for name in names))
        assignments: dict[str, ast.AST] = {}
        for stmt in tree.body:
            if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
                assignments[stmt.target.id] = stmt.value
            elif isinstance(stmt, ast.Assign):
                for target in stmt.targets:
                    if isinstance(target, ast.Name):
                        assignments[target.id] = stmt.value
        self.assertIn("_ADMISSION_PACKAGES", assignments)
        pkg_val = ast.literal_eval(assignments["_ADMISSION_PACKAGES"])
        self.assertIsInstance(pkg_val, tuple)
        pkg_claude = {item for item in pkg_val if isinstance(item, str) and "oc_claude" in item}
        self.assertEqual(pkg_claude, {"oc_claude"})
        self.assertIn("_ALLOWED_NON_PY", assignments)
        non_py_node = assignments["_ALLOWED_NON_PY"]
        self.assertIsInstance(non_py_node, ast.Call)
        self.assertIsInstance(non_py_node.func, ast.Name)
        self.assertEqual(non_py_node.func.id, "frozenset")
        self.assertEqual(len(non_py_node.args), 1)
        non_py_val = ast.literal_eval(non_py_node.args[0])
        non_py_claude = {
            item for item in non_py_val
            if isinstance(item, tuple) and any(isinstance(part, str) and "oc_claude" in part for part in item)
        }
        self.assertEqual(non_py_claude, {("oc_claude", "native_namespace.c")})
        self.assertEqual(session_src.count("oc_claude"), len(pkg_claude) + len(non_py_claude))

    def test_private_components_have_no_test_imports_or_launcher_registration(self):
        root = Path(__file__).resolve().parents[1]
        for path in (root / "oc_claude").glob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                names = (
                    [value.name for value in node.names] if isinstance(node, ast.Import)
                    else [node.module or ""] if isinstance(node, ast.ImportFrom) else []
                )
                self.assertTrue(all(name.split(".")[0] not in {"tests", "e2e"} for name in names))
        session_src = (root / "oc-openai-session.py").read_text(encoding="utf-8")
        self._assert_session_oc_claude_registration(session_src)
        with self.assertRaises(AssertionError):
            self._assert_session_oc_claude_registration(
                session_src.replace('"oc_claude",', '"oc_claude",\n    "oc_claude.t2c_session_adapter",', 1),
            )
        with self.assertRaises(AssertionError):
            self._assert_session_oc_claude_registration(
                session_src.replace(
                    '("oc_claude", "native_namespace.c"),',
                    '("oc_claude", "native_namespace.c"),\n    ("oc_claude", "extra.c"),',
                    1,
                ),
            )
        with self.assertRaises(AssertionError):
            self._assert_session_oc_claude_registration(session_src + "\n# oc_claude\n")
        self.assertNotIn("oc_claude", (root / "oc-orchestrate.py").read_text(encoding="utf-8"))
        launcher_text = (root / "oc-sandbox").read_text(encoding="utf-8")
        for private_mod in ("fixture", "text_turn", "native_text", "session_adapter"):
            self.assertNotIn(f"oc_claude/{private_mod}", launcher_text)
            self.assertNotIn(f"oc_claude.{private_mod}", launcher_text)

    def test_interruption_at_delivery_commit_boundary(self):
        for timing in ("before", "after"):
            with self.subTest(timing=timing), self.issue() as grant:
                result = self.run_child(grant)
                grant.settle(result.reply, result.retirement, checkpoint)
                self.assertIsNone(grant.receive())
                grant_type = type(grant)
                original = grant_type.__setattr__

                def interrupt_commit(instance, name, value):
                    state = value[0] if type(value) is tuple else value
                    if instance is grant and name == "_delivery" and state == "committed":
                        if timing == "after":
                            original(instance, name, value)
                        raise KeyboardInterrupt("synthetic interrupt at delivery commit")
                    original(instance, name, value)

                with patch.object(grant_type, "__setattr__", interrupt_commit):
                    with self.assertRaisesRegex(KeyboardInterrupt, "synthetic interrupt at delivery commit"):
                        self.commit(grant, checkpoint)
                grant.cancel_delivery()

                received = grant.receive()
                if timing == "before":
                    self.assertIsNone(received)
                else:
                    self.assertIn(b"fixture: Summarize this sentence", received)
                self.assertIsNone(grant.receive())
                with self.assertRaisesRegex(TurnRefused, "delivery_closed"):
                    self.commit(grant, checkpoint)

    def test_cancellation_after_final_authority_check_prevents_handoff(self):
        grant = self.grant()
        result = self.run_child(grant)
        grant.settle(result.reply, result.retirement, checkpoint)
        paused = Event()
        resume = Event()
        outcomes = []
        def final_check():
            paused.set()
            if not resume.wait(5):
                raise RuntimeError("timed out waiting for cancellation")
        def commit():
            try:
                self.commit(grant, final_check)
            except BaseException as error:
                outcomes.append(error)
        thread = Thread(target=commit)
        thread.start()
        try:
            self.assertTrue(paused.wait(5))
            grant.cancel_delivery()
        finally:
            resume.set()
            thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual([str(error) for error in outcomes], ["delivery_closed"])
        self.assertIsNone(grant.receive())
        with self.assertRaisesRegex(TurnRefused, "delivery_closed"):
            self.commit(grant, checkpoint)

    def prepared_binding(self):
        return PreparedRouteBinding(
            registration=ActiveBinding(
                provider="claude", registration_id="registration-1", generation="generation-1",
                label="personal", selection_epoch="epoch-1",
            ),
            auth_mode="subscription", model=self.route.model, route_policy="fixture-text",
            worker_incarnation="worker-1", turn="turn-1", config_digest="a" * 64,
            placement_digest="b" * 64, exposure_digest="0" * 64,
        )

    def issue_prepared(self, *, binding=None, **issuance):
        approved = self.prepared_binding() if binding is None else binding
        route = replace(self.route, prepared_binding=approved)
        return self.issue(route=route, **issuance)

    def prepared_grant(self):
        grant = self.issue_prepared()
        self.addCleanup(grant.close)
        return grant

    def prepared_turn(self, grant, holder, *, binding=None, check=checkpoint, raw=None):
        return text_turn.run_prepared_text_turn(
            self.stock_request("Describe a notebook") if raw is None else raw,
            binding=self.prepared_binding() if binding is None else binding,
            grant=grant, run_holder=holder, checkpoint=check,
        )

    def fixture_holder(self, grant, request, check):
        check()
        result = FixtureTurn(grant.workspace, _grant=grant).run(request)
        check()
        return result.reply, result.retirement

    def send_prepared_fixture(self, grant, child, pidfd, request, check):
        return grant.send(
            request=request, session="1" * 32, challenge="2" * 32, fd=child.stdin.fileno(),
            pid=child.pid, pidfd=pidfd, verify=checkpoint, checkpoint=check, local_cancelled=lambda: False,
        )

    def assert_no_prepared_delivery(self, grant, *, expect_claim=False, expect_settlement=False):
        self.assertEqual(self.record(grant, grant.claim_name).exists(), expect_claim)
        self.assertEqual(self.record(grant, grant.settlement_name).exists(), expect_settlement)
        self.assertIsNone(grant.receive())

    def test_prepared_turn_uses_one_holder_and_returns_only_the_settled_reply(self):
        grant = self.prepared_grant()
        holder_calls = []

        def hold(request, check):
            holder_calls.append(grant.verify_request(request))
            return self.fixture_holder(grant, request, check)

        approved = self.prepared_binding()
        copied = replace(approved, registration=replace(approved.registration))
        answer = self.prepared_turn(grant, hold, binding=copied)
        self.assertEqual(holder_calls, ["Describe a notebook"])
        self.assertIn(b"fixture: Describe a notebook", answer)
        claim = self.record(grant, grant.claim_name).read_bytes()
        settlement = json.loads(self.record(grant, grant.settlement_name).read_bytes())
        recorded_scope = json.loads(claim)["binding"]
        self.assertEqual(set(recorded_scope), {
            "route", "model", "job", "lease", "credential_generation", "selection_epoch", "exposure_digest",
        })
        self.assertEqual(settlement["claim_digest"], sha256(claim).hexdigest())
        self.assertEqual(settlement["reply_digest"], sha256(answer).hexdigest())
        self.assertIsNone(grant.receive())

    def test_prepared_turn_refuses_other_authority_before_callbacks(self):
        grant = self.prepared_grant()
        binding = self.prepared_binding()
        wrong_registrations = (
            replace(binding.registration, provider="google"),
            replace(binding.registration, label="work"),
            replace(binding.registration, generation="generation-2"),
            replace(binding.registration, selection_epoch="epoch-2"),
        )
        wrong_bindings = [replace(binding, registration=record) for record in wrong_registrations]
        wrong_bindings.extend((
            replace(binding, auth_mode="api_key"), replace(binding, model="wrong-model"),
            replace(binding, exposure_digest=None), replace(binding, exposure_digest="f" * 64),
        ))
        with patch.object(grant, "_authorize_request") as authorize:
            for wrong in wrong_bindings:
                with self.subTest(wrong=wrong):
                    with self.assertRaisesRegex(TurnRefused, "prepared_turn_binding_mismatch"):
                        self.prepared_turn(grant, self.fail, binding=wrong)
            authorize.assert_not_called()
        self.assert_no_prepared_delivery(grant)

    def test_prepared_turn_refuses_all_changes_to_full_approval_before_callbacks(self):
        approved = self.prepared_binding()
        changed = {
            "registration": replace(approved.registration, registration_id="registration-2"),
            "route_policy": "different-policy",
            "worker_incarnation": "worker-2",
            "turn": "turn-2",
            "config_digest": "c" * 64,
            "placement_digest": "d" * 64,
        }
        for field, value in changed.items():
            with self.subTest(field=field), self.issue_prepared(binding=approved) as grant:
                other = replace(approved, **{field: value})
                with self.assertRaisesRegex(TurnRefused, "prepared_turn_binding_mismatch"):
                    self.prepared_turn(grant, self.fail, binding=other, check=self.fail)
                self.assertFalse(grant.is_set())
                self.assert_no_prepared_delivery(grant)

    def test_prepared_issuance_refuses_stale_grant_values_without_opening_resources(self):
        changes = ({"generation": "generation-2"}, {"epoch": "epoch-2"}, {"exposure": "f" * 64})
        with patch.object(text_turn.HostGrant, "_open") as open_grant:
            for values in changes:
                with self.subTest(values=values):
                    with self.assertRaisesRegex(TurnRefused, "prepared_turn_binding_mismatch"):
                        self.issue_prepared(**values)
            open_grant.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_prepared_issuance_requires_exposure_and_rejects_an_invalid_direct_binding(self):
        approved = replace(self.prepared_binding(), exposure_digest=None)
        target = StockRequestTarget(8401, "fixture-only-token", "a" * 64, 1024)
        with patch.object(text_turn.HostGrant, "_open") as open_grant:
            with self.assertRaisesRegex(TurnRefused, "prepared_turn_binding_mismatch"):
                self.issue_prepared(binding=approved)
            with self.assertRaisesRegex(TurnRefused, "prepared_turn_binding_mismatch"):
                text_turn.HostGrant(
                    self.root, route=self.route.scoped_id, model=self.route.model, credential_generation="generation-1",
                    selection_epoch="epoch-1", exposure_digest="0" * 64, deadline=1, request_target=target,
                    prepared_binding=object(),
                )
            open_grant.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_prepared_and_legacy_grants_refuse_crossed_authorization(self):
        legacy = self.grant()
        prepared = self.prepared_grant()
        with self.assertRaisesRegex(TurnRefused, "prepared_turn_binding_mismatch"):
            self.prepared_turn(legacy, self.fail, check=self.fail)
        raw = self.stock_request("Legacy fixture prompt")
        request = self.route.lower_request(raw, grant=legacy)
        self.assertEqual(legacy.verify_request(request), "Legacy fixture prompt")
        with patch.object(text_turn, "lower_stock_request") as lower:
            with self.assertRaisesRegex(TurnRefused, "prepared_turn_required"):
                self.route.lower_request(raw, grant=prepared)
            lower.assert_not_called()
        self.assertFalse(prepared.is_set())
        self.assert_no_prepared_delivery(prepared)

    def test_prepared_turn_refuses_invalid_arguments_and_wire_without_claim(self):
        grant = self.prepared_grant()
        with self.assertRaisesRegex(TurnRefused, "prepared_turn_callbacks_invalid"):
            self.prepared_turn(grant, None, check=self.fail)
        with self.assertRaisesRegex(TurnRefused, "prepared_turn_callbacks_invalid"):
            self.prepared_turn(grant, self.fail, check=False)
        with self.assertRaises(TextWireError):
            self.prepared_turn(grant, self.fail, raw=b"malformed")
        self.assertFalse(grant.is_set())
        self.assert_no_prepared_delivery(grant)

    def test_prepared_turn_requires_exact_binding_and_grant_objects(self):
        grant = self.prepared_grant()
        binding = self.prepared_binding()
        for supplied_binding, supplied_grant in ((object(), grant), (binding, object())):
            with self.subTest(binding_type=type(supplied_binding), grant_type=type(supplied_grant)):
                with self.assertRaisesRegex(TurnRefused, "prepared_turn_binding_mismatch"):
                    self.prepared_turn(supplied_grant, self.fail, binding=supplied_binding, check=self.fail)
        with patch.object(grant, "binding", object()):
            with self.assertRaisesRegex(TurnRefused, "prepared_turn_binding_mismatch"):
                self.prepared_turn(grant, self.fail, check=self.fail)
        self.assert_no_prepared_delivery(grant)

    def test_prepared_turn_checks_authority_before_binding_and_before_holder(self):
        for stage in (1, 2):
            with self.subTest(stage=stage), self.issue_prepared() as grant:
                checks = 0

                def veto():
                    nonlocal checks
                    checks += 1
                    if checks == stage:
                        raise TurnRefused("fixture_owner_veto")

                with self.assertRaisesRegex(TurnRefused, "fixture_owner_veto"):
                    self.prepared_turn(grant, self.fail, check=veto)
                self.assertEqual(grant.is_set(), stage == 2)
                self.assert_no_prepared_delivery(grant)
                if stage == 2:
                    with self.assertRaisesRegex(TurnRefused, "grant_issuer_retired"):
                        self.prepared_turn(grant, self.fail)

    def test_prepared_turn_veto_in_send_checkpoint_writes_nothing(self):
        grant = self.prepared_grant()
        child, pidfd = self.open_stdin_child(grant.workspace)
        claim = self.record(grant, grant.claim_name)

        def veto():
            if claim.exists():
                raise TurnRefused("fixture_owner_veto")

        def hold(request, check):
            try:
                return self.send_prepared_fixture(grant, child, pidfd, request, check)
            finally:
                child.stdin.close()
                child.wait(3)

        with self.assertRaisesRegex(TurnRefused, "fixture_owner_veto"):
            self.prepared_turn(grant, hold, check=veto)
        self.assertEqual(child.stdout.read(), b"")
        self.assertTrue(grant.is_set())
        self.assert_no_prepared_delivery(grant, expect_claim=True)

    def test_prepared_turn_veto_at_final_checkpoint_exports_nothing(self):
        grant = self.prepared_grant()
        settlement = self.record(grant, grant.settlement_name)

        def veto():
            if settlement.exists():
                raise TurnRefused("fixture_owner_veto")

        def hold(request, check):
            return self.fixture_holder(grant, request, check)

        with self.assertRaisesRegex(TurnRefused, "fixture_owner_veto"):
            self.prepared_turn(grant, hold, check=veto)
        self.assertTrue(grant.is_set())
        self.assert_no_prepared_delivery(grant, expect_claim=True, expect_settlement=True)

    def test_prepared_turn_malformed_holder_result_and_failure_close_the_grant(self):
        reply = NativeText("synthetic", 1, 1, "a" * 64)
        malformed = RetirementWitness(cast(WriteWitness, None))
        for result in (None, (reply,), [reply, malformed], (None, malformed), (reply, None), (reply, malformed)):
            with self.subTest(result_type=type(result)), self.issue_prepared() as grant:
                with self.assertRaisesRegex(TurnRefused, "native_retirement_unverified"):
                    self.prepared_turn(grant, lambda *_: result)
                self.assertTrue(grant.is_set())
                self.assert_no_prepared_delivery(grant)

        with self.issue_prepared() as grant:
            def failed_holder(*_):
                raise OSError("fixture failure")

            with self.assertRaisesRegex(OSError, "fixture failure"):
                self.prepared_turn(grant, failed_holder)
            self.assertTrue(grant.is_set())
            self.assert_no_prepared_delivery(grant)

    def test_prepared_turn_refuses_wrong_retirement_after_a_real_claim(self):
        for error in ("native_retirement_unverified", "grant_reply_mismatch"):
            with self.subTest(error=error), self.issue_prepared() as grant:
                def hold(request, check):
                    reply, retirement = self.fixture_holder(grant, request, check)
                    written = (cast(WriteWitness, None) if error == "native_retirement_unverified"
                               else replace(retirement.write, claim_digest="f" * 64))
                    return reply, RetirementWitness(written)

                with self.assertRaisesRegex(TurnRefused, error):
                    self.prepared_turn(grant, hold)
                self.assertTrue(grant.is_set())
                self.assert_no_prepared_delivery(grant, expect_claim=True)

    def test_prepared_turn_missing_committed_reply_is_a_fixed_refusal(self):
        grant = self.prepared_grant()

        def hold(request, check):
            return self.fixture_holder(grant, request, check)

        with patch.object(grant, "receive", return_value=None) as receive:
            with self.assertRaisesRegex(TurnRefused, "prepared_turn_reply_missing"):
                self.prepared_turn(grant, hold)
            receive.assert_called_once_with()
        settlement = self.record(grant, grant.settlement_name)
        self.assertTrue(settlement.exists())
        self.assertIn(b"fixture: Describe a notebook", grant.receive())
        self.assertIsNone(grant.receive())

    def test_prepared_turn_ordinary_cleanup_error_preserves_the_primary_failure(self):
        grant = self.prepared_grant()

        def fail(*_):
            raise TurnRefused("fixture_holder_failed")

        with patch.object(grant, "_cancel_prepared_request", side_effect=OSError("private fixture detail")):
            with self.assertRaisesRegex(TurnRefused, "fixture_holder_failed") as failure:
                self.prepared_turn(grant, fail)
        self.assertEqual(failure.exception.__notes__, ["prepared_turn_cancellation_failed"])
        self.assert_no_prepared_delivery(grant)

    def test_prepared_turn_interrupt_cancels_only_after_atomic_publication(self):
        original = text_turn.HostGrant.__setattr__
        for published in (False, True):
            with self.subTest(published=published), self.issue_prepared() as grant:
                def interrupt(instance, name, value):
                    if instance is grant and name == "_request":
                        if published:
                            original(instance, name, value)
                        raise KeyboardInterrupt("fixture authorization interrupt")
                    original(instance, name, value)

                with patch.object(text_turn.HostGrant, "__setattr__", interrupt):
                    with self.assertRaisesRegex(KeyboardInterrupt, "fixture authorization interrupt"):
                        self.prepared_turn(grant, self.fail)
                self.assertEqual(grant.is_set(), published)
                self.assert_no_prepared_delivery(grant)

    def test_prepared_duplicate_does_not_cancel_or_take_the_first_turn(self):
        grant = self.prepared_grant()
        child, pidfd = self.open_stdin_child(grant.workspace)
        ready, resume = Event(), Event()
        answers, errors = [], []

        def hold(request, check):
            ready.set()
            if not resume.wait(5):
                raise RuntimeError("fixture holder release missing")
            written = self.send_prepared_fixture(grant, child, pidfd, request, check)
            child.stdin.close()
            self.assertEqual(child.wait(3), 0)
            self.assertIn(b"Describe a notebook", child.stdout.read())
            reply = NativeText("synthetic first reply", 1, 1, "a" * 64)
            return reply, grant.confirm_retirement(written, pidfd, reply, check_reaped=lambda: child.returncode == 0)

        def first():
            try:
                answers.append(self.prepared_turn(grant, hold))
            except Exception as error:
                errors.append(error)

        thread = Thread(target=first)
        thread.start()
        try:
            self.assertTrue(ready.wait(5))
            with self.assertRaisesRegex(TurnRefused, "grant_request_already_bound"):
                self.prepared_turn(grant, self.fail)
            self.assertFalse(grant.is_set())
            self.assert_no_prepared_delivery(grant)
        finally:
            resume.set()
            thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(len(answers), 1)
        self.assertIn(b"synthetic first reply", answers[0])
        self.assertIsNone(grant.receive())

    def test_conditional_cancel_rejects_a_nonissuer_with_the_exact_marker(self):
        grant = self.prepared_grant()

        def hold(request, check):
            marker = grant._request.marker
            child = os.fork()
            if child == 0:
                try:
                    with self.assertRaisesRegex(TurnRefused, "grant_issuer_required"):
                        self.prepared_turn(grant, self.fail, check=self.fail)
                    with self.assertRaisesRegex(TurnRefused, "grant_issuer_required"):
                        grant._cancel_prepared_request(marker)
                except BaseException:
                    os._exit(1)
                os._exit(0)
            self.assertEqual(os.waitpid(child, 0), (child, 0))
            return self.fixture_holder(grant, request, check)

        answer = self.prepared_turn(grant, hold)
        self.assertIn(b"fixture: Describe a notebook", answer)

    def test_conditional_cancel_does_not_own_a_legacy_request(self):
        grant = self.grant()
        raw = self.stock_request("Describe a notebook")
        request = self.route.lower_request(raw, grant=grant)
        grant._cancel_prepared_request(None)
        self.assertFalse(grant.is_set())
        self.assertEqual(grant.verify_request(request), "Describe a notebook")


class ClaudeTextAdapterTests(unittest.TestCase):
    def test_route_and_relay_metadata_are_validated_before_use(self):
        for label, model in (("", "claude-fixture"), ("personal", ""), ("Bad Label", "claude-fixture"),
                             ("personal", "bad model")):
            with self.subTest(label=label, model=model), self.assertRaisesRegex(ValueError, "^Invalid Claude text route$"):
                ClaudeTextAdapter(label, model)
        route = ClaudeTextAdapter("personal", "claude-fixture")
        for port, token in ((8400, "token"), (True, "token"), ("8401", "token"), (8401, ""),
                            (8401, b"token"), (8401, "t\N{LATIN SMALL LETTER E WITH ACUTE}ken")):
            with self.subTest(port=port, token=token), \
                    self.assertRaisesRegex(ValueError, "^Invalid Claude fixture relay metadata$"):
                route.provider_entry(port=port, worker_token=token)


class _StringSubclass(str):
    pass


class ClaudePreparedConfigTests(unittest.TestCase):
    port = 8401
    token = "fixture-worker-only"

    def setUp(self):
        self.registration = ActiveBinding("claude", "fixture-registration", "generation-a", "personal", "epoch-a")
        self.binding = PreparedRouteBinding(
            registration=self.registration, auth_mode="subscription", model="claude-fixture",
            route_policy="synthetic Claude", worker_incarnation="fixture-worker", turn="fixture-turn",
            config_digest="a" * 64, placement_digest="b" * 64, exposure_digest=None,
        )
        self.spec = ProviderInstanceSpec("claude", "personal", True, "subscription")
        self.preflight = InstancePreflight(
            self.spec, ReadinessState.READY, ("claude-fixture",), route_policy=self.binding.route_policy,
            handle=self.registration,
        )

    def adapter(self, binding=None):
        return ClaudeTextAdapter("personal", "claude-fixture", prepared_binding=self.binding if binding is None else binding)

    def test_shared_projection_builds_one_tool_denied_claude_worker(self):
        adapter = self.adapter()
        chosen = replace(self.preflight, models=("claude-fixture", "another-claude"))
        same_model_sibling = replace(self.preflight, spec=replace(self.spec, label="team"))
        plan = ResolvedLaunchPlan(
            (chosen, same_model_sibling), (), {}, "claude--personal", "claude-fixture", "full", "cli",
        )

        projection = project_prepared_route(plan, self.binding)
        config = build_prepared_worker_config(
            projection, {"claude": adapter}, {"claude--personal": self.port}, {"claude--personal": self.token},
        )

        self.assertEqual(config["model"], "claude--personal/claude-fixture")
        legacy = ClaudeTextAdapter("personal", "claude-fixture").provider_entry(port=self.port, worker_token=self.token)
        self.assertEqual(config["providers"], {"claude--personal": legacy})
        self.assertEqual(legacy["settings"]["baseURL"], "http://127.0.0.1:8401/v1")
        self.assertEqual(legacy["settings"]["apiKey"], self.token)
        self.assertFalse(legacy["models"]["claude-fixture"]["capabilities"]["tools"])
        self.assertEqual(config["permissions"], [{"action": "*", "resource": "*", "effect": "deny"}])
        self.assertEqual(config["plugins"], ["-opencode.tool.*"])
        self.assertIn({"action": "integration.connect", "resource": "*", "effect": "deny"}, config["policies"])
        self.assertFalse(config["snapshots"])
        self.assertNotIn("mcp", config)

    def assert_config_refused(self, adapter, preflight, *, display_label=None):
        with patch.object(ClaudeTextAdapter, "provider_entry") as legacy:
            with self.assertRaisesRegex(ProviderIntegrityError, "^claude_prepared_config_refused$"):
                adapter.provider_config_entry(
                    preflight, port=self.port, worker_token=self.token, display_label=display_label,
                )
            legacy.assert_not_called()

    def test_prepared_config_refuses_other_routes_or_invalid_shape(self):
        for field, value in (
            ("kind", "google"), ("kind", _StringSubclass("claude")), ("label", "team"),
            ("label", _StringSubclass("personal")), ("enabled", 1),
            ("auth_mode", "api_key"), ("auth_mode", _StringSubclass("subscription")),
        ):
            with self.subTest(field=field, value=value):
                self.assert_config_refused(self.adapter(), replace(self.preflight, spec=replace(self.spec, **{field: value})))
        for field, value in (
            ("spec", object()), ("readiness", ReadinessState.DISCONNECTED),
            ("readiness", ReadinessState.READY.value), ("models", ("another-claude",)),
            ("models", ("claude-fixture", "another-claude")), ("models", ["claude-fixture"]),
            ("models", (_StringSubclass("claude-fixture"),)), ("route_policy", "other"),
            ("route_policy", _StringSubclass("synthetic Claude")),
        ):
            with self.subTest(field=field, value=value):
                self.assert_config_refused(self.adapter(), replace(self.preflight, **{field: value}))
        self.assert_config_refused(self.adapter(), object())
        self.assert_config_refused(self.adapter(), self.preflight, display_label="claude/personal")
        self.assert_config_refused(self.adapter(), self.preflight, display_label=_StringSubclass("personal"))

    def test_prepared_config_refuses_changed_registration(self):
        for field, value in (
            ("provider", "google"), ("label", "team"), ("registration_id", "other-registration"),
            ("generation", "generation-b"), ("selection_epoch", "epoch-b"),
            ("selection_epoch", _StringSubclass("epoch-a")),
        ):
            with self.subTest(field=field):
                handle = replace(self.registration, **{field: value})
                self.assert_config_refused(self.adapter(), replace(self.preflight, handle=handle))
        for missing in (None, object()):
            with self.subTest(handle=missing):
                self.assert_config_refused(self.adapter(), replace(self.preflight, handle=missing))

    def test_prepared_config_requires_matching_exposure(self):
        held = ExposureHoldSummary("fixture-scope", 1, 1, "c" * 64)
        binding = replace(self.binding, exposure_digest=held.digest)
        row = replace(self.preflight, exposure_hold=held)
        self.assertEqual(
            self.adapter(binding).provider_config_entry(row, port=self.port, worker_token=self.token),
            self.adapter().provider_entry(port=self.port, worker_token=self.token),
        )
        self.assert_config_refused(self.adapter(), row)
        for replacement in (
            None, object(), replace(held, digest="d" * 64), replace(held, digest=_StringSubclass(held.digest)),
        ):
            with self.subTest(hold=replacement):
                self.assert_config_refused(self.adapter(binding), replace(row, exposure_hold=replacement))

    def test_binding_is_optional_private_and_checked_at_construction(self):
        unbound = ClaudeTextAdapter("personal", "claude-fixture")
        self.assert_config_refused(unbound, self.preflight)
        for binding in (
            object(), replace(self.binding, auth_mode="api_key"), replace(self.binding, model="another-claude"),
            replace(self.binding, registration=replace(self.registration, label="team")),
            replace(self.binding, registration=replace(self.registration, provider="google")),
        ):
            with self.subTest(binding=binding):
                with self.assertRaisesRegex(ProviderIntegrityError, "^claude_prepared_config_refused$"):
                    self.adapter(binding)
        adapter = self.adapter()
        self.assertEqual(repr(adapter), repr(unbound))
        for method in ("is_qualified", "preflight_instance", "open_slot"):
            with self.subTest(method=method):
                self.assertFalse(hasattr(adapter, method))


class HostGrantEdgeTests(unittest.TestCase):
    # Borrow the grant helpers without inheriting, and so re-running, every PrivateClaudeTextTests test.
    setUp = PrivateClaudeTextTests.setUp
    issue = PrivateClaudeTextTests.issue
    grant = PrivateClaudeTextTests.grant
    record = PrivateClaudeTextTests.record
    open_stdin_child = PrivateClaudeTextTests.open_stdin_child
    pipe_send = PrivateClaudeTextTests.pipe_send
    stock_request = staticmethod(PrivateClaudeTextTests.stock_request)

    def test_binding_and_request_target_refuse_malformed_values(self):
        grant = self.grant()
        for field, value in (("job", "not an id"), ("route", 7), ("lease", "")):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "grant binding"):
                replace(grant.binding, **{field: value})
        for value in ("a" * 63, "A" * 64, None):
            with self.subTest(exposure=value), self.assertRaisesRegex(ValueError, "exposure binding"):
                replace(grant.binding, exposure_digest=value)
        valid = {"port": 8401, "token": "fixture-only-token", "instructions_digest": "0" * 64, "output_limit": 1}
        for field, value in (("port", 8400), ("port", True), ("token", ""), ("token", "t\N{LATIN SMALL LETTER E WITH ACUTE}"),
                             ("instructions_digest", "0" * 63), ("output_limit", 0), ("output_limit", 1.0)):
            with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, "request target"):
                StockRequestTarget(**{**valid, field: value})

    def test_unverified_registry_releases_every_descriptor(self):
        before = set(os.listdir("/proc/self/fd"))
        os.chmod(self.root, 0o755)
        with self.assertRaisesRegex(TurnRefused, "grant_registry_unverified"):
            self.issue()
        self.assertEqual(set(os.listdir("/proc/self/fd")), before)

    def test_close_is_idempotent_and_writer_pins_are_the_open_descriptors(self):
        grant = self.issue()
        pins = grant.writer_descriptors()
        self.assertEqual(len(set(pins)), 4)
        for descriptor in pins:
            os.fstat(descriptor)
        grant.close()
        grant.close()
        for descriptor in pins:
            with self.assertRaises(OSError):
                os.fstat(descriptor)

    def test_send_lowers_the_bound_request_into_one_native_packet(self):
        grant = self.grant()
        child, pidfd = self.open_stdin_child(grant.workspace)
        request = self.route.lower_request(self.stock_request("Summarize this sentence"), grant=grant)
        written = grant.send(request=request, session="1" * 32, challenge="2" * 32, fd=child.stdin.fileno(),
                             pid=child.pid, pidfd=pidfd, verify=checkpoint, checkpoint=checkpoint,
                             local_cancelled=lambda: False)
        child.stdin.close()
        frame = json.loads(child.stdout.read())
        self.assertEqual(frame, {"type": "user", "session": "1" * 32, "challenge": "2" * 32, "role": "user",
                                 "text": "Summarize this sentence"})
        self.assertEqual(written.child_pid, child.pid)

    def test_local_lifeline_and_held_fence_refuse_before_any_claim(self):
        grant = self.grant()
        child, pidfd = self.open_stdin_child(grant.workspace)
        request = self.route.lower_request(self.stock_request("Summarize this sentence"), grant=grant)
        with self.assertRaisesRegex(TurnRefused, "grant_authority_cancelled"):
            grant.send(request=request, session="1" * 32, challenge="2" * 32, fd=child.stdin.fileno(),
                       pid=child.pid, pidfd=pidfd, verify=checkpoint, checkpoint=checkpoint,
                       local_cancelled=lambda: True)
        holder = os.open(self.record(grant, grant.lock_name), os.O_RDWR | os.O_CLOEXEC)
        self.addCleanup(os.close, holder)
        fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with self.assertRaisesRegex(TurnRefused, "grant_busy"):
            self.pipe_send(grant, child, pidfd)
        self.assertFalse(self.record(grant, grant.claim_name).exists())
        fcntl.flock(holder, fcntl.LOCK_UN)
        self.pipe_send(grant, child, pidfd)
        child.stdin.close()
        self.assertEqual(child.stdout.read(), b"one physical prompt\n")


class TestClaudeT2cAccounting(unittest.TestCase):
    def test_messages_usage_extraction_and_parallel_reservation_math(self):
        from oc_claude import t2c_accounting as acct, t2c_launch
        from oc_providers.launch_limits import MIN_USAGE_TOKENS_LIMIT

        self.assertIn("recover-hold work", acct.format_hold_message("work", "ambiguous_send_hold"))
        self.assertIn("queue is full", acct.format_spawn_busy_message("spawn_queue_full"))
        self.assertIn("30s", acct.format_spawn_busy_message("spawn_queue_timeout"))
        self.assertIn("rate limit", acct.format_spawn_busy_message("spawn_hourly_cap_reached"))
        self.assertIn("remain saved", acct.MID_TOOL_ROUND_LIMIT_MESSAGE)

        self.assertEqual(
            acct.extract_claude_usage_pair({
                "usage": {"input_tokens": 100, "output_tokens": 25, "cache_creation_input_tokens": 50, "cache_read_input_tokens": 10},
            }),
            (160, 25),
        )
        self.assertEqual(
            acct.extract_claude_usage_pair({"message": {"usage": {"input_tokens": 10, "output_tokens": 5}}}),
            (10, 5),
        )
        for bad in (
            {},
            {"message": "not-dict"},
            {"usage": {"input_tokens": True, "output_tokens": 1}},
            {"usage": {"input_tokens": 1, "output_tokens": -1}},
            {"usage": {"input_tokens": 1, "output_tokens": 1, "cache_read_input_tokens": "bad"}},
        ):
            self.assertIsNone(acct.extract_claude_usage_pair(bad))

        w_in, w_out, w_units = acct.compute_claude_call_reservation(requested_max_output=None, model_max_output=64_000)
        self.assertEqual((w_in, w_out, w_units), (200_000, 32_768, 232_768))
        # Consequence (1): 4 parallel conversations fit cleanly inside MIN_USAGE_TOKENS_LIMIT (1_050_000)
        self.assertLess(4 * w_units, MIN_USAGE_TOKENS_LIMIT)
        with self.assertRaises(t2c_launch.T2cRefusal):
            acct.compute_claude_call_reservation(context_window=0)

    def test_durable_rolling_ledger_windows_rollback_and_corruption(self):
        from oc_claude import t2c_accounting as acct, t2c_launch

        with self.assertRaises(t2c_launch.T2cRefusal):
            acct.DurableRollingLedger(Path("/tmp"), cap_5h=0)
        with tempfile.TemporaryDirectory() as tmp:
            acct_dir = Path(tmp) / "claude-work"
            now = [1_700_000_000]
            ledger = acct.DurableRollingLedger(acct_dir, cap_5h=1_000, cap_7d=1_500, wall_clock=lambda: now[0])
            self.assertEqual(ledger.check_headroom(500), (0, 0))
            self.assertEqual(ledger.record_tokens(0), (0, 0))
            self.assertEqual(ledger.record_tokens(700), (700, 700))
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
                ledger.check_headroom(400)
            self.assertEqual(ctx.exception.code, "rolling_5h_cap_reached")
            with self.assertRaises(t2c_launch.T2cRefusal):
                ledger.record_tokens(-5)
            with self.assertRaises(t2c_launch.T2cRefusal):
                ledger.record_tokens(True)  # type: ignore[arg-type]
            # negative reserved_tokens rejected on check_headroom & reserve
            with self.assertRaises(t2c_launch.T2cRefusal):
                ledger.check_headroom(-10)
            with self.assertRaises(t2c_launch.T2cRefusal):
                ledger.reserve("", 10)
            with self.assertRaises(t2c_launch.T2cRefusal):
                ledger.reserve("c_neg", -10)
            # Coalescing within same 60s bucket + reserve / release / clear_reservations
            self.assertEqual(ledger.record_tokens(50), (750, 750))
            self.assertEqual(ledger.reserve("res1", 200), (950, 950))
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx_r5:
                ledger.reserve("res2", 100)
            self.assertEqual(ctx_r5.exception.code, "rolling_5h_cap_reached")
            self.assertEqual(ledger.release_reservation("res1"), (750, 750))
            self.assertEqual(ledger.release_reservation("nonexistent"), (750, 750))
            self.assertEqual(ledger.reserve("res_crash", 200), (950, 950))
            self.assertEqual(ledger.clear_reservations(), (950, 950))
            # Restore baseline 700 for subsequent 6h window rollover check
            ledger = acct.DurableRollingLedger(Path(tmp) / "acct2", cap_5h=1_000, cap_7d=1_500, wall_clock=lambda: now[0])
            self.assertEqual(ledger.record_tokens(700), (700, 700))

            # Advance 6 hours: 5h window rolls over, 7d still holds 700
            now[0] += 6 * 3600
            self.assertEqual(ledger.record_tokens(600), (600, 1_300))
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
                ledger.check_headroom(300)
            self.assertEqual(ctx.exception.code, "rolling_7d_cap_reached")
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx_r7:
                ledger.reserve("res_7d", 300)
            self.assertEqual(ctx_r7.exception.code, "rolling_7d_cap_reached")
            ledger_file = Path(tmp) / "acct2" / acct._LEDGER_FILENAME
            acct_dir = Path(tmp) / "acct2"

            # Clock rollback fails closed!
            now[0] -= 10
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
                ledger.check_headroom(1)
            self.assertEqual(ctx.exception.code, "clock_rollback_detected")
            now[0] += 10

            # Corrupt / untrusted ledger cases fail closed
            for bad_content in (
                b"{bad", b"[]", b'{"last_unix_ts":-1,"entries":[]}',
                b'{"last_unix_ts":1,"entries":[["bad",1]]}',
                b'{"last_unix_ts":1,"entries":[],"reserved":[]}',
                b'{"last_unix_ts":1,"entries":[],"reserved":{"":[1,1]}}',
            ):
                ledger_file.write_bytes(bad_content)
                with self.assertRaises(t2c_launch.T2cRefusal):
                    ledger.check_headroom(1)
            with self.assertRaises(t2c_launch.T2cRefusal):
                acct.DurableRollingLedger(Path("relative_dir"), wall_clock=lambda: now[0]).check_headroom(1)
            ledger_file.unlink()
            os.symlink("/etc/passwd", ledger_file)
            with self.assertRaises(t2c_launch.T2cRefusal):
                ledger.check_headroom(1)
            ledger_file.unlink()
            os.mkfifo(ledger_file)
            with self.assertRaises(t2c_launch.T2cRefusal):
                ledger.check_headroom(1)
            ledger_file.unlink()
            # post-read size guard + symlinked/non-regular rolling-ledger.lock refused with T2cRefusal
            ledger.record_tokens(10)
            with patch.object(acct.os, "read", return_value=b"x" * (acct._MAX_LEDGER_BYTES + 1)):
                with self.assertRaises(t2c_launch.T2cRefusal) as ctx_sz:
                    ledger.check_headroom(1)
                self.assertEqual(ctx_sz.exception.code, "untrusted_rolling_ledger")
            lock_file = acct_dir / acct._LEDGER_LOCK_NAME
            lock_file.unlink()
            os.symlink("/etc/passwd", lock_file)
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx_lk:
                ledger.check_headroom(1)
            self.assertEqual(ctx_lk.exception.code, "untrusted_rolling_ledger")
            lock_file.unlink()
            with patch.object(acct.stat, "S_ISREG", return_value=False):
                with self.assertRaises(t2c_launch.T2cRefusal) as ctx_lk2:
                    ledger.check_headroom(1)
                self.assertEqual(ctx_lk2.exception.code, "untrusted_rolling_ledger")

            bad_dir = Path(tmp) / "world-writable"
            bad_dir.mkdir(mode=0o755)
            bad_dir.chmod(0o755)
            with self.assertRaises(t2c_launch.T2cRefusal):
                acct.DurableRollingLedger(bad_dir, wall_clock=lambda: now[0]).check_headroom(1)

    def test_spawn_rate_limiter_queue_timeout_abort_and_caps(self):
        from oc_claude import t2c_accounting as acct, t2c_launch

        now = [100.0]
        aborted = [False]
        lim = acct.SpawnRateLimiter(
            max_live=2, max_waiters=1, max_wait_s=5.0, max_per_hour=3, max_per_job=4,
            clock=lambda: now[0], is_aborted=lambda: aborted[0],
        )
        lim.acquire()
        lim.acquire()
        # Fake wait_fn advances clock past 5s timeout -> spawn_queue_timeout
        with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
            lim.acquire(wait_fn=lambda rem: now.__setitem__(0, now[0] + rem + 1.0))
        self.assertEqual(ctx.exception.code, "spawn_queue_timeout")

        # Abort while waiting in queue
        def _abort_wait(_rem: float) -> None:
            aborted[0] = True

        with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
            lim.acquire(wait_fn=_abort_wait)
        self.assertEqual(ctx.exception.code, "spawn_aborted")
        aborted[0] = False

        # Real threading Condition wait + notify when slot released
        entered = Event()
        done = Event()

        def _waiter() -> None:
            entered.set()
            lim.acquire()
            done.set()

        t = Thread(target=_waiter)
        t.start()
        entered.wait(timeout=2.0)
        # Queue is now full (max_waiters=1); second waiter immediately refused
        time.sleep(0.02)
        with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
            lim.acquire()
        self.assertEqual(ctx.exception.code, "spawn_queue_full")
        lim.release()
        t.join(timeout=2.0)
        self.assertTrue(done.is_set())

        # Hourly cap (3/hr reached)
        lim.release()
        lim.release()
        lim.release()  # extra release when live == 0 is no-op
        with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
            lim.acquire()
        self.assertEqual(ctx.exception.code, "spawn_hourly_cap_reached")

        # Advance past 1 hour -> 4th spawn succeeds, 5th hits job cap (4/job)
        now[0] += 3601.0
        lim.acquire()
        lim.release()
        with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
            lim.acquire()
        self.assertEqual(ctx.exception.code, "spawn_job_cap_reached")

        # Abort when live < max_live
        aborted[0] = True
        with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
            lim.acquire()
        self.assertEqual(ctx.exception.code, "spawn_aborted")

    def test_claude_call_accountant_parallel_esc_4a_ambiguity_and_recovery(self):
        from oc_claude import t2c_accounting as acct, t2c_launch
        from oc_providers.launch_limits import LaunchBudgetCoordinator, MIN_USAGE_TOKENS_LIMIT
        from oc_providers.ordinary_holds import OrdinaryHoldError, OrdinaryHoldStore

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            state_dir = base / "state"
            sandbox_dir = base / "sandbox"
            state_dir.mkdir(mode=0o700)
            sandbox_dir.mkdir(mode=0o700)
            now = [1_700_000_000]
            hold_store = OrdinaryHoldStore(
                state_dir, "claude", sandbox_root=sandbox_dir, require_scope_key=True, wall_clock=lambda: now[0],
            )
            hold_store.load_or_create_scope_key()
            account_key = "a" * 64
            live_lock = hold_store.acquire_live_slot(account_key)
            self.addCleanup(lambda: hold_store.release_live_slot_clean(live_lock))
            coord = LaunchBudgetCoordinator(max_total_requests=100, max_total_usage_tokens=MIN_USAGE_TOKENS_LIMIT)
            budget = coord.budget_for("claude/work", "Claude work", max_requests=100, max_concurrent=4, max_usage_tokens=MIN_USAGE_TOKENS_LIMIT)
            budget.bind_account_key(account_key)
            ledger = acct.DurableRollingLedger(base / "ledger", cap_5h=5_000_000, cap_7d=35_000_000, wall_clock=lambda: now[0])

            # 4 parallel active conversations all fit inside MIN_USAGE_TOKENS_LIMIT (1_050_000)
            parallel_accts = [
                acct.ClaudeCallAccountant(
                    label="work", account_key=account_key, launch_id="1" * 32, slot_live_id=live_lock.slot_live_id,
                    budget=budget, hold_store=hold_store, rolling_ledger=ledger, wall_clock=lambda: now[0],
                )
                for _ in range(4)
            ]
            for a in parallel_accts:
                a.claim_next_call(model="claude-sonnet-4-6")
            for a in parallel_accts:
                self.assertEqual(a.settle_active_call(usage_pair=(1_000, 200), upstream_completed=True), "ok")
            self.assertEqual(parallel_accts[0].settle_active_call(usage_pair=None, upstream_completed=True), "no_active_call")

            # Nested claim refused
            a0 = parallel_accts[0]
            a0.claim_next_call(model="claude-sonnet-4-6")
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
                a0.claim_next_call(model="claude-sonnet-4-6")
            self.assertEqual(ctx.exception.code, "nested_active_call_claim")
            a0.settle_active_call(usage_pair=(500, 100), upstream_completed=True)

            # 4 concurrent accountants with cap_5h=300_000 admit ONLY 1 call; other 3 refused!
            tight_coord = LaunchBudgetCoordinator(max_total_requests=10, max_total_usage_tokens=MIN_USAGE_TOKENS_LIMIT)
            tight_budget = tight_coord.budget_for("claude/tight", "Claude tight", max_requests=4, max_concurrent=4, max_usage_tokens=MIN_USAGE_TOKENS_LIMIT)
            tight_budget.bind_account_key(account_key)
            tight_ledger = acct.DurableRollingLedger(base / "tight-ledger", cap_5h=300_000, cap_7d=1_000_000, wall_clock=lambda: now[0])
            tight_accts = [
                acct.ClaudeCallAccountant(
                    label="work", account_key=account_key, launch_id="9" * 32, slot_live_id=live_lock.slot_live_id,
                    budget=tight_budget, hold_store=hold_store, rolling_ledger=tight_ledger, wall_clock=lambda: now[0],
                )
                for _ in range(4)
            ]
            tight_accts[0].claim_next_call(model="claude-sonnet-4-6")
            for other in tight_accts[1:]:
                with self.assertRaises(t2c_launch.T2cRefusal) as ctx_tight:
                    other.claim_next_call(model="claude-sonnet-4-6")
                self.assertEqual(ctx_tight.exception.code, "rolling_5h_cap_reached")
            tight_accts[0].settle_active_call(usage_pair=(50_000, 10_000), upstream_completed=True)

            # Item 4a Esc before first token (usage_pair=None, upstream_completed=True):
            # 1st & 2nd warn (no hold), 3rd latches telemetry_missing_hold!
            for expected_res in ("telemetry_missing_warn", "telemetry_missing_warn", "telemetry_missing_hold"):
                a0.claim_next_call(model="claude-sonnet-4-6")
                self.assertEqual(a0.settle_active_call(usage_pair=None, upstream_completed=True), expected_res)
            # Now durable hold blocks dispatch until attended recovery!
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
                a0.claim_next_call(model="claude-sonnet-4-6")
            self.assertEqual(ctx.exception.code, "telemetry_missing_hold")

            # Attended recovery clears hold AND settles any unresolved crash reservations in rolling_ledger
            hold_store.release_live_slot_clean(live_lock)
            tight_ledger.reserve("crash_res_1", 100_000)
            rec = acct.recover_hold_for_label(hold_store, account_key=account_key, label="work", rolling_ledger=tight_ledger)
            self.assertIsNotNone(rec)
            self.assertEqual(tight_ledger.check_headroom(0), (160_000, 160_000))
            self.assertIsNone(acct.recover_hold_for_label(hold_store, account_key=account_key, label="work"))

            # Crash / ambiguity (upstream_completed=False) -> ambiguous_send_hold
            live_lock2 = hold_store.acquire_live_slot(account_key)
            self.addCleanup(lambda: hold_store.release_live_slot_clean(live_lock2))
            coord2 = LaunchBudgetCoordinator(max_total_requests=10, max_total_usage_tokens=MIN_USAGE_TOKENS_LIMIT)
            budget2 = coord2.budget_for("claude/work", "Claude work", max_requests=4, max_concurrent=4, max_usage_tokens=MIN_USAGE_TOKENS_LIMIT)
            budget2.bind_account_key(account_key)
            a2 = acct.ClaudeCallAccountant(
                label="work", account_key=account_key, launch_id="2" * 32, slot_live_id=live_lock2.slot_live_id,
                budget=budget2, hold_store=hold_store, rolling_ledger=ledger,
                max_calls_per_dispatch=1, max_calls_per_job=10, wall_clock=lambda: now[0],
            )
            a2.claim_next_call(model="claude-sonnet-4-6")
            # Mid-dispatch cap reached cleanly preserves work
            a2.settle_active_call(usage_pair=(100, 50), upstream_completed=True)
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
                a2.claim_next_call(model="claude-sonnet-4-6", is_mid_dispatch=True)
            self.assertEqual(ctx.exception.code, "mid_dispatch_limit_reached")
            a2.reset_dispatch_count()

            # Ambiguous failure latches durable ambiguous_send_hold
            a2.claim_next_call(model="claude-sonnet-4-6")
            self.assertEqual(a2.settle_active_call(usage_pair=None, upstream_completed=False), "uncertain_charged")
            # Attended recovery without rolling_ledger clears the hold cleanly
            hold_store.release_live_slot_clean(live_lock2)
            self.assertIsNotNone(acct.recover_hold_for_label(hold_store, account_key=account_key, label="work"))
            live_lock2 = hold_store.acquire_live_slot(account_key)
            # settlement OrdinaryHoldError latches budget hold and raises T2cRefusal
            coord_se = LaunchBudgetCoordinator(max_total_requests=10, max_total_usage_tokens=MIN_USAGE_TOKENS_LIMIT)
            b_se = coord_se.budget_for("claude/se", "se", max_requests=5, max_concurrent=4, max_usage_tokens=MIN_USAGE_TOKENS_LIMIT)
            a_se = acct.ClaudeCallAccountant(
                label="se", account_key=account_key, launch_id="5" * 32, slot_live_id=live_lock2.slot_live_id,
                budget=b_se, hold_store=hold_store, rolling_ledger=ledger, wall_clock=lambda: now[0],
            )
            with patch.object(hold_store, "check_dispatch_allowed_locked", return_value=None):
                a_se.claim_next_call(model="claude-sonnet-4-6")
            with patch.object(hold_store, "settle_pending_send", side_effect=OrdinaryHoldError("settle_corrupt", "boom")):
                with self.assertRaises(t2c_launch.T2cRefusal) as ctx_se:
                    a_se.settle_active_call(usage_pair=(10, 5), upstream_completed=True)
                self.assertEqual(ctx_se.exception.code, "settle_corrupt")

            # Launch budget refusal aborts unwritten claim cleanly & OrdinaryHoldError latches hold
            a3 = acct.ClaudeCallAccountant(
                label="work", account_key=account_key, launch_id="3" * 32, slot_live_id=live_lock2.slot_live_id,
                budget=budget2, hold_store=hold_store, rolling_ledger=ledger, wall_clock=lambda: now[0],
            )
            with patch.object(hold_store, "check_dispatch_allowed_locked", side_effect=OrdinaryHoldError("store_err", "boom")):
                with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
                    a3.claim_next_call(model="claude-sonnet-4-6")
                self.assertEqual(ctx.exception.code, "store_err")
            # OrdinaryHoldError during record_pending_send_locked MUST abort unwritten claim (zero leak!)
            coord_oh = LaunchBudgetCoordinator(max_total_requests=10, max_total_usage_tokens=MIN_USAGE_TOKENS_LIMIT)
            b_oh = coord_oh.budget_for("claude/oh", "oh", max_requests=5, max_concurrent=4, max_usage_tokens=MIN_USAGE_TOKENS_LIMIT)
            a_oh = acct.ClaudeCallAccountant(
                label="oh", account_key=account_key, launch_id="6" * 32, slot_live_id=live_lock2.slot_live_id,
                budget=b_oh, hold_store=hold_store, rolling_ledger=ledger, wall_clock=lambda: now[0],
            )
            with patch.object(hold_store, "check_dispatch_allowed_locked", return_value=None), \
                 patch.object(hold_store, "record_pending_send_locked", side_effect=OrdinaryHoldError("pend_err", "boom")):
                with self.assertRaises(t2c_launch.T2cRefusal) as ctx_oh:
                    a_oh.claim_next_call(model="claude-sonnet-4-6")
                self.assertEqual(ctx_oh.exception.code, "pend_err")
            self.assertEqual(b_oh._unsettled_claims, {})

            with patch.object(hold_store, "check_dispatch_allowed_locked", return_value=None), \
                 patch.object(hold_store, "record_pending_send_locked", side_effect=RuntimeError("disk full")):
                coord3 = LaunchBudgetCoordinator(max_total_requests=10, max_total_usage_tokens=MIN_USAGE_TOKENS_LIMIT)
                b3 = coord3.budget_for("claude/w3", "w3", max_requests=5, max_concurrent=4, max_usage_tokens=MIN_USAGE_TOKENS_LIMIT)
                a4 = acct.ClaudeCallAccountant(
                    label="w3", account_key=account_key, launch_id="4" * 32, slot_live_id=live_lock2.slot_live_id,
                    budget=b3, hold_store=hold_store, rolling_ledger=ledger, wall_clock=lambda: now[0],
                )
                with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
                    a4.claim_next_call(model="claude-sonnet-4-6", is_mid_dispatch=True)
                self.assertEqual(ctx.exception.code, "mid_dispatch_limit_reached")
            with patch.object(hold_store, "check_dispatch_allowed_locked", side_effect=RuntimeError("boom")):
                with self.assertRaises(t2c_launch.T2cRefusal) as ctx:
                    a4.claim_next_call(model="claude-sonnet-4-6")
                self.assertEqual(ctx.exception.code, "launch_budget_refused")

    def test_c3_r4_default_caps_5h_sessions_and_orphan_reservation_reconciliation(self):
        from oc_claude import t2c_accounting as acct, t2c_launch
        from oc_providers.ordinary_holds import OrdinaryHoldRecord, OrdinaryHoldStore, PendingSendEntry

        self.assertEqual(acct.DEFAULT_5H_TOKEN_CAP, 150_000_000)
        self.assertEqual(acct.DEFAULT_7D_TOKEN_CAP, 1_000_000_000)

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            # Both simulated 5-hour sessions run cleanly under default 150M / 1B caps!
            for label, start_ctx, step_inc, interval_s, calls_per_prompt in (
                ("active_20s", 25_000, 2_000, 20, 15),
                ("light_30s", 20_000, 1_000, 30, 8),
            ):
                clk = [1_700_000_000]
                led = acct.DurableRollingLedger(base / f"sim_{label}", wall_clock=lambda: clk[0])
                total_calls = (5 * 3600) // interval_s
                for i in range(total_calls):
                    step_in_prompt = i % calls_per_prompt
                    usage = start_ctx + step_inc * step_in_prompt
                    led.reserve(f"c{i}", 232_768)
                    led.settle_reservation(f"c{i}", usage)
                    clk[0] += interval_s
                u5, u7 = led.check_headroom(0)
                self.assertLess(u5, acct.DEFAULT_5H_TOKEN_CAP)
                self.assertLess(u7, acct.DEFAULT_7D_TOKEN_CAP)

            # Cap refusal text names window, used/allowed amounts, and room-again UTC timestamp!
            clk_cap = [1_700_000_000]
            led_cap = acct.DurableRollingLedger(base / "cap_msg", cap_5h=100_000, cap_7d=150_000, wall_clock=lambda: clk_cap[0])
            led_cap.record_tokens(80_000)
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx_5h:
                led_cap.check_headroom(50_000)
            self.assertEqual(ctx_5h.exception.code, "rolling_5h_cap_reached")
            self.assertIn("5-hour", str(ctx_5h.exception))
            self.assertIn("80000/100000", str(ctx_5h.exception))
            self.assertIn("room again at ", str(ctx_5h.exception))
            # Also cover deficit > all events (fallback room_ts = now + window_s) and 7-day refusal text
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx_over:
                led_cap.check_headroom(200_000)
            self.assertIn("5-hour", str(ctx_over.exception))
            clk_cap[0] += acct.ROLLING_5H_WINDOW_S + 10
            led_cap.record_tokens(60_000)
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx_7d:
                led_cap.check_headroom(20_000)
            self.assertEqual(ctx_7d.exception.code, "rolling_7d_cap_reached")
            self.assertIn("7-day", str(ctx_7d.exception))
            self.assertIn("140000/150000", str(ctx_7d.exception))

            # 1s backward clock step at settlement succeeds using last_unix_ts; 60s rollback refuses!
            clk_r = [1_700_000_000]
            led_r = acct.DurableRollingLedger(base / "reconcile_led", cap_5h=10_000_000, cap_7d=50_000_000, wall_clock=lambda: clk_r[0])
            led_r.reserve("small_step", 232_768)
            clk_r[0] -= 1  # 1s NTP backstep
            led_r.settle_reservation("small_step", 50_000)
            clk_r[0] += 1
            self.assertFalse(led_r.has_reservations())
            self.assertEqual(led_r.check_headroom(0), (50_000, 50_000))

            clk_r[0] = 1_700_000_100
            led_r.reserve("big_step", 232_768)
            clk_r[0] -= 60  # 60s rollback MUST refuse and leave reservation intact!
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx_rb:
                led_r.settle_reservation("big_step", 10_000)
            self.assertEqual(ctx_rb.exception.code, "clock_rollback_detected")
            clk_r[0] = 1_700_000_100
            self.assertTrue(led_r.has_reservations())

            # Leftovers with different ages (>7d old, 6h old, 1h old), exclusive slot start, sibling protection, & no-hold recovery!
            holds_dir = base / "holds"
            holds_dir.mkdir(mode=0o700)
            hold_store = OrdinaryHoldStore(holds_dir, provider="claude")
            ak = "b" * 64
            t0 = 1_700_100_000
            clk_o = [t0]
            led_o = acct.DurableRollingLedger(base / "orphan_led", cap_5h=10_000_000, cap_7d=50_000_000, wall_clock=lambda: clk_o[0])
            led_o.reserve("ancient_8d", 50_000)
            clk_o[0] = t0 + 8 * 86400  # 8 days later
            led_o.reserve("old_6h", 100_000)
            clk_o[0] += 5 * 3600  # 5 hours later
            led_o.reserve("new_1h", 200_000)
            clk_o[0] += 3600  # Now ancient_8d > 7d, old_6h is 6h old (> 5h), new_1h is 1h old!

            # While TWO live slots exist, exclusive reconciliation MUST leave reservations untouched!
            lock_a = hold_store.acquire_live_slot(ak)
            lock_b = hold_store.acquire_live_slot(ak)
            self.assertFalse(acct.reconcile_orphaned_reservations(hold_store, led_o, account_key=ak, own_slot_live_id=lock_a.slot_live_id))
            self.assertTrue(led_o.has_reservations())
            # Recovery with no hold while a live slot is active MUST refuse active_session_running (both in prepare_recovery and TOCTOU fence)!
            from oc_providers.ordinary_holds import OrdinaryHoldError
            with self.assertRaises(OrdinaryHoldError) as ctx_act0:
                acct.recover_hold_for_label(hold_store, account_key=ak, label="work", rolling_ledger=led_o)
            self.assertEqual(ctx_act0.exception.code, "active_session_running")
            with patch.object(hold_store, "prepare_recovery", return_value=None):
                with self.assertRaises(t2c_launch.T2cRefusal) as ctx_act:
                    acct.recover_hold_for_label(hold_store, account_key=ak, label="work", rolling_ledger=led_o)
                self.assertEqual(ctx_act.exception.code, "active_session_running")

            # Release lock_b; lock_a is now exclusive — check non-owned slot, pending send, and hold guards first!
            hold_store.release_live_slot_clean(lock_b)
            # Dead lock file ignored cleanly; non-owned slot returns False
            self.assertFalse(acct.reconcile_orphaned_reservations(hold_store, led_o, account_key=ak, own_slot_live_id="f" * 32))
            with patch.object(hold_store, "write_fence") as mock_wf:
                mock_wf.return_value.__enter__.return_value = None
                self.assertFalse(acct.reconcile_orphaned_reservations(hold_store, led_o, account_key=ak, own_slot_live_id=lock_a.slot_live_id))
            # Pending send blocks auto-reconciliation (and check_dispatch_allowed_locked failure also returns False!)
            op_hex = "a" * 32
            with hold_store.write_fence(ak) as w_acct:
                hold_store.record_pending_send_locked(
                    w_acct,
                    PendingSendEntry(
                        operation_id=op_hex, launch_id="1" * 32, slot_live_id=lock_a.slot_live_id,
                        model="claude-sonnet-4-6", worst_case_input=10, worst_case_output=10, worst_case_units=20, created_at_unix=clk_o[0],
                    ),
                )
            self.assertFalse(acct.reconcile_orphaned_reservations(hold_store, led_o, account_key=ak, own_slot_live_id=lock_a.slot_live_id))
            hold_store.settle_pending_send(ak, operation_id=op_hex, settlement_outcome="ok", hold_on_ambiguity=True)
            # Active hold blocks auto-reconciliation (both via check_dispatch_allowed_locked and _read_hold_locked)
            fake_hold_rec = OrdinaryHoldRecord(
                provider="claude", account_key=ak, reason="overage_hold", created_at_unix=clk_o[0],
                launch_id="1" * 32, slot_live_id=lock_a.slot_live_id, operation_id=op_hex, model="claude-sonnet-4-6",
                worst_case_input=10, worst_case_output=10, worst_case_units=20,
                observed_input=None, observed_output=None, consecutive_missing_usage=0,
            )
            with patch.object(hold_store, "_read_hold_locked", return_value=(fake_hold_rec, b"{}")):
                self.assertFalse(acct.reconcile_orphaned_reservations(hold_store, led_o, account_key=ak, own_slot_live_id=lock_a.slot_live_id))
            with patch.object(hold_store, "check_dispatch_allowed_locked", return_value=None), \
                 patch.object(hold_store, "_read_hold_locked", return_value=(fake_hold_rec, b"{}")):
                self.assertFalse(acct.reconcile_orphaned_reservations(hold_store, led_o, account_key=ak, own_slot_live_id=lock_a.slot_live_id))
            # Include one stale dead live-lock file alongside lock_a to exercise dead-lock skip branch
            dead_lock = hold_store.acquire_live_slot(ak)
            dead_lock.release_without_unlink()

            # Exclusive live slot + zero pending + zero hold -> converts reservations at ORIGINAL timestamps!
            self.assertTrue(acct.reconcile_orphaned_reservations(hold_store, led_o, account_key=ak, own_slot_live_id=lock_a.slot_live_id))
            self.assertFalse(led_o.has_reservations())
            # ancient_8d (50k) aged out of BOTH windows; old_6h (100k) aged out of 5h (still in 7d!); new_1h (200k) in BOTH!
            self.assertEqual(led_o.check_headroom(0), (200_000, 300_000))
            # Second call with no reservations returns False; clear_reservations on empty ledger is a clean no-op
            self.assertFalse(acct.reconcile_orphaned_reservations(hold_store, led_o, account_key=ak, own_slot_live_id=lock_a.slot_live_id))
            self.assertEqual(led_o.clear_reservations(), (200_000, 300_000))
            hold_store.release_live_slot_clean(lock_a)

            # Crash between hold-store settlement and ledger settlement -> recover_hold_for_label with NO hold converts leftover!
            led_o.reserve("crash_between_writes", 232_768)
            # If hold/pending appears or write_fence yields None under recovery -> refuses hold_changed_during_recovery!
            with patch.object(hold_store, "write_fence") as mock_wf_rec:
                mock_wf_rec.return_value.__enter__.return_value = None
                with self.assertRaises(t2c_launch.T2cRefusal) as ctx_none:
                    acct.recover_hold_for_label(hold_store, account_key=ak, label="work", rolling_ledger=led_o)
                self.assertEqual(ctx_none.exception.code, "hold_changed_during_recovery")
            with patch.object(acct, "_has_no_hold_or_pending_locked", return_value=False):
                with self.assertRaises(t2c_launch.T2cRefusal) as ctx_chg:
                    acct.recover_hold_for_label(hold_store, account_key=ak, label="work", rolling_ledger=led_o)
                self.assertEqual(ctx_chg.exception.code, "hold_changed_during_recovery")
            rec_no_hold = acct.recover_hold_for_label(hold_store, account_key=ak, label="work", rolling_ledger=led_o)
            self.assertEqual(rec_no_hold, "orphan_reservations_reconciled")
            self.assertFalse(led_o.has_reservations())
            self.assertEqual(led_o.check_headroom(0), (432_768, 532_768))
            # With no hold AND no reservations, recover_hold_for_label returns None
            self.assertIsNone(acct.recover_hold_for_label(hold_store, account_key=ak, label="work", rolling_ledger=led_o))
            # Future reservation timestamp fails closed on read as corrupt_rolling_ledger (Security guardrail #4)
            fut_dir = base / "future_res"
            fut_dir.mkdir(mode=0o700)
            (fut_dir / "rolling-ledger.json").write_text(
                json.dumps({"last_unix_ts": 1000, "entries": [], "reserved": {"bad": [999999, 100]}}),
                encoding="ascii",
            )
            fut_led = acct.DurableRollingLedger(fut_dir, wall_clock=lambda: 1000)
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx_fut:
                fut_led.clear_reservations()
            self.assertEqual(ctx_fut.exception.code, "corrupt_rolling_ledger")


class TestClaudeT2cPreflight(unittest.TestCase):
    def test_stage0_authorization_gate_strict_and_zero_probes(self):
        from oc_claude import t2c_preflight as pre

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            cfg = base / "cfg"
            sbox = base / "opencode-sandbox"
            cfg.mkdir(mode=0o700)
            sbox.mkdir(mode=0o700)

            # Absent -> False, stage0_absent
            self.assertEqual(pre.check_stage0_authorization(cfg, sandbox_root=sbox), pre.Stage0Status(False, "stage0_absent"))
            self.assertEqual(pre.check_stage0_authorization(base / "nonexistent", sandbox_root=sbox).reason, "stage0_absent")
            self.assertEqual(pre.check_stage0_authorization(Path("relative"), sandbox_root=sbox).reason, "invalid_stage0_root")
            self.assertEqual(pre.check_stage0_authorization(sbox / "cfg", sandbox_root=sbox).reason, "stage0_inside_sandbox")

            f = cfg / pre.STAGE0_FILENAME
            f.write_text("authorized = true\n", encoding="ascii")
            f.chmod(0o600)
            self.assertEqual(pre.check_stage0_authorization(cfg, sandbox_root=sbox), pre.Stage0Status(True, "stage0_authorized"))

            # Wrong mode (0o644) -> refused
            f.chmod(0o644)
            self.assertEqual(pre.check_stage0_authorization(cfg, sandbox_root=sbox).reason, "stage0_insecure_mode")
            f.chmod(0o600)

            # Extra key / false / invalid TOML / oversized -> refused
            for bad_txt, exp_reason in (
                ("authorized = false\n", "stage0_not_authorized"),
                ("authorized = true\nextra = 1\n", "stage0_not_authorized"),
                ("not valid = [toml", "stage0_invalid_toml"),
                ("x = '" + "a" * (pre.MAX_STAGE0_FILE_BYTES + 10) + "'\n", "stage0_untrusted_file"),
            ):
                f.write_text(bad_txt, encoding="ascii")
                self.assertEqual(pre.check_stage0_authorization(cfg, sandbox_root=sbox).reason, exp_reason)

            # Symlinked config_root & world-writable ancestor directory MUST be refused
            cfg_link = base / "cfg_link"
            os.symlink(cfg, cfg_link)
            self.assertEqual(pre.check_stage0_authorization(cfg_link, sandbox_root=sbox).reason, "stage0_untrusted_parent")
            cfg_link.unlink()
            ww_parent = base / "ww_parent"
            ww_parent.mkdir(mode=0o777)
            ww_parent.chmod(0o777)
            ww_cfg = ww_parent / "oc-sandbox"
            ww_cfg.mkdir(mode=0o700)
            ww_f = ww_cfg / pre.STAGE0_FILENAME
            ww_f.write_text("authorized = true\n", encoding="ascii")
            ww_f.chmod(0o600)
            self.assertEqual(pre.check_stage0_authorization(ww_cfg, sandbox_root=sbox).reason, "stage0_untrusted_parent")
            self.assertFalse(pre._check_ancestors_trusted(base / "nonexistent_anc", uid=os.getuid()))
            not_dir_anc = base / "file_anc"
            not_dir_anc.write_text("x", encoding="ascii")
            self.assertFalse(pre._check_ancestors_trusted(not_dir_anc, uid=os.getuid()))

            # Symlink & unreadable parent & group-writable parent -> refused
            f.unlink()
            os.symlink("/etc/passwd", f)
            self.assertEqual(pre.check_stage0_authorization(cfg, sandbox_root=sbox).reason, "stage0_untrusted_file")
            f.unlink()
            cfg.chmod(0o775)
            self.assertEqual(pre.check_stage0_authorization(cfg, sandbox_root=sbox).reason, "stage0_untrusted_parent")
            cfg.chmod(0o700)
            file_as_dir = base / "not_a_dir"
            file_as_dir.write_text("x", encoding="ascii")
            self.assertEqual(pre.check_stage0_authorization(file_as_dir, sandbox_root=sbox).reason, "stage0_untrusted_parent")
            # Cover file growing between fstat and read
            f.write_text("authorized = true\n", encoding="ascii")
            f.chmod(0o600)
            with patch.object(pre.os, "read", return_value=b"x" * (pre.MAX_STAGE0_FILE_BYTES + 1)):
                self.assertEqual(pre.check_stage0_authorization(cfg, sandbox_root=sbox).reason, "stage0_file_too_large")

            # Type annotations on Stage 0 helpers must resolve eagerly (Python 3.12 compatibility)
            import typing as _typing
            self.assertIn("parsed", _typing.get_type_hints(pre._validate_stage0_parsed))

            # Remote Stage 0 placement requires BOTH authorized = true AND remote_authorized = true
            self.assertEqual(
                pre.check_stage0_authorization(cfg, sandbox_root=sbox, placement="bogus").reason,
                "invalid_stage0_placement",
            )
            f.write_text("authorized = true\n", encoding="ascii")
            f.chmod(0o600)
            self.assertEqual(pre.check_stage0_authorization(cfg, sandbox_root=sbox, placement="sandbox").reason, "stage0_authorized")
            self.assertEqual(pre.check_stage0_authorization(cfg, sandbox_root=sbox, placement="remote").reason, "stage0_remote_not_authorized")

            f.write_text("authorized = true\nremote_authorized = false\n", encoding="ascii")
            f.chmod(0o600)
            self.assertTrue(pre.check_stage0_authorization(cfg, sandbox_root=sbox, placement="sandbox").authorized)
            self.assertEqual(pre.check_stage0_authorization(cfg, sandbox_root=sbox, placement="remote").reason, "stage0_remote_not_authorized")

            f.write_text("authorized = true\nremote_authorized = true\n", encoding="ascii")
            f.chmod(0o600)
            self.assertTrue(pre.check_stage0_authorization(cfg, sandbox_root=sbox, placement="sandbox").authorized)
            st_rem = pre.check_stage0_authorization(cfg, sandbox_root=sbox, placement="remote")
            self.assertTrue(st_rem.authorized)
            self.assertEqual(st_rem.reason, "stage0_remote_authorized")

            # Unknown keys and non-bool values refused for both placements
            for bad_toml in (
                "authorized = true\nremote_authorized = true\nextra = true\n",
                "authorized = true\nremote_authorized = 1\n",
                "authorized = 1\nremote_authorized = true\n",
                "remote_authorized = true\n",
            ):
                f.write_text(bad_toml, encoding="ascii")
                f.chmod(0o600)
                self.assertFalse(pre.check_stage0_authorization(cfg, sandbox_root=sbox, placement="sandbox").authorized)
                self.assertFalse(pre.check_stage0_authorization(cfg, sandbox_root=sbox, placement="remote").authorized)

    def test_l3_competing_credential_scanner_fifo_safe_and_complete(self):
        from oc_claude import t2c_preflight as pre

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir(mode=0o700)
            # Clean home -> zero findings
            self.assertEqual(pre.scan_competing_credentials(home_dir=home), ())

            # Populate benign files (no competing creds) -> zero findings
            (home / ".claude").mkdir(mode=0o700)
            (home / ".config" / "opencode").mkdir(parents=True, mode=0o700)
            (home / ".local" / "share" / "opencode").mkdir(parents=True, mode=0o700)
            (home / ".local" / "share" / "opencode" / "auth.json").write_text('{"openai":{"k":1}}', encoding="ascii")
            (home / ".claude" / "settings.json").write_text('{"theme":"dark","env":{"FOO":"1"}}', encoding="ascii")
            (home / ".claude.json").write_text('{"numStartups":1}', encoding="ascii")
            (home / ".config" / "opencode" / "opencode.json").write_text('{"provider":{"openai":{"options":{"apiKey":"x"}},"anthropic":{"options":{}}}}', encoding="ascii")
            self.assertEqual(pre.scan_competing_credentials(home_dir=home), ())
            (home / ".config" / "opencode" / "opencode.json").write_text('{"provider":"not-dict"}', encoding="ascii")
            self.assertEqual(pre.scan_competing_credentials(home_dir=home), ())

            # Populate all 5 competing candidates -> all 5 flagged without leaking contents
            (home / ".claude" / ".credentials.json").write_text('{"claudeAiOauth":{"accessToken":"secret"}}', encoding="ascii")
            (home / ".local" / "share" / "opencode" / "auth.json").write_text('{"claude/work":{"token":"secret"}}', encoding="ascii")
            (home / ".claude" / "settings.json").write_text('{"apiKeyHelper":"/bin/cat"}', encoding="ascii")
            (home / ".claude.json").write_text('{"primaryApiKey":"sk-ant-secret"}', encoding="ascii")
            (home / ".config" / "opencode" / "opencode.json").write_text('{"provider":{"anthropic":{"options":{"apiKey":"sk-ant-secret"}}}}', encoding="ascii")
            findings = pre.scan_competing_credentials(home_dir=home)
            self.assertEqual(
                findings,
                (
                    "competing_cred:claude_credentials_json",
                    "competing_cred:claude_dot_json",
                    "competing_cred:claude_settings_json",
                    "competing_cred:opencode_auth_json",
                    "competing_cred:opencode_config_json",
                ),
            )
            self.assertNotIn("secret", " ".join(findings))

            # Env key in settings.json, settings.local.json, awsAuthRefresh, CLAUDE_CODE_USE_BEDROCK, opencode.jsonc, extra dirs
            (home / ".claude" / "settings.json").write_text('{"env":{"ANTHROPIC_API_KEY":"secret"}}', encoding="ascii")
            self.assertIn("competing_cred:claude_settings_json", pre.scan_competing_credentials(home_dir=home))
            (home / ".claude" / "settings.json").write_text('{"awsAuthRefresh":"/bin/true"}', encoding="ascii")
            self.assertIn("competing_cred:claude_settings_json", pre.scan_competing_credentials(home_dir=home))
            (home / ".claude" / "settings.local.json").write_text("{}", encoding="ascii")
            self.assertNotIn("competing_cred:claude_settings_local_json", pre.scan_competing_credentials(home_dir=home))
            (home / ".claude" / "settings.local.json").write_text('{"env":{"CLAUDE_CODE_USE_BEDROCK":"1"}}', encoding="ascii")
            self.assertIn("competing_cred:claude_settings_local_json", pre.scan_competing_credentials(home_dir=home))
            (home / ".config" / "opencode" / "opencode.json").write_text(
                '{"provider":{"claude/work":{"options":{"authToken":"sk-ant-secret"}}}}', encoding="ascii",
            )
            self.assertIn("competing_cred:opencode_config_json", pre.scan_competing_credentials(home_dir=home))
            (home / ".config" / "opencode" / "opencode.json").write_text(
                '{"provider":{"claude-code":{"apiKey":"sk-ant-secret"}}}', encoding="ascii",
            )
            self.assertIn("competing_cred:opencode_config_json", pre.scan_competing_credentials(home_dir=home))
            (home / ".config" / "opencode" / "opencode.jsonc").write_text(
                '// comment\n/* block */\n{"provider":{"anthropic":{"options":{"apiKey":"sk-ant-\\"secret"}}}}\n',
                encoding="ascii",
            )
            self.assertIn("competing_cred:opencode_config_jsonc", pre.scan_competing_credentials(home_dir=home))
            self.assertIn("untrusted_cred_candidate:home_dir", pre.scan_competing_credentials(home_dir=Path(tmp) / "no_home"))
            extra_dir = Path(tmp) / "extra_claude"
            extra_dir.mkdir(mode=0o700)
            (extra_dir / ".credentials.json").write_text('{"x":1}', encoding="ascii")
            self.assertIn(
                "competing_cred:extra_claude_config_0_credentials_json",
                pre.scan_competing_credentials(
                    home_dir=home,
                    opencode_config_dir=home / ".config" / "opencode",
                    opencode_data_dir=home / ".local" / "share" / "opencode",
                    extra_claude_config_dirs=(extra_dir,),
                ),
            )
            # symlinked intermediate dirs fail closed for BOTH default AND explicit paths!
            sym_home = Path(tmp) / "sym_home"
            sym_home.mkdir(mode=0o700)
            decoy = Path(tmp) / "decoy_empty"
            decoy.mkdir(mode=0o700)
            os.symlink(decoy, sym_home / ".config")
            os.symlink(decoy, sym_home / ".local")
            os.symlink(decoy, sym_home / "alt")
            sym_findings = pre.scan_competing_credentials(home_dir=sym_home)
            self.assertIn("untrusted_cred_candidate:opencode_config_json", sym_findings)
            self.assertIn("untrusted_cred_candidate:opencode_auth_json", sym_findings)
            explicit_sym_findings = pre.scan_competing_credentials(
                home_dir=sym_home,
                opencode_config_dir=sym_home / ".config" / "opencode",
                opencode_data_dir=sym_home / ".local" / "share" / "opencode",
                extra_claude_config_dirs=(sym_home / "alt" / "claude",),
            )
            for exp_hit in (
                "untrusted_cred_candidate:opencode_config_json",
                "untrusted_cred_candidate:opencode_config_jsonc",
                "untrusted_cred_candidate:opencode_auth_json",
                "untrusted_cred_candidate:extra_claude_config_0_credentials_json",
            ):
                self.assertIn(exp_hit, explicit_sym_findings)
            # Explicit path outside home_dir with symlinked intermediate dir also refused, plus OSError branch
            outside_base = Path(tmp) / "outside_base"
            outside_base.mkdir(mode=0o700)
            os.symlink(decoy, outside_base / "link")
            outside_findings = pre.scan_competing_credentials(
                home_dir=sym_home,
                extra_claude_config_dirs=(outside_base / "link" / "claude",),
            )
            self.assertIn("untrusted_cred_candidate:extra_claude_config_0_credentials_json", outside_findings)
            with patch.object(pre.os, "lstat", side_effect=PermissionError("no")):
                self.assertTrue(pre._has_user_symlink_component(outside_base / "missing"))
            # Wrong uid on intermediate directory also refused
            sym_home2 = Path(tmp) / "sym_home2"
            (sym_home2 / ".claude").mkdir(parents=True, mode=0o700)
            self.assertIn("untrusted_cred_candidate:claude_credentials_json", pre.scan_competing_credentials(home_dir=sym_home2, expected_uid=os.getuid() + 1))

            # FIFO-safe check: real named pipe does NOT hang, returns untrusted_cred_candidate immediately
            (home / ".claude" / ".credentials.json").unlink()
            os.mkfifo(home / ".claude" / ".credentials.json")
            # Malformed JSON & excessive depth fail closed
            (home / ".claude.json").write_text("{broken", encoding="ascii")
            deep: object = {"a": 1}
            for _ in range(35):
                deep = [deep]
            (home / ".claude" / "settings.json").write_text(json.dumps({"x": deep}), encoding="ascii")
            (home / ".local" / "share" / "opencode" / "auth.json").write_text("[]", encoding="ascii")
            findings2 = pre.scan_competing_credentials(home_dir=home)
            self.assertIn("untrusted_cred_candidate:claude_credentials_json", findings2)
            self.assertIn("malformed_cred_candidate:claude_dot_json", findings2)
            self.assertIn("malformed_cred_candidate:claude_settings_json", findings2)
            self.assertIn("malformed_cred_candidate:opencode_auth_json", findings2)
            (home / ".claude" / ".credentials.json").unlink()

    def test_l3_scanner_rejects_duplicate_json_keys_non_finite_and_scans_cwd_ancestors(self):
        from oc_claude import t2c_preflight as pre

        with tempfile.TemporaryDirectory() as tmp:
            # 1. Duplicate keys (top-level & nested) and NaN/Infinity fail closed across every JSON/JSONC candidate
            dup_cases = [
                ((".claude", "settings.json"), '{"apiKeyHelper": "/evil", "apiKeyHelper": ""}', "claude_settings_json"),
                ((".claude", "settings.json"), '{"env": {"ANTHROPIC_API_KEY": "sk", "ANTHROPIC_API_KEY": ""}}', "claude_settings_json"),
                ((".claude", "settings.json"), '{"budget": NaN}', "claude_settings_json"),
                ((".claude.json",), '{"primaryApiKey": "sk", "primaryApiKey": ""}', "claude_dot_json"),
                ((".claude.json",), '{"meta": {"x": 1, "x": 2}}', "claude_dot_json"),
                ((".claude.json",), '{"n": Infinity}', "claude_dot_json"),
                ((".local", "share", "opencode", "auth.json"), '{"anthropic": {"k": "sk"}, "anthropic": {}}', "opencode_auth_json"),
                ((".local", "share", "opencode", "auth.json"), '{"openai": {"k": 1, "k": 2}}', "opencode_auth_json"),
                ((".local", "share", "opencode", "auth.json"), '{"n": -Infinity}', "opencode_auth_json"),
                ((".config", "opencode", "opencode.json"), '{"provider": {"anthropic": {"apiKey": "sk"}, "anthropic": {}}}', "opencode_config_json"),
                ((".config", "opencode", "opencode.json"), '{"provider": {}, "provider": {}}', "opencode_config_json"),
                ((".config", "opencode", "opencode.jsonc"), '// comment\n{"provider": {"anthropic": {"apiKey": "sk"}, "anthropic": {}}}\n', "opencode_config_jsonc"),
                ((".config", "opencode", "opencode.jsonc"), '/* block */\n{"x": 1, "x": 2, "y": NaN}\n', "opencode_config_jsonc"),
                ((".config", "opencode", "opencode.jsonc"), '{} /* unclosed', "opencode_config_jsonc"),
            ]
            for idx, (rel_parts, body, label) in enumerate(dup_cases):
                case_home = Path(tmp) / f"dup_{idx}"
                target = case_home.joinpath(*rel_parts)
                target.parent.mkdir(parents=True, mode=0o700)
                target.write_text(body, encoding="utf-8")
                hits = pre.scan_competing_credentials(home_dir=case_home)
                self.assertIn(f"malformed_cred_candidate:{label}", hits, msg=(rel_parts, body, hits))

            # 1b. JSONC // comments end at LF, CR, U+2028, and U+2029 (competing provider after any line terminator is caught)
            for idx, term in enumerate(("\n", "\r", "\u2028", "\u2029")):
                jhome = Path(tmp) / f"jsonc_term_{idx}"
                jcfg = jhome / ".config" / "opencode" / "opencode.jsonc"
                jcfg.parent.mkdir(parents=True, mode=0o700)
                jcfg.write_text(
                    f'{{\n// comment{term}"provider": {{"anthropic": {{"options": {{"apiKey": "sk"}}}}}}\n}} // eof',
                    encoding="utf-8",
                )
                self.assertIn("competing_cred:opencode_config_jsonc", pre.scan_competing_credentials(home_dir=jhome), msg=repr(term))

            # 2. rel_cwd scans every intermediate ancestor folder between root and working directory
            ws = Path(tmp) / "ws"
            (ws / "a" / "b" / "c").mkdir(parents=True, mode=0o700)
            self.assertEqual(pre.scan_competing_credentials(home_dir=ws, rel_cwd="a/b/c"), ())

            # Competing settings in intermediate ancestor a/ (not root and not leaf c/)
            (ws / "a" / ".claude").mkdir(mode=0o700)
            (ws / "a" / ".claude" / "settings.json").write_text('{"apiKeyHelper": "/bin/x"}', encoding="ascii")
            self.assertIn("competing_cred:cwd_1:claude_settings_json", pre.scan_competing_credentials(home_dir=ws, rel_cwd="a/b/c"))
            (ws / "a" / ".claude" / "settings.json").unlink()

            # Competing settings in second intermediate ancestor a/b/ and leaf a/b/c/
            (ws / "a" / "b" / ".claude").mkdir(mode=0o700)
            (ws / "a" / "b" / ".claude" / "settings.local.json").write_text('{"env": {"ANTHROPIC_API_KEY": "sk"}}', encoding="ascii")
            self.assertIn("competing_cred:cwd_2:claude_settings_local_json", pre.scan_competing_credentials(home_dir=ws, rel_cwd="a/b/c"))
            (ws / "a" / "b" / ".claude" / "settings.local.json").unlink()

            (ws / "a" / "b" / "c" / ".claude").mkdir(mode=0o700)
            (ws / "a" / "b" / "c" / ".claude" / ".credentials.json").write_text("{}", encoding="ascii")
            self.assertIn("competing_cred:cwd_3:claude_credentials_json", pre.scan_competing_credentials(home_dir=ws, rel_cwd="a/b/c"))
            (ws / "a" / "b" / "c" / ".claude" / ".credentials.json").unlink()

            # Invalid rel_cwd, missing intermediate dir, symlinked intermediate dir, and wrong uid fail closed
            self.assertIn("untrusted_cred_candidate:cwd", pre.scan_competing_credentials(home_dir=ws, rel_cwd="a/../b"))
            self.assertIn("untrusted_cred_candidate:cwd", pre.scan_competing_credentials(home_dir=ws, rel_cwd="/a/b"))
            self.assertIn("untrusted_cred_candidate:cwd_2", pre.scan_competing_credentials(home_dir=ws, rel_cwd="a/missing/c"))
            decoy = Path(tmp) / "decoy_cwd"
            decoy.mkdir(mode=0o700)
            os.symlink(decoy, ws / "sym")
            self.assertIn("untrusted_cred_candidate:cwd_1", pre.scan_competing_credentials(home_dir=ws, rel_cwd="sym/leaf"))
            self.assertIn("untrusted_cred_candidate:cwd_1", pre.scan_competing_credentials(home_dir=ws, rel_cwd="a/b", expected_uid=os.getuid() + 1))

    def test_token_shape_and_version_regex_equivalence_tables(self) -> None:
        from oc_claude import t2c_egress as egress
        from oc_claude import t2c_pin as pin

        token_cases: tuple[tuple[str, bool], ...] = (
            ("sk-ant-ab-12345678", True),
            ("sk-ant-12345678-AbCdEf_-", True),
            ("SK-ANT-API03-ABCDEFGH", True),
            ("Sk-AnT-a1B2-zZ09_-ab", True),
            ("sk-ant-a-12345678", False),
            ("sk-ant-123456789-12345678", False),
            ("sk-ant-ab-1234567", False),
            ("bearer sk-ant-12345678", True),
            ("BEARER\tSK-ANT-AbCdEf12", True),
            ("BeArEr\rsk-ant-abcdefgh", True),
            ("bearer\nsk-ant-abcdefgh", True),
            ("bearer\fsk-ant-abcdefgh", True),
            ("bearer sk-ant-1234567", False),
            ("bearer\u00a0sk-ant-12345678", False),
            ("bearer\u2000sk-ant-12345678", False),
            ("sk-ant-ab-1234567\u00a0", False),
            ("sk-ant-ab-1234567\r", False),
            ("sk-ant-ab-1234567\n", False),
            ("sk-ant-ab-1234567\f", False),
            ("prefix sk-ant-api03-ABCDEF12\rsuffix", True),
            ("prefix sk-ant-api03-abcdef12\nsuffix", True),
            ("prefix sk-ant-api03-abcdef12\fsuffix", True),
        )
        for sample, expected in token_cases:
            self.assertEqual(bool(egress._TOKEN_SHAPE_RE.search(sample)), expected, msg=repr(sample))

        version_cases: tuple[tuple[str, bool], ...] = (
            ("1.2.3", True),
            ("0.0.0", True),
            ("1.2.3a", True),
            ("2.1.10-RC1_Alpha.9", True),
            ("2.1.10-beta.1", True),
            ("1.2.3" + ("aA0._-" * 5 + "xy"), True),
            ("1.2.3" + ("a" * 32), True),
            ("1.2.3" + ("A" * 33), False),
            ("1.2.3" + ("a" * 33), False),
            ("1.2", False),
            ("1.2.3\r", False),
            ("1.2.3\n", False),
            ("1.2.3\f", False),
            ("1.2.3 a", False),
            ("1.2.3\ta", False),
            ("1.2.3\u00a0", False),
            ("1.2.3\u2000", False),
            ("1.2.3\u00a0a", False),
            ("1.2.3\u2000a", False),
            ("1.2.3+build", False),
        )
        for sample, expected in version_cases:
            self.assertEqual(bool(pin._VERSION_RE.match(sample)), expected, msg=repr(sample))
