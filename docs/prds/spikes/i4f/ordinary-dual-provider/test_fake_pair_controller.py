"""Exercise the inert Full controller using existing synthetic fixture observations."""

import ast
import builtins
from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
import subprocess
import unittest
from unittest.mock import patch

import check_fake_pair as fixture
import fake_pair_controller as controller
from fake_pair_guest import HeldSnapshot
from fake_pair_probe import CAPTURE_PORT, CAPTURE_SENTINEL, CATALOG, CaptureReceipt, PickerRefused


OPENAI, GOOGLE, GOOGLE_WORK = CATALOG
EPOCH = b"a" * 32
LITERAL = "  synthetic-only 雪  ".encode()
ENDPOINT_MARKER = "synthetic-endpoint-identity"
FLOW = "fixture-1"


class FakePairControllerTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixture.ScriptedFullChecks()
        self.fixture.setUp()
        class Endpoint:
            def __str__(self):
                raise AssertionError("endpoint was coerced")

            def __repr__(self):
                raise AssertionError("endpoint was represented")

        self.endpoint = Endpoint()
        self.pins = self.fixture.pins()
        self.catalog_fixture = fixture.catalog_checks.OrdinaryDiscoveryTests()

    def plan(self, route=GOOGLE):
        return controller.CasePlanV1.for_route(
            f"fake-pair-{route.provider_id}", route, EPOCH if route == GOOGLE else b"b" * 32, self.pins,
        )

    def case(self, route=GOOGLE):
        plan = self.plan(route)
        return plan, controller.FullFakePairController(plan, expected_flow_token=FLOW)

    def held(self, plan, phase):
        generation = getattr(plan.run_pins, phase)
        return HeldSnapshot(plan.case_id, phase, generation.stock.epoch, "1" * 64, "2" * 64,
                            "sha256:" + "3" * 64, getattr(plan, phase + "_config_sha256"),
                            generation.custody_sha256)

    def frames(self, route):
        prior = OPENAI if route != OPENAI else GOOGLE
        baseline = fixture.moment("full", "", CATALOG, current=prior)
        search = fixture.moment("full", route.label, (route,))
        browse = fixture.moment("full", "", CATALOG, current=route)
        return (baseline,), search, search, (browse,)

    def discovery_inputs(self, routes=CATALOG):
        rules = tuple(self.catalog_fixture.rule(*route.provider_name.split("/"), models=(route.model_id,))
                      for route in routes)
        return self.catalog_fixture.inputs(*rules)

    def display(self, plan, case, *, frames=None, inputs=None):
        return case.display(self.frames(plan.route) if frames is None else frames,
                            endpoint=self.endpoint, displayed_ns=10,
                            **(self.discovery_inputs() if inputs is None else inputs))

    def frame(self, plan, case, tick, command, literal=b""):
        return case.frame(self.endpoint, tick, fixture._owner_input(command, literal, epoch=plan.display_epoch))

    def submitted(self, plan, case, literal=LITERAL):
        self.assertIsNone(case.hold_discovery(self.held(plan, "discovery")))
        display = self.display(plan, case)
        self.assertEqual((display.route, display.epoch), (plan.route, plan.display_epoch))
        self.assertIsNone(self.frame(plan, case, 20, b"DISPLAY_ACK"))
        self.assertIsNone(self.frame(plan, case, 30, b"INPUT", literal))
        self.assertIsNone(self.frame(plan, case, 40, b"ENTER"))
        self.assertIs(case.state, controller.ControllerState.SUBMITTED)

    def evidence(self, plan, literal=LITERAL):
        wire = fixture._scripted_body(plan.route.model_id, literal)
        timing = self.fixture.timing(wire=wire)
        return timing, self.fixture.ingress(plan.route, wire), self.fixture.observed(self.pins, timing)

    def ready(self, plan, case, observed):
        case.retire_discovery(observed.discovery, observed.discovery_ledger)
        self.assertIs(case.state, controller.ControllerState.DISCOVERY_RETIRED)
        self.assertIsNone(case.hold_prepared(self.held(plan, "prepared"), self.fixture.prepared(plan.route)))
        self.assertIs(case.state, controller.ControllerState.PREPARED_HELD)

    def quarantined(self, case, code, operation, *args, **kwargs):
        with self.assertRaises(controller.ControllerRefused) as caught:
            operation(*args, **kwargs)
        self.assertEqual(caught.exception.args, (code,))
        self.assertTrue(caught.exception.__suppress_context__)
        self.assert_redacted(case, caught.exception)
        self.assertIs(case.state, controller.ControllerState.QUARANTINED)
        self.assertIsNone(case._prepared)
        self.assertIsNone(case._receipt)
        with self.assertRaisesRegex(controller.ControllerRefused, f"^{code}$"):
            case.retire()

    def assert_redacted(self, *values):
        for value in values:
            for secret in (CAPTURE_SENTINEL, LITERAL.decode().strip(), ENDPOINT_MARKER):
                self.assertNotIn(secret, repr(value))

    def test_both_exact_routes_produce_only_the_existing_redacted_receipt(self):
        for route, literal in ((OPENAI, b"exact synthetic text"), (GOOGLE, LITERAL)):
            with self.subTest(route=route):
                plan, case = self.case(route)
                self.assertIs(case.state, controller.ControllerState.NEW)
                self.submitted(plan, case, literal)
                timing, ingress, observed = self.evidence(plan, literal)
                self.ready(plan, case, observed)
                self.assertIsNone(case.capture(timing, ingress, observed, monitor_complete=True, stream_closed=True))
                self.assertIs(case.state, controller.ControllerState.CAPTURED)
                receipt = case.retire()
                self.assertIs(case.state, controller.ControllerState.RETIRED)
                self.assertIs(type(receipt), CaptureReceipt)
                self.assertEqual(receipt.route, route)
                self.assertEqual(receipt.config_sha256, plan.prepared_config_sha256)
                self.assertEqual(receipt.body_sha256, sha256(ingress.body).hexdigest())
                self.assert_redacted(case, plan, receipt)
                with self.assertRaisesRegex(controller.ControllerRefused, "^unexpected_phase$"):
                    case.retire()

    def test_canonical_case_plan_is_bound_to_exact_catalog_configs_and_run_pins(self):
        plan = self.plan()
        raw = plan.to_json()
        self.assertEqual(controller.CasePlanV1.from_json(raw, run_pins=self.pins), plan)
        self.assertEqual(raw, json.dumps(json.loads(raw), sort_keys=True, separators=(",", ":")).encode())
        bad_pins = replace(self.pins, discovery=replace(self.pins.discovery, custody_sha256="4" * 64))
        with self.assertRaisesRegex(controller.ControllerRefused, "^invalid_case_plan$"):
            controller.CasePlanV1.from_json(raw, run_pins=bad_pins)
        self.assertNotEqual(plan.display_epoch, self.plan(OPENAI).display_epoch)
        self.assertEqual(len(plan.display_epoch), 32)

    def test_wire_case_plan_rejects_noncanonical_or_unbounded_input(self):
        plan = self.plan()
        raw = plan.to_json()
        for invalid in (
            b"", bytearray(raw), raw + b" ", b" " * 65537, b"[" * 9 + b"]" * 9,
            b'{"version":0,' + raw[1:], raw[:-1] + b',"unknown":false}',
            raw.replace(b'"version":1', b'"version":1.0'),
            raw.replace(b'"version":1', b'"version":NaN'),
            raw.replace(b'"version":1', b'"version":Infinity'),
            raw.replace(b'"version":1', b'"version":1000000000000000000000000'),
            raw.replace(b'"version":1', b'"version":true'),
            raw.replace(b',"version":1', b''),
            raw.replace(b'"max_literal_bytes":512', b'"max_literal_bytes":true'),
            raw.replace(b'"pid":223', b'"pid":true'),
            raw.replace(EPOCH, b"A" * 32),
        ):
            with self.subTest(invalid_length=len(invalid)), self.assertRaisesRegex(
                controller.ControllerRefused, "^invalid_case_plan$",
            ):
                controller.CasePlanV1.from_json(invalid, run_pins=self.pins)

    def test_plan_refuses_subclasses_uninitialized_records_and_nonliteral_types(self):
        plan = self.plan()

        class ForeignPlan(controller.CasePlanV1):
            pass

        class ForeignBytes(bytes):
            pass

        class ForeignRoute(type(plan.route)):
            pass

        for invalid in (
            object.__new__(controller.CasePlanV1), object.__new__(ForeignPlan),
            replace(plan, case_id="bad case"), replace(plan, mode="mini"),
            replace(plan, display_epoch=b"\x01" * 32), replace(plan, display_epoch=ForeignBytes(EPOCH)),
            replace(plan, max_literal_bytes=True), replace(plan, max_literal_bytes=513),
            replace(plan, catalog=(GOOGLE, OPENAI, GOOGLE_WORK)), replace(plan, catalog_sha256="4" * 64),
            replace(plan, discovery_config_sha256="5" * 64), replace(plan, prepared_config_sha256="6" * 64),
            replace(plan, route=object.__new__(ForeignRoute)),
            replace(plan, run_pins=object.__new__(type(self.pins))),
            replace(plan, run_pins=replace(self.pins, prepared=object.__new__(type(self.pins.prepared)))),
        ):
            with self.subTest(invalid_type=type(invalid)), self.assertRaisesRegex(
                controller.ControllerRefused, "^invalid_case_plan$",
            ):
                controller.FullFakePairController(invalid, expected_flow_token=FLOW)

    def test_wrong_held_scope_or_skipped_phase_never_opens_discovery(self):
        plan, case = self.case()
        self.quarantined(case, "unexpected_phase", self.display, plan, case)
        for changes in ({"case": "old-case"}, {"epoch": True}, {"epoch": 1}, {"phase": "prepared"},
                        {"config_sha256": "4" * 64}, {"custody_sha256": "5" * 64}):
            with self.subTest(changes=changes):
                plan, case = self.case()
                self.quarantined(case, "discovery_held_refused", case.hold_discovery,
                                 replace(self.held(plan, "discovery"), **changes))
                self.assertIsNone(case._owner)

    def test_invalid_picker_proposals_leave_no_prepared_state(self):
        base, before, after, browse = self.frames(GOOGLE)
        duplicate = fixture.moment("full", "", (OPENAI, GOOGLE, GOOGLE), current=OPENAI)
        clipped = replace(before, screen=before.screen.replace(GOOGLE.label, GOOGLE.label[:-1]))
        ambiguous = replace(browse[0], screen=browse[0].screen.replace(
            fixture.full_row(OPENAI.label), fixture.full_row(OPENAI.label, current=True),
        ))
        unavailable = self.discovery_inputs((OPENAI, GOOGLE_WORK))
        unavailable_default = self.discovery_inputs()
        unavailable_default["config"] = replace(
            unavailable_default["config"],
            configured_default=fixture.DiscoveryTarget("openai", "personal", "unavailable-model"),
        )
        for frames, inputs in (
            (((duplicate,), before, after, browse), self.discovery_inputs()),
            ((base, clipped, after, browse), self.discovery_inputs()),
            ((base, before, after, (ambiguous,)), self.discovery_inputs()),
            ((base, before, after, base), self.discovery_inputs()),
            ((base, before, after, (replace(browse[0], epoch=13),)), self.discovery_inputs()),
            (self.frames(OPENAI), self.discovery_inputs()),
            (self.frames(GOOGLE), unavailable),
            (self.frames(GOOGLE), unavailable_default),
        ):
            plan, case = self.case()
            case.hold_discovery(self.held(plan, "discovery"))
            self.quarantined(case, "display_refused", self.display, plan, case, frames=frames, inputs=inputs)

    def bad_owner_input(self, plan, case, status):
        endpoint, tick, command, epoch, literal = self.endpoint, 20, b"DISPLAY_ACK", EPOCH, b""
        if status == "queued":
            command = b"ENTER"
        elif status == "old_epoch":
            epoch = b"b" * 32
        elif status == "wrong_endpoint":
            endpoint = object()
        elif status == "stale_time":
            tick = 10
        elif status == "deadline":
            tick = 30_000_000_010
        elif status == "long_frame":
            literal = b"s" * 1024
        else:
            self.frame(plan, case, 20, b"DISPLAY_ACK")
            tick = 30
            if status != "repeated":
                command = b"INPUT"
                literal = b"s" * 513 if status == "long_literal" else b"\xff"
        return endpoint, tick, fixture._owner_input(command, literal, epoch=epoch)

    def test_stale_queued_repeated_and_wrong_endpoint_input_irreversibly_close_the_gate(self):
        for status in ("queued", "old_epoch", "wrong_endpoint", "stale_time", "repeated", "deadline", "long_frame",
                       "long_literal", "invalid_utf8"):
            with self.subTest(status=status):
                plan, case = self.case()
                case.hold_discovery(self.held(plan, "discovery"))
                self.display(plan, case)
                owner = case._owner
                endpoint, tick, frame = self.bad_owner_input(plan, case, status)
                self.quarantined(case, "input_refused", case.frame, endpoint, tick, frame)
                self.assertIs(case._owner, owner)
                with self.assertRaisesRegex(PickerRefused, "closed"):
                    owner.frame(self.endpoint, 40, fixture._owner_input(b"DISPLAY_ACK"))

    def test_clean_cancel_retires_and_closes_input_without_a_successor(self):
        plan, case = self.case()
        case.hold_discovery(self.held(plan, "discovery"))
        self.display(plan, case)
        self.frame(plan, case, 20, b"DISPLAY_ACK")
        owner = case._owner
        _, _, observed = self.evidence(plan)
        self.assertIsNone(case.cancel(custody=observed.discovery, ledger=observed.discovery_ledger))
        self.assertIs(case.state, controller.ControllerState.RETIRED)
        with self.assertRaisesRegex(PickerRefused, "closed"):
            owner.frame(self.endpoint, 30, fixture._owner_input(b"INPUT", LITERAL))
        held, prepared = self.held(plan, "prepared"), self.fixture.prepared(plan.route)
        with self.assertRaisesRegex(controller.ControllerRefused, "^unexpected_phase$"):
            case.hold_prepared(held, prepared)
        self.assertIsNone(case._prepared)

    def test_unverified_cancel_or_discovery_retirement_quarantines(self):
        plan, case = self.case()
        case.hold_discovery(self.held(plan, "discovery"))
        self.quarantined(case, "discovery_retirement_refused", case.cancel)
        plan, case = self.case()
        case.hold_discovery(self.held(plan, "discovery"))
        self.display(plan, case)
        self.frame(plan, case, 60, b"DISPLAY_ACK")
        _, _, observed = self.evidence(plan)
        self.quarantined(case, "discovery_retirement_refused", case.cancel,
                         custody=observed.discovery, ledger=observed.discovery_ledger)
        for changes in ({"guard_releases": ()}, {"remaining_resource_ids": ("unknown",)},
                        {"stock_closed_ns": 35}):
            with self.subTest(changes=changes):
                plan, case = self.case()
                self.submitted(plan, case)
                _, _, observed = self.evidence(plan)
                self.quarantined(case, "discovery_retirement_refused", case.retire_discovery,
                                 replace(observed.discovery, **changes), observed.discovery_ledger)

    def test_prepared_requires_discovery_retirement_and_both_guard_releases(self):
        plan, case = self.case()
        self.submitted(plan, case)
        self.quarantined(case, "unexpected_phase", case.hold_prepared,
                         self.held(plan, "prepared"), self.fixture.prepared(plan.route))
        for change in ({"both_guards_released": False}, {"discovery_retired": ()},
                       {"discovery_custody_released": False}, {"empty_stock_state": False}):
            with self.subTest(change=change):
                plan, case = self.case()
                self.submitted(plan, case)
                _, _, observed = self.evidence(plan)
                case.retire_discovery(observed.discovery, observed.discovery_ledger)
                self.quarantined(case, "prepared_held_refused", case.hold_prepared,
                                 self.held(plan, "prepared"),
                                 replace(self.fixture.prepared(plan.route), **change))

    def test_capture_refusals_consume_submission_including_identical_wire_wrong_provider(self):
        for violation in ("binding", "flow", "early_connect", "extra_bytes", "monitor_loss",
                          "monitor_not_boolean", "late_bytes", "remaining_resources", "different_retirement"):
            with self.subTest(violation=violation):
                plan, case = self.case()
                self.submitted(plan, case)
                timing, ingress, observed = self.evidence(plan)
                self.ready(plan, case, observed)
                owner, token = case._owner, case._submission
                monitor_complete = stream_closed = True
                if violation == "binding":
                    wrong = self.fixture.ingress(OPENAI, ingress.body)
                    self.assertEqual(wrong.body, ingress.body)
                    self.assertEqual(wrong.binding.listening_port, ingress.binding.listening_port)
                    self.assertEqual(OPENAI.model_id, plan.route.model_id)
                    ingress = wrong
                elif violation == "flow":
                    ingress = replace(ingress, transport=self.fixture.beta)
                elif violation == "early_connect":
                    flow = self.fixture.flow("fixture-1", self.fixture.alpha, 300,
                                             user=timing.pending[0].first_user)
                    timing = replace(timing, pending=(flow,))
                    observed = self.fixture.observed(self.pins, timing)
                elif violation == "extra_bytes":
                    ingress = replace(ingress, body=ingress.body + b"x")
                elif violation == "monitor_loss":
                    monitor_complete = False
                elif violation == "monitor_not_boolean":
                    monitor_complete = 1
                elif violation == "late_bytes":
                    stream_closed = False
                elif violation == "remaining_resources":
                    observed = replace(observed, prepared=replace(
                        observed.prepared, remaining_resource_ids=("unverified",),
                    ))
                else:
                    observed = replace(observed, discovery=replace(observed.discovery, retirement_read_ns=51))
                self.quarantined(case, "capture_refused", case.capture, timing, ingress, observed,
                                 monitor_complete=monitor_complete, stream_closed=stream_closed)
                with self.assertRaisesRegex(PickerRefused, "^Missing current owner submit$"):
                    owner.take_submission(token)
                self.assertIs(case._owner, owner)
                terminal_evidence = self.evidence(plan)
                with self.assertRaisesRegex(controller.ControllerRefused, "^capture_refused$"):
                    case.capture(*terminal_evidence, monitor_complete=True, stream_closed=True)

    def test_receipt_refuses_changed_flow_identity_and_builtin_endpoint_labels(self):
        literal = b"operator-private-literal"
        for token in (CAPTURE_SENTINEL, literal.decode(), "prefix-" + literal.decode() + "-suffix", "other-flow"):
            with self.subTest(token=token):
                plan, case = self.case()
                self.submitted(plan, case, literal)
                timing, ingress, _ = self.evidence(plan, literal)
                flow = replace(timing.pending[0], timing=replace(timing.pending[0].timing, token=token))
                timing = replace(timing, pending=(flow,))
                ingress = replace(ingress, flow_token=token)
                observed = self.fixture.observed(self.pins, timing)
                self.ready(plan, case, observed)
                self.quarantined(case, "capture_refused", case.capture, timing, ingress, observed,
                                 monitor_complete=True, stream_closed=True)

        plan, case = self.case()
        case.hold_discovery(self.held(plan, "discovery"))
        self.quarantined(case, "display_refused", case.display, self.frames(plan.route),
                         endpoint=ENDPOINT_MARKER, displayed_ns=10, **self.discovery_inputs())

    def test_receipt_allows_literal_overlap_with_independently_pinned_identity(self):
        for literal in (b"i", FLOW.encode(), self.pins.prepared.stock.scope.time_namespace.encode()):
            with self.subTest(literal=literal):
                plan, case = self.case()
                self.submitted(plan, case, literal)
                timing, ingress, observed = self.evidence(plan, literal)
                self.ready(plan, case, observed)
                case.capture(timing, ingress, observed, monitor_complete=True, stream_closed=True)
                self.assertEqual(case.retire().flow_token, FLOW)

    def test_case_refuses_auth_sentinel_in_independent_identity_pins(self):
        initial_plan = self.plan()
        with self.assertRaisesRegex(controller.ControllerRefused, "^invalid_identity_pin$"):
            controller.FullFakePairController(initial_plan, expected_flow_token="prefix-" + CAPTURE_SENTINEL)
        stock = self.pins.prepared.stock
        scope = replace(stock.scope, time_namespace="prefix-" + CAPTURE_SENTINEL)
        prepared = replace(self.pins.prepared, stock=replace(stock, scope=scope))
        plan = replace(self.plan(), run_pins=replace(self.pins, prepared=prepared))
        with self.assertRaisesRegex(controller.ControllerRefused, "^invalid_identity_pin$"):
            controller.FullFakePairController(plan, expected_flow_token=FLOW)

    def test_prepared_cleanup_rejects_equality_spoofed_nonempty_tuple(self):
        class SpoofedEmpty(tuple):
            def __eq__(self, other):
                return other == ()

        plan, case = self.case()
        self.submitted(plan, case)
        timing, ingress, observed = self.evidence(plan)
        self.ready(plan, case, observed)
        owner, token = case._owner, case._submission
        prepared = replace(observed.prepared, remaining_resource_ids=SpoofedEmpty(("still-present",)))
        self.quarantined(case, "capture_refused", case.capture, timing, ingress,
                         replace(observed, prepared=prepared), monitor_complete=True, stream_closed=True)
        with self.assertRaisesRegex(PickerRefused, "^Missing current owner submit$"):
            owner.take_submission(token)

    def test_prepared_retirement_requires_exact_pid_epoch_and_scope(self):
        plan = self.plan()
        pid, epoch, scope = self.fixture.prepared(plan.route).discovery_retired
        for retired in ((float(pid), epoch, scope), (pid, float(epoch), scope)):
            with self.subTest(retired=retired):
                plan, case = self.case()
                self.submitted(plan, case)
                _, _, observed = self.evidence(plan)
                case.retire_discovery(observed.discovery, observed.discovery_ledger)
                prepared = replace(self.fixture.prepared(plan.route), discovery_retired=retired)
                self.quarantined(case, "prepared_held_refused", case.hold_prepared,
                                 self.held(plan, "prepared"), prepared)

    def test_case_plan_rejects_reused_owned_resources_and_custody(self):
        for change in (
            {"resource_ids": (self.pins.discovery.resource_ids[0], *self.pins.prepared.resource_ids[1:])},
            {"custody_sha256": self.pins.discovery.custody_sha256},
        ):
            with self.subTest(change=change):
                related = replace(self.pins, prepared=replace(self.pins.prepared, **change))
                plan = replace(self.plan(), run_pins=related)
                with self.assertRaisesRegex(controller.ControllerRefused, "^invalid_case_plan$"):
                    controller.FullFakePairController(plan, expected_flow_token=FLOW)

    def test_case_refuses_aliased_resources_or_guards_within_prepared_generation(self):
        first, second = self.pins.prepared.guards
        one, two, _ = self.pins.prepared.resource_ids
        for changes in (
            {"resource_ids": (one, two, one)},
            {"guards": (first, replace(second, role=first.role))},
            {"guards": (first, replace(second, inode=first.inode))},
        ):
            with self.subTest(changes=changes):
                pins = replace(self.pins, prepared=replace(self.pins.prepared, **changes))
                plan = replace(self.plan(), run_pins=pins)
                with self.assertRaisesRegex(controller.ControllerRefused, "^invalid_case_plan$"):
                    controller.FullFakePairController(plan, expected_flow_token=FLOW)

    def test_both_retirements_refuse_mislabeled_nested_guard_identity(self):
        class LookalikeRole(str):
            def __eq__(self, _other):
                return True

        for phase in ("discovery", "prepared"):
            with self.subTest(phase=phase):
                plan, case = self.case()
                self.submitted(plan, case)
                timing, ingress, observed = self.evidence(plan)
                custody = getattr(observed, phase)
                first, second = custody.guard_releases
                wrong_identity = replace(first.identity, role=LookalikeRole("other-role"))
                malformed = replace(custody, guard_releases=(replace(first, identity=wrong_identity), second))
                if phase == "discovery":
                    self.quarantined(case, "discovery_retirement_refused", case.retire_discovery,
                                     malformed, observed.discovery_ledger)
                else:
                    self.ready(plan, case, observed)
                    self.quarantined(case, "capture_refused", case.capture, timing, ingress,
                                     replace(observed, prepared=malformed), monitor_complete=True, stream_closed=True)

    def test_capture_refuses_extra_attempt_hidden_by_tuple_lookalike(self):
        class CloakedAttempts(tuple):
            def __eq__(self, expected):
                return self[:-1] == expected

        plan, case = self.case()
        self.submitted(plan, case)
        timing, ingress, observed = self.evidence(plan)
        self.ready(plan, case, observed)
        attempts = observed.prepared_ledger.attempts
        extra = replace(attempts[0], transport=replace(attempts[0].transport, local=("127.0.0.1", 8421)))
        hidden = replace(observed.prepared_ledger, attempts=CloakedAttempts((*attempts, extra)))
        self.quarantined(case, "capture_refused", case.capture, timing, ingress,
                         replace(observed, prepared_ledger=hidden), monitor_complete=True, stream_closed=True)

    def test_capture_refuses_ingress_transport_shape_before_inherited_flow_comparison(self):
        class LookalikeTransport:
            def __eq__(self, _other):
                return True

        class LookalikePort(int):
            pass

        for malformed in (LookalikeTransport(),
                          replace(self.fixture.alpha, local=("127.0.0.1", LookalikePort(8401)))):
            with self.subTest(malformed_type=type(malformed)):
                plan, case = self.case()
                self.submitted(plan, case)
                timing, ingress, observed = self.evidence(plan)
                self.ready(plan, case, observed)
                self.quarantined(case, "capture_refused", case.capture, timing,
                                 replace(ingress, transport=malformed), observed,
                                 monitor_complete=True, stream_closed=True)

    def test_transport_shape_requires_the_full_fixture_loopback_and_tcp_port_range(self):
        transport = self.fixture.alpha
        for remote in (("127.0.0.1", 1), ("127.0.0.1", 443), ("127.0.0.1", 65535)):
            with self.subTest(valid_remote=remote):
                controller._transport_shape(replace(transport, local=("127.0.0.1", CAPTURE_PORT), remote=remote))

        for field, endpoint in (
            ("local", ("127.0.0.1", CAPTURE_PORT + 1)),
            ("local", ("0.0.0.0", CAPTURE_PORT)),
            ("local", ("127.0.0.01", CAPTURE_PORT)),
            ("remote", ("127.0.0.1", -1)),
            ("remote", ("127.0.0.1", 0)),
            ("remote", ("127.0.0.1", 65536)),
            ("remote", ("::1", 443)),
            ("remote", ("127.0.0.2", 443)),
            ("remote", ("not-an-address", 443)),
        ):
            with self.subTest(field=field, endpoint=endpoint), self.assertRaisesRegex(
                controller.ControllerRefused, "^invalid_observation$",
            ):
                controller._transport_shape(replace(transport, **{field: endpoint}))

    def test_capture_refuses_malformed_attribution_field_types(self):
        for field in ("binding_port", "binding_digest", "observer", "exit_stock", "body_range", "body_digest"):
            with self.subTest(field=field):
                plan, case = self.case()
                self.submitted(plan, case)
                timing, ingress, observed = self.evidence(plan)
                self.ready(plan, case, observed)
                if field == "binding_port":
                    ingress = replace(ingress, binding=replace(ingress.binding, listening_port=8401.0))
                elif field == "binding_digest":
                    ingress = replace(ingress, binding=replace(ingress.binding, relay_incarnation=None))
                elif field == "observer":
                    timing = replace(timing, observer=7)
                elif field == "exit_stock":
                    timing = replace(timing, exit=replace(
                        timing.exit, stock=replace(timing.exit.stock, pid=float(timing.exit.stock.pid)),
                    ))
                else:
                    first = timing.pending[0]
                    stream = first.first_user
                    malformed = (replace(stream, body_start=float(stream.body_start))
                                 if field == "body_range" else replace(stream, body_sha256=None))
                    timing = replace(timing, pending=(replace(first, first_user=malformed),))
                self.quarantined(case, "capture_refused", case.capture, timing, ingress, observed,
                                 monitor_complete=True, stream_closed=True)

    def test_prepared_refuses_malformed_incarnation_digests(self):
        for change in ({"worker_incarnation": None}, {"relay_incarnation": b"a" * 64}):
            with self.subTest(change=change):
                plan, case = self.case()
                self.submitted(plan, case)
                _, _, observed = self.evidence(plan)
                case.retire_discovery(observed.discovery, observed.discovery_ledger)
                self.quarantined(case, "prepared_held_refused", case.hold_prepared,
                                 self.held(plan, "prepared"), replace(self.fixture.prepared(plan.route), **change))

    def test_controller_has_no_direct_external_effect_calls_or_imports(self):
        tree = ast.parse(Path(controller.__file__).read_text(encoding="utf-8"))
        imports = {
            "dataclasses", "enum", "hashlib", "json", "re", "oc_providers.catalog",
            "oc_providers.contracts", "submit_witness", "fake_pair_guest", "fake_pair_probe",
        }
        prohibited_calls = {
            "open", "read", "read_text", "read_bytes", "write", "write_text", "write_bytes",
            "inspect_held", "receive_original_worker", "capture_frame", "socket", "connect", "bind",
            "listen", "accept", "create_connection", "getaddrinfo", "Popen", "run", "system", "execve",
            "fork", "spawn", "mkdir", "unlink", "rmdir", "environ", "getenv", "home", "__import__",
        }
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                self.assertLessEqual({name.name for name in node.names}, imports)
            elif isinstance(node, ast.ImportFrom):
                self.assertIn(node.module, imports)
            elif isinstance(node, ast.Call):
                self.assertNotIn(getattr(node.func, "id", getattr(node.func, "attr", None)), prohibited_calls)

    def test_existing_composer_runs_with_filesystem_socket_network_and_process_calls_disabled(self):
        plan, case = self.case()
        timing, ingress, observed = self.evidence(plan)
        targets = {
            builtins: ("open",),
            os: ("open", "stat", "fstat", "read", "write", "execve", "fork", "system", "getenv"),
            Path: ("open", "read_text", "read_bytes", "write_text", "write_bytes", "home"),
            socket: ("socket", "socketpair", "create_connection", "getaddrinfo"),
            subprocess: ("Popen", "run"),
        }

        def forbidden(*_args, **_kwargs):
            self.fail("external effect during offline composition")

        with ExitStack() as stack:
            for module, names in targets.items():
                for name in names:
                    stack.enter_context(patch.object(module, name, forbidden))
            self.submitted(plan, case)
            self.ready(plan, case, observed)
            case.capture(timing, ingress, observed, monitor_complete=True, stream_closed=True)
            receipt = case.retire()
        self.assertEqual(receipt.route, plan.route)
