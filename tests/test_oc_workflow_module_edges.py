"""Refusals and edge paths of oc_workflow modules that the flow suites do not reach."""

from contextlib import contextmanager
import copy
import dataclasses
import hashlib
import io
import json
import os
import re
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import tomllib
from types import SimpleNamespace
import unittest
import unittest.mock
from unittest.mock import Mock

import oc_controller
from oc_workflow import builtin_pipeline as pipeline, canonical, controller_adapter as adapter, dashboard_adapter as dashboard, engine, inbox, ports, probe, restart, schema, spool, staging, store
from oc_workflow.builtin_pipeline import BUILTIN_PRD_DELIVERY_PIPELINE_TOML
from oc_workflow.errors import (
    LeaseCheckUnavailableError,
    WorkflowAuthError,
    WorkflowError,
    WorkflowLeaseError,
    WorkflowSchemaError,
    WorkflowStoreError,
)
from oc_workflow.ports import Principal, Role


class _Rows:
    """A connection stand-in whose single query returns a fixed row."""

    def __init__(self, row):
        self._row = row

    def execute(self, _sql, _params):
        return self

    def fetchone(self):
        return self._row


def _parameters(**changes):
    value = {"instance_name": "default", "repo_id": "repo", "base_commit_sha": "a" * 40,
             "task_title": "Title", "task_brief_md": "Brief"}
    value.update(changes)
    return value


def _repin_row(**changes):
    actions = json.dumps([{"action_id": "approve"}])
    evidence = json.dumps({"total_pages": 1})
    row = {"gate_kind": "code_review", "review_pin_v2_sha256": "p" * 64, "evidence_json": evidence,
           "actions_json": actions, "expected_repo_id": "repo", "title": "T", "summary_md": "S",
           "workflow_run_id": "run", "item_revision": 1}
    row["content_digest"] = canonical.compute_content_digest("T", "S", evidence, actions)
    row.update(changes)
    return row


class CanonicalTests(unittest.TestCase):
    def refused(self, code, call, *args, **kwargs):
        with self.assertRaises(WorkflowSchemaError) as raised:
            call(*args, **kwargs)
        self.assertEqual(raised.exception.code, code)

    def test_scalar_validators_refuse_wrong_types_and_bounds(self):
        self.refused("INVALID_TEXT_TYPE", canonical.check_no_control_or_bidi, b"text")
        for created_at, code in ((True, "INVALID_TIMESTAMP"), ("1", "INVALID_TIMESTAMP"),
                                 (float("inf"), "INVALID_TIMESTAMP")):
            with self.subTest(created_at=created_at):
                self.refused(code, canonical.compute_audit_hash, prev_hash="0", actor="a", action="b", target="c",
                             outcome="d", detail_json="{}", created_at=created_at)
        self.refused("INT_OUT_OF_RANGE", canonical.require_strict_int, 5, label="n", max_value=4)
        self.assertEqual(canonical.require_strict_int(4, label="n", max_value=4), 4)
        self.refused("INVALID_BOOL", canonical.require_strict_bool, 1, label="flag")
        self.refused("INVALID_COMMIT_SHA", canonical.validate_git_sha40, "A" * 40)

    def test_run_parameters_refuse_each_invalid_field(self):
        self.refused("INVALID_RUN_PARAMETERS", canonical.validate_run_parameters_wave1, [("instance_name", "x")])
        for changes in ({"instance_name": "Bad Name"}, {"task_title": " "}, {"task_title": "t" * 201},
                        {"task_brief_md": ""}, {"task_brief_md": "b" * 8193}):
            with self.subTest(changes=changes):
                self.refused("INVALID_RUN_PARAMETERS", canonical.validate_run_parameters_wave1, _parameters(**changes))

    def test_review_pins_need_a_mapping_with_exactly_the_pinned_keys(self):
        self.refused("INVALID_REVIEW_PIN", canonical.compute_review_pin_v2_sha256, [])
        self.refused("INVALID_REVIEW_PIN", canonical.compute_review_pin_v2_sha256, {"run_id": "r"})
        self.assertFalse(canonical._const_str_equal("a", b"a"))

    def test_strict_json_helpers_return_nothing_for_malformed_input(self):
        for raw in (None, "{bad", "{}"):
            with self.subTest(raw=raw):
                self.assertIsNone(canonical._extract_action_ids_strict(raw))
        for raw in (None, "{bad", "[]"):
            with self.subTest(raw=raw):
                self.assertIsNone(canonical._parse_json_dict_strict(raw))

    def test_repinning_keeps_the_existing_pin_when_its_inputs_cannot_be_verified(self):
        repin = canonical.compute_repinned_v2_if_valid_in_tx
        self.assertEqual(repin(_Rows(None), _repin_row(workflow_run_id=7), new_item_revision=2), "p" * 64)
        self.assertEqual(repin(_Rows(None), _repin_row(), new_item_revision=2), "p" * 64)
        # A row whose pinned fields cannot be serialized cannot have produced the stored pin.
        unserializable = _repin_row(diff_digest=object(), expected_artifact_digest="d",
                                        expected_base_commit_sha="b", expected_commit_sha="c",
                                        expected_lane_seq=1, expected_tree_oid="t", item_id="i", lane_key="l",
                                        step_id="s", target_addr="a", target_incarnation_id="n")
        run = {"spec_digest": "s" * 64, "workflow_plan_digest": "w" * 64}
        self.assertEqual(repin(_Rows(run), unserializable, new_item_revision=2), "p" * 64)


OPERATOR = Principal(identifier="op-1", role=Role.OPERATOR, channel="dashboard_http", session_id="s-1")
PLAN = SimpleNamespace(workflow_id="builtin/delivery", workflow_plan_digest="d" * 64)


class _Store:
    """A store whose read connection answers the start checks with fixed rows."""

    def __init__(self, count=0, duplicate=None):
        self.rows = [{"cnt": count}, duplicate]

    @contextmanager
    def read_conn(self):
        rows = iter(self.rows)
        yield SimpleNamespace(execute=lambda *_: SimpleNamespace(fetchone=lambda: next(rows)))


class DashboardAdapterTests(unittest.TestCase):
    def adapter(self, *, store=None, degraded=False, restart=None, inbox=None):
        engine = Mock()
        engine.is_store_degraded.return_value = degraded
        return dashboard.DashboardWireAdapter(store=store or _Store(), engine=engine, inbox=inbox or Mock(),
                                               restart=restart, plans={PLAN.workflow_id: PLAN})

    def refused(self, code, call, *args, **kwargs):
        with self.assertRaises(dashboard.DashboardWireError) as raised:
            call(*args, **kwargs)
        self.assertEqual(raised.exception.code, code)
        return raised.exception

    def start(self, adapter, **changes):
        values = {"workflow_id": PLAN.workflow_id, "expected_workflow_plan_digest": PLAN.workflow_plan_digest,
                  "inputs": _parameters(), "op_id": "op-1"}
        values.update(changes)
        return adapter.workflow_start(OPERATOR, **values)

    def test_wire_errors_carry_a_retry_hint(self):
        error = dashboard.DashboardWireError("STORE_DEGRADED", retry_after_ms=500)
        self.assertEqual(error.to_wire_dict(), {"code": "STORE_DEGRADED", "retry_after_ms": 500})

    def test_start_inputs_must_be_the_closed_mapping_with_a_valid_commit(self):
        self.refused("FRAME_INVALID", dashboard.validate_start_inputs_wire, [])
        self.refused("FRAME_INVALID", dashboard.validate_start_inputs_wire, {"instance_name": "x"})
        error = self.refused("START_INPUTS_INVALID", dashboard.validate_start_inputs_wire,
                             _parameters(base_commit_sha="g" * 40))
        self.assertEqual((error.field, error.reason), ("base_commit_sha", "pattern"))

    def test_resolve_frames_need_a_known_gate_and_pin_state(self):
        parse = dashboard._parse_resolve_pins_from_frame
        decision = parse({"gate_kind": "decision", "displayed_item_revision": 1,
                          "displayed_content_digest": "c", "expected_lane_seq": 2})
        self.assertEqual(decision.expected_lane_seq, 2)
        self.refused("FRAME_INVALID", parse, {"gate_kind": "other"})
        self.refused("FRAME_INVALID", parse, {"gate_kind": "code_review", "pin_state": "unknown"})
        self.refused("FRAME_INVALID", self.adapter().inbox_resolve, OPERATOR, None, [])

    def test_inbox_queries_map_workflow_errors_to_wire_codes(self):
        inbox = Mock()
        inbox.list_items.return_value = SimpleNamespace(has_more=False, items=[], next_cursor=None, snapshot_seq=1,
                                                        inbox_unprojectable=0)
        adapter = self.adapter(inbox=inbox)
        self.assertIs(adapter.inbox_list(OPERATOR, owner_scope="operator")["has_more"], False)
        inbox.get_item.return_value = {"item": 1}
        self.assertEqual(adapter.inbox_get(OPERATOR, owner_scope="operator", item_id="i"), {"item": 1})
        failure = WorkflowError("UNAUTHORIZED", "no")
        inbox.list_items.side_effect = failure
        inbox.get_item.side_effect = failure
        self.refused("UNAUTHORIZED", adapter.inbox_list, OPERATOR, owner_scope="operator")
        self.refused("UNAUTHORIZED", adapter.inbox_get, OPERATOR, owner_scope="operator", item_id="i")

    def test_start_refuses_before_any_effect(self):
        orchestrator = Principal(identifier="o", role=Role.ORCHESTRATOR, channel="orchestrator_uds")
        self.refused("UNAUTHORIZED", self.adapter().workflow_start, orchestrator, workflow_id=PLAN.workflow_id,
                     expected_workflow_plan_digest="d" * 64, inputs=_parameters(), op_id="op-1")
        self.refused("STORE_DEGRADED", self.start, self.adapter(degraded=True))
        self.refused("UNAUTHORIZED", self.start, self.adapter(), workflow_id=7)
        self.refused("UNAUTHORIZED", self.start, self.adapter(), workflow_id="builtin/other")
        self.refused("DIGEST_MISMATCH", self.start, self.adapter(), expected_workflow_plan_digest="short")
        self.refused("CAPACITY_EXCEEDED", self.start, self.adapter(store=_Store(count=16)))
        self.refused("START_ALREADY_PENDING", self.start, self.adapter(store=_Store(duplicate={"run_id": "r"})))

    def test_resume_cards_need_a_restart_controller_and_map_its_errors(self):
        adapter = self.adapter()
        self.refused("INTERNAL", adapter.build_resume_batch_card_wire)
        self.refused("INTERNAL", adapter.approve_resume_batch_wire)
        restart = Mock()
        restart.build_resume_batch_card.side_effect = WorkflowError("UNAUTHORIZED", "no")
        restart.approve_resume_batch.side_effect = WorkflowError("STATE_VERSION_CHANGED_AFTER_DISPLAY", "moved")
        adapter = self.adapter(restart=restart)
        self.refused("UNAUTHORIZED", adapter.build_resume_batch_card_wire)
        self.refused("CARD_SUPERSEDED", adapter.approve_resume_batch_wire)
        restart.approve_resume_batch.side_effect = WorkflowError("UNAUTHORIZED", "no")
        self.refused("UNAUTHORIZED", adapter.approve_resume_batch_wire)
        restart.approve_resume_batch.side_effect = None
        restart.approve_resume_batch.return_value = [SimpleNamespace(
            card_id="c", grant_generation=1, lease_expires_at_us=2, resumed_at_us=3, run_id="r", state_version=4)]
        self.assertEqual(adapter.approve_resume_batch_wire()[0]["run_id"], "r")
        restart.build_resume_batch_card.side_effect = None
        restart.build_resume_batch_card.return_value = "card"
        with unittest.mock.patch.object(dashboard, "resume_batch_card_to_wire", return_value={"card": 1}):
            self.assertEqual(adapter.build_resume_batch_card_wire(), {"card": 1})

    def test_plans_can_be_registered_after_construction(self):
        adapter = self.adapter()
        later = SimpleNamespace(workflow_id="builtin/later", workflow_plan_digest="e" * 64)
        adapter.register_plan(later)
        self.refused("DIGEST_MISMATCH", self.start, adapter, workflow_id="builtin/later")


INCARNATION = "a" * 64
DIGEST = "d" * 64
CLI_OPERATOR = Principal(Role.OPERATOR, "op-1", channel="local_cli_attended")


def _lease_request(**changes):
    values = {"workflow_id": "builtin/delivery", "spec_digest": DIGEST, "workflow_plan_digest": DIGEST,
              "semantics_version": "wave1", "route_kind": "synthetic", "instance_name": "default",
              "owner_principal": "op-1", "owner_role": "operator", "autonomy": "observe_only",
              "requested_target_scope": ports.EffectiveTargetScope(target_selector="launched_targets"),
              "run_parameters_digest": DIGEST, "reachable_effects": ports.OBSERVE_ONLY_ALLOWED_EFFECTS,
              "lane_caps": ports.LaneCaps(max_turns=0, max_review_rounds=0, max_spawns=0),
              "max_decisions_spend_microusd": 0, "max_blind_check_spend_microusd": 0,
              "requested_ttl_us": 1_000}
    values.update(changes)
    return ports.WorkflowRunLeaseRequest(**values)


def _generation_txn():
    txn = sqlite3.connect(":memory:")
    _OPEN.append(txn)
    txn.execute("CREATE TABLE workflow_generation_seq (id INTEGER PRIMARY KEY, next_generation INTEGER)")
    return txn


_OPEN = []


class PortsTests(unittest.TestCase):
    def tearDown(self):
        while _OPEN:
            _OPEN.pop().close()

    def test_principal_types_check_their_own_invariants(self):
        with self.assertRaises(WorkflowAuthError):
            ports.OperatorSession(session_id="s", principal_id="p", role=Role.JOB).require_operator()
        self.assertTrue(ports.EffectiveTargetScope(target_selector="launched_targets").is_non_vacuous())
        bound = ports.EffectiveTargetScope(target_selector="bound_targets")
        self.assertFalse(bound.is_non_vacuous())
        self.assertTrue(ports.EffectiveTargetScope("bound_targets", bound_targets=("x",)).is_non_vacuous())

    def test_system_clock_reads_the_host_clocks_and_refuses_a_bad_boot_id(self):
        with tempfile.TemporaryDirectory() as scratch:
            missing = ports.SystemClock(boot_id_path=Path(scratch) / "absent")
            self.assertGreater(missing.wall_us(), 0)
            self.assertGreaterEqual(missing.boottime_us(), 0)
            with self.assertRaises(LeaseCheckUnavailableError):
                missing.boot_id()
            for content in ("", "x" * 129, "\u00e9"):
                path = Path(scratch) / "boot_id"
                path.write_text(content, encoding="utf-8")
                with self.subTest(content=content[:4]), self.assertRaises(LeaseCheckUnavailableError):
                    ports.SystemClock(boot_id_path=path).boot_id()

    def test_fake_clock_refuses_to_move_backwards(self):
        clock = ports.FakeClock(start_us=5)
        for call, value in ((clock.advance_us, -1), (clock.advance_boottime_us, -1),
                            (clock.set_inter_read_pause_us, -1)):
            with self.subTest(call=call.__name__), self.assertRaises(ValueError):
                call(value)
        self.assertEqual(clock.step_wall_us(-10), 0)
        for boot_id, reset in (("", 0), ("\u00e9", 0), ("b", -1)):
            with self.subTest(boot_id=boot_id, reset=reset), self.assertRaises(ValueError):
                clock.simulate_reboot(new_boot_id=boot_id, reset_boottime_us=reset)
        self.assertEqual(clock.set_us(42), 42)
        self.assertEqual(clock.wall_us(), 42)

    def test_clock_samples_must_be_ordered_and_carry_an_ascii_boot_id(self):
        backwards = SimpleNamespace(read_bracket_us=lambda: (5, 1, 4), boot_id=lambda: "b")
        with self.assertRaises(LeaseCheckUnavailableError) as raised:
            ports.read_clock_bracket(backwards)
        self.assertEqual(raised.exception.code, "CLOCK_SAMPLE_INVALID")
        for boot_id in (None, "", "\u00e9"):
            clock = SimpleNamespace(read_bracket_us=lambda: (1, 1, 2), boot_id=lambda value=boot_id: value)
            with self.subTest(boot_id=boot_id), self.assertRaises(LeaseCheckUnavailableError):
                ports.read_clock_bracket(clock)

    def test_generation_allocation_refuses_a_missing_sequence_row(self):
        txn = SimpleNamespace(execute=lambda *_: SimpleNamespace(fetchone=lambda: None))
        with self.assertRaises(WorkflowLeaseError) as raised:
            ports._allocate_single_generation_in_tx(txn)
        self.assertEqual(raised.exception.code, "GENERATION_SEQ_MISSING")

    def test_proposals_repeat_the_same_start_and_release_their_instance(self):
        port = ports.InMemoryWorkflowLeasePort(INCARNATION)
        self.assertEqual(port.daemon_incarnation, INCARNATION)
        req = _lease_request(run_id="run-1")
        first = port.propose_run_lease(CLI_OPERATOR, req, expected_workflow_plan_digest=DIGEST)
        again = port.propose_run_lease(CLI_OPERATOR, req, expected_workflow_plan_digest=DIGEST)
        self.assertEqual(again.request_id, first.request_id)
        self.assertTrue(port.has_pending_proposal_for_instance("default"))
        port.settle_proposal("unknown")
        # A pending entry that names a different proposal is left alone.
        port._pending_instance_proposals["default"] = "other"
        port.settle_proposal(first.request_id)
        self.assertTrue(port.has_pending_proposal_for_instance("default"))
        # An instance entry without its proposal does not block a new one.
        second = port.propose_run_lease(CLI_OPERATOR, req, expected_workflow_plan_digest=DIGEST)
        self.assertNotEqual(second.request_id, first.request_id)

    def test_minting_settles_a_pending_proposal_for_the_instance(self):
        port = ports.InMemoryWorkflowLeasePort(INCARNATION)
        req = _lease_request()
        port.propose_run_lease(CLI_OPERATOR, req, expected_workflow_plan_digest=DIGEST)
        confirmation = ports.OperatorDisplayConfirmation(
            workflow_plan_digest=DIGEST, spec_digest=DIGEST, reachable_effects=req.reachable_effects,
            route_kind="synthetic", run_parameters_digest=DIGEST, limits_digest=DIGEST, confirmed_by="op-1",
            confirmed_at_us=1)
        port.mint_operator_lease(_generation_txn(), CLI_OPERATOR, req, display_confirmation=confirmation, now_us=1)
        self.assertFalse(port.has_pending_proposal_for_instance("default"))
        port.propose_run_lease(CLI_OPERATOR, req, expected_workflow_plan_digest=DIGEST)
        port.mint_auto_observer_lease(_generation_txn(), CLI_OPERATOR, req, 1)
        self.assertFalse(port.has_pending_proposal_for_instance("default"))

    def test_auto_observer_leases_stay_observe_only_and_free(self):
        port = ports.InMemoryWorkflowLeasePort(INCARNATION)
        mint = port.mint_auto_observer_lease
        with self.assertRaises(WorkflowAuthError):
            mint(_generation_txn(), Principal(Role.JOB, "job-1"), _lease_request(), 1)
        for changes, code in (({"autonomy": "supervised"}, "OBSERVE_ONLY_REQUIRED"),
                              ({"reachable_effects": frozenset({"spawn_worker"})}, "OBSERVE_ONLY_EFFECT_FORBIDDEN"),
                              ({"max_decisions_spend_microusd": 1}, "ZERO_SPEND_REQUIRED"),
                              ({"max_blind_check_spend_microusd": 1}, "ZERO_SPEND_REQUIRED")):
            with self.subTest(code=code), self.assertRaises(WorkflowLeaseError) as raised:
                mint(_generation_txn(), CLI_OPERATOR, _lease_request(**changes), 1)
            self.assertEqual(raised.exception.code, code)
        with self.assertRaises(WorkflowSchemaError):
            mint(_generation_txn(), CLI_OPERATOR, _lease_request(requested_ttl_us=0), 1)

    def verify(self, port, run_id, generation, **clock):
        return port.verify_active_lease(
            None, run_id=run_id, grant_generation=generation, expected_plan_digest=DIGEST,
            expected_spec_digest=DIGEST, expected_route_kind="synthetic", expected_semantics_version="wave1",
            expected_instance_name="default", expected_run_parameters_digest=DIGEST, now_us=2, **clock)

    def lease_error(self, code, call, *args, **kwargs):
        with self.assertRaises(WorkflowError) as raised:
            call(*args, **kwargs)
        self.assertEqual(raised.exception.code, code)

    def test_dual_clock_leases_need_a_matching_boot_sample(self):
        port = ports.InMemoryWorkflowLeasePort(INCARNATION)
        mint = port.mint_auto_observer_lease
        dual = mint(_generation_txn(), CLI_OPERATOR, _lease_request(), 1, boottime_us=10, boot_id="boot")
        args = (port, dual.run_id, dual.grant_generation)
        self.lease_error("BOOTTIME_SAMPLE_REQUIRED", self.verify, *args)
        self.lease_error("BOOT_ID_MISMATCH", self.verify, *args, boottime_us=11, boot_id="other")
        self.lease_error("LEASE_EXPIRED", self.verify, *args, boottime_us=2_000, boot_id="boot")
        no_boot_id = mint(_generation_txn(), CLI_OPERATOR, _lease_request(), 1, boottime_us=10)
        self.lease_error("BOOT_ID_MISMATCH", self.verify, port, no_boot_id.run_id, no_boot_id.grant_generation,
                         boottime_us=11, boot_id="boot")
        no_boottime = mint(_generation_txn(), CLI_OPERATOR, _lease_request(), 1, boot_id="boot")
        self.lease_error("LEASE_EXPIRED", self.verify, port, no_boottime.run_id, no_boottime.grant_generation,
                         boottime_us=11, boot_id="boot")

    def test_revocation_is_limited_to_operators_and_the_owning_orchestrator(self):
        port = ports.InMemoryWorkflowLeasePort(INCARNATION)
        grant = port.mint_auto_observer_lease(_generation_txn(), CLI_OPERATOR, _lease_request(), 1)
        self.lease_error("LEASE_NOT_FOUND", port.revoke_lease, CLI_OPERATOR, "unknown", "r")
        self.lease_error("FORBIDDEN_REVOKE", port.revoke_lease, Principal(Role.ORCHESTRATOR, "orch-1"),
                         grant.run_id, "r")
        self.lease_error(ports.ERR_UNSUPPORTED_ROLE, port.revoke_lease, Principal(Role.JOB, "job-1"),
                         grant.run_id, "r")
        owned = port.mint_auto_observer_lease(
            _generation_txn(), CLI_OPERATOR, _lease_request(owner_role="orchestrator", owner_principal="orch-1"), 1)
        self.lease_error("FORBIDDEN_REVOKE", port.revoke_lease, Principal(Role.ORCHESTRATOR, "orch-2"),
                         owned.run_id, "r")
        self.assertEqual(port.revoke_lease(Principal(Role.ORCHESTRATOR, "orch-1"), owned.run_id, "r").run_id,
                         owned.run_id)


WORKFLOW_ID = "builtin/prd-delivery-pipeline"
BUILTIN_SPEC = tomllib.loads(BUILTIN_PRD_DELIVERY_PIPELINE_TOML)
GATE_REJECT = 9  # The gate's direct reject transition in the built-in pipeline.


def _parse(raw):
    with unittest.mock.patch.object(schema.tomllib, "loads", return_value=raw):
        return schema.parse_and_validate_workflow_toml_wave1("", workflow_id=WORKFLOW_ID, is_builtin=True)


def _changed(change):
    raw = copy.deepcopy(BUILTIN_SPEC)
    change(raw)
    return raw


def _state(**fields):
    return SimpleNamespace(**{"name": "s", "initial": False, "terminal": False, "effects": (), **fields})


def _edge(src, dst, max_iterations=None, on_exhausted_dst=None, when="w"):
    return SimpleNamespace(src=src, dst=dst, when=when, max_iterations=max_iterations,
                           on_exhausted_dst=on_exhausted_dst)


class SchemaTests(unittest.TestCase):
    def refused(self, code, call, *args, **kwargs):
        with self.assertRaises(WorkflowError) as raised:
            call(*args, **kwargs)
        self.assertEqual(raised.exception.code, code)

    def test_text_must_be_a_string_of_valid_toml(self):
        parse = schema.parse_and_validate_workflow_toml_wave1
        self.refused("INVALID_TOML", parse, b"kind = 1", workflow_id=WORKFLOW_ID, is_builtin=True)
        self.refused("INVALID_TOML", parse, "kind =", workflow_id=WORKFLOW_ID, is_builtin=True)

    def test_top_level_fields_are_checked(self):
        def setting(key, value):
            return lambda raw: raw.__setitem__(key, value)

        cases = (
            (setting("id", 7), "INVALID_WORKFLOW_ID"),
            (setting("id", "user/flow"), schema.ERR_WAVE1_USER_WORKFLOW_UNSUPPORTED),
            (setting("id", "builtin/other"), "WORKFLOW_ID_MISMATCH"),
            (setting("orchestrator_skill", 1), "INVALID_ORCHESTRATOR_SKILL"),
            (setting("autonomy", "free"), "INVALID_AUTONOMY"),
            (setting("description", "d" * 1025), "INVALID_DESCRIPTION"),
            (setting("scope", "everything"), "INVALID_TABLE"),
            (setting("scope", {"target_selector": "bound_targets", "bound_targets": "x"}),
             "INVALID_BOUND_TARGETS"),
            (setting("scope", {"target_selector": "bound_targets", "bound_targets": ["x", "x"]}),
             "DUPLICATE_BOUND_TARGET"),
            (setting("dashboard", {"default_surface": {"title": " "}}), "INVALID_SURFACE_TITLE"),
            (setting("dashboard", {"default_surface": {"title": "T", "widgets": {}}}), "INVALID_WIDGETS"),
            (setting("states", []), "MISSING_STATES"),
            (setting("states", [{}] * 33), "TOO_MANY_STATES"),
            (setting("transitions", {}), "MISSING_TRANSITIONS"),
            (setting("transitions", [{}] * 65), "TOO_MANY_TRANSITIONS"),
            (lambda raw: raw["transitions"][GATE_REJECT].update(max_iterations=1, on_exhausted_dst="failed"),
             schema.ERR_GATE_MISSING_NON_APPROVING_ACTION),
        )
        for change, code in cases:
            with self.subTest(code=code):
                self.refused(code, _parse, _changed(change))

    def test_optional_fields_may_be_left_out(self):
        def without(raw):
            del raw["id"]
            del raw["limits"]["fleet_max_concurrent_checks"]
            del raw["limits"]["max_decisions_spend_usd"]
            raw["dashboard"] = {}

        spec = _parse(_changed(without))
        self.assertIsNone(spec.dashboard_default_surface)
        self.assertEqual(spec.skill_id, spec.orchestrator_skill)
        self.refused("MISSING_INITIAL_STATE", lambda: dataclasses.replace(spec, states=()).initial_state)
        reordered = dataclasses.replace(spec, states=spec.states[::-1])
        self.assertIs(reordered.initial_state, spec.initial_state)

    def test_field_helpers_refuse_wrong_shapes(self):
        self.refused("INVALID_TABLE", schema._require_mapping, [], "t")
        self.refused("INVALID_IDENTIFIER", schema._require_ident, 1, pattern=schema.FIELD_RE, label="x")
        seen = {"taken"}
        widget = schema._parse_widget
        self.refused("DUPLICATE_WIDGET_ID", widget, {"id": "taken", "type": "kv_table"}, seen)
        self.refused(schema.ERR_WAVE1_SURFACE_UNSUPPORTED, widget, {"id": "w1", "type": "chart"}, seen)
        self.refused("INVALID_WIDGET_LIST", widget, {"id": "w2", "type": "kv_table", "columns": "lane_key"}, seen)
        self.refused("DUPLICATE_WIDGET_ENTRY", widget,
                     {"id": "w3", "type": "kv_table", "columns": ["lane_key", "lane_key"]}, seen)
        effects = schema._validate_state_effects
        self.refused("INVALID_EFFECTS", effects, "spawn_lane", allowed=frozenset({"spawn_lane"}), state_name="s")
        self.refused("INVALID_STATE_EFFECT", effects, ["other"], allowed=frozenset({"spawn_lane"}), state_name="s")
        self.refused("DUPLICATE_STATE_EFFECT", effects, ["spawn_lane"] * 2, allowed=frozenset({"spawn_lane"}),
                     state_name="s")
        for actions, code in (([], "INVALID_GATE_ACTIONS"), (["merge"], "INVALID_GATE_ACTIONS"),
                              (["approve", "approve"], "DUPLICATE_GATE_ACTION")):
            with self.subTest(actions=actions):
                self.refused(code, schema._parse_gate_actions, actions, "gate")

    def test_states_are_checked_by_shape(self):
        builtin = {item["name"]: item for item in BUILTIN_SPEC["states"]}
        lane, verify, gate = builtin["implement_and_review"], builtin["safe_run_verify"], builtin["prd_human_review"]
        cases = (
            ({"name": "taken", "shape": "deterministic"}, "DUPLICATE_STATE"),
            ({**builtin["failed"], "action": "terminal_other"}, "INVALID_TERMINAL_ACTION"),
            ({**builtin["failed"], "timeout_s": 10}, "TERMINAL_STATE_FORBIDDEN_KEYS"),
            ({**verify, "action": "terminal_fail"}, "INVALID_DETERMINISTIC_ACTION"),
            ({**verify, "verify_profile": "other"}, "INVALID_VERIFY_PROFILE"),
            ({**lane, "initial": False, "terminal": True}, "INVALID_TERMINAL_SHAPE"),
            ({**lane, "route_kind": "other"}, "INVALID_ROUTE_KIND"),
            ({**gate, "terminal": True}, "INVALID_TERMINAL_SHAPE"),
            ({**gate, "on_timeout": "ignore"}, "INVALID_GATE_TIMEOUT"),
        )
        for table, code in cases:
            with self.subTest(code=code):
                self.refused(code, schema._parse_single_state, table, {"taken"})

    def test_transitions_must_name_known_states_and_allowed_events(self):
        states = _parse(copy.deepcopy(BUILTIN_SPEC)).state_map
        single = schema._parse_single_transition
        for table, code in (({"src": "nowhere", "dst": "failed", "when": "x"}, "UNKNOWN_TRANSITION_SRC"),
                            ({"src": "safe_run_verify", "dst": 1, "when": "x"}, "UNKNOWN_TRANSITION_DST"),
                            ({"src": "safe_run_verify", "dst": "failed", "when": "x"}, "INVALID_TRANSITION_WHEN")):
            with self.subTest(code=code):
                self.refused(code, single, table, state_map=states, seen_pairs=set())
        bounds = schema._parse_back_edge_bounds
        self.refused("INCOMPLETE_BACK_EDGE", bounds, {"max_iterations": 1}, state_map=states, src="s", when="w")
        self.refused("INVALID_ESCALATE_BOUNDS", bounds, {"max_iterations": 1, "on_exhausted_dst": "failed"},
                     state_map=states, src="s", when="gate_timeout_escalate")
        self.refused("UNKNOWN_ON_EXHAUSTED_DST", bounds, {"max_iterations": 1, "on_exhausted_dst": "nowhere"},
                     state_map=states, src="s", when="w")

    def test_graph_checks_handle_edges_the_parser_never_produces(self):
        gate = _state(shape="human_gate_async", actions=(), on_timeout=None)
        self.assertEqual(schema._required_when_for_state(gate), frozenset())
        start, loop, end = _state(name="a", initial=True), _state(name="b"), _state(name="z", terminal=True)
        self.refused("DEAD_END_STATES", schema._validate_reachability, (start, loop, end),
                     (_edge("a", "b"), _edge("b", "b"), _edge("a", "z")))
        unbounded = _edge("a", "b", max_iterations=1)
        self.assertEqual(schema._build_dag_adjacency((start, loop), (unbounded,)), {"a": set(), "b": set()})
        self.assertEqual(schema._count_reaching_back_edge_iterations("a", [unbounded], {"b": {"b"}}), 0)
        effects = schema._compute_reachable_effects((_state(name="a", effects=("x",)), _state(name="b", effects=("y",))),
                                                   {"a"})
        self.assertEqual(effects, frozenset({"x"}))

    def test_launched_targets_need_a_reachable_spawning_lane(self):
        launched = ports.EffectiveTargetScope(target_selector="launched_targets")
        check = schema._validate_policy_compatibility
        self.refused(schema.ERR_OBSERVE_ONLY_EFFECT_FORBIDDEN, check, autonomy="observe_only", scope=launched,
                     reachable_effects=frozenset())
        self.refused("LAUNCHED_TARGETS_WITHOUT_SPAWN_LANE", check, autonomy="nudge_bounded", scope=launched,
                     reachable_effects=frozenset({"post_human_gate"}))


class _Result:
    def __init__(self, rows):
        self.rows = rows
        self.rowcount = len(rows)

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return self.rows


class _Conn:
    """A connection stand-in: each statement gets the rows of the first key it contains."""

    def __init__(self, answers=(), *, fail=None, fail_ends_transaction=False):
        self.answers = answers
        self.fail = fail
        self.fail_ends_transaction = fail_ends_transaction
        self.in_transaction = True
        self.executed = []

    def execute(self, sql, *_):
        self.executed.append(sql)
        if self.fail is not None and self.fail in sql:
            # SQLite rolls a transaction back by itself after some failures, such as a full disk.
            self.in_transaction = not self.fail_ends_transaction
            raise sqlite3.OperationalError("refused")
        return _Result(next((rows for key, rows in self.answers if key in sql), []))


def _pragmas(journal="wal", synchronous=2, foreign_keys=1, trusted_schema=0):
    return _Conn((("journal_mode", [{"v": journal}]), ("PRAGMA synchronous", [{"v": synchronous}]),
                  ("PRAGMA foreign_keys", [{"v": foreign_keys}]), ("PRAGMA trusted_schema", [{"v": trusted_schema}])))


class StoreTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)

    def refused(self, code, call, *args, **kwargs):
        with self.assertRaises(WorkflowError) as raised:
            call(*args, **kwargs)
        self.assertEqual(raised.exception.code, code)

    def directory(self, path):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        return fd

    def open_store(self, **options):
        opened = store.open_workflow_store(self.state, now_us=1, **options)
        self.addCleanup(opened.close)
        return opened

    def test_database_files_must_be_private_regular_files_of_this_user(self):
        self.assertIsNone(store._first_column_value(None))
        self.assertIsNone(store._first_column_value({}))
        self.refused("UNSAFE_DB_FILE", store._validate_regular_private_stat, os.stat(self.state), "state")
        foreign = os.stat_result((0o100600, 1, 1, 1, os.geteuid() + 1, 0, 0, 0, 0, 0))
        self.refused("UNSAFE_DB_FILE", store._validate_regular_private_stat, foreign, "db")
        self.refused("UNSAFE_DB_FILE", store._ensure_private_db_file, self.directory(self.state), "absent/db")

    def test_the_connected_database_must_be_the_file_that_was_checked(self):
        verify = store._verify_connected_db_identity
        other = self.root / "other"
        other.mkdir(mode=0o700)
        state_fd = self.directory(self.state)
        self.refused("UNSAFE_DB_FILE", verify, _Conn(), self.state, self.directory(other), (0, 0))
        listing = "database_list"
        self.refused("UNSAFE_DB_FILE", verify, _Conn(((listing, [{"name": "temp", "file": ""}]),)),
                     self.state, state_fd, (0, 0))
        self.refused("UNSAFE_DB_FILE", verify, _Conn(((listing, [{"name": "main", "file": str(other / "x")}]),)),
                     self.state, state_fd, (0, 0))
        database = self.state / "db"
        database.touch(mode=0o600)
        self.refused("UNSAFE_DB_FILE", verify, _Conn(((listing, [{"name": "main", "file": str(database)}]),)),
                     self.state, state_fd, (0, 0))

    def test_each_connection_pragma_is_read_back(self):
        for changes in ({"journal": "delete"}, {"synchronous": 1}, {"foreign_keys": 0}, {"trusted_schema": 1}):
            with self.subTest(changes=changes):
                self.refused("UNSAFE_SQLITE_PRAGMA", store._apply_connection_pragmas, _pragmas(**changes), 0)

    def test_schema_hygiene_refuses_any_table_list_entry_that_is_not_a_table(self):
        conn = _Conn((("table_list", [{"type": "view", "name": "v"}]),))
        self.refused("UNSAFE_SQLITE_SCHEMA", store.verify_sqlite_schema_hygiene, conn)

    def test_in_transaction_helpers_refuse_missing_singleton_rows(self):
        self.refused("SUPERVISOR_META_MISSING", store.ensure_supervisor_meta_in_tx, _Conn(), now_us=1)
        self.refused("GENERATION_SEQ_MISSING", store.allocate_generations_in_tx, _Conn())
        self.refused("SUPERVISOR_META_MISSING", store.append_workflow_event_in_tx, _Conn(), run_id=None,
                     event_type="x", payload={}, now_us=1)

    def test_event_rows_must_continue_the_chain(self):
        self.refused("EVENT_CHAIN_BROKEN", store._verify_event_row, {"seq": 2}, 1, "h")
        self.refused("EVENT_CHAIN_BROKEN", store._verify_event_row, {"seq": 1, "prev_hash": "x"}, 1, "h")

    def test_gate_events_with_unusable_payloads_are_ignored(self):
        rows = [{"payload_json": "{bad"}, {"payload_json": "[]"},
                {"payload_json": json.dumps({"awakeable_ref": 1, "item_id": "i"}), "run_id": "r",
                 "lane_key": "l", "step_id": "s"}]
        self.assertEqual(store._collect_verified_gate_posted_events(_Conn((("gate_posted", rows),))), {})

    def test_schema_writes_roll_back_when_a_statement_fails(self):
        for call, fail in ((store._ensure_supervisor_meta_tx, "INSERT OR IGNORE INTO supervisor_meta"),
                           (store._ensure_wave1d_schema_additions, "ALTER TABLE"),
                           (store._initialize_schema, "CREATE TABLE")):
            conn = _Conn(fail=fail)
            options = {} if call is store._ensure_wave1d_schema_additions else {"now_us": 1}
            if call is store._initialize_schema:
                options["init_supervisor_meta"] = False
            with self.subTest(call=call.__name__), self.assertRaises(sqlite3.OperationalError):
                call(conn, **options)
            self.assertEqual(conn.executed[-1], "ROLLBACK")
        added = _Conn()
        store._ensure_wave1d_schema_additions(added)
        self.assertEqual(added.executed[-1], "COMMIT")

    def test_no_rollback_is_sent_after_sqlite_already_ended_the_transaction(self):
        for call, options in ((store._ensure_supervisor_meta_tx, {"now_us": 1}),
                              (store._ensure_wave1d_schema_additions, {}),
                              (store._initialize_schema, {"now_us": 1, "init_supervisor_meta": True})):
            conn = _Conn((("SELECT * FROM supervisor_meta", [{"id": 1}]),), fail="COMMIT",
                         fail_ends_transaction=True)
            with self.subTest(call=call.__name__), self.assertRaises(sqlite3.OperationalError):
                call(conn, **options)
            self.assertNotIn("ROLLBACK", conn.executed)
        opened = self.open_store()
        with self.assertRaises(ValueError), opened.write_tx() as conn:
            conn.execute("ROLLBACK")
            raise ValueError("after the body ended the transaction")
        self.assertFalse(opened.conn.in_transaction)

    def test_a_closed_store_refuses_its_connection(self):
        opened = store.open_workflow_store(self.state, now_us=1, init_supervisor_meta=False)
        opened.close()
        opened.close()
        self.refused("STORE_CLOSED", lambda: opened.conn)
        self.refused("INVALID_SCHEMA_MODE", store.open_workflow_store, self.state, schema_mode="wave2")

    def test_transactions_tolerate_a_body_that_ends_them(self):
        opened = self.open_store()
        with opened.write_tx() as conn:
            with opened.read_conn() as nested:
                self.assertIs(nested, conn)
            conn.execute("COMMIT")
        with opened.read_conn() as conn:
            conn.execute("ROLLBACK")
        self.assertFalse(opened.conn.in_transaction)

    def test_an_item_that_changed_since_it_was_read_is_not_reported_closed(self):
        row = _repin_row(workflow_run_id=7)
        row.update(item_id="i", item_revision=1)
        closed = store._close_open_inbox_rows_with_repin_in_tx(_Conn(), [row], new_status="resolved", now_us=1)
        self.assertEqual(closed, [])


class EngineHelperTests(unittest.TestCase):
    def refused(self, code, call, *args, **kwargs):
        with self.assertRaises(WorkflowError) as raised:
            call(*args, **kwargs)
        self.assertEqual(raised.exception.code, code)

    def test_small_checks_fail_closed(self):
        self.assertFalse(engine._safe_str_equal(1, "1"))
        self.assertFalse(engine._awakeable_lane_step_matches(None, None, {}, "t"))
        self.refused("STATE_NOT_FOUND", engine._find_state_dict, {"states": [{"name": "a"}]}, "b")
        self.refused(engine.ERR_SNAPSHOT_INTEGRITY_FAILED, engine._load_plan_body_in_tx, _Conn(),
                     {"workflow_plan_digest": "d"})

    def test_observe_only_plans_within_the_allowlist_are_admitted(self):
        limits = SimpleNamespace(max_decisions_spend_microusd=0, max_blind_check_spend_microusd=0)
        plan = SimpleNamespace(spec=SimpleNamespace(limits=limits), reachable_effects=frozenset({"read_metrics"}))
        self.assertIsNone(engine._check_observe_only_allowlist(plan, autonomy="observe_only", actor=OPERATOR))

    def test_targets_must_be_bound_whole_and_held_by_the_run(self):
        check = engine._verify_target_ownership_in_tx
        stale = engine.ERR_STALE_GRANT_GENERATION_OR_LEASE
        self.refused(stale, check, _Conn(), {"run_id": "r", "autonomy": "nudge_bounded"},
                     {"target_addr": "addr", "target_incarnation_id": None})
        observer = {"run_id": "r", "autonomy": "observe_only"}
        bound = {"target_addr": "addr", "target_incarnation_id": "inc"}
        self.refused(stale, check, _Conn(), observer, bound)
        self.assertIsNone(check(_Conn((("workflow_observer_subscriptions", [{"ok": 1}]),)), observer, bound))


SHA_A, SHA_B, SHA_C = "a" * 40, "b" * 40, "c" * 40
GATE_ITEM = "gate_" + "1" * 24


def _evidence(**changes):
    values = {"exit_code": 0, "passed": True, "base_commit_sha": SHA_A, "candidate_commit_sha": SHA_B,
              "candidate_tree_oid": SHA_C, "output_excerpt": "ok"}
    values.update(changes)
    return spool.VerifyEvidence(**values)


def _probe(diff=b"diff --git a b\n"):
    return spool.ProbeSnapshotResult(base_commit_sha=SHA_A, commit_sha=SHA_B, tree_oid=SHA_C, diff_bytes=diff)


class SpoolTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name) / "state"
        self.root.mkdir(mode=0o700)

    def probe_error(self, code, call, *args, **kwargs):
        with self.assertRaises(spool.WorkspaceProbeError) as raised:
            call(*args, **kwargs)
        self.assertEqual(raised.exception.code, code)

    def directory(self, path):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        return fd

    def publish(self, **changes):
        values = {"state_root": self.root, "run_id": "run-1", "item_id": GATE_ITEM, "repo_id": "repo",
                  "probe_result": _probe(), "verify_evidence": _evidence()}
        values.update(changes)
        return spool.prepare_gate_spool(**values)

    def test_identifiers_and_utf8_paging(self):
        self.probe_error("INVALID_SPOOL_SLUG", spool.validate_safe_slug, 1)
        self.probe_error("INVALID_PROBE_OID:x", spool.validate_git_oid, "A" * 40, label="x")
        self.assertEqual([spool._utf8_seq_len(b) for b in (0x41, 0xC3, 0xE2, 0xF0, 0xF8)], [1, 2, 3, 4, 0])
        # Only continuation bytes, an ASCII lead and an invalid sequence all keep the raw cut.
        self.assertEqual(spool._adjust_utf8_cut(b"\x80" * 6, 0, 4), 4)
        self.assertEqual(spool._adjust_utf8_cut(b"ab\x80\x80", 0, 2), 2)
        self.assertEqual(spool._adjust_utf8_cut(b"a\xe0\x80\x80b", 0, 2), 2)
        self.assertEqual(spool.partition_utf8_pages("abc\u00e9d".encode(), 4), (b"abc", "\u00e9d".encode()))
        self.probe_error("INVALID_DIFF_BYTES", spool.partition_utf8_pages, "text")
        self.probe_error(spool.ERR_EMPTY_DIFF_NO_CHANGES, spool.partition_utf8_pages, b"")

    def test_single_path_segments_and_stage_names(self):
        for name in ("", "\udc80", "n" * 256):
            with self.subTest(name=name[:4]):
                self.probe_error("INVALID_SPOOL_SLUG", spool._validate_single_segment, name, label="n")
        for name in (".tmp-a..b", ".tmp-\udc80"):
            self.assertFalse(spool._is_valid_stage_dir_name(name))
        root_fd = self.directory(self.root)
        with self.assertRaises(FileNotFoundError):
            spool.rename_noreplace(root_fd, "absent", "target")

    def test_file_reads_and_writes_are_bounded(self):
        data = self.root / "data"
        data.write_bytes(b"0123456789")
        fd = os.open(data, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        self.probe_error("SPOOL_FILE_TOO_LARGE", spool.read_exact_bounded, fd, 4)
        with unittest.mock.patch.object(spool.os, "write", return_value=0):
            self.probe_error("SPOOL_SHORT_WRITE", spool._write_all, fd, b"x")
        root_fd = self.directory(self.root)
        self.probe_error("SPOOL_BAD_FILE_META:absent", spool._read_and_stat_spool_file, root_fd, "absent", 10,
                         expected_uid=os.geteuid())
        data.chmod(0o400)
        self.probe_error("SPOOL_FILE_TOO_LARGE:data", spool._read_and_stat_spool_file, root_fd, "data", 4,
                         expected_uid=os.geteuid())
        with unittest.mock.patch.object(spool, "read_exact_bounded", return_value=b"short"):
            self.probe_error("SPOOL_BAD_FILE_META:data", spool._read_and_stat_spool_file, root_fd, "data", 100,
                             expected_uid=os.geteuid())

    def test_stage_cleanup_is_best_effort(self):
        root_fd = self.directory(self.root)
        self.assertFalse(spool.cleanup_stage_dir(-1, ".tmp-x"))
        self.assertFalse(spool.cleanup_stage_dir(root_fd, ".tmp-absent"))
        (self.root / ".tmp-x").mkdir()
        foreign = os.stat_result((0o040700, 1, 1, 1, os.geteuid() + 1, 0, 0, 0, 0, 0))
        with unittest.mock.patch.object(spool.os, "fstat", return_value=foreign):
            self.assertFalse(spool.cleanup_stage_dir(root_fd, ".tmp-x"))
        with unittest.mock.patch.object(spool.os, "listdir", side_effect=PermissionError("denied")):
            self.assertFalse(spool.cleanup_stage_dir(root_fd, ".tmp-x"))

    def manifest(self, diff=b"d", verify=b"v", **changes):
        value = {"base_commit_sha": SHA_A, "commit_sha": SHA_B, "tree_oid": SHA_C, "item_id": GATE_ITEM,
                 "run_id": "run-1", "repo_id": "repo", "diff_size_bytes": len(diff),
                 "diff_too_large_for_dashboard": False, "diff_digest": hashlib.sha256(diff).hexdigest(),
                 "verify_evidence_digest": hashlib.sha256(verify).hexdigest()}
        value.update(changes)
        return json.dumps(value).encode()

    def test_manifests_must_match_their_files_exactly(self):
        parse = spool._parse_and_validate_manifest
        invalid = "SPOOL_MANIFEST_INVALID"
        for raw in (b"\xff", b'{"a": NaN}', b'{"a": 1, "a": 2}', b"[]", self.manifest(commit_sha="x"),
                    self.manifest(repo_id="Bad Repo")):
            with self.subTest(raw=raw[:20]):
                self.probe_error(invalid, parse, raw, b"d", b"v")
        self.probe_error(spool.ERR_EMPTY_DIFF_NO_CHANGES, parse, self.manifest(), b"", b"v")
        self.probe_error("SPOOL_DIFF_SIZE_MISMATCH", parse, self.manifest(diff_size_bytes=9), b"d", b"v")
        self.probe_error("SPOOL_DASHBOARD_SIZE_FLAG_MISMATCH", parse,
                         self.manifest(diff_too_large_for_dashboard=True), b"d", b"v")
        self.probe_error("SPOOL_VERIFY_DIGEST_MISMATCH", parse, self.manifest(), b"d", b"other")

    def test_digest_needs_a_stable_readable_directory(self):
        self.probe_error("SPOOL_BAD_DIR_META", spool.compute_spool_artifact_digest, -1, expected_uid=os.geteuid())
        root_fd = self.directory(self.root)
        moved = os.stat_result((0o040700, 99, 99, 1, os.geteuid(), 0, 0, 0, 0, 0))
        real_fstat = os.fstat
        calls = iter([real_fstat(root_fd), moved])
        with unittest.mock.patch.object(spool.os, "fstat", side_effect=lambda _fd: next(calls)):
            self.probe_error("SPOOL_BAD_DIR_META", spool.compute_spool_artifact_digest, root_fd,
                             expected_uid=os.geteuid())

    def test_verify_evidence_must_be_bounded_and_self_consistent(self):
        canon = spool.canonicalize_verify_evidence
        invalid = "INVALID_VERIFY_EVIDENCE"
        self.probe_error(invalid, canon, {"passed": True})
        for changes in ({"exit_code": True}, {"exit_code": 1}, {"output_excerpt": 7},
                        {"output_excerpt": "\x00"}, {"output_excerpt": "\udc80"}):
            with self.subTest(changes=changes):
                self.probe_error(invalid, canon, _evidence(**changes))
        self.probe_error("VERIFY_EXCERPT_TOO_LARGE", canon, _evidence(output_excerpt="x" * 9000))
        with unittest.mock.patch.dict(spool.GATE_SPOOL_FILE_CAPS, {"verify_evidence.json": 16}):
            self.probe_error("SPOOL_FILE_TOO_LARGE", canon, _evidence())

    def test_publishing_checks_inputs_and_cleans_up_a_failed_stage(self):
        self.probe_error("INVALID_REPO_ID", self.publish, repo_id="Bad Repo")
        self.probe_error("INVALID_DIFF_BYTES", self.publish, probe_result=_probe(diff="text"))
        with unittest.mock.patch.dict(spool.GATE_SPOOL_FILE_CAPS, {"manifest.json": 16}):
            self.probe_error("SPOOL_FILE_TOO_LARGE", self.publish)
        with unittest.mock.patch.object(spool, "write_exclusive_readonly", side_effect=OSError("disk full")), \
                self.assertRaises(OSError):
            self.publish()
        gates = self.root / "inbox-spool" / "run-1" / "gates"
        self.assertEqual(list(gates.iterdir()), [])

    def test_the_sweep_skips_what_it_cannot_safely_remove(self):
        self.publish()
        spool_dir = self.root / "inbox-spool"
        (spool_dir / "bad..run").mkdir(mode=0o700)
        (spool_dir / "no-gates").mkdir(mode=0o700)
        report = spool.cleanup_orphan_gate_spools(self.root, live_run_ids=frozenset(),
                                                  open_gate_item_ids=frozenset())
        self.assertIn("no-gates", report.removed_orphan_runs)
        self.assertTrue((spool_dir / "bad..run").exists())
        gates_fd = self.directory(self.root)
        self.assertFalse(spool._remove_immutable_gate_dir(gates_fd, "absent", expected_uid=os.geteuid()))
        item = self.root / "item"
        item.mkdir(mode=0o500)
        self.addCleanup(item.chmod, 0o700)
        with unittest.mock.patch.object(spool.os, "fchmod", side_effect=PermissionError("denied")):
            self.assertFalse(spool._remove_immutable_gate_dir(gates_fd, "item", expected_uid=os.geteuid()))
        with unittest.mock.patch.object(spool.os, "rmdir", side_effect=PermissionError("denied")):
            self.assertFalse(spool._remove_immutable_gate_dir(gates_fd, "item", expected_uid=os.geteuid()))

    def test_a_committed_spool_must_still_match_its_stamp(self):
        self.publish()
        spool._close_fds(1 << 20)  # Closing a descriptor that is not open is ignored.
        gates_fd, item_fd = spool.open_gate_spool_fds(self.root, "run-1", GATE_ITEM, expected_uid=os.geteuid())
        self.addCleanup(spool._close_fds, item_fd, gates_fd)
        stamp = spool.compute_spool_artifact_digest(item_fd, expected_uid=os.geteuid())
        changed = spool.ERR_TARGET_CHANGED

        def verify(item_id=GATE_ITEM, **changes):
            spool.verify_spool_unchanged_in_tx(gates_fd, item_id, item_fd, dataclasses.replace(stamp, **changes),
                                               expected_uid=os.geteuid())

        verify()
        self.probe_error(changed, verify, file_stats={})
        self.probe_error(changed, verify, item_id="gate_" + "2" * 24)
        name = sorted(spool.GATE_SPOOL_FILES)[0]
        self.probe_error(changed, verify, file_stats={**stamp.file_stats, name: (0,) * 8})
        real_stat = os.stat

        def vanished(path, *args, **kwargs):
            if path in spool.GATE_SPOOL_FILES:
                raise FileNotFoundError(path)
            return real_stat(path, *args, **kwargs)

        with unittest.mock.patch.object(spool.os, "stat", side_effect=vanished):
            self.probe_error(changed, verify)


def _stat(mode, uid=None):
    return os.stat_result((mode, 1, 1, 1, os.geteuid() if uid is None else uid, 0, 0, 0, 0, 0))


class StagingPathTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name) / "state"
        self.root.mkdir(mode=0o700)

    def refused(self, code, call, *args, **kwargs):
        with self.assertRaises(WorkflowStoreError) as raised:
            call(*args, **kwargs)
        self.assertEqual(raised.exception.code, code)

    def directory(self, path):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        return fd

    def test_names_stats_and_paths_are_checked(self):
        self.refused(staging._ERR_INVALID_FILENAME, staging._validate_filename, "n" * 256)
        self.refused("UNTRUSTED_PARENT_TYPE", staging._assert_trusted_ancestor_stat, _stat(0o100600), "p")
        check = staging._assert_trusted_dir_stat
        self.refused("UNTRUSTED_DIR_TYPE", check, _stat(0o100600), "d", max_mode_mask=0o077)
        self.refused("UNTRUSTED_DIR_OWNER", check, _stat(0o040700, os.geteuid() + 1), "d", max_mode_mask=0o077)
        self.refused("UNTRUSTED_DIR_TRAVERSAL", staging._prepare_absolute_path, Path("a/../b"))

    def test_home_aliases_and_unresolvable_paths(self):
        # These do not depend on the host's own home layout (Fedora Atomic or not).
        self.assertEqual(staging._home_prefix_alias(Path("/var/home/u")), Path("/home/u"))
        self.assertEqual(staging._home_prefix_alias(Path("/home/u")), Path("/var/home/u"))
        literal = SimpleNamespace(resolve=lambda strict=False: Path("/home/u"), parts=("/", "home", "u"))
        self.assertEqual(staging._expand_home_variants(literal),
                         [literal, Path("/var/home/u"), Path("/home/u"), Path("/var/home/u")])
        self.assertIsNone(staging._home_prefix_alias(Path("/opt/u")))
        unresolvable = SimpleNamespace(resolve=unittest.mock.Mock(side_effect=OSError("loop")), parts=("/", "opt"))
        self.assertEqual(staging._expand_home_variants(unresolvable), [unresolvable])
        with unittest.mock.patch.object(staging.Path, "resolve", side_effect=OSError("loop")):
            self.assertIn(Path("/sandbox"), staging._sandbox_roots())
            self.refused(staging._ERR_UNTRUSTED_SANDBOX_PATH, staging.assert_not_in_sandbox, self.root)

    def test_homes_must_be_absolute(self):
        with unittest.mock.patch.object(staging.Path, "home", return_value=Path("relative")), \
                unittest.mock.patch.object(staging.pwd, "getpwuid", return_value=SimpleNamespace(pw_dir="relative")):
            self.refused(staging._ERR_UNTRUSTED_SANDBOX_PATH, staging._collect_home_roots)
        with unittest.mock.patch.object(staging.pwd, "getpwuid", return_value=SimpleNamespace(pw_dir="")):
            self.assertTrue(staging._collect_home_roots())

    def test_the_home_symlink_must_exist(self):
        with unittest.mock.patch.object(staging.os, "lstat", side_effect=FileNotFoundError("no /home")):
            self.assertFalse(staging._is_fedora_atomic_home_symlink(0, "home", is_root_level=True))

    def test_the_home_symlink_must_be_readable(self):
        link = _stat(0o120777, 0)
        with unittest.mock.patch.object(staging.os, "lstat", return_value=link), \
                unittest.mock.patch.object(staging.os, "readlink", side_effect=OSError("gone")):
            self.assertFalse(staging._is_fedora_atomic_home_symlink(0, "home", is_root_level=True))

    def test_the_filesystem_root_is_never_a_trusted_leaf(self):
        self.refused("UNTRUSTED_DIR_OWNER", staging.open_trusted_dir_nofollow, Path("/"))
        with unittest.mock.patch.object(staging.os, "open", side_effect=PermissionError("denied")):
            self.refused("UNTRUSTED_DIR_OPEN", staging.open_trusted_dir_nofollow, Path("/"))
            self.refused("UNTRUSTED_PARENT_OPEN", staging._walk_ancestors_nofollow, ())

    def test_file_helpers_fail_closed(self):
        root_fd = self.directory(self.root)
        self.refused("UNTRUSTED_DIR_MISSING", staging._require_subdir_nofollow, root_fd, "absent")
        data = self.root / "data"
        data.write_bytes(b"0123456789")
        fd = os.open(data, os.O_RDWR)
        self.addCleanup(os.close, fd)
        with unittest.mock.patch.object(staging.os, "write", return_value=0):
            self.refused("SHORT_WRITE", staging._write_all_fd, fd, b"x")
        self.refused("FILE_TOO_LARGE", staging._read_bounded_fd, fd, 2, "data")
        with unittest.mock.patch.object(staging.os, "lstat", side_effect=PermissionError("denied")):
            self.refused("TARGET_STAT_FAILED", staging._verify_target_absent_or_regular, root_fd, "data")
            self.refused("UNLINK_STAT_FAILED", staging._unlink_regular_dirfd, root_fd, "data")
        with unittest.mock.patch.object(staging.os, "unlink", side_effect=FileNotFoundError("raced")):
            self.assertFalse(staging._unlink_regular_dirfd(root_fd, "data"))
        with unittest.mock.patch.object(staging.os, "unlink", side_effect=PermissionError("denied")):
            self.refused("UNLINK_FAILED", staging._unlink_regular_dirfd, root_fd, "data")
        with unittest.mock.patch.object(staging.os, "mkdir", side_effect=PermissionError("denied")):
            self.refused("SUBDIR_CREATE_FAILED", staging._ensure_subdir_nofollow, root_fd, "sub")

    def test_atomic_writes_clean_up_and_check_their_inputs(self):
        self.refused("INVALID_PAYLOAD_TYPE", staging.write_file_atomic_nofollow, self.root, "f", "text")
        with unittest.mock.patch.object(staging.os, "replace", side_effect=PermissionError("denied")):
            self.refused("ATOMIC_WRITE_FAILED", staging.write_file_atomic_nofollow, self.root, "f", b"x")
        self.assertEqual(list(self.root.iterdir()), [])
        # A temporary file that cannot be removed is left behind; the write error still surfaces.
        with unittest.mock.patch.object(staging.os, "replace", side_effect=PermissionError("denied")), \
                unittest.mock.patch.object(staging.os, "unlink", side_effect=PermissionError("denied")):
            self.refused("ATOMIC_WRITE_FAILED", staging.write_file_atomic_nofollow, self.root, "f", b"x")
        self.assertEqual(len(list(self.root.iterdir())), 1)

    def test_regular_files_must_be_ours_and_exact(self):
        check = staging._validate_regular_file_stat
        self.refused("NOT_REGULAR_FILE", check, _stat(0o040700), "f", max_bytes=1, require_mode=None)
        self.refused("UNTRUSTED_FILE_OWNER", check, _stat(0o100600, os.geteuid() + 1), "f", max_bytes=1,
                     require_mode=None)
        self.refused("UNTRUSTED_FILE_MODE", check, _stat(0o100600), "f", max_bytes=1, require_mode=0o400)
        self.refused("INVALID_MAX_BYTES", staging._read_regular_dirfd, 0, "f", max_bytes=-1)


ZERO_LIMITS = {key: 0 for key in restart._ZERO_INT_CAP_KEYS}


def _observe_only(**changes):
    body = {"autonomy": "observe_only", "excerpt_disclosure": "none", "reachable_effects": ["read_metrics"],
            "limits": dict(ZERO_LIMITS)}
    body.update(changes)
    return {"autonomy": "observe_only", "excerpt_disclosure": "none", "plan_body": body}


class RestartHelperTests(unittest.TestCase):
    def refused(self, code, call, *args, **kwargs):
        with self.assertRaises(WorkflowError) as raised:
            call(*args, **kwargs)
        self.assertEqual(raised.exception.code, code)

    def test_parsers_and_comparisons_fail_closed(self):
        self.assertFalse(restart._utf8_digest_equal(1, "a"))
        self.assertFalse(restart._utf8_digest_equal("a", 1))
        for raw in ("{bad", "[]"):
            self.refused("INVALID_JSON_OBJECT", restart._parse_json_object, raw, "x")
        for raw in ("{bad", "{}", '["sleeping"]'):
            self.refused("INVALID_PAUSE_REASONS", restart._parse_pause_reasons, raw)
        self.assertEqual(restart._strict_nonneg_int({"n": -1}, "n"), 0)
        self.assertEqual(restart._read_run_latest_event_hash_in_tx(_Conn(), "r"), canonical.AUDIT_GENESIS_HASH)
        self.assertIsNone(restart._verify_run_snapshot_in_tx(_Conn(), {"workflow_plan_digest": "d"}))

    def test_remaining_limits_keep_caps_that_are_not_counts(self):
        caps = json.dumps({"max_total_nudges_per_run": "unlimited", "label": "x", "max_widgets": 5})
        remaining = json.loads(restart.compute_remaining_limits_json(caps, json.dumps({"max_widgets": 2})))
        self.assertEqual(remaining["remaining"], {"max_total_nudges_per_run": "unlimited", "label": "x",
                                                  "max_widgets": 3})

    def test_zero_dollar_checks_refuse_any_spend(self):
        self.assertTrue(restart._is_zero_usd(0))
        self.assertFalse(restart._is_zero_usd(1))
        plan_ok = restart._plan_limits_are_zero_dollar
        self.assertFalse(plan_ok({**ZERO_LIMITS, "fleet_max_concurrent_checks": 1}))
        self.assertFalse(plan_ok({**ZERO_LIMITS, "max_decisions_spend_usd": 0.5}))
        nested = restart._nested_subdict_is_zero
        self.assertFalse(nested([], "max_total"))
        self.assertTrue(nested({"max_total": 0, "cap_usd": 0.0, "count": 0}, "max_total"))
        self.assertFalse(nested({"max_total": 0, "cap_usd": 1.0}, "max_total"))
        self.assertFalse(nested({"max_total": 0, "count": 2}, "max_total"))
        zero_nested = {"decisions_caps": {"max_spend_microusd": 0}, "blind_check_caps": {"max_spend_microusd": 0},
                       "nudge_caps": {"max_total": 0}}
        caps_ok = restart._lease_caps_are_zero_dollar
        self.assertTrue(caps_ok(zero_nested))
        self.assertFalse(caps_ok({**zero_nested, "max_total_nudges_per_run": 1}))
        self.assertFalse(caps_ok({**zero_nested, "max_blind_check_spend_usd": 2.0}))

    def test_resumed_cap_json_and_grant_recording_edges(self):
        nudge, decisions, _ = restart._extract_resumed_cap_jsons({}, {})
        self.assertEqual((json.loads(nudge), json.loads(decisions)), ({"max_total": 0}, {"max_spend_microusd": 0}))
        self.assertIsNone(restart._record_grant_if_supported(object(), {}, grant_generation=1, issued_at_us=1,
                                                             expires_at_us=2))
        self.assertIsNone(restart._verify_optional_digest_pin("a" * 64, "a" * 64, label="x", run_id="r"))

    def test_callback_fence_refuses_a_moved_epoch_run_or_step(self):
        fence = restart.verify_callback_fence_in_tx
        stale = restart.ERR_STALE_GRANT_GENERATION_OR_LEASE
        args = {"run_id": "r", "step_id": "s", "lease_epoch": 1, "grant_generation": 1, "current_epoch": 1,
                "decision_now_us": 1}
        self.refused(restart.ERR_STALE_SUPERVISOR_EPOCH, fence, _Conn((("supervisor_meta", [{"current_epoch": 2}]),)),
                     **args)
        self.refused(stale, fence, _Conn(), **args)
        run = {"status": "running", "grant_generation": 1, "lease_expires_at_us": 10, "lease_boot_id": None,
               "lease_boottime_expires_at_us": None, "spec_digest": "s", "workflow_plan_digest": "p"}
        self.refused(stale, fence, _Conn((("workflow_runs", [run]),)), **args)

    def test_observe_only_auto_resume_needs_every_zero_dollar_condition(self):
        check = restart._satisfies_zero_dollar_observe_only_in_tx
        run = {"autonomy": "observe_only", "is_exclusive": 0, "run_id": "r",
               "lease_caps_json": json.dumps(ZERO_LIMITS), "semantics_version": "wave1-statechart-v1"}
        self.assertTrue(check(_Conn(), run, _observe_only()))
        for conn, lock, changed_run in (
                (_Conn((("workflow_lane_leases", [{"x": 1}]),)), _observe_only(), run),
                (_Conn((("uncertain_needs_reconcile", [{"x": 1}]),)), _observe_only(), run),
                (_Conn(), {**_observe_only(), "plan_body": []}, run),
                (_Conn(), _observe_only(autonomy="nudge_bounded"), run),
                (_Conn(), _observe_only(reachable_effects="read_metrics"), run),
                (_Conn(), _observe_only(reachable_effects=["spawn_lane"]), run),
                (_Conn(), _observe_only(), {**run, "lease_caps_json": "{bad"}),
                (_Conn(), _observe_only(limits=[]), run)):
            with self.subTest(lock=lock, run=changed_run):
                self.assertFalse(check(conn, changed_run, lock))

    def test_offline_supervision_auto_resume_needs_a_synthetic_zero_dollar_plan(self):
        check = restart._satisfies_zero_dollar_observe_only_in_tx
        offline = ["read_metrics", "call_local_decisions_offline"]
        spend = {"max_decisions_spend_microusd": 0, "max_blind_check_spend_microusd": 0}

        def lock(**changes):
            body = _observe_only(reachable_effects=offline, limits=dict(spend), is_metered=False)
            body["plan_body"].update(changes.pop("body", {}))
            body.update({"is_metered": False, "route_kind": "synthetic"}, **changes)
            return body

        run = {"autonomy": "observe_only", "is_exclusive": 0, "run_id": "r",
               "semantics_version": restart.SEMANTICS_VERSION_WAVE2_SUPERVISION,
               "lease_caps_json": json.dumps({**spend, "max_total_nudges_per_run": 0})}
        self.assertTrue(check(_Conn(), run, lock()))
        self.assertTrue(check(_Conn(), {**run, "lease_caps_json": json.dumps(spend)}, lock()))
        for changed_lock, changed_run in (
                (lock(is_metered=True), run),
                (lock(body={"is_metered": None}), run),
                (lock(route_kind="metered"), run),
                (lock(body={"reachable_effects": ["call_decisions_model"]}), run),
                (lock(), {**run, "lease_caps_json": json.dumps({**spend, "max_decisions_spend_microusd": 1})}),
                (lock(body={"limits": {**spend, "max_blind_check_spend_microusd": 5}}), run),
                (lock(), {**run, "lease_caps_json": json.dumps({**spend, "max_total_nudges_per_run": 2})})):
            with self.subTest(lock=changed_lock, run=changed_run):
                self.assertFalse(check(_Conn(), changed_run, changed_lock))

    def test_metered_supervision_auto_resume_needs_its_opt_in_boot_and_headroom(self):
        check = restart._satisfies_auto_resume_metered_supervision_in_tx
        effects = ["read_metrics", "call_decisions_model", "call_blind_check_model"]
        caps = {"max_decisions_spend_microusd": 100, "max_blind_check_spend_microusd": 100}
        lock = {"autonomy": "observe_only",
                "plan_body": {"autonomy": "observe_only", "auto_resume_metered_observe_only": True,
                              "reachable_effects": effects}}
        run = {"autonomy": "observe_only", "is_exclusive": 0, "run_id": "r", "lease_boot_id": "b" * 32,
               "semantics_version": restart.SEMANTICS_VERSION_WAVE2_SUPERVISION,
               "lease_caps_json": json.dumps(caps), "cumulative_usage_json": "{}"}
        self.assertTrue(check(_Conn(), run, lock, boot_id="b" * 32))
        body = lock["plan_body"]
        for changed_run, changed_lock, boot in (
                ({**run, "semantics_version": "wave1-statechart-v1"}, lock, "b" * 32),
                ({**run, "is_exclusive": 1}, lock, "b" * 32),
                (run, {**lock, "plan_body": {**body, "auto_resume_metered_observe_only": False}}, "b" * 32),
                (run, {**lock, "plan_body": {**body, "reachable_effects": ["spawn_lane"]}}, "b" * 32),
                (run, lock, None),
                (run, lock, "c" * 32),
                ({**run, "cumulative_usage_json": "{bad"}, lock, "b" * 32),
                ({**run, "lease_caps_json": json.dumps({**caps, "max_blind_check_spend_microusd": 0})},
                 lock, "b" * 32)):
            with self.subTest(run=changed_run, lock=changed_lock, boot=boot):
                self.assertFalse(check(_Conn(), changed_run, changed_lock, boot_id=boot))

    def test_boot_settlement_and_release_of_supervision_dispatches_are_best_effort(self):
        calls = []

        class Ledger:
            def __init__(self, fail=False):
                self.fail = fail

            def settle(self, reservation_id, *, actual_cost_microusd):
                calls.append(("settle", reservation_id, actual_cost_microusd))
                if self.fail:
                    raise RuntimeError("ledger offline")

            def release(self, reservation_id):
                calls.append(("release", reservation_id))
                if self.fail:
                    raise RuntimeError("ledger offline")

        rows = [{"dispatch_id": "d1", "reservation_id": None, "reserved_microusd": 7, "actual_cost_microusd": None},
                {"dispatch_id": "d2", "reservation_id": "res2", "reserved_microusd": 9, "actual_cost_microusd": 4}]
        conn = _Conn((("SELECT dispatch_id", rows),))
        restart._settle_verified_pending_dispatches_in_tx(conn, boot_now_us=1, quota_ledger=Ledger())
        self.assertEqual(calls, [("settle", "res2", 4)])
        self.assertEqual(sum("UPDATE" in sql for sql in conn.executed), 2)
        calls.clear()
        conn = _Conn((("SELECT dispatch_id", rows[1:]),))
        restart._settle_verified_pending_dispatches_in_tx(conn, boot_now_us=1, quota_ledger=Ledger(fail=True))
        self.assertFalse(any("UPDATE" in sql for sql in conn.executed))
        calls.clear()
        release = restart._release_reserving_ledger_best_effort
        release(Ledger(), dispatch_id="d1", reservation_id="res1")
        release(Ledger(fail=True), dispatch_id="d1", reservation_id="res1")
        release(Ledger(), dispatch_id="d1", reservation_id=None)
        self.assertEqual(calls, [("release", "res1"), ("release", "res1")])


def _endpoint(**changes):
    values = {"endpoint_id": "ep-1", "socket_path": Path("/run/oc-broker.sock"), "allowed_uid": 1000,
              "auth_token_sha256": "a" * 64, "daemon_incarnation": "b" * 64, "job_incarnation": "c" * 64}
    values.update(changes)
    return pipeline.SyntheticBrokerEndpoint(**values)


class PipelineHelperTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.builtin = Path(scratch.name) / "builtin"
        self.builtin.mkdir(mode=0o700)
        self.asset = self.builtin / "asset.md"
        self.asset.write_bytes(b"guide")
        self.asset.chmod(0o400)
        self.sha = hashlib.sha256(b"guide").hexdigest()

    def failed(self, code, call, *args, **kwargs):
        with self.assertRaises(WorkflowError) as raised:
            call(*args, **kwargs)
        self.assertEqual(raised.exception.code, code)

    def load(self, **kwargs):
        values = {"expected_sha256": self.sha}
        values.update(kwargs)
        return pipeline.load_builtin_workflow_asset_nofollow(self.builtin, "asset.md", **values)

    def test_tokens_names_and_owners(self):
        self.assertFalse(pipeline._safe_str_equal(1, "1"))
        self.assertEqual(pipeline.hash_broker_auth_token(b"t"), hashlib.sha256(b"t").hexdigest())
        for token in (7, b""):
            with self.subTest(token=token):
                self.failed("INVALID_AUTH_TOKEN", pipeline.hash_broker_auth_token, token)
        self.failed("INVALID_BUILTIN_FILENAME", pipeline._validate_builtin_asset_filename, "n" * 256)
        self.failed("BUILTIN_ASSET_OWNER_MISMATCH", pipeline._validate_builtin_asset_stat, _stat(0o100400),
                    filename="f", expected_uid=os.geteuid() + 1, max_bytes=10)

    def test_assets_fail_closed_on_bad_reads(self):
        self.assertEqual(self.load(), "guide")
        self.failed("INT_OUT_OF_RANGE", self.load, expected_uid=-1)
        with unittest.mock.patch.object(pipeline, "read_exact_bounded", side_effect=OSError("io")):
            self.failed("BUILTIN_ASSET_READ_FAILED", self.load)
        with unittest.mock.patch.object(pipeline, "read_exact_bounded", return_value=b"gu"):
            self.failed("BUILTIN_ASSET_SIZE_CHANGED", self.load)
        self.asset.chmod(0o600)
        self.asset.write_bytes(b"\xff\xfe")
        self.asset.chmod(0o400)
        self.failed("BUILTIN_ASSET_INVALID_UTF8", self.load, expected_sha256=hashlib.sha256(b"\xff\xfe").hexdigest())

    def test_asset_layouts(self):
        (self.builtin / "workflows").write_text("not a directory")
        self.assertEqual(pipeline._resolve_builtin_asset_dirs(self.builtin), (self.builtin, self.builtin))
        with unittest.mock.patch.object(pipeline.os, "lstat", side_effect=PermissionError("denied")):
            self.failed("UNTRUSTED_BUILTIN_DIR", pipeline._resolve_builtin_asset_dirs, self.builtin)

    def test_endpoints_are_synthetic_and_local(self):
        for changes, code in (({"socket_path": "/run/x"}, "INVALID_SOCKET_PATH"),
                              ({"socket_path": Path("relative.sock")}, "INVALID_SOCKET_PATH"),
                              ({"model_id": "Bad Model"}, "INVALID_SYNTHETIC_MODEL_ID"),
                              ({"route": "synthetic:other"}, pipeline.ERR_SYNTHETIC_TO_LIVE_SUBSTITUTION_DENIED)):
            with self.subTest(code=code, changes=sorted(changes)):
                self.failed(code, _endpoint, **changes)

    def test_dispatcher_refuses_live_routes_and_mixed_snapshots(self):
        dispatcher = pipeline.Wave1SyntheticRouteDispatcher(daemon_incarnation="b" * 64)
        self.assertEqual(dispatcher.daemon_incarnation, "b" * 64)
        reject = dispatcher.reject_live_route_attachment
        self.failed("INVALID_SNAPSHOT", reject, [], requested_route_kind="live")
        self.failed(pipeline.ERR_SYNTHETIC_TO_LIVE_SUBSTITUTION_DENIED, pipeline._extract_snapshot_route_pins,
                    {"semantics_version": "a", "plan_body": {"semantics_version": "b"}})
        self.failed(pipeline.ERR_WAVE1_LIVE_ROUTE_FORBIDDEN, reject, {"route_kind": "live"},
                    requested_route_kind="live")
        live_plan = SimpleNamespace(route_kind="live", semantics_version="x")
        self.failed(pipeline.ERR_WAVE1_LIVE_ROUTE_FORBIDDEN, dispatcher.verify_dispatch, plan=live_plan, lease=None,
                    binding=SimpleNamespace(route_kind="synthetic"), endpoint=_endpoint(), live_job_incarnation="c" * 64,
                    peer_uid=1000, presented_auth_token_sha256="a" * 64, now_us=1)
        self.failed("INVALID_LEASE", dispatcher._verify_lease_and_incarnations, plan=live_plan,
                    lease=SimpleNamespace(revoked=1), endpoint=_endpoint(), live_job_incarnation="c" * 64,
                    selection_epoch=1, now_us=1)

    def test_nonces_avoid_text_they_wrap(self):
        with unittest.mock.patch.object(pipeline.secrets, "token_hex", side_effect=["ab" * 16, "cd" * 16]):
            _, nonce = pipeline.wrap_untrusted_data("x" + "ab" * 16)
        self.assertEqual(nonce, "cd" * 16)
        with unittest.mock.patch.object(pipeline.secrets, "token_hex", return_value="ab" * 16):
            self.failed("NONCE_GENERATION_FAILED", pipeline.wrap_untrusted_data, "ab" * 16)


PIPE_GATE = "gate_" + "c" * 24


def _gate_row(**changes):
    row = {"item_id": PIPE_GATE, "awakeable_ref": "a" * 64, "resolution_note": None,
           "expected_artifact_digest": "d" * 64, "expected_commit_sha": "b" * 40, "expected_tree_oid": "c" * 40,
           "expected_base_commit_sha": "a" * 40, "expected_repo_id": "repo", "workflow_run_id": "r",
           "lane_key": "main", "step_id": "s", "source_kind": "host_workflow_engine", "kind": "human_gate_async",
           "lane_paused": 1, "status": "resolved", "item_revision": 2, "resolution_decision": "request_changes"}
    row.update(changes)
    return row


def _normal_receipt(**changes):
    detail = {"item_id": PIPE_GATE, "verified_review_pin_v2_sha256": "e" * 64, "verified_artifact_digest": "d" * 64,
              "verified_commit_sha": "b" * 40, "verified_tree_oid": "c" * 40, "verified_base_commit_sha": "a" * 40,
              "verified_repo_id": "repo"}
    detail.update(changes)
    return detail


class PipelineReceiptTests(unittest.TestCase):
    def failed(self, code, call, *args, **kwargs):
        with self.assertRaises(WorkflowError) as raised:
            call(*args, **kwargs)
        self.assertEqual(raised.exception.code, code)

    def test_small_parsers(self):
        self.assertIs(pipeline._parse_store_started_by_role("orchestrator"), Role.ORCHESTRATOR)
        self.failed(pipeline.ERR_UNSUPPORTED_ROLE, pipeline._parse_store_started_by_role, "job")
        self.failed("GATE_HANDOFF_NOTE_INVALID", pipeline._extract_gate_note, {"resolution_note": 1})
        self.assertIsNone(pipeline._parse_audit_detail_dict("{bad"))
        reuse = pipeline._ERR_STEP_INPUT_REUSE_MISMATCH
        nonce = "0" * 32
        prefix = f'<oc-untrusted-data nonce="{nonce}">'
        normalize = pipeline._normalize_nonce_fields
        for wrapped in (prefix + "text", prefix + nonce + "</oc-untrusted-data>"):
            with self.subTest(wrapped=wrapped[-20:]):
                self.failed(reuse, normalize, {"brief": wrapped, "nonce": nonce}, (("brief", "nonce"),), label="x")
        self.failed(reuse, pipeline._parse_json_object_bytes, b"[]", label="x")
        self.failed(reuse, pipeline._assert_logical_payload_match, b'{"a": 1}', b'{"a":1}', nonce_pairs=(), label="x")

    def test_fresh_listing_refuses_a_swapped_directory(self):
        with tempfile.TemporaryDirectory() as scratch:
            fd = os.open(scratch, os.O_RDONLY | os.O_DIRECTORY)
            try:
                real = os.fstat(fd)
                moved = os.stat_result((real.st_mode, real.st_ino + 1, real.st_dev, 1, 0, 0, 0, 0, 0, 0))
                with unittest.mock.patch.object(pipeline.os, "fstat", side_effect=[real, moved]):
                    self.failed(pipeline._ERR_STEP_INPUT_REUSE_MISMATCH, pipeline._list_dir_entries_fresh, fd)
            finally:
                os.close(fd)

    def test_receipt_details_must_match_their_digest_and_linkage(self):
        verify = pipeline._verify_gate_receipt_detail
        invalid = pipeline._ERR_GATE_RECEIPT_INVALID
        args = {"run_id": "r", "lane_key": "main", "prev_step_id": "s", "run_spec_digest": "p" * 64,
                "item_id": PIPE_GATE, "awakeable_ref": "a" * 64, "expected_note_digest": None}
        self.failed(invalid, verify, {"ts_us": 1, "decided_at_us": 2}, expected_receipt_digest="x", **args)
        detail = {"ts_us": 1, "decided_at_us": 1, "workflow_run_id": "other"}
        self.failed(invalid, verify, detail, expected_receipt_digest="0" * 64, **args)
        digest = canonical.domain_sha256(pipeline.RECEIPT_DIGEST_DOMAIN, {"decided_at_us": 1, "workflow_run_id": "other"})
        self.failed(invalid, verify, detail, expected_receipt_digest=digest, **args)

    def test_a_receipt_must_be_found_in_the_audit_log(self):
        rows = [{"id": 1, "entry_hash": "h", "detail_json": "{bad"},
                {"id": 2, "entry_hash": "h", "detail_json": json.dumps({"receipt_digest": "other"})}]
        self.failed(pipeline._ERR_GATE_RECEIPT_INVALID, pipeline._load_verified_gate_receipt_in_conn,
                    _Conn((("audit_log", rows),)), run_id="r", lane_key="main", prev_step_id="s",
                    run_spec_digest="p" * 64, expected_receipt_digest="d" * 64, gate_row=_gate_row(),
                    feedback_note="note")

    def test_normal_receipts_carry_exactly_the_verified_pins(self):
        extract = pipeline._extract_normal_gate_pins_from_receipt
        invalid = pipeline._ERR_GATE_RECEIPT_INVALID
        params = {"repo_id": "repo", "base_commit_sha": "a" * 40}
        for detail, code in ((_normal_receipt(observed_commit_sha="b" * 40), invalid),
                             (_normal_receipt(verified_review_pin_v2_sha256=None), invalid),
                             (_normal_receipt(verified_commit_sha=""), "GATE_HANDOFF_PINS_INCOMPLETE"),
                             (_normal_receipt(verified_tree_oid="f" * 40), invalid)):
            with self.subTest(code=code):
                self.failed(code, extract, detail=detail, gate_row=_gate_row(), params=params, receipt_digest="d" * 64)
        self.failed("GATE_HANDOFF_RUN_PIN_MISMATCH", extract, detail=_normal_receipt(), gate_row=_gate_row(),
                    params={**params, "repo_id": "other"}, receipt_digest="d" * 64)

    def test_anomaly_receipts_carry_only_observed_pins(self):
        extract = pipeline._extract_anomaly_handoff_from_receipt
        self.failed(pipeline._ERR_GATE_RECEIPT_INVALID, extract, detail={"verified_commit_sha": "b" * 40},
                    receipt_digest="d" * 64)
        handoff = extract(detail={"item_id": PIPE_GATE, "observed_commit_sha": "b" * 40}, receipt_digest="d" * 64)
        self.assertEqual(handoff.observed_pins, {"observed_commit_sha": "b" * 40})

    def test_prior_verify_failures_must_match_their_journal_entry(self):
        load = pipeline._load_prior_verify_failure_in_conn
        missing = pipeline._ERR_MISSING_PRIOR_VERIFY
        failing = _evidence(exit_code=1, passed=False)
        doc, _, digest = spool.canonicalize_verify_evidence(failing)

        def event(**payload):
            body = {"outcome_code": "verify_failed", "output_digest": digest, "verify_evidence": doc}
            body.update(payload)
            return _Conn((("workflow_event_log", [{"seq": 3, "entry_hash": "h", "payload_json": json.dumps(body)}]),))

        def call(conn, output_digest=digest):
            return load(conn, run_id="r", lane_key="main", prev_step={"step_id": "s", "output_digest": output_digest},
                        expected_base_commit_sha=SHA_A)

        self.assertEqual(call(event()).handoff.source_verify_exit_code, 1)
        broken = _Conn((("workflow_event_log", [{"seq": 3, "entry_hash": "h", "payload_json": "{bad"}]),))
        for conn, output_digest in ((event(), None), (event(), "x"), (_Conn(), digest), (broken, digest),
                                    (event(outcome_code="verify_passed"), digest), (event(verify_evidence=[]), digest),
                                    (event(verify_evidence={"exit_code": 1}), digest),
                                    (event(output_digest="0" * 64), "0" * 64)):
            with self.subTest(output_digest=output_digest):
                self.failed(missing, call, conn, output_digest)

    def test_predecessors_are_required_and_only_some_hand_off(self):
        load = pipeline._load_predecessor_handoff_in_conn
        args = {"run_id": "r", "lane_key": "main", "successor_step_id": "s2", "step_order": 2,
                "run_spec_digest": "p" * 64, "params": {}}
        self.failed("MISSING_PREDECESSOR_STEP", load, _Conn(), **args)
        plain = {"step_id": "s1", "step_kind": "execute", "status": "completed", "outcome_code": "lane_completed",
                 "output_digest": None}
        self.assertEqual(load(_Conn((("workflow_steps", [plain]),)), **args), (plain, None, None))

    def test_successor_loading_needs_its_run_step_and_parameters(self):
        load = pipeline._load_successor_handoff_in_conn
        args = {"run_id": "r", "lane_key": "main", "successor_step_id": "s2"}
        self.failed("RUN_NOT_FOUND", load, _Conn(), **args)
        run = {"run_parameters_json": "{bad", "started_by_role": "operator", "status": "running", "spec_digest": "p"}
        step = {"step_order": 2, "step_kind": "execute", "status": "pending"}
        self.failed("STEP_NOT_FOUND", load, _Conn((("workflow_runs", [run]),)), **args)
        for params_json in ("{bad", "[]"):
            with self.subTest(params_json=params_json):
                conn = _Conn((("workflow_runs", [{**run, "run_parameters_json": params_json}]),
                              ("workflow_steps", [step])))
                self.failed("RUN_PARAMETERS_JSON_INVALID", load, conn, **args)
        self.failed("INVALID_STORE", pipeline.stage_successor_step_inputs_from_store, store=object(),
                    state_root=Path("/"), run_id="r", lane_key="main", successor_step_id="s2")

    def test_caller_verify_evidence_must_match_the_committed_failure(self):
        check = pipeline._validate_optional_caller_verify_evidence
        failing = _evidence(exit_code=1, passed=False, output_excerpt="failed")
        _, _, digest = spool.canonicalize_verify_evidence(failing)
        committed = pipeline.VerifyFailureHandoff(
            source_verify_step_id="s", source_verify_output_digest=digest, source_verify_exit_code=1,
            source_verify_passed=False, source_base_commit_sha=SHA_A, source_candidate_commit_sha=SHA_B,
            source_candidate_tree_oid=SHA_C, output_excerpt="failed")
        self.assertIsNone(check(failing, committed_handoff=committed, expected_base_commit_sha=SHA_A))
        self.failed("INVALID_VERIFY_PROVENANCE", check, _evidence(provenance="operator"), committed_handoff=committed,
                    expected_base_commit_sha=SHA_A)
        self.failed("INVALID_VERIFY_EVIDENCE", check, _evidence(exit_code=True), committed_handoff=committed,
                    expected_base_commit_sha=SHA_A)

    def test_prior_gate_loading_checks_the_receipt_digest_and_kind(self):
        load = pipeline._load_prior_gate_handoff_in_conn
        conn = _Conn((("human_inbox_items", [_gate_row()]),))
        args = {"run_id": "r", "lane_key": "main", "run_spec_digest": "p" * 64,
                "params": {"repo_id": "repo", "base_commit_sha": "a" * 40}}
        self.failed(pipeline._ERR_MISSING_PRIOR_GATE, load, conn, prev_step={"step_id": "s", "output_digest": None}, **args)
        self.failed(pipeline._ERR_GATE_RECEIPT_INVALID, load, conn, prev_step={"step_id": "s", "output_digest": "x"},
                    **args)
        step = {"step_id": "s", "output_digest": "d" * 64}
        with unittest.mock.patch.object(pipeline, "_load_verified_gate_receipt_in_conn",
                                        return_value=({"pin_anomaly_recovery": "yes"}, 1, "h", "s")):
            self.failed(pipeline._ERR_GATE_RECEIPT_INVALID, load, conn, prev_step=step, **args)
        anomaly = {"pin_anomaly_recovery": True, "item_id": PIPE_GATE, "observed_lane_seq": 4}
        with unittest.mock.patch.object(pipeline, "_load_verified_gate_receipt_in_conn",
                                        return_value=(anomaly, 1, "h", "s")):
            loaded = load(conn, prev_step=step, **args)
        self.assertIsNone(loaded.gate_pins)
        self.assertEqual(loaded.gate_anomaly.observed_pins, {"observed_lane_seq": 4})


class ProbeParserTests(unittest.TestCase):
    def probe_error(self, code, call, *args, **kwargs):
        with self.assertRaises(spool.WorkspaceProbeError) as raised:
            call(*args, **kwargs)
        self.assertTrue(raised.exception.code.startswith(code), raised.exception.code)

    def test_terminal_escapes_are_stripped_in_every_state(self):
        strip = probe._strip_escape_sequences
        for text, expected in (("\x1b\x01cok", "ok"), ("\x1b\x18ok", "ok"), ("\x1bAok", "ok"),
                               ("\x1b[\x01\x18ok", "ok"), ("\x1b]t\x1b\x01\x1b\\ok", "ok"),
                               ("\x1b]t\x1bxok", "ok")):
            with self.subTest(text=text):
                self.assertEqual(strip(text), expected)

    def test_long_output_is_cut_on_a_character_boundary(self):
        text = probe._scrub_and_bound_output(("\u00e9" * 5000).encode(), b"")
        self.assertLessEqual(len(text.encode()), probe.MAX_VERIFY_OUTPUT_BYTES)
        self.assertGreater(len(text.encode()), probe.MAX_VERIFY_OUTPUT_BYTES - 2)

    def test_tree_paths_are_single_safe_and_unique(self):
        validate = probe._validate_tree_relpath
        for relpath, code in (("", "HOSTILE_TREE_PATH"), ("a/", "HOSTILE_TREE_PATH"),
                              ("a\x01", "HOSTILE_TREE_CONTROL_CHAR"), ("a/../b", "HOSTILE_TREE_COMPONENT"),
                              (".GIT/x", "HOSTILE_TREE_COMPONENT")):
            with self.subTest(relpath=relpath):
                self.probe_error(code, validate, relpath, seen_folded=set(), seen_dirs=set())
        self.probe_error("HOSTILE_TREE_DUPLICATE_OR_CLASH", validate, "A", seen_folded={"a"}, seen_dirs=set())
        self.probe_error("HOSTILE_TREE_FILE_DIR_CLASH", validate, "a/b", seen_folded={"a"}, seen_dirs=set())

    def test_ls_tree_records_and_listings(self):
        record = probe._parse_ls_tree_record
        oid = "a" * 40
        for rec, with_size in ((b"100644 blob " + oid.encode(), False), (b"100644 blob \xff\tf", False),
                               (b"100644 blob\tf", False), (b"100644 blob " + oid.encode() + b" x\tf", True)):
            with self.subTest(rec=rec[:20]):
                self.probe_error("MALFORMED_LS_TREE_RECORD", record, rec, with_size=with_size)
        listing = b"100644 blob " + oid.encode() + b"\tsub/a\x00100644 blob " + oid.encode() + b"\tsub/b\x00"
        self.probe_error("PROBE_TREE_FILE_COUNT_EXCEEDED", probe._parse_ls_tree_entries, listing, max_files=1,
                         subpath_prefix=None)
        self.probe_error("HOSTILE_TREE_EMPTY_SUBPATH", probe._parse_ls_tree_entries, listing, max_files=5,
                         subpath_prefix="sub/a")
        self.probe_error("CAT_FILE_TRUNCATED", probe._read_exact_stream, io.BytesIO(b"ab"), 5)

    def test_cat_file_headers_and_framing(self):
        oid = "a" * 40
        extract = probe._extract_single_cat_file_blob

        def proc(stdout):
            return SimpleNamespace(stdin=io.BytesIO(), stdout=io.BytesIO(stdout))

        args = {"mode_s": "100644", "oid_s": oid, "parts": ("f",), "dst_root_fd": -1, "total_bytes": 0,
                "max_bytes": 4}
        self.probe_error("CAT_FILE_PIPE_ERROR", extract, SimpleNamespace(stdin=None, stdout=None), **args)
        mismatch = probe._ERR_CAT_FILE_MISMATCH
        for stdout, code in ((b"\xff\n", mismatch), (b"other blob 1\n", mismatch),
                             (oid.encode() + b" blob x\n", mismatch), (oid.encode() + b" blob 9\n", "PROBE_TREE_SIZE_EXCEEDED"),
                             (oid.encode() + b" blob 1\nzX", "CAT_FILE_FRAMING_ERROR")):
            with self.subTest(stdout=stdout[:12]):
                self.probe_error(code, extract, proc(stdout), **args)


class ProbeProcessTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.cwd = Path(scratch.name)

    def drain(self, script, **limits):
        proc = subprocess.Popen(["/bin/sh", "-c", script], cwd=self.cwd, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.addCleanup(probe._kill_and_reap, proc)
        values = {"max_stdout_bytes": 1024, "max_stderr_bytes": 1024, "timeout_s": 5.0, "overflow_code": "OVER"}
        values.update(limits)
        return probe._drain_bounded_pipes(proc, **values)

    def probe_error(self, code, call, *args, **kwargs):
        with self.assertRaises(spool.WorkspaceProbeError) as raised:
            call(*args, **kwargs)
        self.assertEqual(raised.exception.code, code)

    def test_the_default_runner_captures_both_streams(self):
        rc, out, err = probe._default_verify_runner(("/bin/sh", "-c", "echo out; echo err >&2"), self.cwd, 5)
        self.assertEqual((rc, out, err), (0, b"out\n", b"err\n"))

    def test_stderr_is_truncated_and_slow_processes_time_out(self):
        rc, _, err = self.drain("echo abcdef >&2; echo more >&2", max_stderr_bytes=3)
        self.assertEqual((rc, err), (0, b"abc"))
        self.probe_error("PROBE_TIMEOUT", self.drain, "exec sleep 5", timeout_s=0.3)
        self.probe_error("PROBE_TIMEOUT", self.drain, "exec >&- 2>&-; exec sleep 5", timeout_s=0.5)
        self.probe_error("PROBE_PIPE_ERROR", probe._drain_bounded_pipes, SimpleNamespace(stdout=None, stderr=None),
                         max_stdout_bytes=1, max_stderr_bytes=1, timeout_s=1.0, overflow_code="OVER")

    def test_reaping_tolerates_a_dead_or_stuck_process(self):
        stuck = unittest.mock.Mock(kill=unittest.mock.Mock(side_effect=ProcessLookupError()),
                                   wait=unittest.mock.Mock(side_effect=subprocess.TimeoutExpired("x", 5)))
        self.assertIsNone(probe._kill_and_reap(stuck))

    def test_a_readable_but_empty_pipe_is_skipped(self):
        read_fd, write_fd = os.pipe()
        self.addCleanup(os.close, read_fd)
        self.addCleanup(os.close, write_fd)
        os.set_blocking(read_fd, False)
        selector = SimpleNamespace(select=lambda timeout: [(SimpleNamespace(fd=read_fd, data=True, fileobj=None), 1)])
        out, err, counts = [], [], [0, 0]
        probe._step_pipe_selector(selector, wait_s=0.0, out_chunks=out, err_chunks=err, counts=counts,
                                  max_stdout_bytes=1, max_stderr_bytes=1, proc=None, overflow_code="OVER")
        self.assertEqual((out, counts), ([], [0, 0]))

    def test_git_text_must_be_utf8_and_profiles_known(self):
        with unittest.mock.patch.object(probe, "_run_git_bytes", return_value=b"\xff"):
            self.probe_error("PROBE_GIT_NON_UTF8", probe._run_git_text, self.cwd, "log")
        self.probe_error("UNSUPPORTED_VERIFY_PROFILE", probe.run_base_ref_verify_worktree, self.cwd, "a" * 40,
                         profile="make")


class ProbeGitCopyTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.git = self.root / "git"
        (self.git / "objects" / "ab").mkdir(parents=True)
        (self.git / "objects" / "ab" / ("c" * 38)).write_bytes(b"obj")
        (self.git / "refs" / "heads").mkdir(parents=True)
        (self.git / "refs" / "heads" / "main").write_text("a" * 40 + "\n")
        (self.git / "HEAD").write_text("ref: refs/heads/main\n")

    def fd(self, path):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        return fd

    def probe_error(self, code, call, *args, **kwargs):
        with self.assertRaises(spool.WorkspaceProbeError) as raised:
            call(*args, **kwargs)
        self.assertTrue(raised.exception.code.startswith(code), raised.exception.code)

    def test_file_helpers_are_bounded(self):
        git_fd = self.fd(self.git)
        with unittest.mock.patch.object(probe.os, "write", return_value=0):
            self.probe_error("PROBE_SHORT_WRITE", probe._write_all_fd, 1, b"x")
        read = probe._read_regular_file_at_bounded
        self.probe_error("META", read, git_fd, "absent", max_bytes=1, meta_err_code="META", size_err_code="SIZE")
        (self.git / "empty").write_bytes(b"")
        self.assertEqual(read(git_fd, "empty", max_bytes=0, meta_err_code="META", size_err_code="SIZE"), b"")
        self.probe_error("SIZE", read, self.fd("/proc/self"), "status", max_bytes=0, meta_err_code="META",
                         size_err_code="SIZE")
        with unittest.mock.patch.object(probe, "read_exact_bounded", side_effect=spool.WorkspaceProbeError("BIG")):
            self.probe_error("SIZE", read, git_fd, "HEAD", max_bytes=64, meta_err_code="META", size_err_code="SIZE")
        self.assertEqual(probe._validate_object_format("sha256"), "sha256")
        self.probe_error("INVALID_GIT_OBJECT_FORMAT", probe._validate_object_format, "md5")

    def test_object_copies_refuse_hostile_layouts_and_limits(self):
        copy = probe.copy_verified_git_objects
        self.probe_error(probe._ERR_GIT_OBJECTS_BYTE_LIMIT, copy, self.fd(self.git), self.root / "o1", max_bytes=-1)
        (self.root / "o2").mkdir()
        with self.assertRaises(FileExistsError):
            copy(self.fd(self.git), self.root / "o2")
        (self.git / "objects" / "evil").mkdir()
        self.probe_error("HOSTILE_GIT_OBJECTS_DIR", copy, self.fd(self.git), self.root / "o3")

    def test_symlink_walks_and_lookups_are_bounded(self):
        walk = probe._reject_any_symlink_under
        with unittest.mock.patch.object(probe, "_MAX_DIR_WALK_DEPTH", 0):
            self.probe_error("HOSTILE_GIT_DEPTH", walk, self.fd(self.git))
        with unittest.mock.patch.object(probe, "_MAX_GIT_WALK_ENTRIES", 0):
            self.probe_error("HOSTILE_GIT_ENTRY_LIMIT", walk, self.fd(self.git))
        exists = probe._path_exists_nofollow
        self.assertFalse(exists(self.fd(self.git), ("absent", "x")))
        self.probe_error("HOSTILE_GIT_DIR", exists, self.fd(self.git), ("HEAD", "x"))

    def test_replace_refs_are_refused_wherever_they_appear(self):
        replace_ref = probe._ERR_HOSTILE_GIT_REPLACE_REF
        bare = self.root / "bare"
        bare.mkdir()
        self.assertIsNone(probe._reject_replace_refs_dir(self.fd(bare)))
        (bare / "refs").write_text("not a directory")
        self.probe_error(replace_ref, probe._reject_replace_refs_dir, self.fd(bare))
        packed = self.git / "packed-refs"
        packed.write_text("# pack-refs with: peeled\n" + "a" * 40 + " refs/heads/main\n^" + "b" * 40 + "\n")
        self.assertIn(b"refs/heads/main", probe._reject_packed_replace_refs(self.fd(self.git)))
        packed.write_text("a" * 40 + " refs/replace/" + "b" * 40 + "\n")
        self.probe_error(replace_ref, probe._reject_packed_replace_refs, self.fd(self.git))
        refs = self.git / "refs"
        (refs / "replace").write_text("x")
        (self.root / "out1").mkdir()
        self.probe_error(replace_ref, probe._copy_refs_tree, self.fd(refs), self.fd(self.root / "out1"))
        (refs / "replace").unlink()
        (refs / "link").symlink_to("heads")
        (self.root / "out2").mkdir()
        self.probe_error(probe._ERR_HOSTILE_GIT_SYMLINK, probe._copy_refs_tree, self.fd(refs),
                         self.fd(self.root / "out2"))

    def test_ref_copies_are_bounded(self):
        copy_one = probe._copy_single_ref_file
        heads = self.fd(self.git / "refs" / "heads")
        self.probe_error("PROBE_GIT_REFS_LIMIT", copy_one, heads, self.fd(self.root), "main",
                         [probe._MAX_GIT_REF_FILES, 0])
        self.probe_error("PROBE_GIT_REFS_LIMIT", copy_one, heads, self.fd(self.root), "main",
                         [0, probe._MAX_GIT_REF_BYTES])
        with unittest.mock.patch.object(probe, "_MAX_DIR_WALK_DEPTH", -1):
            self.probe_error("HOSTILE_GIT_DEPTH", probe._copy_refs_tree, self.fd(self.git / "refs"), self.fd(self.root))

    def test_head_and_refs_copy_carries_packed_refs_and_closes_on_failure(self):
        dst = self.root / "clean"
        dst.mkdir()
        probe._copy_verified_head_and_refs(self.fd(self.git), self.fd(dst), b"packed\n")
        self.assertEqual((dst / "packed-refs").read_bytes(), b"packed\n")
        real_open = probe._open_dir_at_nofollow
        for failing in ("CLEAN_GIT_REFS",):
            def open_or_fail(parent, name, *, err_code, failing=failing):
                if err_code == failing:
                    raise spool.WorkspaceProbeError(failing, "refused")
                return real_open(parent, name, err_code=err_code)

            for target, call in ((self.root / "clean2", probe._copy_verified_head_and_refs),):
                target.mkdir()
                with unittest.mock.patch.object(probe, "_open_dir_at_nofollow", side_effect=open_or_fail):
                    self.probe_error(failing, call, self.fd(self.git), self.fd(target), None)
                    out = self.root / "refs-out"
                    out.mkdir()
                    self.probe_error(failing, probe._copy_refs_subdir, self.fd(self.git / "refs"), self.fd(out),
                                     "heads", "heads", 0, [0, 0])


class ProbeContainerTests(unittest.TestCase):
    def probe_error(self, code, call, *args, **kwargs):
        with self.assertRaises(spool.WorkspaceProbeError) as raised:
            call(*args, **kwargs)
        self.assertEqual(raised.exception.code, code)

    def test_other_containers_must_not_reach_the_worktree(self):
        unprovable, writer = probe.ERR_LANE_PROBE_FENCE_UNPROVABLE, probe.ERR_WORKTREE_REPLACEMENT_WRITER_DETECTED
        with unittest.mock.patch.object(probe.Path, "resolve", side_effect=RuntimeError("loop")):
            self.probe_error(unprovable, probe._resolve_path_strict_fail_closed, Path("/x"))
        check = probe._check_container_worktree_overlap

        def entry(container_id="c" * 64, labels=None, sources=()):
            return probe.ObservedContainerMount(container_id=container_id, labels=labels or {}, mount_sources=sources)

        self.probe_error(writer, check, entry(labels={probe._LABEL_WORKTREE_ID: "wt"}), worktree_id="wt",
                         wt_canonical=Path("/srv/wt"))
        self.assertIsNone(check(entry(sources=("", "/srv/other", "/opt")), worktree_id="wt",
                                wt_canonical=Path("/srv/wt")))
        port = unittest.mock.Mock(list_all_containers=unittest.mock.Mock(side_effect=RuntimeError("podman down")))
        self.probe_error(unprovable, probe.assert_no_other_containers_on_worktree, port=port, worktree_id="wt",
                         verified_worktree_host_path=Path("/srv/wt"), allowed_quiesced_container_id="a" * 64)
        port = unittest.mock.Mock(list_all_containers=unittest.mock.Mock(
            return_value=[entry("a" * 64, sources=("/srv/wt",)), entry(sources=("/srv/other",))]))
        self.assertIsNone(probe.assert_no_other_containers_on_worktree(
            port=port, worktree_id="wt", verified_worktree_host_path=Path("/srv/wt"),
            allowed_quiesced_container_id="a" * 64))
        self.assertIsNone(probe._assert_outside_forbidden_roots(Path("/srv/wt"), (Path("/sandbox"), Path("/opt/x"))))


class ProbeTreeAndSnapshotTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)

    def probe_error(self, code, call, *args, **kwargs):
        with self.assertRaises(spool.WorkspaceProbeError) as raised:
            call(*args, **kwargs)
        self.assertEqual(raised.exception.code, code)

    def fd(self, path):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        return fd

    def test_directory_walks_refuse_depth_and_symlinks(self):
        self.probe_error("NO_DIR", probe._open_dir_nofollow, self.root / "absent", err_code="NO_DIR")
        unlink = probe._unlink_tree_nofollow
        self.probe_error("PROBE_TREE_DEPTH_EXCEEDED", unlink, self.fd(self.root), "x", depth=probe._MAX_DIR_WALK_DEPTH + 1)
        self.assertIsNone(unlink(self.fd(self.root), "absent"))
        (self.root / "link").symlink_to("absent")
        self.probe_error("HOSTILE_TREE_SYMLINK", unlink, self.fd(self.root), "link")
        strip = probe._strip_configs_in_dir
        self.probe_error("PROBE_TREE_DEPTH_EXCEEDED", strip, self.fd(self.root), rel_prefix="", removed=[],
                         depth=probe._MAX_DIR_WALK_DEPTH + 1)
        self.probe_error("HOSTILE_TREE_SYMLINK", strip, self.fd(self.root), rel_prefix="", removed=[])

    def test_probe_arguments_and_stderr_bounds(self):
        fence = SimpleNamespace(verified_worktree_host_path=Path("/srv/wt"))
        with unittest.mock.patch.object(probe, "IMAGE_ID_RE", SimpleNamespace(match=lambda _v: True)), \
                unittest.mock.patch.object(probe, "_MCS_LEVEL_RE", SimpleNamespace(match=lambda _v: True)):
            self.probe_error("INVALID_PROBE_ARGS", probe.build_probe_podman_argv, fence=fence, mcs_level="s0",
                             pinned_image_id="sha256:x", timeout_s=1, memory_mb=64, pids_limit=8,
                             probe_script="print(1)", probe_args=("a\x00",))
        err, counts = [], [0, 3]
        probe._record_pipe_chunk(is_stdout=False, chunk=b"more", out_chunks=[], err_chunks=err, counts=counts,
                                 max_stdout_bytes=1, max_stderr_bytes=3, proc=None, overflow_code="OVER")
        self.assertEqual((err, counts), ([], [0, 3]))
        port = unittest.mock.Mock(list_all_containers=unittest.mock.Mock(side_effect=spool.WorkspaceProbeError("LIST")))
        self.probe_error("LIST", probe.assert_no_other_containers_on_worktree, port=port, worktree_id="wt",
                         verified_worktree_host_path=Path("/srv/wt"), allowed_quiesced_container_id="a" * 64)

    def snapshot_patches(self, oids, texts=("",)):
        clean = self.root / "clean-git"
        return (unittest.mock.patch.object(probe, "build_clean_git_dir", return_value=clean),
                unittest.mock.patch.object(probe, "_git_rev_parse_oid", side_effect=list(oids)),
                unittest.mock.patch.object(probe, "_run_git_text", side_effect=list(texts)))

    def test_snapshots_and_verifies_check_the_base_commit(self):
        base = "a" * 40
        for call, kwargs in ((probe.probe_snapshot_worktree, {}), (probe.run_base_ref_verify_worktree, {})):
            build, rev_parse, git_text = self.snapshot_patches(["c" * 40, "d" * 40, "b" * 40])
            with self.subTest(call=call.__name__), build, rev_parse, git_text:
                self.probe_error("BASE_COMMIT_OID_MISMATCH", call, self.root, base, **kwargs)
        build, rev_parse, git_text = self.snapshot_patches(["c" * 40, "d" * 40, base], ["", "many"])
        with build, rev_parse, git_text:
            self.probe_error("PROBE_COMMIT_COUNT_EXCEEDED", probe.probe_snapshot_worktree, self.root, base)

    def test_tree_extraction_reports_a_failed_cat_file(self):
        with unittest.mock.patch.object(probe, "_run_git_bytes", return_value=b""):
            self.probe_error("CAT_FILE_FAILED", probe.extract_tree_raw, self.root / "no-git", "a" * 40,
                             self.root / "out")
        with unittest.mock.patch.object(probe, "_run_git_bytes", return_value=b"100644 blob " + b"a" * 40 + b"\tf\x00"), \
                unittest.mock.patch.object(probe, "_extract_single_cat_file_blob",
                                           side_effect=spool.WorkspaceProbeError("CAT_FILE_FRAMING_ERROR")):
            self.probe_error("CAT_FILE_FRAMING_ERROR", probe.extract_tree_raw, self.root / "no-git", "a" * 40,
                             self.root / "out2")


ESCAPE_CORPUS = ("\x1b\x01xok", "\x1b\x18ok", "\x1b\x9bmok", "\x1bPdata\x1b\\ok", "\x1b ok", "\x1bAok",
                 "\x1b[\x01\x18ok", "\x1b[\x9bmok", "\x1b]t\x1b\x01\x1b\\ok", "\x1b]t\x1bxok", "\x1b]t\x07ok",
                 "\x9dt\x9cok", "\x1b]t\x1b\x18ok", "\x1bX\x18ok")


class InboxHelperTests(unittest.TestCase):
    def resolve_error(self, code, call, *args, **kwargs):
        with self.assertRaises(inbox.InboxResolveError) as raised:
            call(*args, **kwargs)
        self.assertEqual(raised.exception.code, code)

    def test_notes_refuse_control_zero_width_and_oversize_text(self):
        self.assertFalse(inbox._safe_str_equal(1, "1"))
        self.assertTrue(canonical.has_forbidden_text("\x01"))
        self.assertTrue(canonical.has_forbidden_text("\u200b"))
        self.assertTrue(canonical.has_forbidden_text("\U000e0100"))
        self.assertTrue(canonical.has_forbidden_text("\u2800"))
        self.resolve_error(inbox.ERR_INVALID_NOTE, inbox.validate_resolution_note, 1)
        self.resolve_error(inbox.ERR_INVALID_NOTE, inbox.validate_resolution_note, "bad\U000e0100note")
        self.resolve_error(inbox.ERR_INVALID_NOTE, inbox.validate_resolution_note, "bad\u2800note")
        self.resolve_error(inbox.ERR_INVALID_NOTE, inbox.validate_resolution_note, "a\u200db")
        self.resolve_error(inbox.ERR_INVALID_NOTE, inbox.validate_resolution_note, "\U0001f3f3\ufe0f\u200da")
        self.assertEqual(
            inbox.validate_resolution_note("  \U0001f3f3\ufe0f\u200d\U0001f308 می\u200cخواهم  "),
            "  \U0001f3f3\ufe0f\u200d\U0001f308 می\u200cخواهم  ",
        )
        self.resolve_error(inbox.ERR_INVALID_NOTE, inbox.validate_resolution_note, "\u00e9" * 1500)

    def test_canonical_unicode_policy_sanitise_tracking_and_idempotency(self):
        # Verify contextual joiners, closed 8-base FE0F+200D, and replacement/strip idempotency.
        valid = (
            "می\u200cخواهم",
            "\U0001f468\u200d\U0001f469\u200d\U0001f467",
            "\u26a0\ufe0f ok",
            "\u2764\ufe0f",
            "\U0001f3f3\ufe0f\u200d\U0001f308",
            "\U0001f469\u200d\u2764\ufe0f\u200d\U0001f468",
            "ok\u0600\u06dd\u070f\u0890\u08e2\U000110bd\U000110cdok",
        )
        for sample in valid:
            self.assertIsNone(canonical.first_forbidden_codepoint(sample))
            self.assertFalse(canonical.has_forbidden_text(sample))
            self.assertEqual(canonical.sanitise_authored_text(sample), sample)
            self.assertEqual(canonical.sanitise_authored_text(sample, replacement=""), sample)
            self.assertEqual(canonical.check_no_control_or_bidi(sample), sample)

        # CRLF normalization in multiline mode only.
        self.assertEqual(
            canonical.sanitise_authored_text("a\r\nb\rc\td", allow_newlines=True),
            "a\nb\ufffdc\td",
        )
        self.assertEqual(
            canonical.sanitise_authored_text("a\r\nb\td", allow_newlines=False),
            "a\ufffd\ufffdb\ufffdd",
        )
        self.assertEqual(
            canonical.sanitise_authored_text("a\r\nb\rc\td", allow_newlines=True, replacement=""),
            "a\nbc\td",
        )

        # Adversarial inputs: rejected joiners, failed 8-base tail, newly added ranges, idempotency.
        adversarial = (
            ("a\u200db", "a\ufffdb", "ab"),
            ("a\ufe0fb", "a\ufffdb", "ab"),
            ("\u26a0\ufe0f\u200d\U0001f308", "\u26a0\ufffd\ufffd\U0001f308", "\u26a0\U0001f308"),
            ("\U0001f3f3\ufe0f\u200da", "\U0001f3f3\ufffd\ufffda", "\U0001f3f3a"),
            ("\U0001f3f3\ufe0f\u200d", "\U0001f3f3\ufffd\ufffd", "\U0001f3f3"),
            ("\U0001f3f3\ufe0e\u200d\U0001f308", "\U0001f3f3\ufffd\ufffd\U0001f308", "\U0001f3f3\U0001f308"),
            ("\U0001f3f3\ufe0f\u200c\U0001f308", "\U0001f3f3\ufffd\ufffd\U0001f308", "\U0001f3f3\U0001f308"),
            ("keep\ufe0e\ufe0f", "keep\ufffd\ufffd", "keep"),
            ("\u0645\u200c\u200b\u062e", "\u0645\ufffd\ufffd\u062e", "\u0645\u062e"),
            ("\U0001f468\ufe0f\u200b\u200d\U0001f469", "\U0001f468\ufe0f\ufffd\ufffd\U0001f469", "\U0001f468\ufe0f\U0001f469"),
            ("x\U000e0100\u2800\ufdd0\U00013430\u180b\U0010ffffy", "x\ufffd\ufffd\ufffd\ufffd\ufffd\ufffdy", "xy"),
        )
        for raw, expected_rep, expected_strip in adversarial:
            self.assertTrue(canonical.has_forbidden_text(raw), repr(raw))
            rep1 = canonical.sanitise_authored_text(raw, replacement="\ufffd")
            self.assertEqual(rep1, expected_rep, repr(raw))
            self.assertEqual(canonical.sanitise_authored_text(rep1, replacement="\ufffd"), rep1)
            self.assertFalse(canonical.has_forbidden_text(rep1), repr(rep1))
            strip1 = canonical.sanitise_authored_text(raw, replacement="")
            self.assertEqual(strip1, expected_strip, repr(raw))
            self.assertEqual(canonical.sanitise_authored_text(strip1, replacement=""), strip1)
            self.assertFalse(canonical.has_forbidden_text(strip1), repr(strip1))

        # Tracked filtering preserves slice bounds for in-bounds and past-end indices.
        cleaned, lo, hi = canonical.filter_authored_text_tracked(
            "\U000e0100ab\u2800cd\U0001f3f3\ufe0f\u200d\U0001f308", 1, 6
        )
        self.assertEqual(cleaned, "abcd\U0001f3f3\ufe0f\u200d\U0001f308")
        self.assertEqual(cleaned[lo:hi], "abcd")
        cleaned2, lo2, hi2 = canonical.filter_authored_text_tracked("a\u2800b", 99, 100)
        self.assertEqual((cleaned2, lo2, hi2), ("ab", 2, 2))
        cleaned3, lo3, hi3 = inbox._scrub_multiline_tracked("\x1b[31mhi\U000e0100\x1b[0m", 0, 99)
        self.assertEqual((cleaned3, lo3, hi3), ("hi", 0, 2))
        self.assertEqual(inbox._scrub_multiline_text("\x1b[31m\U000e0100\U0001f3f3\ufe0f\u200d\U0001f308"), "\U0001f3f3\ufe0f\u200d\U0001f308")
        self.assertEqual(inbox._scrub_single_line_text("a\n\U000e0100b\u2800c"), "a bc")

    def test_both_escape_strippers_agree_in_every_state(self):
        for text in ESCAPE_CORPUS:
            with self.subTest(text=text):
                stripped = inbox._strip_escape_sequences(text)
                self.assertEqual(stripped, probe._strip_escape_sequences(text))
                self.assertNotIn("\x1b", stripped)
                self.assertTrue(stripped.endswith("k"))

    def test_evidence_values_are_bounded_and_keys_cleaned(self):
        sanitize = inbox._sanitize_evidence_value
        self.assertEqual(sanitize("x", depth=inbox._MAX_EVIDENCE_SANITIZE_DEPTH), inbox.REDACTED_MARKER)
        self.assertIsNone(sanitize(float("inf")))
        self.assertEqual(sanitize([1, "a"]), [1, "a"])
        self.assertEqual(sanitize(object()), inbox.REDACTED_MARKER)
        self.assertEqual(sanitize({1: "x", "\x01 ": "y"}), {})

    def test_redaction_tracks_bounds_at_both_ends(self):
        text, lo, hi = inbox._apply_redact_rule_tracked("abXab", 0, 5, re.compile("ab"), lambda _m: "--")
        self.assertEqual((text, lo, hi), ("--X--", 0, 5))

    def test_ledgers_and_limiters_stay_bounded(self):
        ledger = inbox.EvidenceCoverageLedger()
        self.assertFalse(ledger.has_full_coverage(session_id="s", session_generation=1, item_id="i", item_revision=1,
                                                  artifact_digest="d", total_pages=0))
        limiter = inbox._RejectedAuditLimiter()
        with unittest.mock.patch.object(inbox, "_REJECT_AUDIT_MAX_KEYS", 1):
            self.assertTrue(limiter.allow(("s1", "i", "r"), 0))
            self.assertFalse(limiter.allow(("s2", "i", "r"), 1))
            # Once the only entry is outside the window it is pruned and the table has room again.
            self.assertTrue(limiter.allow(("s3", "i", "r"), inbox._REJECT_AUDIT_WINDOW_US * 2))
        self.resolve_error(inbox.ERR_UNAUTHORIZED, inbox._require_operator_actor, Principal(Role.JOB, "job-1"))

    def test_row_parsers_fail_closed(self):
        for parse in (inbox._safe_parse_json_object, inbox._safe_parse_json_list):
            self.assertIsNone(parse(1))
            self.assertIsNone(parse("{bad"))
        self.assertEqual(inbox._extract_action_ids("{bad"), ())
        self.assertEqual(inbox._extract_action_ids(json.dumps([1, {"action_id": "approve"}])), ("approve",))
        self.assertIsNone(inbox._derive_row_gate_kind({"kind": "advisory"}, schema_mode="wave1b"))
        self.assertIsNone(inbox._derive_row_gate_kind({"gate_kind": "other"}, schema_mode="wave1c"))
        good = {"expected_repo_id": "repo", "expected_base_commit_sha": "a" * 40, "expected_commit_sha": "b" * 40,
                "expected_tree_oid": "c" * 40, "diff_digest": "d" * 64, "expected_artifact_digest": "e" * 64,
                "expected_lane_seq": 1}
        self.assertTrue(inbox._validate_stored_pin_inputs(good))
        for changes in ({"expected_commit_sha": 1}, {"expected_commit_sha": "x"}, {"diff_digest": 1},
                        {"diff_digest": "x"}):
            with self.subTest(changes=changes):
                self.assertFalse(inbox._validate_stored_pin_inputs({**good, **changes}))


AW_REF = "f" * 64


class InboxClassificationTests(unittest.TestCase):
    def item(self, **changes):
        row = {"item_id": "gate_" + "1" * 24, "title": "T", "summary_md": "S", "evidence_json": "{}",
               "workflow_run_id": "r", "review_pin_v2_sha256": "p" * 64}
        row.update(changes)
        return row

    def test_pin_state_is_an_anomaly_whenever_inputs_are_unusable(self):
        classify = inbox.classify_pin_state
        actions = ("actions_json", [{"actions_json": "[]"}])
        self.assertEqual(classify(_Conn(), self.item()).anomaly_reason, "malformed_item_metadata")
        self.assertEqual(classify(_Conn((actions,)), self.item(evidence_json="{bad")).anomaly_reason,
                         "malformed_item_metadata")
        self.assertEqual(classify(_Conn((actions,)), self.item(evidence_json='{"pin_anomaly": true}')).anomaly_reason,
                         "review_pin_mismatch")
        content = canonical.compute_content_digest("T", "S", "{}", "[]")
        row = self.item(content_digest=content, expected_repo_id="repo", expected_base_commit_sha="a" * 40,
                        expected_commit_sha="b" * 40, expected_tree_oid="c" * 40, diff_digest="d" * 64,
                        expected_artifact_digest="e" * 64, expected_lane_seq=1)
        with unittest.mock.patch.object(inbox, "_compute_row_pin_v2", side_effect=KeyError("x")):
            result = inbox._classify_pin_v2_against_run(row, actions_json="[]", recomputed_content=content,
                                                        parsed_evidence={}, parsed_actions=[], spec_digest="s",
                                                        plan_digest="p")
        self.assertEqual(result.anomaly_reason, "malformed_pin_input")

    def test_row_authority_depends_on_audience_and_origin(self):
        allowed = inbox._row_is_authorized_for_actor
        job = Principal(Role.JOB, "job-1")
        self.assertFalse(allowed(_Conn(), {"kind": "human_gate_async", "audience_role": "operator_only"}, job,
                                 schema_mode="wave1c"))
        self.assertFalse(allowed(_Conn(), {"kind": "advisory"}, job, schema_mode="wave1c"))
        self.assertFalse(allowed(_Conn(), {"awakeable_ref": 7}, OPERATOR, schema_mode="wave1b"))
        self.assertFalse(allowed(_Conn(), {"awakeable_ref": AW_REF}, OPERATOR, schema_mode="wave1b"))
        origin = inbox._load_origin_bound_anomaly_gate_step
        self.assertIsNone(origin(_Conn(), {"awakeable_ref": 7, "item_id": "i"}, schema_mode="wave1c"))
        aw = {"item_id": "i", "consumed_at_us": None, "invalidated_at_us": None, "allowed_resolver_role": "OPERATOR_ONLY",
              "run_id": "r", "step_id": "Not A Step"}
        self.assertIsNone(origin(_Conn((("workflow_awakeables", [aw]),)), {"awakeable_ref": AW_REF, "item_id": "i"},
                                 schema_mode="wave1c"))

    def test_anomaly_actions_need_a_sound_step_snapshot_and_plan(self):
        derive = inbox.derive_anomaly_actions
        row = {"awakeable_ref": AW_REF, "item_id": "i"}
        run = {"workflow_id": "w", "spec_digest": "s", "workflow_plan_digest": "p", "route_kind": "synthetic",
               "semantics_version": "v", "autonomy": "a"}
        with unittest.mock.patch.object(inbox, "_load_origin_bound_anomaly_gate_step", return_value=("r", "main.s3")):
            self.assertEqual(derive(_Conn((("workflow_runs", [run]),)), row), [])
            steps = ("workflow_steps", [{"state_name": "gate"}])
            self.assertEqual(derive(_Conn((("workflow_runs", [run]), steps)), row), [])
            snap = ("workflow_spec_snapshots", [{"plan_json": "{}"}])
            with unittest.mock.patch.object(inbox, "require_snapshot_integrity", return_value={"plan_body": []}):
                self.assertEqual(derive(_Conn((("workflow_runs", [run]), steps, snap)), row), [])
        body = {"states": [{"name": "gate", "shape": "human_gate_async", "actions": ["reject"]}],
                "transitions": [{"src": "gate", "when": "gate_approve", "dst": "done"}, "not a mapping"]}
        self.assertEqual(inbox._derive_reject_action_from_plan_body(body, "gate"), [])
        rework = {"states": [{"name": "gate", "shape": "human_gate_async", "actions": ["reject"]},
                             {"name": "lane", "shape": "ship_lane"}],
                  "transitions": [{"src": "gate", "when": "gate_reject", "dst": "lane"}]}
        self.assertEqual(inbox._derive_reject_action_from_plan_body(rework, "gate"), [])


INBOX_ITEM = "gate_" + "2" * 24


def _gate_request(**changes):
    values = {"run_id": "r", "lane_key": "main", "step_id": "main.s3", "expected_lane_seq": 1, "item_id": INBOX_ITEM,
              "title": "Review", "summary_md": "Summary", "evidence": {}, "actions": ("approve", "reject"),
              "spool": None, "gate_ttl_us": 1, "gate_kind": "decision"}
    values.update(changes)
    return inbox.GatePostRequest(**values)


def _spool_record(**changes):
    values = {"spool_relpath": f"gates/{INBOX_ITEM}", "repo_id": "repo", "base_commit_sha": "a" * 40,
              "commit_sha": "b" * 40, "tree_oid": "c" * 40, "diff_digest": "d" * 64, "diff_size_bytes": 10,
              "total_pages": 1, "artifact_digest": "e" * 64, "verify_evidence_digest": "f" * 64,
              "diff_too_large_for_dashboard": False}
    values.update(changes)
    return spool.SpoolPinRecord(**values)


class InboxGatePostTests(unittest.TestCase):
    def post_error(self, code, req):
        with self.assertRaises(inbox.GatePostError) as raised:
            inbox._validate_gate_post_request(req, 1)
        self.assertEqual(raised.exception.code, code)

    def test_gate_requests_are_validated_before_any_write(self):
        large = {"blob": "x" * (inbox.MAX_EVIDENCE_BYTES + 1)}
        for changes, code in (({"title": "t" * 201}, "GATE_TEXT_EXCEEDS_BOUND"),
                              ({"replacement_seq": 1}, "INVALID_REPLACEMENT_CHAIN"),
                              ({"gate_kind": "vote"}, "INVALID_GATE_KIND"),
                              ({"allowed_resolver_role": "ANYONE"}, "INVALID_RESOLVER_ROLE"),
                              ({"on_timeout": "ignore"}, "INVALID_ON_TIMEOUT"),
                              ({"severity": "urgent"}, "INVALID_SEVERITY"),
                              ({"spool": _spool_record()}, "DECISION_GATE_FORBIDS_SPOOL"),
                              ({"evidence": large}, "GATE_EVIDENCE_EXCEEDS_BOUND"),
                              ({"gate_kind": "code_review"}, "CODE_REVIEW_REQUIRES_SPOOL"),
                              ({"gate_kind": "code_review", "spool": _spool_record(), "evidence": large},
                               "GATE_EVIDENCE_EXCEEDS_BOUND"),
                              ({"gate_kind": "code_review", "spool": _spool_record(total_pages=0)},
                               spool.ERR_EMPTY_DIFF_NO_CHANGES)):
            with self.subTest(code=code, changes=sorted(changes)):
                self.post_error(code, _gate_request(**changes))
        self.assertIsNone(inbox._close_spool_precheck(None))
        inbox._close_fds(1 << 20)

    def test_rows_project_by_kind_and_status(self):
        project = inbox.project_inbox_row_in_conn
        self.assertIsNone(project(_Conn(), {"status": "lost"}))
        self.assertIsNone(project(_Conn(), {"status": "open", "kind": "human_gate_async"}))
        advisory = {"item_id": "adv-1", "item_revision": 1, "status": "open", "kind": "advisory", "title": "T",
                    "summary_md": "S", "evidence_json": "{bad", "severity": "low", "priority_rank": 50,
                    "owner_scope": "operator", "source_kind": "orchestrator_advisory", "source_label": "built-in",
                    "source_id": "o", "lane_paused": 0, "snooze_until_us": None,
                    "created_at_us": 1, "updated_at_us": 1, "workflow_run_id": None, "lane_key": None,
                    "step_id": None, "content_digest": "c", "review_pin_v2_sha256": "p", "expected_lane_seq": None}
        projected = project(_Conn((("actions_json", [{"actions_json": '[{"action_id": "dismiss"}]'}]),)), advisory)
        self.assertEqual(projected["item_id"], "adv-1")


class InboxResolveValidationTests(unittest.TestCase):
    def resolve_error(self, code, cmd):
        with self.assertRaises(inbox.InboxResolveError) as raised:
            inbox._validate_resolve_command(cmd)
        self.assertEqual(raised.exception.code, code)

    def test_resolve_commands_are_validated_by_pin_kind(self):
        command = inbox.InboxResolveCommand
        code_review = inbox.CodeReviewPinAssertion(
            displayed_item_revision=1, displayed_content_digest="c", expected_lane_seq=1, expected_repo_id=1,
            expected_base_commit_sha="a", expected_commit_sha="b", expected_tree_oid="t", expected_artifact_digest="d",
            review_pin_v2_sha256="p")
        decision = inbox.DecisionPinAssertion(displayed_item_revision=1, displayed_content_digest=7, expected_lane_seq=1)
        anomaly = inbox.AnomalyPinAssertion(displayed_item_revision=1, displayed_content_digest="c", pin_state="normal")
        for cmd, code in (("not a command", "INVALID_RESOLVE_COMMAND"),
                          (command("i", " ", "approve", decision), inbox.ERR_UNAUTHORIZED),
                          (command("i", "run:r", "", decision), inbox.ERR_INVALID_ACTION_FOR_REVISION),
                          (command("i", "run:r", "approve", code_review), inbox.ERR_TARGET_CHANGED),
                          (command("i", "run:r", "approve", decision), inbox.ERR_TARGET_CHANGED),
                          (command("i", "run:r", "reject", anomaly), inbox.ERR_TARGET_CHANGED),
                          (command("i", "run:r", "reject", object()), inbox.ERR_TARGET_CHANGED)):
            with self.subTest(code=code, cmd=type(getattr(cmd, "pins", cmd)).__name__):
                self.resolve_error(code, cmd)

    def test_actors_without_the_operator_audience_list_nothing(self):
        job = Principal(Role.JOB, "job-1")
        for mode in ("wave1c", "wave1b"):
            sql, _ = inbox._build_list_items_query("run:r", None, None, 10, actor=job, schema_mode=mode)
            self.assertIn("1 = 0", sql)
        self.assertFalse(inbox._row_is_authorized_for_actor(_Conn(), {}, job, schema_mode="wave1b"))

    def test_advisory_actions_are_read_only_while_open_and_parseable(self):
        project = inbox._project_decision_or_advisory_row
        row = {"item_id": "adv-1", "item_revision": 1, "status": "resolved", "kind": "advisory", "title": "T",
               "summary_md": "S", "evidence_json": "{}", "severity": "low", "priority_rank": 50, "owner_scope": "o",
               "source_kind": "orchestrator_advisory", "source_id": "o", "source_label": "built-in", "lane_paused": 0,
               "workflow_run_id": None, "lane_key": None, "step_id": None, "expected_lane_seq": None,
               "content_digest": "c", "snooze_until_us": None, "created_at_us": 1, "updated_at_us": 1}
        self.assertEqual(project(_Conn(), row, wire_status="resolved", gate_kind=None)["actions"], [])
        open_row = {**row, "status": "open"}
        self.assertEqual(project(_Conn(), open_row, wire_status="open", gate_kind=None)["actions"], [])
        bad = _Conn((("actions_json", [{"actions_json": "{bad"}]),))
        self.assertEqual(project(bad, open_row, wire_status="open", gate_kind=None)["actions"], [])
        text, _, _ = inbox._scrub_multiline_tracked("\x1b]t\x1bxok", 0, 5)
        self.assertEqual(text, "ok")


def _decision_pins(**changes):
    values = {"displayed_item_revision": 1, "displayed_content_digest": "c", "expected_lane_seq": 1}
    values.update(changes)
    return inbox.DecisionPinAssertion(**values)


def _review_pins(**changes):
    values = {"displayed_item_revision": 1, "displayed_content_digest": "c", "expected_lane_seq": 1,
              "expected_repo_id": "repo", "expected_base_commit_sha": "a" * 40, "expected_commit_sha": "b" * 40,
              "expected_tree_oid": "c" * 40, "expected_artifact_digest": "d" * 64, "review_pin_v2_sha256": "e" * 64}
    values.update(changes)
    return inbox.CodeReviewPinAssertion(**values)


def _resolve(pins, action="approve"):
    return inbox.InboxResolveCommand(item_id=INBOX_ITEM, owner_scope="run:r", action_id=action, pins=pins)


class InboxResolveGuardTests(unittest.TestCase):
    def rejected(self, detail, call, *args, **kwargs):
        with self.assertRaises(inbox._ResolveReject) as raised:
            call(*args, **kwargs)
        self.assertEqual(raised.exception.detail_code, detail)

    def test_awakeable_run_and_kind_preconditions(self):
        rows = inbox._check_awakeable_rows_1_to_3_in_tx
        self.rejected("awakeable_ref_missing", rows, _Conn(), actor=OPERATOR, item={}, schema_mode="wave1c",
                      is_anomaly=False, decision_now_us=1)
        aw = {"allowed_resolver_role": "OPERATOR_ONLY", "item_id": INBOX_ITEM, "run_id": "other", "lane_key": "main",
              "step_id": "main.s3"}
        item = {"awakeable_ref": AW_REF, "item_id": INBOX_ITEM, "workflow_run_id": "r", "lane_key": "main",
                "step_id": "main.s3"}
        self.rejected("awakeable_item_coordinate_mismatch", rows, _Conn((("workflow_awakeables", [aw]),)),
                      actor=OPERATOR, item=item, schema_mode="wave1c", is_anomaly=False, decision_now_us=1)
        self.rejected("run_missing", inbox._check_rows_4_to_5_in_tx, _Conn(), {"run_id": "r"})
        self.rejected("not_resolvable_gate", inbox._check_resolve_gate_kind_shape, {"gate_kind": None},
                      _resolve(_decision_pins()), schema_mode="wave1c")
        classify = inbox._classify_and_authorize_in_tx
        for mode, actor, detail in (("invalid", OPERATOR, "invalid_inbox_schema"),
                                    ("wave1b", Principal(Role.JOB, "job-1"), "interim_operator_required")):
            with self.subTest(mode=mode), unittest.mock.patch.object(inbox, "detect_inbox_schema_mode",
                                                                     return_value=mode):
                self.rejected(detail, classify, _Conn(), actor=actor, cmd=_resolve(_decision_pins()))

    def test_click_bindings_must_echo_the_live_item(self):
        target = SimpleNamespace(classification=None, item={}, schema_mode="wave1c")
        self.rejected("invalid_anomaly_binding", inbox._check_anomaly_click_binding_in_tx, _Conn(), target,
                      _resolve(_decision_pins()), live_rev=1)
        decision = inbox._check_decision_click_binding_in_tx
        item = {"item_id": INBOX_ITEM, "title": "T", "summary_md": "S", "evidence_json": "{}", "expected_lane_seq": 2}
        self.rejected("invalid_decision_binding", decision, _Conn(), item, _resolve(_review_pins()), live_rev=1)
        self.rejected("actions_json_missing", decision, _Conn(), item, _resolve(_decision_pins()), live_rev=1)
        actions = _Conn((("actions_json", [{"actions_json": "[]"}]),))
        content = canonical.compute_content_digest("T", "S", "{}", "[]")
        self.rejected("decision_revision_or_digest_mismatch", decision, actions, {**item, "content_digest": content},
                      _resolve(_decision_pins()), live_rev=1)
        self.rejected("decision_lane_seq_mismatch", decision, actions, {**item, "content_digest": content},
                      _resolve(_decision_pins(displayed_content_digest=content)), live_rev=1)
        # Pre-upgrade stored decision rows with forbidden Unicode or corrupt JSON reject approve/request_changes
        # while still allowing reject without modifying stored bytes or digests.
        bad_title = "Decision \U000e0100"
        bad_actions_json = json.dumps([{"action_id": "approve"}, {"action_id": "reject"}])
        bad_content = canonical.compute_content_digest(bad_title, "S", "{}", bad_actions_json)
        bad_actions = _Conn((("actions_json", [{"actions_json": bad_actions_json}]),))
        bad_item = {**item, "title": bad_title, "content_digest": bad_content}
        bad_pins = _decision_pins(displayed_content_digest=bad_content, expected_lane_seq=2)
        self.rejected("decision_forbidden_unicode_reject_only", decision, bad_actions, bad_item,
                      _resolve(bad_pins, action="approve"), live_rev=1)
        self.assertEqual(
            decision(bad_actions, bad_item, _resolve(bad_pins, action="reject"), live_rev=1),
            bad_content,
        )
        # Corrupt evidence_json or actions_json on open decision row also refuses approve.
        corrupt_ev_content = canonical.compute_content_digest("T", "S", "{bad", bad_actions_json)
        corrupt_ev_item = {**item, "evidence_json": "{bad", "content_digest": corrupt_ev_content}
        self.rejected(
            "decision_forbidden_unicode_reject_only",
            decision,
            bad_actions,
            corrupt_ev_item,
            _resolve(_decision_pins(displayed_content_digest=corrupt_ev_content, expected_lane_seq=2)),
            live_rev=1,
        )
        # Deeply nested JSON and dict keys / list values checked by _json_value_has_forbidden_text.
        deep = "ok"
        for _ in range(inbox._MAX_EVIDENCE_SANITIZE_DEPTH + 1):
            deep = {"k": deep}
        self.assertTrue(inbox._json_value_has_forbidden_text(deep))
        self.assertTrue(inbox._json_value_has_forbidden_text({"bad\U000e0100key": "ok"}))
        self.assertTrue(inbox._json_value_has_forbidden_text([["ok", "bad\u2800val"]]))
        self.assertFalse(inbox._json_value_has_forbidden_text({"ok": [1, True, None, "clean"]}))
        # Decision projection replaces stored reject actions with synthetic label-free reject
        # when stored row has forbidden Unicode (preventing stored label leakage), scrubs source_label,
        # and drops unsafe actions on open advisories.
        bad_label_actions_json = json.dumps([
            {"action_id": "approve", "label": "Approve"},
            {"action_id": "reject", "label": "Reject\U000e0100\u202e"},
        ])
        bad_label_actions = _Conn((("actions_json", [{"actions_json": bad_label_actions_json}]),))
        dec_row = {
            "item_id": INBOX_ITEM, "item_revision": 1, "status": "open", "kind": "decision",
            "title": bad_title, "summary_md": "S", "evidence_json": "{}", "severity": "high",
            "priority_rank": 10, "owner_scope": "run:r", "source_kind": "workflow",
            "source_id": "w", "source_label": "src\U000e0100\u202elabel", "lane_paused": 1, "workflow_run_id": "r",
            "lane_key": "main", "step_id": "s1", "expected_lane_seq": 2,
            "content_digest": bad_content, "snooze_until_us": None,
            "created_at_us": 1, "updated_at_us": 1,
        }
        proj_dec = inbox._project_decision_or_advisory_row(
            bad_label_actions, dec_row, wire_status="open", gate_kind="decision"
        )
        self.assertEqual(proj_dec["actions"], [{"action_id": "reject", "kind": "reject", "label": None}])
        self.assertEqual(proj_dec["source_label"], "srclabel")
        self.assertEqual(proj_dec["content_digest"], bad_content)
        # Decision row with no reject action emits empty actions list; open advisory with forbidden actions emits [].
        only_approve = _Conn((("actions_json", [{"actions_json": json.dumps([{"action_id": "approve"}])}]),))
        proj_no_reject = inbox._project_decision_or_advisory_row(
            only_approve, dec_row, wire_status="open", gate_kind="decision"
        )
        self.assertEqual(proj_no_reject["actions"], [])
        proj_adv_bad = inbox._project_decision_or_advisory_row(
            bad_label_actions, {**dec_row, "kind": "advisory"}, wire_status="open", gate_kind=None
        )
        self.assertEqual(proj_adv_bad["actions"], [])
        # Cross-page artifact ZWJ split leaves no dangling joiner on either page slice.
        p0_bytes = ("ok" + "\U0001f468\u200d").encode("utf-8")
        p1_bytes = ("\U0001f469" + "end").encode("utf-8")
        page0 = inbox._sanitize_artifact_page_text((p0_bytes, p1_bytes), 0)
        page1 = inbox._sanitize_artifact_page_text((p0_bytes, p1_bytes), 1)
        self.assertFalse(canonical.has_forbidden_text(page0, allow_newlines=True), repr(page0))
        self.assertFalse(canonical.has_forbidden_text(page1, allow_newlines=True), repr(page1))
        self.assertEqual(page0, "ok\U0001f468")
        self.assertEqual(page1, "\U0001f469end")
        # Supervision excerpt framers enforce the shared Unicode policy before and after byte truncation.
        from oc_workflow import supervision_actions, supervision_policy

        framed_p = supervision_policy.sanitize_and_nonce_frame_excerpt(
            "a" * 10 + "\U000e0100\u2800" + "\U0001f468\u200d\U0001f469", max_bytes=17
        )
        self.assertFalse(canonical.has_forbidden_text(framed_p, allow_newlines=True))
        self.assertNotIn("\U000e0100", framed_p)
        self.assertNotIn("\u200d", framed_p)
        framed_a = supervision_actions.frame_untrusted_excerpt(
            "a" * 10 + "\U000e0100\u2800" + "\U0001f3f3\ufe0f\u200d\U0001f308",
            source="test",
            max_bytes=20,
            nonce_factory=lambda: "0" * 32,
        )
        self.assertFalse(canonical.has_forbidden_text(framed_a, allow_newlines=True))
        self.assertNotIn("\U000e0100", framed_a)
        self.assertNotIn("\u200d", framed_a)
        review = inbox._check_code_review_click_binding_in_tx
        self.rejected("invalid_code_review_binding", review, target, _resolve(_review_pins()), live_rev=1)
        classified = SimpleNamespace(classification=SimpleNamespace(recomputed_content_digest="c", recomputed_pin_v2=None),
                                     item={"expected_lane_seq": 9})
        self.rejected("lane_seq_mismatch", review, classified, _resolve(_review_pins()), live_rev=1)

    def test_lane_spool_and_pin_tuples_must_agree(self):
        lane = {"target_addr": "a", "target_incarnation_id": "i"}
        self.assertIsNone(inbox._check_lane_pins_in_tx(lane, dict(lane), anomaly_non_approving=True))
        relpath = f"gates/{INBOX_ITEM}"
        item = {"item_id": INBOX_ITEM, "spool_relpath": relpath}
        self.rejected("evidence_spool_relpath_mismatch", inbox._verify_spool_relpath_in_tx, item,
                      {"spool_relpath": relpath}, {})
        self.rejected("lane_spool_relpath_mismatch", inbox._verify_spool_relpath_in_tx, item,
                      {"spool_relpath": "x"}, {"spool_relpath": relpath})
        stamp = SimpleNamespace(manifest={}, artifact_digest="x", total_pages=1)
        self.rejected("spool_manifest_mismatch", inbox._verify_spool_manifest_in_tx,
                      {"workflow_run_id": "r", "item_id": INBOX_ITEM, "diff_digest": "d"}, _review_pins(), {}, stamp)
        verify = inbox._verify_pins_and_spool_in_tx
        pinned = {"review_pin_v2_sha256": "e" * 64, "item_id": INBOX_ITEM, "spool_relpath": relpath,
                  "expected_repo_id": "other", "expected_base_commit_sha": "a" * 40, "expected_commit_sha": "b" * 40,
                  "expected_tree_oid": "c" * 40, "expected_artifact_digest": "d" * 64}
        args = {"lane": {"spool_relpath": relpath}, "awk": pinned, "evidence_obj": {"spool_relpath": relpath},
                "precheck": None, "expected_uid": os.geteuid()}
        self.rejected("pin_format_invalid", verify, item=pinned, cmd=_resolve(_review_pins(review_pin_v2_sha256="x")),
                      recomputed_pin_v2="e" * 64, **args)
        self.rejected("review_pin_v2_mismatch", verify, item=pinned, cmd=_resolve(_review_pins()),
                      recomputed_pin_v2="f" * 64, **args)
        self.rejected("pin_tuple_mismatch", verify, item=pinned, cmd=_resolve(_review_pins()),
                      recomputed_pin_v2="e" * 64, **args)


class _FailingSqlite:
    """A connection whose writes, rollback and close all fail."""

    in_transaction = True

    def execute(self, sql, *_):
        if sql.startswith("PRAGMA") or sql.startswith("BEGIN"):
            return None
        raise sqlite3.OperationalError("disk I/O error")

    def close(self):
        raise sqlite3.OperationalError("close failed")


class ControllerHelperTests(unittest.TestCase):
    def failed(self, code, call, *args, **kwargs):
        with self.assertRaises(WorkflowError) as raised:
            call(*args, **kwargs)
        self.assertEqual(raised.exception.code, code)

    def test_names_and_nudge_caps(self):
        self.failed("INVALID_INSTANCE_NAME", adapter._validate_instance_name, "Bad Name")
        for raw in ("", "{bad", "[]", '{"max_total": 0, "other": 1}'):
            with self.subTest(raw=raw):
                self.failed(adapter._ERR_INVALID_NUDGE_CAPS, adapter._parse_nudge_caps, raw)

    def test_lease_bodies_check_the_actor_inputs_and_effects(self):
        build = adapter.build_workflow_run_lease_body
        inputs = _parameters(instance_name="other")
        req = _lease_request(
            semantics_version=ports.SEMANTICS_VERSION_WAVE1,
            inputs=inputs,
            run_parameters_digest=canonical.compute_run_parameters_digest(inputs),
        )
        self.failed(adapter._ERR_UNSUPPORTED_ROLE, build, Principal(Role.JOB, "job-1"), req,
                    covered_lease_expires_at_ms=1)
        self.failed("UNSUPPORTED_SEMANTICS_VERSION", build, OPERATOR, _lease_request(), covered_lease_expires_at_ms=1)
        self.failed("MISSING_RUN_INPUTS", build, OPERATOR, _lease_request(semantics_version=ports.SEMANTICS_VERSION_WAVE1),
                    covered_lease_expires_at_ms=1)
        self.failed("INSTANCE_NAME_MISMATCH", build, OPERATOR, req, covered_lease_expires_at_ms=1)
        same = dataclasses.replace(req, instance_name="other", reachable_effects=frozenset({"launch_rockets"}))
        self.failed("DISALLOWED_REACHABLE_EFFECT", build, OPERATOR, same, covered_lease_expires_at_ms=1)
        card = SimpleNamespace(eligible_entries=(), card_id="c", daemon_incarnation="a" * 64, operator_session_id="s",
                               card_expires_at_us=1, excluded_runs_with_reasons=(), card_digest="0" * 64)
        self.failed("CARD_DIGEST_MISMATCH", adapter.build_workflow_resume_batch_body, card)
        self.failed(adapter.ERR_DAEMON_SHUTTING_DOWN, adapter._assert_daemon_session_active_in_tx, _Conn(), "a" * 64)

    def test_revocation_sync_reports_failure_without_raising(self):
        with tempfile.TemporaryDirectory() as scratch:
            empty = Path(scratch) / "empty.sqlite"
            sqlite3.connect(empty).close()
            self.assertFalse(adapter._best_effort_sqlite_revocation_sync(empty, run_id="r", revoked_by="op",
                                                                         reason="x", revoked_at_us=1))
        with unittest.mock.patch.object(adapter.sqlite3, "connect", return_value=_FailingSqlite()):
            self.assertFalse(adapter._best_effort_sqlite_revocation_sync(Path("/x"), run_id="r", revoked_by="op",
                                                                         reason="x", revoked_at_us=1))

    def test_revocation_reasons_are_bounded(self):
        check = adapter._validate_revocation_reason
        self.failed("INVALID_REASON", check, " ")
        self.failed("INVALID_REASON", check, "stop", actor_identifier="a" * 257)
        self.failed("INVALID_REASON", check, "stop", run_id="r" * 20000)

    def test_controller_errors_map_to_workflow_errors(self):
        translate = adapter._translate_controller_proposal_error
        for exc, code in ((oc_controller.Unavailable(), "CONTROLLER_UNAVAILABLE"),
                          (oc_controller.InvalidRequest(), "CONTROLLER_INVALID_REQUEST"),
                          (oc_controller.Denied(), "CONTROLLER_DENIED"),
                          (oc_controller.Conflict(), "CONTROLLER_CONFLICT"),
                          (RuntimeError("boom"), "CONTROLLER_ERROR")):
            with self.subTest(code=code):
                self.assertEqual(translate(exc).code, code)

    def test_incarnation_checkers_are_recognised_by_signature(self):
        accepts = adapter._checker_accepts_incarnation
        self.assertTrue(accepts(lambda *args: True))
        self.assertFalse(accepts(lambda run_id, *, flag=False: True))
        with unittest.mock.patch.object(adapter.inspect, "signature", side_effect=ValueError("no signature")):
            self.assertTrue(accepts(len))

    def test_admission_must_match_every_approved_field(self):
        req = _lease_request()
        plan = SimpleNamespace(workflow_id="other", spec_digest="0" * 64, workflow_plan_digest="0" * 64,
                               route_kind="live", semantics_version="other", spec=SimpleNamespace(survives_restart=False))
        with self.assertRaises(WorkflowError) as raised:
            adapter._assert_admit_closure_matches_request(req=req, actor=Principal(Role.ORCHESTRATOR, "op-1"), plan=plan,
                                                          params={"instance_name": "default"}, params_digest=DIGEST,
                                                          autonomy="observe_only", survives_restart=True)
        for field in ("workflow_id", "spec_digest", "workflow_plan_digest", "route_kind", "semantics_version",
                      "owner_role", "survives_restart"):
            self.assertIn(field, raised.exception.detail)


if __name__ == "__main__":
    unittest.main()
