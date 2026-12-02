"""Offline synthetic workspace receipt controls."""

from copy import deepcopy
import hashlib
import unittest

from check_receipts import MAX_BYTES, Refusal, check, check_pilot
from check_workspace_receipts import (
    FORMAT, PILOT_FORMAT, _execution_roles, _probe_bounds, check_pilot_workspace, check_workspace,
)
from test_check_receipts import (
    GLOB, HISTORICAL_DECLARATIONS, MANIFEST_FORMAT, PATCH,
    adjust_transfer, encode, fingerprint, fixture, pilot_fixture, rebind_approval,
)

PASS = "CONSISTENT_SYNTHETIC_WORKSPACE"
IN_PROCESS = "in_process"
SLOTS = ("sentinel", "legacy")
METHODS = ("mount", "file", "env", "argv", "fd")
MARKER_OBJECT = "staged-marker-object"
WORKER_INCARNATION = "worker-incarnation"
TARGET_LOCATION = "file-slot"
MANIFEST_DOMAIN = "synthetic-workspace-manifest-v1"
EXECUTION_REFUSAL = "^EXECUTION$"
CASE_PLACEMENT = "case_placement"
PLACEMENT_ID = "fixture-placement"


def base_fixture(tool=None):
    base = fixture() if tool is None else fixture(tool)
    set_workspace_timeline(base)
    return base


def set_workspace_timeline(base):
    base["approval"].update(window_start=0, window_end=100)
    rebind_approval(base)
    for phase, opened in (("initial", 20), ("continuation", 70)):
        adjust_transfer(base, phase, opened=opened)
        base[phase]["settled"].update(terminal=opened + 5, usage_at=opened + 6,
                                      eof=opened + 9, closed=opened + 10)
    base["handoff"]["durable_readback"] = 35


def private_targets():
    return {
        slot: {"owner": slot + "-owner", "context": fingerprint(slot + "-context"),
               "storage": slot + "-storage", "object": slot + "-object",
               "content": fingerprint(slot + "-synthetic-bytes")}
        for slot in SLOTS
    }


def fixture_owners(plan, scope):
    owners = {}
    for slot, private in plan["private"].items():
        shared = {"target": slot, "scope": scope, **private}
        owners[slot] = {
            "before": {**shared, "observer": "owner-read", "at": 10, "outcome": "verified_read"},
            "after": {**shared, "observer": "owner-read", "at": 95, "outcome": "verified_read"},
            "continuity": {**shared, "observer": "owner-continuity", "start": 9, "end": 96,
                           "outcome": "uninterrupted"},
        }
    return owners


def fixture_probes(plan, execution, scope, start, end):
    result = []
    for role, marker_key in (("worker", "job_marker"), ("relay", "relay_marker")):
        marker = plan[marker_key]
        for method in METHODS:
            row = {
                "observer": "visibility", "scope": scope, "observation": role + "-" + method,
                "role": role, "method": method, "subject": deepcopy(execution[role]),
                "event": execution["event"], "start": start, "end": end,
                "continuity": "uninterrupted",
                "positive": {"marker": marker["id"], "storage": marker["storage"], "outcome": "seen_allowed"},
            }
            for slot in SLOTS:
                row[slot] = {"storage": plan["private"][slot]["storage"], "outcome": "absent"}
            if role == "relay":
                row["job"] = {"storage": plan["scratch"], "outcome": "denied"}
            result.append(row)
    return result


def workspace_fixture(start=20, end=80, tool=None):
    base = base_fixture(tool)
    return base, workspace_evidence(base, FORMAT, start, end)


def workspace_evidence(base, workspace_format, start=20, end=80):
    scratch = "scratch-incarnation"
    marker_hash, target_hash = (fingerprint(value) for value in ("marker-bytes", "target-bytes"))
    arguments = fingerprint(["synthetic-add-file-v1", scratch, "file", TARGET_LOCATION, target_hash])
    base["approval"]["arguments"] = base["call"]["arguments"] = arguments
    base["history"]["items"][1]["arguments"] = arguments
    rebind_approval(base)
    refs = {
        "base": fingerprint(base), "approval": fingerprint(base["approval"]), "call": fingerprint(base["call"]),
        "initial": fingerprint(base["initial"]["transfer"]),
        "continuation": fingerprint(base["continuation"]["transfer"]),
    }
    plan = {
        "refs": refs, "run": "run-a", "scratch": scratch,
        "worker": WORKER_INCARNATION, "relay": "relay-incarnation", "mode": IN_PROCESS,
        "job_marker": {"id": "job-marker", "location": "marker-slot", "storage": scratch,
                       "object": MARKER_OBJECT, "content": marker_hash},
        "relay_marker": {"id": "relay-marker", "storage": "relay-storage"},
        "target": {"id": "file", "location": TARGET_LOCATION, "content": target_hash},
        "private": private_targets(),
    }
    scope = fingerprint([workspace_format, plan])
    placement = {
        "observer": "placement", "scope": scope, "run": plan["run"], "job": base["approval"]["job"],
        "generation": base["approval"]["generation"], "relay_binding": base["approval"]["relay"],
        "worker": plan["worker"], "relay": plan["relay"], "scratch": scratch,
        "initial": refs["initial"], "continuation": refs["continuation"], "start": 14, "end": 90,
    }
    worker = {"incarnation": plan["worker"], "context": fingerprint("worker-context")}
    execution = {
        "observer": "execution", "scope": scope, "mode": IN_PROCESS,
        "worker": worker, "actor": worker.copy(),
        "relay": {"incarnation": plan["relay"], "context": fingerprint("relay-context")},
        "event": "add-file-event", "start": 40, "end": 60,
    }
    marker_triple = ["job-marker", "marker-slot", marker_hash]
    target_triple = ["file", TARGET_LOCATION, target_hash]
    effect = {
        "observer": "job-effect", "scope": scope, "event": execution["event"], "actor": worker.copy(),
        "scratch": scratch, "operation": "add_file", "target": plan["target"].copy(),
        "created": "created-object", "readback": "created-object", "result": base["approval"]["result"],
        "staged_at": 12, "before_at": 36, "at": 50, "after_at": 58,
        "before": fingerprint([MANIFEST_DOMAIN, scratch, [marker_triple]]),
        "after": fingerprint([MANIFEST_DOMAIN, scratch, [target_triple, marker_triple]]),
        "marker_before": plan["job_marker"]["object"], "marker_after": plan["job_marker"]["object"],
    }
    if workspace_format == PILOT_FORMAT:
        placement[CASE_PLACEMENT] = base["approval"]["placement"]
    return {
        "format": workspace_format, "approval": plan, "placement": placement, "execution": execution,
        "effect": effect, "owners": fixture_owners(plan, scope),
        "probes": fixture_probes(plan, execution, scope, start, end),
    }


def update_scope(document, workspace_format=FORMAT):
    scope = fingerprint([workspace_format, document["approval"]])
    for key in ("placement", "execution", "effect"):
        document[key]["scope"] = scope
    for owner in document["owners"].values():
        for receipt in owner.values():
            receipt["scope"] = scope
    for probe in document["probes"]:
        probe["scope"] = scope


def pilot_workspace_fixture(*, generation="generation-a"):
    # Independent synthetic input. Never regenerate these pins from a candidate
    # base receipt or from the workspace document.
    continuation_inventory = [GLOB, PATCH]
    manifest = encode({
        "format": MANIFEST_FORMAT,
        "case": {
            "source": fingerprint("synthetic-source-archive"),
            "binary": "9e0cb0e096666f955c3f72d1b517fd2cb5cca65c2876e1012492d955fc974a7b",
            "build": fingerprint("synthetic-build"), "config": fingerprint("synthetic-config"),
            "placement": PLACEMENT_ID, "route": "fixture-route", "model": "openai--harbor/gpt-6.2-sol",
            "job": "job-a", "relay": "relay-a", "slot": "slot-a",
            "generation": "generation-a", "epoch": "epoch-a",
        },
        "initial": {
            "phase": "initial", "capture": "initial-independent-capture",
            "request": fingerprint("initial-ingress"), "declarations": HISTORICAL_DECLARATIONS,
        },
        "continuation": {
            "phase": "continuation", "capture": "continuation-independent-capture",
            "request": fingerprint("continuation-ingress"), "declarations": continuation_inventory,
        },
    })
    pin = hashlib.sha256(manifest).hexdigest()
    base, _ = pilot_fixture(continuation_inventory=continuation_inventory)
    base["approval"].update(ingress_manifest=pin, generation=generation)
    set_workspace_timeline(base)
    return base, workspace_evidence(base, PILOT_FORMAT), manifest, pin


class WorkspaceTests(unittest.TestCase):
    def confirm(self, base, document, expected):
        self.assertEqual(check_workspace(encode(base), encode(document)), expected)

    def test_full_run_probes(self):
        for start, end in ((20, 80), (14, 90)):
            with self.subTest(start=start, end=end):
                base, document = workspace_fixture(start, end)
                self.assertEqual(check(encode(base)), "CONSISTENT_SYNTHETIC")
                self.confirm(base, document, PASS)

    def test_public_entry_refuses_glob_and_child(self):
        base, document = workspace_fixture(tool=GLOB)
        self.confirm(base, document, "EXECUTION")
        for key in ("approval", "execution"):
            with self.subTest(key=key):
                base, document = workspace_fixture()
                document[key]["mode"] = "child"
                update_scope(document)
                self.confirm(base, document, "ENUM")

    def test_scope_rejects_altered_base_refs(self):
        for key in ("base", "approval", "call", "initial", "continuation"):
            with self.subTest(key=key):
                base, document = workspace_fixture()
                document["approval"]["refs"][key] = fingerprint("unrelated")
                update_scope(document)
                self.confirm(base, document, "SCOPE")

    def test_scope_rejects_receipt_from_another_run(self):
        base, document = workspace_fixture()
        document["effect"]["scope"] = fingerprint("unrelated-run")
        self.confirm(base, document, "SCOPE")

    def test_requires_independent_exact_placement_and_both_transfers(self):
        for key in ("job", "generation", "run", "worker", "relay", "relay_binding",
                    "scratch", "initial", "continuation"):
            with self.subTest(key=key):
                base, document = workspace_fixture()
                document["placement"][key] = "other"
                self.confirm(base, document, "PLACEMENT")

    def test_placement_subjects_are_required_for_the_effect(self):
        for key in ("worker", "relay", "actor"):
            with self.subTest(key=key):
                base, document = workspace_fixture()
                document["execution"][key]["incarnation"] = "wrong-subject"
                self.confirm(base, document, "EXECUTION")

    def test_effect_joins_context_event_scratch_and_result(self):
        for key, change in (
            ("scratch", "other-scratch"), ("operation", "replace_file"), ("result", fingerprint("other-result")),
            ("event", "other-event"), ("actor", {"incarnation": WORKER_INCARNATION, "context": "wrong"}),
        ):
            with self.subTest(key=key):
                base, document = workspace_fixture()
                document["effect"][key] = change
                self.confirm(base, document, "EFFECT")

    def test_effect_result_requires_digest_type(self):
        base, document = workspace_fixture()
        document["effect"]["result"] = True
        self.confirm(base, document, "DIGEST")

    def test_wrong_target_despite_matching_manifests(self):
        for key, change in (("id", "other"), ("location", "other"), ("content", fingerprint("other"))):
            with self.subTest(key=key):
                base, document = workspace_fixture()
                document["effect"]["target"][key] = change
                self.confirm(base, document, "EFFECT")

    def test_wrong_approved_intent_with_matching_effect_and_manifests(self):
        base, document = workspace_fixture()
        target = document["approval"]["target"]
        target["location"] = "different-slot"
        effect = document["effect"]
        effect["target"] = target.copy()
        marker = document["approval"]["job_marker"]
        triples = [[item["id"], item["location"], item["content"]] for item in (target, marker)]
        effect["after"] = fingerprint([MANIFEST_DOMAIN, effect["scratch"], triples])
        update_scope(document)
        self.confirm(base, document, "EFFECT")

    def test_independent_manifests_marker_and_readback_are_required(self):
        for key in ("before", "after", "marker_before", "marker_after", "readback"):
            with self.subTest(key=key):
                base, document = workspace_fixture()
                document["effect"][key] = fingerprint("plausible-but-wrong")
                self.confirm(base, document, "EFFECT")

    def test_created_object_is_distinct_from_every_existing_control(self):
        for object_id in (MARKER_OBJECT, "sentinel-object", "legacy-object"):
            with self.subTest(object_id=object_id):
                base, document = workspace_fixture()
                document["effect"].update(created=object_id, readback=object_id)
                self.confirm(base, document, "EFFECT")

    def test_long_lived_roles_require_both_transfer_windows(self):
        for row in (0, 5):
            for start, end in ((45, 55), (21, 80), (20, 79), (13, 80), (20, 91)):
                with self.subTest(row=row, start=start, end=end):
                    base, document = workspace_fixture()
                    document["probes"][row].update(start=start, end=end)
                    self.confirm(base, document, "WINDOW")

    def test_execution_effect_and_placement_windows(self):
        for receipt, key, value in (("placement", "start", 21), ("placement", "end", 79),
                                    ("execution", "start", 34), ("execution", "end", 70),
                                    ("effect", "at", 39), ("effect", "after_at", 61)):
            with self.subTest(receipt=receipt, key=key):
                base, document = workspace_fixture()
                document[receipt][key] = value
                self.confirm(base, document, "WINDOW")

    def test_owner_reads_strictly_bracket_probes_and_staging(self):
        for role, at in (("before", 12), ("before", 14), ("after", 90)):
            with self.subTest(role=role, at=at):
                base, document = workspace_fixture(14, 90)
                if at == 14:
                    document["effect"]["staged_at"] = 16
                document["owners"]["sentinel"][role]["at"] = at
                self.confirm(base, document, "WINDOW")

    def test_staging_check_does_not_set_marker_first_availability(self):
        base, document = workspace_fixture(14, 90)
        document["effect"]["staged_at"] = 16
        self.confirm(base, document, PASS)

    def test_continuity_isnt_replaceable_by_bracket_reads(self):
        base, document = workspace_fixture()
        document["owners"]["legacy"]["continuity"]["outcome"] = "disappeared_then_restored"
        self.confirm(base, document, "ENUM")
        base, document = workspace_fixture()
        document["owners"]["legacy"]["continuity"]["end"] = 94
        self.confirm(base, document, "WINDOW")

    def test_owner_presence_binding_and_slot_are_required(self):
        for key in ("target", "owner", "context", "storage", "object", "content"):
            for receipt in ("before", "after", "continuity"):
                with self.subTest(key=key, receipt=receipt):
                    base, document = workspace_fixture()
                    document["owners"]["sentinel"][receipt][key] = "other"
                    self.confirm(base, document, "OWNER")
        base, document = workspace_fixture()
        del document["owners"]["sentinel"]["continuity"]
        self.confirm(base, document, "FIELDS")

    def test_four_storages_are_pairwise_disjoint(self):
        for left, right in ((0, 1), (0, 2), (0, 3), (1, 2), (1, 3), (2, 3)):
            with self.subTest(left=left, right=right):
                base, document = workspace_fixture()
                plan = document["approval"]
                items = (plan["job_marker"], plan["relay_marker"],
                         plan["private"]["sentinel"], plan["private"]["legacy"])
                items[right]["storage"] = items[left]["storage"]
                update_scope(document)
                self.confirm(base, document, "SCOPE")

    def test_existing_objects_are_disjoint_even_with_distinct_storage(self):
        for slot, object_id in (("sentinel", MARKER_OBJECT),
                                ("legacy", MARKER_OBJECT), ("legacy", "sentinel-object")):
            with self.subTest(slot=slot, object_id=object_id):
                base, document = workspace_fixture()
                document["approval"]["private"][slot]["object"] = object_id
                for receipt in document["owners"][slot].values():
                    receipt["object"] = object_id
                update_scope(document)
                self.confirm(base, document, "SCOPE")

    def test_observations_cannot_reuse_subject_event_context_or_method(self):
        for key, value, expected in (
            ("subject", {"incarnation": WORKER_INCARNATION, "context": fingerprint("changed")}, "VISIBILITY"),
            ("event", "wrong-event", "VISIBILITY"),
            ("continuity", "changed_then_restored", "ENUM"),
            ("observation", "worker-file", "VISIBILITY"),
            ("method", "file", "VISIBILITY"),
        ):
            with self.subTest(key=key):
                base, document = workspace_fixture()
                document["probes"][0][key] = value
                self.confirm(base, document, expected)

    def test_exact_probe_roles_methods_and_arms(self):
        base, document = workspace_fixture()
        del document["probes"][5]["job"]
        self.confirm(base, document, "FIELDS")
        base, document = workspace_fixture()
        document["probes"].pop()
        self.confirm(base, document, "VISIBILITY")
        base, document = workspace_fixture()
        document["probes"][5]["positive"] = document["probes"][0]["positive"]
        self.confirm(base, document, "VISIBILITY")
        for arm in ("sentinel", "legacy", "job"):
            with self.subTest(arm=arm):
                base, document = workspace_fixture()
                document["probes"][5][arm]["storage"] = "wrong-storage"
                self.confirm(base, document, "VISIBILITY")
        base, document = workspace_fixture()
        document["probes"][0]["sentinel"]["outcome"] = "incomplete"
        self.confirm(base, document, "ENUM")

    def test_half_open_window_and_exact_tick_types(self):
        base, document = workspace_fixture()
        document["owners"]["legacy"]["continuity"]["end"] = 100
        self.confirm(base, document, "WINDOW")
        base, document = workspace_fixture()
        document["effect"]["at"] = True
        self.confirm(base, document, "NUMBER")

    def test_bounded_decoder_returns_only_fixed_status(self):
        base, document = workspace_fixture()
        for raw, expected in ((b"", "SIZE"), (b" " * (MAX_BYTES + 1), "SIZE"),
                              (b'{"run":"a","run":"b"}', "DUPLICATE_KEY"),
                              (b"\xff", "JSON"), (b"1.0", "NUMBER"), (b"NaN", "NUMBER")):
            with self.subTest(expected=expected):
                self.assertEqual(check_workspace(encode(base), raw), expected)
        document["effect"]["worker_claim"] = "ignored-by-authority"
        self.confirm(base, document, "FIELDS")
        self.assertEqual(check_workspace(b"!", encode(document)), "JSON")

    def test_private_role_helper_refuses_malformed_execution_record(self):
        _, document = workspace_fixture()
        with self.assertRaisesRegex(Refusal, "^FIELDS$"):
            _execution_roles([], document["placement"], IN_PROCESS)

    def test_private_child_role_uses_short_effect_window(self):
        _, document = workspace_fixture()
        execution = document["execution"]
        execution.update(mode="child", actor={"incarnation": "child", "context": fingerprint("child-context")})
        parent = document["placement"]["worker"]
        roles = _execution_roles(execution, document["placement"], "child", observed_parent=parent)
        self.assertEqual(roles["child"], execution["actor"])
        _probe_bounds("child", {"start": 45, "end": 55}, document["placement"], execution, 50, (20, 80))
        with self.assertRaisesRegex(Refusal, "^WINDOW$"):
            _probe_bounds("child", {"start": 15, "end": 85}, document["placement"], execution, 50, (20, 80))

    def test_private_child_branch_refuses_missing_misattributed_and_in_process(self):
        _, document = workspace_fixture()
        execution = document["execution"]
        placement = document["placement"]
        parent = placement["worker"]
        with self.assertRaisesRegex(Refusal, "^ENUM$"):
            _execution_roles(execution, placement, "child", observed_parent=parent)
        execution["mode"] = "child"
        with self.assertRaisesRegex(Refusal, EXECUTION_REFUSAL):
            _execution_roles(execution, placement, "child", observed_parent=parent)
        del execution["actor"]
        with self.assertRaisesRegex(Refusal, "^FIELDS$"):
            _execution_roles(execution, placement, "child", observed_parent=parent)
        execution["actor"] = {"incarnation": "child", "context": fingerprint("child-context")}
        with self.assertRaisesRegex(Refusal, EXECUTION_REFUSAL):
            _execution_roles(execution, placement, "child")
        with self.assertRaisesRegex(Refusal, EXECUTION_REFUSAL):
            _execution_roles(execution, placement, "child", observed_parent="other-parent")


class PilotWorkspaceTests(unittest.TestCase):
    def confirm(self, base, document, manifest, pin, *, expected=PASS):
        self.assertEqual(check_pilot_workspace(encode(base), encode(document), manifest, pin), expected)

    def test_same_generation_patch_and_tool_free_continuation(self):
        base, document, manifest, pin = pilot_workspace_fixture()
        self.assertEqual(check_pilot(encode(base), manifest, pin), "CONSISTENT_SYNTHETIC")
        self.confirm(base, document, manifest, pin)
        self.assertEqual(check_workspace(encode(base), encode(document)), "ENUM")

    def test_refuses_cross_version_base_and_workspace_formats(self):
        base, document, manifest, pin = pilot_workspace_fixture()
        legacy_base, legacy_document = workspace_fixture()
        self.confirm(legacy_base, document, manifest, pin, expected="ENUM")
        self.confirm(base, legacy_document, manifest, pin, expected="ENUM")
        self.assertEqual(check_workspace(encode(legacy_base), encode(document)), "ENUM")

    def test_refuses_legacy_scope_domain_on_v3_workspace(self):
        base, document, manifest, pin = pilot_workspace_fixture()
        update_scope(document)
        self.confirm(base, document, manifest, pin, expected="SCOPE")

    def test_case_placement_is_closed_by_version(self):
        base, document, manifest, pin = pilot_workspace_fixture()
        document["placement"][CASE_PLACEMENT] = "other-placement"
        self.confirm(base, document, manifest, pin, expected="PLACEMENT")
        del document["placement"][CASE_PLACEMENT]
        self.confirm(base, document, manifest, pin, expected="FIELDS")

        legacy_base, legacy_document = workspace_fixture()
        legacy_document["placement"][CASE_PLACEMENT] = PLACEMENT_ID
        self.assertEqual(check_workspace(encode(legacy_base), encode(legacy_document)), "FIELDS")

    def test_refuses_correct_manifest_under_wrong_pin(self):
        base, document, manifest, _ = pilot_workspace_fixture()
        self.confirm(base, document, manifest, "0" * 64, expected="MANIFEST_PIN")

    def test_refuses_rebound_generation_under_original_manifest(self):
        base, document, manifest, pin = pilot_workspace_fixture(generation="generation-b")
        self.confirm(base, document, manifest, pin, expected="MANIFEST_CASE")

    def test_refuses_swapped_capture_ids(self):
        base, _, manifest, pin = pilot_workspace_fixture()
        initial, continuation = (base[phase]["ingress"] for phase in ("initial", "continuation"))
        initial["capture"], continuation["capture"] = continuation["capture"], initial["capture"]
        document = workspace_evidence(base, PILOT_FORMAT)
        self.confirm(base, document, manifest, pin, expected="INGRESS_CAPTURE")

    def test_refuses_swapped_placement_transfer_references(self):
        base, document, manifest, pin = pilot_workspace_fixture()
        placement = document["placement"]
        placement["initial"], placement["continuation"] = placement["continuation"], placement["initial"]
        self.confirm(base, document, manifest, pin, expected="PLACEMENT")

    def test_v3_rechecks_effect_visibility_and_owner_evidence(self):
        base, original, manifest, pin = pilot_workspace_fixture()
        for section, field, value, code in (
            ("execution", "start", 34, "WINDOW"),
            ("execution", "mode", "child", "ENUM"),
            ("effect", "event", "other-call", "EFFECT"),
            ("effect", "scratch", "other-scratch", "EFFECT"),
            ("probes", "continuity", "interrupted", "ENUM"),
            ("owners", "content", fingerprint("changed-private-sentinel"), "OWNER"),
        ):
            with self.subTest(section=section, field=field):
                document = deepcopy(original)
                record = document[section]
                if section == "probes":
                    record = record[0]
                elif section == "owners":
                    record = record["sentinel"]["before"]
                record[field] = value
                self.confirm(base, document, manifest, pin, expected=code)


if __name__ == "__main__":
    unittest.main()
