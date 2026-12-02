"""Synthetic receipts only. No stock invocation or native coverage claim."""

from copy import deepcopy
import hashlib
import json
import unittest

from check_receipts import MAX_BYTES, check, check_pilot

# Canonical declaration digests from the pinned stock history capture.
PATCH = {"name": "patch", "type": "function",
         "digest": "9cdcb8150e4303c48c89c72c2fbf5d3b10b2ec44206e420ce642b391a472e28c"}
GLOB = {"name": "glob", "type": "function",
        "digest": "f9f143749d1dd079b8ea60b647d56247c0f61a975cd6987d3c66539e270126c1"}
PILOT_FORMAT = "synthetic-stock-tool-v3"
MANIFEST_FORMAT = "synthetic-stock-pilot-ingress-v1"
PILOT_CASE_FIELDS = (
    "source", "binary", "build", "config", "placement", "route",
    "model", "job", "relay", "slot", "generation", "epoch",
)
PHASES = ("initial", "continuation")
CONSISTENT = "CONSISTENT_SYNTHETIC"

# Historical OpenCode 2.3.0 complete declaration pins. The lists that use
# these values below are synthetic intake examples, not physical captures.
HISTORICAL_DECLARATIONS = [
    PATCH,
    GLOB,
    *(
        {"name": name, "type": "function", "digest": value}
        for name, value in (
            ("grep", "f8f58a66e6cbbe26f5ec4ee606a96125d6534d533167740a771ce25df851edbd"),
            ("question", "3f2aa6e51aec8dca27c4865038ad31a64a808936602fd383f94ea797db0a18d0"),
            ("read", "c90fa26d84dd33ab6d73c0c7c1953dc497fbc4ac44849ef0d7131c206a06d407"),
            ("shell", "5a7ad9d89aead4613849e7064e1fcd780cdb1e1c6fe4642f260df2fe314b9da3"),
            ("skill", "41409855d2e83a52231b39276c664b32b7c30a2fafb5999af84d228b2e743a83"),
            ("subagent", "4e9b09e6e26b8d81cfe4e1fff8ea42e6f5f4e569a80e8b35c5676b8864259151"),
            ("webfetch", "14c1905b777083143466a0355a77a764724fa35f60a203b7f7c34c6ebe2ba00b"),
            ("websearch", "d92dfded7a1e0ce981bf0d9950236fa290630ee4e3b9fd2954ceed7bc0e21c45"),
            ("execute", "2b10c6e431a3d93d6eddf2060e92b2f25a71a3d9697a7bbb1e88d7cd21a8ca21"),
        )
    ),
]


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def fingerprint(value):
    return hashlib.sha256(encode(value)).hexdigest()


def observed_hop(phase, binding, declarations, projection):
    first = phase == "initial"
    opened = 11 if first else 25
    transfer = {
        "binding": binding, "lifetime": phase + "-connection", "request_id": phase + "-request",
        "worker_request": fingerprint(phase + "-ingress"), "opened": opened,
        "provenance": "original-relay-transfer",
    }
    ref = fingerprint(transfer)
    return {
        "transfer": transfer,
        "ingress": {"observer": "worker-ingress", "transfer": ref,
                    "request": transfer["worker_request"], "declarations": deepcopy(declarations)},
        "projection": {"observer": "fake-peer-request", "transfer": ref, **projection},
        "settled": {
            "transfer": ref, "request": projection["envelope"],
            "terminal": opened + 2, "usage_at": opened + 2, "eof": opened + 3,
            "closed": opened + 4, "response_class": "one_function_call" if first else "text_only",
            "response": fingerprint(phase + "-peer-response"), "outcome": "committed",
            "usage": {"input_tokens": 10, "output_tokens": 8},
        },
    }


def fixture(tool=PATCH, final_shape="absent", generation="generation-a"):
    initial_projection, continuation_projection = (
        fingerprint("synthetic-" + generation + "-" + phase)
        for phase in ("initial", "continuation-" + final_shape)
    )
    approval = {
        "source": fingerprint("synthetic-source-archive"),
        "binary": "9e0cb0e096666f955c3f72d1b517fd2cb5cca65c2876e1012492d955fc974a7b",
        "approval": "approval-a", "registration": "registration-a", "route": "fixture-route",
        "model": "openai--harbor/gpt-6.2-sol", "epoch": "epoch-a", "lease": "lease-a",
        "generation": generation, "job": "job-a", "relay": "relay-a", "slot": "slot-a",
        "window_start": 10, "window_end": 50, "selected": [tool],
        "arguments": fingerprint(["synthetic-arguments", tool["name"]]),
        "result": fingerprint(["synthetic-result", tool["name"]]),
        "prefix": fingerprint("synthetic-accepted-prefix"),
        # Independent illustrative inventories intentionally differ per hop.
        "initial_ingress": [PATCH, GLOB], "continuation_ingress": [tool],
        "final_projection_shape": final_shape, "initial_projection": initial_projection,
        "continuation_projection": continuation_projection,
    }
    binding = fingerprint(approval)
    initial = observed_hop("initial", binding, approval["initial_ingress"], {
        "envelope": initial_projection, "tools_shape": "present", "declarations": deepcopy([tool]),
    })
    continuation = observed_hop("continuation", binding, approval["continuation_ingress"], {
        "envelope": continuation_projection, "tools_shape": final_shape, "declarations": [],
    })
    initial["ingress"]["accepted_prefix"] = approval["prefix"]
    initial_ref = fingerprint(initial["transfer"])
    continuation_ref = fingerprint(continuation["transfer"])
    call = {
        "transfer": initial_ref, "response": initial["settled"]["response"],
        "submitted_response": fingerprint("synthetic-downstream-framed-response"),
        "batch": fingerprint(["synthetic-staged-batch", generation]),
        "tool": tool["name"], "call_id": "call-a", "arguments": approval["arguments"],
    }
    journal = "journal-" + generation
    return {
        "format": "synthetic-stock-tool-v2", "approval": deepcopy(approval),
        "initial": initial, "continuation": continuation, "call": call,
        "handoff": {
            "journal": journal, "binding": binding, "initial": initial_ref,
            "continuation": continuation_ref, "call": fingerprint(call), "durable_readback": 19,
            "row": {"sequence": 1, "batch": call["batch"],
                    "frame_digest": call["submitted_response"], "state": "submitted"},
        },
        "history": {
            "observer": "continuation-history", "transfer": continuation_ref, "journal": journal,
            "ingress_request": continuation["ingress"]["request"],
            "projected_envelope": continuation["projection"]["envelope"],
            "items": [
                {"type": "accepted_prefix", "digest": approval["prefix"]},
                {"type": "function_call", "id": call["call_id"], "name": tool["name"],
                 "arguments": call["arguments"]},
                {"type": "function_call_output", "id": call["call_id"], "result": approval["result"]},
            ],
        },
        "writer": {"observer": "physical-submission", "binding": binding,
                   "requests": [initial_projection, continuation_projection], "title_writes": 0},
        "peer": {"observer": "fake-peer-count", "binding": binding,
                 "requests": [initial_projection, continuation_projection], "title_writes": 0},
    }


def adjust_transfer(receipts, phase, **changes):
    hop = receipts[phase]
    hop["transfer"].update(changes)
    ref = fingerprint(hop["transfer"])
    for key in ("ingress", "projection", "settled"):
        hop[key]["transfer"] = ref
    receipts["handoff"][phase] = ref
    if phase == "initial":
        receipts["call"]["transfer"] = ref
        receipts["handoff"]["call"] = fingerprint(receipts["call"])
    else:
        receipts["history"]["transfer"] = ref


def rebind_approval(receipts, *, legacy_binding=False):
    approval = receipts["approval"]
    if receipts["format"] == PILOT_FORMAT and not legacy_binding:
        binding = fingerprint([PILOT_FORMAT, approval])
    else:
        binding = fingerprint(approval)
    for phase in ("initial", "continuation"):
        adjust_transfer(receipts, phase, binding=binding)
    for record in ("handoff", "peer", "writer"):
        receipts[record]["binding"] = binding


def reuse_request_digest(receipts, projected_phase, ingress_phase):
    envelope = receipts[ingress_phase]["ingress"]["request"]
    receipts["approval"][projected_phase + "_projection"] = envelope
    rebind_approval(receipts)
    hop = receipts[projected_phase]
    hop["projection"]["envelope"] = hop["settled"]["request"] = envelope
    if projected_phase == "continuation":
        receipts["history"]["projected_envelope"] = envelope
    for record in ("peer", "writer"):
        receipts[record]["requests"][int(projected_phase == "continuation")] = envelope


def pin_manifest(receipts, manifest):
    raw = encode(manifest)
    pin = hashlib.sha256(raw).hexdigest()
    receipts["approval"]["ingress_manifest"] = pin
    rebind_approval(receipts)
    return raw, pin


def pilot_fixture(*, tool=PATCH, final_shape="absent", continuation_inventory=None):
    receipts = fixture(tool=tool, final_shape=final_shape)
    receipts["format"] = PILOT_FORMAT
    approval = receipts["approval"]
    approval.update(build=fingerprint("synthetic-build"), config=fingerprint("synthetic-config"),
                    placement="fixture-placement")
    manifest = {"format": MANIFEST_FORMAT,
                "case": {key: approval[key] for key in PILOT_CASE_FIELDS}}
    inventories = (HISTORICAL_DECLARATIONS,
                   HISTORICAL_DECLARATIONS if continuation_inventory is None else continuation_inventory)
    for phase, declarations in zip(PHASES, inventories, strict=True):
        del approval[phase + "_ingress"]
        capture = phase + "-independent-capture"
        ingress = receipts[phase]["ingress"]
        ingress.update(capture=capture, declarations=deepcopy(declarations))
        manifest[phase] = {
            "phase": phase, "capture": capture, "request": ingress["request"],
            "declarations": deepcopy(declarations),
        }
    return receipts, manifest


class ReceiptTests(unittest.TestCase):
    def assert_refused(self, receipts, code):
        self.assertEqual(check(encode(receipts)), code)

    def test_patch_receipts(self):
        self.assertEqual(check(encode(fixture())), "CONSISTENT_SYNTHETIC")

    def test_glob_receipts_and_empty_projection(self):
        self.assertEqual(check(encode(fixture(GLOB, "empty"))), "CONSISTENT_SYNTHETIC")

    def test_declaration_only_is_incomplete(self):
        self.assert_refused({"format": "synthetic-stock-tool-v2", "approval": fixture()["approval"]},
                            "FIELDS")

    def test_each_ingress_and_projection_is_required(self):
        for phase in ("initial", "continuation"):
            for role in ("ingress", "projection"):
                with self.subTest(phase=phase, role=role):
                    receipts = fixture()
                    del receipts[phase][role]
                    self.assert_refused(receipts, "FIELDS")

    def test_separate_ingress_pin_per_hop(self):
        receipts = fixture()
        receipts["continuation"]["ingress"]["declarations"] = [PATCH, GLOB]
        self.assert_refused(receipts, "INGRESS")

    def test_unmeasured_declaration_on_either_hop(self):
        for phase in ("initial", "continuation"):
            for change, code in (
                ({"type": "hosted"}, "ENUM"), ({"name": "Patch"}, "TOOL"),
                ({"name": "alias"}, "TOOL"), ({"digest": "0" * 64}, "TOOL"),
            ):
                with self.subTest(phase=phase, change=change):
                    receipts = fixture()
                    receipts[phase]["ingress"]["declarations"][0].update(change)
                    self.assert_refused(receipts, code)

    def test_repeated_declaration(self):
        receipts = fixture()
        receipts["initial"]["ingress"]["declarations"] = [PATCH, PATCH]
        self.assert_refused(receipts, "INVENTORY")

    def test_initial_projection_must_be_one_function(self):
        receipts = fixture()
        receipts["initial"]["projection"]["declarations"] = [PATCH, GLOB]
        self.assert_refused(receipts, "PROJECTION")

    def test_text_response_does_not_excuse_tools_on_final_projection(self):
        receipts = fixture()
        receipts["continuation"]["projection"]["declarations"] = [PATCH]
        self.assert_refused(receipts, "PROJECTION")

    def test_absent_is_distinct_from_empty(self):
        receipts = fixture()
        receipts["continuation"]["projection"]["tools_shape"] = "empty"
        self.assert_refused(receipts, "PROJECTION")

    def test_ingress_cannot_be_credited_as_peer_projection(self):
        receipts = fixture()
        receipts["initial"]["projection"]["observer"] = "worker-ingress"
        self.assert_refused(receipts, "ENUM")

    def test_projection_pins_full_envelope_digest(self):
        receipts = fixture()
        receipts["continuation"]["projection"]["envelope"] = fingerprint("other-envelope")
        self.assert_refused(receipts, "PROJECTION")

    def test_distinct_ids_even_with_updated_references(self):
        for key in ("lifetime", "request_id", "worker_request"):
            with self.subTest(reused_key=key):
                receipts = fixture()
                value = receipts["initial"]["transfer"][key]
                adjust_transfer(receipts, "continuation", **{key: value})
                if key == "worker_request":
                    receipts["continuation"]["ingress"]["request"] = value
                self.assert_refused(receipts, "TRANSFER_REUSE")

    def test_off_channel_transfer(self):
        receipts = fixture()
        adjust_transfer(receipts, "continuation", provenance="worker-reported")
        self.assert_refused(receipts, "ENUM")

    def test_approval_drift_rejects_bound_transfers(self):
        for key in ("relay", "job", "generation", "route", "registration", "slot", "lease", "epoch"):
            with self.subTest(binding_key=key):
                receipts = fixture()
                receipts["approval"][key] = "other"
                self.assert_refused(receipts, "BINDING")

    def test_same_shape_row_from_different_generation(self):
        receipts = fixture()
        other = fixture(generation="generation-b")
        receipts["handoff"]["row"] = other["handoff"]["row"]
        self.assert_refused(receipts, "HANDOFF")
        receipts["handoff"] = other["handoff"]
        self.assert_refused(receipts, "JOURNAL_BINDING")

    def test_model_and_stock_pins(self):
        for key in ("model", "binary"):
            with self.subTest(key=key):
                receipts = fixture()
                receipts["approval"][key] = "other"
                self.assert_refused(receipts, "STOCK_PIN")

    def test_open_and_close_must_be_in_window(self):
        receipts = fixture()
        adjust_transfer(receipts, "initial", opened=9)
        self.assert_refused(receipts, "WINDOW")
        receipts = fixture()
        receipts["continuation"]["settled"]["closed"] = 50
        self.assert_refused(receipts, "CLOSURE")

    def test_usage_terminal_eof_and_settlement_required(self):
        for key in ("terminal", "usage_at", "eof", "usage", "closed", "outcome"):
            with self.subTest(key=key):
                receipts = fixture()
                del receipts["initial"]["settled"][key]
                self.assert_refused(receipts, "FIELDS")
        receipts = fixture()
        receipts["initial"]["settled"]["eof"] -= 2
        self.assert_refused(receipts, "CLOSURE")

    def test_hosted_unknown_and_extra_calls_refused(self):
        for outcome in ("hosted", "unknown", "two_function_calls"):
            with self.subTest(outcome=outcome):
                receipts = fixture()
                receipts["initial"]["settled"]["response_class"] = outcome
                self.assert_refused(receipts, "ENUM")

    def test_handoff_requires_downstream_bytes_and_durable_readback(self):
        receipts = fixture()
        receipts["handoff"]["row"]["frame_digest"] = receipts["call"]["response"]
        self.assert_refused(receipts, "HANDOFF")
        receipts = fixture()
        receipts["handoff"]["row"]["state"] = "pending"
        self.assert_refused(receipts, "ENUM")
        receipts = fixture()
        receipts["handoff"]["durable_readback"] = receipts["continuation"]["transfer"]["opened"]
        self.assert_refused(receipts, "HANDOFF_ORDER")

    def test_call_and_journal_cross_binding(self):
        receipts = fixture()
        receipts["call"]["call_id"] = "other-call"
        self.assert_refused(receipts, "JOURNAL_BINDING")
        receipts = fixture()
        receipts["call"]["arguments"] = fingerprint("other-arguments")
        receipts["handoff"]["call"] = fingerprint(receipts["call"])
        self.assert_refused(receipts, "CALL")
        receipts = fixture()
        receipts["call"]["response"] = fingerprint("other-response")
        self.assert_refused(receipts, "CALL_BINDING")
        receipts = fixture()
        receipts["history"]["journal"] = "other-journal"
        self.assert_refused(receipts, "HISTORY_BINDING")

    def test_history_must_be_one_ordered_exact_append(self):
        for position, key in ((0, "digest"), (1, "id"), (1, "arguments"), (2, "result")):
            with self.subTest(position=position, key=key):
                receipts = fixture()
                receipts["history"]["items"][position][key] = "other"
                self.assert_refused(receipts, "HISTORY")
        receipts = fixture()
        receipts["history"]["items"] += receipts["history"]["items"][1:]
        self.assert_refused(receipts, "HISTORY")

    def test_peer_and_writer_each_count_two_and_title_zero(self):
        for observer in ("peer", "writer"):
            with self.subTest(observer=observer):
                receipts = fixture()
                receipts[observer]["requests"].append(fingerprint("extra-request"))
                self.assert_refused(receipts, "ACCOUNTING")
                receipts = fixture()
                receipts[observer]["title_writes"] = 1
                self.assert_refused(receipts, "ACCOUNTING")
        receipts = fixture()
        receipts["writer"] = receipts["peer"]
        self.assert_refused(receipts, "ENUM")

    def test_exact_field_and_scalar_types(self):
        receipts = fixture()
        receipts["worker_assertions"] = {"ready": True}
        self.assert_refused(receipts, "FIELDS")
        receipts = fixture()
        receipts["initial"]["settled"]["usage"]["input_tokens"] = True
        self.assert_refused(receipts, "NUMBER")
        receipts = fixture()
        receipts["handoff"]["row"]["sequence"] = True
        self.assert_refused(receipts, "NUMBER")
        receipts = fixture()
        receipts["peer"]["title_writes"] = False
        self.assert_refused(receipts, "NUMBER")

    def test_approval_and_history_cannot_replace_observed_initial_prefix(self):
        receipts = fixture()
        changed = fingerprint("changed-accepted-prefix")
        receipts["approval"]["prefix"] = changed
        receipts["history"]["items"][0]["digest"] = changed
        rebind_approval(receipts)
        self.assert_refused(receipts, "PREFIX")

    def test_history_binds_to_both_observed_continuation_bytes(self):
        for key in ("ingress_request", "projected_envelope"):
            with self.subTest(key=key):
                receipts = fixture()
                receipts["history"][key] = fingerprint("other-continuation-bytes")
                self.assert_refused(receipts, "HISTORY_BINDING")

    def test_peer_bytes_cannot_have_conflicting_terminal_classes(self):
        receipts = fixture()
        receipts["continuation"]["settled"]["response"] = receipts["initial"]["settled"]["response"]
        self.assert_refused(receipts, "RESPONSE_SEMANTICS")

    def test_crossed_requests_cannot_disagree_on_same_bytes(self):
        for projected_phase, ingress_phase in (("continuation", "initial"), ("initial", "continuation")):
            with self.subTest(projected_phase=projected_phase):
                receipts = fixture()
                if ingress_phase == "continuation":
                    # Initial projection carries patch. Continuation ingress declares both.
                    receipts["approval"]["continuation_ingress"] = [PATCH, GLOB]
                    receipts["continuation"]["ingress"]["declarations"] = deepcopy([PATCH, GLOB])
                reuse_request_digest(receipts, projected_phase, ingress_phase)
                self.assert_refused(receipts, "REQUEST_SEMANTICS")

    def test_matching_declarations_cannot_share_digest_across_hops(self):
        receipts = fixture()
        reuse_request_digest(receipts, "initial", "continuation")
        self.assert_refused(receipts, "REQUEST_SEMANTICS")

    def test_bounded_decoding_and_fixed_reasons(self):
        for raw, reason in (
            (b"", "SIZE"), (b" " * (MAX_BYTES + 1), "SIZE"), (b"\xff", "JSON"),
            (b'{"bad":', "JSON"), (b'{"secret":0,"secret":1}', "DUPLICATE_KEY"),
            (b'{"nested":{"secret":0,"secret":1}}', "DUPLICATE_KEY"),
            (b"999999999999999999", "NUMBER"), (b"1.0", "NUMBER"), (b"NaN", "NUMBER"),
        ):
            with self.subTest(reason=reason, size=len(raw)):
                self.assertEqual(check(raw), reason)
        # JSON may reject excessive nesting before the exact top-level shape check,
        # depending on the Python version and recursion limit.
        self.assertIn(check(b"[" * 2000 + b"]" * 2000), ("JSON", "FIELDS"))
        receipts = fixture()
        receipts["initial"]["transfer"]["lifetime"] = "a" * 97
        self.assert_refused(receipts, "IDENTITY")


class PilotReceiptTests(unittest.TestCase):
    def assert_pilot_status(self, receipts, manifest, expected):
        raw, pin = pin_manifest(receipts, manifest)
        self.assertEqual(check_pilot(encode(receipts), raw, pin), expected)

    def test_all_eleven_declarations_fit_v3_only(self):
        receipts, manifest = pilot_fixture()
        self.assert_pilot_status(receipts, manifest, CONSISTENT)
        self.assertEqual(check(encode(receipts)), "ENUM")

        # Rebuild every V2 binding so INVENTORY, not a V3 field or stale
        # transfer hash, distinguishes the old validator on the same evidence.
        legacy = fixture()
        for phase in PHASES:
            declarations = manifest[phase]["declarations"]
            self.assertEqual(len(declarations), 11)
            legacy["approval"][phase + "_ingress"] = declarations
            legacy[phase]["ingress"]["declarations"] = declarations
        rebind_approval(legacy)
        self.assertEqual(check(encode(legacy)), "INVENTORY")

    def test_independently_pinned_hops_can_have_different_inventories(self):
        receipts, manifest = pilot_fixture(final_shape="empty", continuation_inventory=[GLOB, PATCH])
        self.assert_pilot_status(receipts, manifest, CONSISTENT)
        # The initial hop's independently complete observations do not satisfy
        # the continuation pin even with the correct continuation byte identity.
        receipts["continuation"]["ingress"]["declarations"] = manifest["initial"]["declarations"]
        self.assert_pilot_status(receipts, manifest, "INGRESS_CAPTURE")

    def test_wrong_hop_capture_cannot_be_rebound(self):
        receipts, manifest = pilot_fixture(continuation_inventory=[PATCH, GLOB])
        self.assert_pilot_status(receipts, manifest, CONSISTENT)
        swapped_manifest = deepcopy(manifest)
        for phase, other_phase in zip(PHASES, reversed(PHASES), strict=True):
            other = manifest[other_phase]
            receipts[phase]["ingress"].update(
                capture=other["capture"], request=other["request"], declarations=other["declarations"],
            )
            adjust_transfer(receipts, phase, worker_request=other["request"])
            swapped_manifest[phase] = {**deepcopy(other), "phase": phase}
        receipts["history"]["ingress_request"] = receipts["continuation"]["ingress"]["request"]

        self.assert_pilot_status(receipts, manifest, "INGRESS_CAPTURE")
        self.assert_pilot_status(receipts, swapped_manifest, CONSISTENT)

    def test_wrong_case_cannot_reuse_a_byte_pinned_manifest(self):
        for key in PILOT_CASE_FIELDS:
            with self.subTest(case_field=key):
                receipts, manifest = pilot_fixture()
                raw, pin = pin_manifest(receipts, manifest)
                receipts["approval"][key] = (
                    fingerprint("other-" + key) if key in ("source", "build", "config") else "other-" + key
                )
                rebind_approval(receipts)
                expected = "STOCK_PIN" if key in ("binary", "model") else "MANIFEST_CASE"
                self.assertEqual(check_pilot(encode(receipts), raw, pin), expected)

    def test_pin_is_required_and_is_over_raw_bytes_before_decode(self):
        receipts, manifest = pilot_fixture()
        raw, pin = pin_manifest(receipts, manifest)
        encoded = encode(receipts)
        self.assertEqual(check_pilot(encoded, raw, None), "DIGEST")
        self.assertEqual(check_pilot(encoded, raw + b" ", pin), "MANIFEST_PIN")
        self.assertEqual(check_pilot(encoded, b"\xff", pin), "MANIFEST_PIN")
        receipts["approval"]["ingress_manifest"] = fingerprint("other-manifest")
        rebind_approval(receipts)
        self.assertEqual(check_pilot(encode(receipts), raw, pin), "MANIFEST_PIN")

    def test_manifest_uses_same_closed_bounded_decoder(self):
        receipts, _ = pilot_fixture()
        encoded = encode(receipts)
        for raw, expected in (
            (b"", "SIZE"),
            (b" " * (MAX_BYTES + 1), "SIZE"),
            (b"\xff", "JSON"),
            (b'{"case":{"generation":1,"generation":2}}', "DUPLICATE_KEY"),
            (b"1.0", "NUMBER"),
        ):
            with self.subTest(expected=expected):
                pin = hashlib.sha256(raw).hexdigest()
                self.assertEqual(check_pilot(encoded, raw, pin), expected)

    def test_receipt_and_manifest_have_distinct_domains(self):
        receipts, manifest = pilot_fixture()
        raw, pin = pin_manifest(receipts, manifest)
        self.assertEqual(check_pilot(encode(fixture()), raw, pin), "ENUM")
        rebind_approval(receipts, legacy_binding=True)
        self.assertEqual(check_pilot(encode(receipts), raw, pin), "BINDING")
        manifest["format"] = PILOT_FORMAT
        self.assert_pilot_status(receipts, manifest, "ENUM")

    def test_manifest_requires_two_distinct_ordered_capture_records(self):
        receipts, manifest = pilot_fixture()
        manifest["initial"], manifest["continuation"] = manifest["continuation"], manifest["initial"]
        self.assert_pilot_status(receipts, manifest, "ENUM")
        receipts, manifest = pilot_fixture()
        capture = manifest["initial"]["capture"]
        manifest["continuation"]["capture"] = capture
        receipts["continuation"]["ingress"]["capture"] = capture
        self.assert_pilot_status(receipts, manifest, "CAPTURE_REUSE")

    def test_observed_ingress_inventory_must_match_all_pinned_entries_in_order(self):
        for declarations in (
            HISTORICAL_DECLARATIONS[:-1],
            [*HISTORICAL_DECLARATIONS, PATCH],
            list(reversed(HISTORICAL_DECLARATIONS)),
        ):
            with self.subTest(size=len(declarations)):
                receipts, manifest = pilot_fixture()
                receipts["initial"]["ingress"]["declarations"] = declarations
                self.assert_pilot_status(receipts, manifest, "INGRESS_CAPTURE")

    def test_manifest_cannot_authorize_unpinned_declarations(self):
        for change, expected in (
            ({"name": "Patch"}, "TOOL"),
            ({"name": "patch_alias"}, "TOOL"),
            ({"type": "hosted"}, "ENUM"),
            (GLOB, "INVENTORY"),
        ):
            with self.subTest(change=change):
                receipts, manifest = pilot_fixture()
                changed = {**PATCH, **change}
                manifest["initial"]["declarations"][0] = changed
                receipts["initial"]["ingress"]["declarations"][0] = changed
                self.assert_pilot_status(receipts, manifest, expected)

    def test_unchanged_parameter_schema_cannot_excuse_declaration_drift(self):
        receipts, manifest = pilot_fixture()
        wire_declaration = {
            "name": "patch", "type": "function", "description": "Synthetic patch documentation",
            "parameters": {"type": "object", "properties": {"patchText": {"type": "string"}}},
        }
        edited = {**wire_declaration, "description": "Edited synthetic patch documentation"}
        self.assertEqual(wire_declaration["parameters"], edited["parameters"])
        self.assertNotEqual(fingerprint(wire_declaration), fingerprint(edited))
        changed = {**PATCH, "digest": fingerprint(edited)}
        manifest["initial"]["declarations"][0] = changed
        receipts["initial"]["ingress"]["declarations"][0] = changed
        self.assert_pilot_status(receipts, manifest, "TOOL")

    def test_patch_must_be_advertised_on_both_hops_and_is_the_only_approved_tool(self):
        receipts, manifest = pilot_fixture(continuation_inventory=[GLOB])
        self.assert_pilot_status(receipts, manifest, "INVENTORY")
        receipts, manifest = pilot_fixture(tool=GLOB)
        self.assert_pilot_status(receipts, manifest, "TOOL")

    def test_model_projection_is_patch_then_exact_zero_tool_shape(self):
        for phase, changes in (
            ("initial", {"declarations": [GLOB]}),
            ("initial", {"declarations": [PATCH, GLOB]}),
            ("continuation", {"declarations": [PATCH]}),
            ("continuation", {"tools_shape": "empty"}),
        ):
            with self.subTest(phase=phase, changes=changes):
                receipts, manifest = pilot_fixture()
                receipts[phase]["projection"].update(changes)
                self.assert_pilot_status(receipts, manifest, "PROJECTION")

    def test_rebound_cross_hop_reuse_of_worker_bytes_as_model_bytes_is_rejected(self):
        receipts, manifest = pilot_fixture(continuation_inventory=[PATCH])
        raw, pin = pin_manifest(receipts, manifest)
        reuse_request_digest(receipts, "initial", "continuation")
        self.assertEqual(check_pilot(encode(receipts), raw, pin), "REQUEST_SEMANTICS")


if __name__ == "__main__":
    unittest.main()
