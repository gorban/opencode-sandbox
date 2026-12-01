"""Pure synthetic body observations for the stock patch pilot."""

from dataclasses import FrozenInstanceError, asdict
import sys
import unittest

from check_receipts import MAX_BYTES, PHASES, Refusal, check_pilot
import observe_pilot_ingress
from observe_pilot_ingress import ObservedDeclaration, WorkerIngressObservation, observe_worker_ingress
from test_check_receipts import (
    HISTORICAL_DECLARATIONS, adjust_transfer, encode, pilot_fixture, pin_manifest, reuse_request_digest,
)


# These are synthetic declaration objects, with independently computed SHA-256
# values. They are not preimages of the historical stock declaration pins.
PATCH = b'{"name":"patch","type":"function","parameters":{},"description":"Synthetic","strict":true}'
GLOB = b'{"type":"function","name":"glob","parameters":{}}'
PATCH_OBSERVED = ObservedDeclaration(
    "patch", "function", "fd6a69be7d62cb66252106d16bb1db67f73c27a3c2de48b2abbcccfb5392af04",
)
GLOB_OBSERVED = ObservedDeclaration(
    "glob", "function", "50f1e729463c215f377f223aaaf3e0c6685090177e424db99a35bce0a69c60f5",
)
INITIAL = b'{"tools":[' + PATCH + b',' + GLOB + b'],"input":[]}'
INITIAL_DIGEST = "4b1b9efca9f2044ddf7aa7927cf48b28ba1288f8333a44336d8b53f27d1e5c2b"
CONTINUATION = (
    b'{"tools":[' + PATCH + b',' + GLOB + b'],"input":['
    b'{"type":"function_call_output","call_id":"fake-call","output":"synthetic"}]}'
)
CONTINUATION_DIGEST = "178cdbf61ac557081d749675f5bf7183d0fdc84dce3ad681e7f93ebb3ecbe58f"


def observe(raw, phase="initial", capture_id="capture-a"):
    return observe_worker_ingress(raw, phase=phase, capture_id=capture_id)


class WorkerIngressTests(unittest.TestCase):
    def assert_refused(self, raw, reason, *, phase="initial", capture_id="capture-a"):
        with self.assertRaises(Refusal) as caught:
            observe(raw, phase=phase, capture_id=capture_id)
        self.assertEqual(str(caught.exception), reason)
        self.assertIsNone(caught.exception.__cause__)
        self.assertIsNone(caught.exception.__context__)

    def test_hashes_untouched_body_and_canonical_complete_declarations(self):
        reordered_keys = (
            b'{ "input": [], "tools": [ {"strict":true,"description":"Synthetic",'
            b'"parameters":{},"type":"function","name":"patch"}, '
            b'{"parameters":{},"name":"glob","type":"function"} ] }'
        )
        for raw, expected_body_digest in (
            (INITIAL, INITIAL_DIGEST),
            (reordered_keys, "c1daae9c4cff6e46d5be51620a9aac2782c0a4ef0e5bb63d5428daa56190048d"),
        ):
            with self.subTest(body_digest=expected_body_digest):
                self.assertEqual(observe(raw), WorkerIngressObservation(
                    "initial", "capture-a", expected_body_digest, "present", (PATCH_OBSERVED, GLOB_OBSERVED),
                ))

    def test_continuation_can_declare_same_inventory_over_distinct_body_bytes(self):
        initial = observe(INITIAL)
        continuation = observe(CONTINUATION, "continuation", "capture-b")
        self.assertEqual(continuation, WorkerIngressObservation(
            "continuation", "capture-b", CONTINUATION_DIGEST, "present", initial.declarations,
        ))
        self.assertNotEqual(initial.request, continuation.request)

    def test_preserves_order_and_never_fills_omitted_declarations(self):
        reverse = b'{"tools":[' + GLOB + b',' + PATCH + b']}'
        self.assertEqual(observe(reverse).declarations, (GLOB_OBSERVED, PATCH_OBSERVED))
        patch_only = b'{"tools":[' + PATCH + b']}'
        self.assertEqual(observe(patch_only).declarations, (PATCH_OBSERVED,))

    def test_digests_schema_metadata_even_when_parameters_are_unchanged(self):
        for old, changed in ((b'"Synthetic"', b'"Changed"'), (b'true}', b'false}')):
            with self.subTest(changed=changed):
                changed_tool = PATCH.replace(old, changed)
                observed = observe(b'{"tools":[' + changed_tool + b']}').declarations[0]
                self.assertEqual((observed.name, observed.type), (PATCH_OBSERVED.name, PATCH_OBSERVED.type))
                self.assertNotEqual(observed.digest, PATCH_OBSERVED.digest)

    def test_metadata_is_supplied_by_caller_and_output_is_frozen(self):
        raw = b'{"phase":"initial","capture":"body-id","input":"private-marker","tools":[' + PATCH + b']}'
        observed = observe(raw, "continuation", "outside-capture")
        self.assertEqual((observed.phase, observed.capture), ("continuation", "outside-capture"))
        self.assertNotIn("private-marker", repr(observed))
        with self.assertRaises(FrozenInstanceError):
            observed.capture = "other"
        declaration = observed.declarations[0]
        with self.assertRaises(FrozenInstanceError):
            declaration.name = "other"
        self.assert_refused(INITIAL, "ENUM", phase="title")
        self.assert_refused(INITIAL, "IDENTITY", capture_id="body/id")

    def test_reports_absent_and_empty_tools_without_conferring_eligibility(self):
        for phase in PHASES:
            for raw, shape in ((b'{"input":[]}', "absent"), (b'{"tools":[]}', "empty")):
                with self.subTest(phase=phase, shape=shape):
                    receipts, manifest = pilot_fixture()
                    capture = manifest[phase]["capture"]
                    observed = observe(raw, phase, capture)
                    self.assertEqual((observed.tools_shape, observed.declarations), (shape, ()))

                    pinned_manifest, pin = pin_manifest(receipts, manifest)
                    adjust_transfer(receipts, phase, worker_request=observed.request)
                    receipts[phase]["ingress"].update(request=observed.request, declarations=[])
                    self.assertEqual(check_pilot(encode(receipts), pinned_manifest, pin), "INGRESS_CAPTURE")

                    # Even a syntactically valid synthetic manifest with an empty
                    # observed inventory fails the unchanged patch requirement.
                    manifest[phase]["declarations"] = []
                    empty_raw, empty_pin = pin_manifest(receipts, manifest)
                    self.assertEqual(check_pilot(encode(receipts), empty_raw, empty_pin), "INVENTORY")

    def test_refuses_bad_size_encoding_json_duplicates_and_numbers(self):
        class BytesSubclass(bytes):
            pass

        for body, reason in (
            (b"", "SIZE"),
            (b" " * (MAX_BYTES + 1), "SIZE"),
            (bytearray(INITIAL), "SIZE"),
            (BytesSubclass(INITIAL), "SIZE"),
            (b'{"input":"\xff"}', "JSON"),
            (b'{"private-marker":', "JSON"),
            (b"[]", "JSON"),
            (b'{"tools":[],"tools":[]}', "DUPLICATE_KEY"),
            (b'{"tools":[{"parameters":{"private-field":0,"private-field":1}}]}', "DUPLICATE_KEY"),
            (b'{"value":99999999999999999}', "NUMBER"),
            (b'{"value":0.1}', "NUMBER"),
            (b'{"value":NaN}', "NUMBER"),
            (b'{"value":Infinity}', "NUMBER"),
        ):
            with self.subTest(reason=reason, input_type=type(body)):
                self.assert_refused(body, reason)
        self.assertEqual(observe(b"{}" + b" " * (MAX_BYTES - 2)).tools_shape, "absent")

    def test_nesting_boundary_counts_root_and_only_containers(self):
        def nested_array(depth):
            return b'{"input":' + b'[' * depth + b'0' + b']' * depth + b'}'

        self.assertEqual(observe(nested_array(31)).tools_shape, "absent")
        self.assert_refused(nested_array(32), "DEPTH")
        self.assert_refused(nested_array(2000), "DEPTH")

    def test_refuses_malformed_or_unrecognized_tool_declarations(self):
        for body, reason in (
            (b'{"tools":null}', "INVENTORY"),
            (b'{"tools":{}}', "INVENTORY"),
            (b'{"tools":"patch"}', "INVENTORY"),
            (b'{"tools":[true]}', "DECLARATION"),
            (b'{"tools":[{"name":"patch","type":"function"}]}', "DECLARATION"),
            (b'{"tools":[{"name":"patch","type":"function","parameters":[] }]}', "DECLARATION"),
            (b'{"tools":[' + PATCH.replace(b'"function"', b'"hosted"') + b']}', "ENUM"),
            (b'{"tools":[' + PATCH.replace(b'"patch"', b'"Patch"') + b']}', "TOOL"),
            (b'{"tools":[' + PATCH.replace(b'"patch"', b'"unknown"') + b']}', "TOOL"),
            (b'{"tools":[' + PATCH.replace(b'"patch"', b'123') + b']}', "TOOL"),
            (b'{"tools":[' + PATCH + b',' + PATCH + b']}', "INVENTORY"),
            (b'{"tools":[' + b','.join([PATCH] * 12) + b']}', "INVENTORY"),
        ):
            with self.subTest(reason=reason):
                self.assert_refused(body, reason)

    def test_refusal_traceback_retains_only_the_fixed_reason_in_producer_frames(self):
        for raw, reason in (
            (b'{"private-marker":', "JSON"),
            (b'{"input":"private-marker","tools":null}', "INVENTORY"),
        ):
            with self.subTest(reason=reason), self.assertRaises(Refusal):
                self.observe_and_check_refusal_traceback(raw, reason)

    def observe_and_check_refusal_traceback(self, raw, reason):
        try:
            observe_worker_ingress(raw, phase="initial", capture_id="capture-a")
        finally:
            # Inspect the active refusal before assertRaises clears its traceback.
            refusal = sys.exception()
            if isinstance(refusal, Refusal):
                self.assertEqual(str(refusal), reason)
                self.assertIsNone(refusal.__cause__)
                self.assertIsNone(refusal.__context__)
                frame = refusal.__traceback__
                producer_locals = []
                while frame is not None:
                    if frame.tb_frame.f_globals is vars(observe_pilot_ingress):
                        producer_locals.append(dict(frame.tb_frame.f_locals))
                    frame = frame.tb_next
                self.assertEqual(producer_locals, [{"reason": reason}])

    def test_refuses_synthetic_declaration_digests_given_matching_body_and_capture_pins(self):
        receipts, manifest = pilot_fixture()
        capture = manifest["initial"]["capture"]
        manifest["initial"].update(request=INITIAL_DIGEST, declarations=HISTORICAL_DECLARATIONS[:2])
        pinned_manifest, pin = pin_manifest(receipts, manifest)
        observed = observe(INITIAL, capture_id=capture)
        adjust_transfer(receipts, "initial", worker_request=observed.request)
        receipts["initial"]["ingress"].update(
            capture=observed.capture, request=observed.request,
            declarations=[asdict(tool) for tool in observed.declarations],
        )
        self.assertEqual(check_pilot(encode(receipts), pinned_manifest, pin), "INGRESS_CAPTURE")

    def test_same_and_cross_hop_raw_body_reuse_is_refused_despite_rebound_references(self):
        # Use synthetic V3 stand-ins for the declaration pins. Only the body
        # identities come from the observer. This is a byte-identity negative,
        # not a positive composition with historical stock declarations.
        for projection, ingress, refusal in (
            ("initial", "initial", "PROJECTION"),
            ("continuation", "continuation", "PROJECTION"),
            ("initial", "continuation", "REQUEST_SEMANTICS"),
            ("continuation", "initial", "REQUEST_SEMANTICS"),
        ):
            with self.subTest(projection=projection, ingress=ingress):
                receipts, manifest = pilot_fixture()
                for phase, raw, expected_digest in (
                    ("initial", INITIAL, INITIAL_DIGEST),
                    ("continuation", CONTINUATION, CONTINUATION_DIGEST),
                ):
                    observation = observe(raw, phase, manifest[phase]["capture"])
                    manifest[phase]["request"] = expected_digest
                    adjust_transfer(receipts, phase, worker_request=observation.request)
                    receipts[phase]["ingress"]["request"] = observation.request
                receipts["history"]["ingress_request"] = manifest["continuation"]["request"]
                pinned_manifest, pin = pin_manifest(receipts, manifest)
                reuse_request_digest(receipts, projection, ingress)
                self.assertEqual(check_pilot(encode(receipts), pinned_manifest, pin), refusal)


if __name__ == "__main__":
    unittest.main()
