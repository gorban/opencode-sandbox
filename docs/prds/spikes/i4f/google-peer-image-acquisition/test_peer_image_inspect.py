"""Synthetic controls for offline projection of Podman inspect stdout."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from peer_image_archive import verify_archive
from peer_image_inspect import InspectError, project_image_inspect
from peer_image_receipt import ReceiptError, build_source_receipt
from test_peer_image_archive import _fixture
from test_peer_image_receipt import _inspect, _PULL


def _encode(value):
    return json.dumps(value).encode("utf-8")


class InspectProjectionTests(unittest.TestCase):
    def test_projection_preserves_all_selected_values_and_order(self):
        expected = _inspect(Id="sha256:" + _PULL.decode("ascii"))
        raw = {
            **expected,
            "RootFS": expected["RootFS"] | {"OpaqueLayerMetadata": "discard nested"},
            "Config": {"Labels": {"notes": "discard configuration"}},
            "RepoTags": ["discard tags"],
            "Size": 123456,
        }
        result = project_image_inspect(_encode([raw]))
        self.assertEqual(json.loads(result), [expected])
        self.assertNotIn(b"discard", result)
        self.assertEqual(build_source_receipt(result, _PULL),
                         build_source_receipt(_encode([expected]), _PULL))

    def test_semantic_fields_are_never_replaced_for_receipt_validation(self):
        wrong_platform = _encode([_inspect(Architecture="arm64")])
        projected = project_image_inspect(wrong_platform)
        self.assertEqual(json.loads(projected)[0]["Architecture"], "arm64")
        with self.assertRaisesRegex(ReceiptError, "Linux amd64"):
            build_source_receipt(projected, _PULL)

    def test_rejects_malformed_or_oversized_raw_stdout(self):
        cases = (b"", b"\xff", b"[" * 2000 + b"]" * 2000, b"[]\x00", b"[] []",
                 b'[{"Size":NaN}]', b" " * (128 * 1024 + 1), bytearray(b"[]"))
        for raw in cases:
            with self.subTest(length=len(raw)), self.assertRaises(InspectError):
                project_image_inspect(raw)

    def test_rejects_duplicate_keys_in_selected_and_discarded_objects(self):
        examples = (
            b'[{"Id":"x","I\\u0064":"y"}]',
            b'[{"RootFS":{"Layers":[],"Layers":[]}}]',
            b'[{"Config":{"Labels":{"annotation":"a","annotation":"b"}}}]',
        )
        for raw in examples:
            with self.subTest(raw=raw), self.assertRaisesRegex(InspectError, "Duplicate"):
                project_image_inspect(raw)

    def test_requires_one_object_with_all_selected_field_types(self):
        missing_id = _inspect()
        del missing_id["Id"]
        cases = (
            [], [_inspect(), _inspect()], [None], _inspect(), [missing_id],
            [_inspect(Id=7)], [_inspect(Os=None)], [_inspect(RepoDigests="x")],
            [_inspect(RepoDigests=[None])], [_inspect(RootFS=[])],
            [_inspect(RootFS={"Type": "layers"})],
            [_inspect(RootFS={"Type": "layers", "Layers": [False]})],
        )
        for case in cases:
            raw = _encode(case)
            with self.subTest(case=case), self.assertRaises(InspectError):
                project_image_inspect(raw)

    def test_rejects_overlarge_projection_and_invalid_selected_unicode(self):
        oversized_field = _encode([_inspect(Id="a" * (64 * 1024))])
        invalid_unicode = _encode([_inspect(Os="\ud800")])
        with self.assertRaisesRegex(InspectError, "receipt input bound"):
            project_image_inspect(oversized_field)
        with self.assertRaisesRegex(InspectError, "Invalid Unicode"):
            project_image_inspect(invalid_unicode)

    def test_projected_record_binds_to_archive_through_the_receipt_builder(self):
        archive, source = _fixture()
        pull_id = source["image_id"]
        inspect = _inspect(Id=pull_id, RootFS={"Type": "layers", "Layers": source["diff_ids"]},
                           RepoTags=["ignored"], Size=len(archive))
        projection = project_image_inspect(_encode([inspect]))
        receipt = build_source_receipt(projection, pull_id.encode("ascii"))
        receipt_sha = hashlib.sha256(receipt).hexdigest()
        with tempfile.TemporaryDirectory(prefix="oc-peer-inspect-") as temporary:
            path = Path(temporary) / "image.tar"
            path.write_bytes(archive)
            path.chmod(0o600)
            result = verify_archive(str(path), len(archive), hashlib.sha256(archive).hexdigest(),
                                    receipt, expected_source_sha256=receipt_sha)
        self.assertEqual(result["source_receipt_sha256"], receipt_sha)
        self.assertEqual(result["diff_ids"], source["diff_ids"])


if __name__ == "__main__":
    unittest.main()
