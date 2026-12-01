"""Synthetic tests for the offline Podman source receipt builder."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from peer_image_archive import verify_archive
from peer_image_receipt import ReceiptError, build_source_receipt
from test_peer_image_archive import _fixture


_IMAGE_ID = "a" * 64
_REQUESTED_DIGEST = "sha256:6d43704baacd1bfbe7c295d7f13079d5d8104ed33568873133f8fc69980419df"
_PREFIX = "docker.io/library/python@"
_REQUESTED_REF = _PREFIX + _REQUESTED_DIGEST
_PLATFORM_REF = _PREFIX + "sha256:" + "b" * 64
_DIFF_IDS = ["sha256:" + "e" * 64, "sha256:" + "c" * 64]
_PULL = _IMAGE_ID.encode("ascii")


def _inspect(**overrides):
    return {
        "Id": _IMAGE_ID,
        "Os": "linux",
        "Architecture": "amd64",
        "RepoDigests": [_PLATFORM_REF, _REQUESTED_REF],
        "RootFS": {"Type": "layers", "Layers": _DIFF_IDS},
        **overrides,
    }


def _inspect_bytes(**overrides):
    return json.dumps([_inspect(**overrides)]).encode("utf-8")


class SourceReceiptTests(unittest.TestCase):
    def test_canonical_receipt_preserves_diff_id_order_for_either_full_id_form(self):
        expected = (
            b'{"architecture":"amd64","diff_ids":["' + _DIFF_IDS[0].encode() + b'","'
            + _DIFF_IDS[1].encode() + b'"],"image_id":"' + _PULL
            + b'","os":"linux","requested_digest":"' + _REQUESTED_DIGEST.encode()
            + b'","schema":"google-peer-source-image-v1"}'
        )
        for inspect_id in (_IMAGE_ID, "sha256:" + _IMAGE_ID):
            for pull in (_PULL, b"sha256:" + _PULL + b"\n"):
                with self.subTest(inspect_id=inspect_id, pull=pull):
                    self.assertEqual(build_source_receipt(_inspect_bytes(Id=inspect_id), pull), expected)

    def test_receipt_bytes_bind_to_a_synthetic_oci_archive(self):
        archive, source = _fixture()
        pull = source["image_id"].encode("ascii")
        inspect = _inspect_bytes(Id=source["image_id"], RootFS={"Type": "layers", "Layers": source["diff_ids"]})
        receipt = build_source_receipt(inspect, pull)
        receipt_sha = hashlib.sha256(receipt).hexdigest()
        with tempfile.TemporaryDirectory(prefix="oc-peer-image-receipt-") as temporary:
            path = Path(temporary) / "image.tar"
            path.write_bytes(archive)
            path.chmod(0o600)
            result = verify_archive(str(path), len(archive), hashlib.sha256(archive).hexdigest(),
                                    receipt, expected_source_sha256=receipt_sha)
        self.assertEqual(result["source_receipt_sha256"], receipt_sha)

    def test_pull_must_be_one_full_unambiguous_image_id(self):
        inspect = _inspect_bytes()
        for pull in (_PULL[:12], _PULL.upper(), _PULL + b"\r\n", _PULL + b"\n\n",
                     _PULL + b"\n" + _PULL, b" " + _PULL, b"\xff" + _PULL[1:], _IMAGE_ID):
            with self.subTest(pull=pull), self.assertRaises(ReceiptError):
                build_source_receipt(inspect, pull)
        wrong_inspect = _inspect_bytes(Id="d" * 64)
        with self.assertRaisesRegex(ReceiptError, "image IDs differ"):
            build_source_receipt(wrong_inspect, _PULL)

    def test_only_the_exact_qualified_repository_digest_establishes_provenance(self):
        for repo_digests in ([_PLATFORM_REF], [_REQUESTED_REF, _REQUESTED_REF],
                             ["library/python@" + _REQUESTED_DIGEST],
                             ["docker.io/library/python:3.12-alpine@" + _REQUESTED_DIGEST],
                             [_REQUESTED_REF, "example.invalid/python@" + _REQUESTED_DIGEST],
                             [_REQUESTED_REF, None], _REQUESTED_REF):
            raw = _inspect_bytes(RepoDigests=repo_digests)
            with self.subTest(repo_digests=repo_digests), self.assertRaises(ReceiptError):
                build_source_receipt(raw, _PULL)

    def test_rejects_wrong_platform_rootfs_type_and_diff_id_shape(self):
        for change in ({"Os": "windows"}, {"Architecture": "arm64"},
                       {"RootFS": {"Type": "overlay", "Layers": _DIFF_IDS}},
                       {"RootFS": {"Type": "layers", "Layers": []}},
                       {"RootFS": {"Type": "layers", "Layers": _DIFF_IDS[0]}},
                       {"RootFS": {"Type": "layers", "Layers": _DIFF_IDS * 33}},
                       {"RootFS": {"Type": "layers", "Layers": ["sha256:" + "F" * 64]}},
                       {"RootFS": {"Type": "layers", "Layers": [True]}}):
            raw = _inspect_bytes(**change)
            with self.subTest(change=change), self.assertRaises(ReceiptError):
                build_source_receipt(raw, _PULL)

    def test_rejects_ambiguous_or_invalid_inspect_document(self):
        duplicate_id = _inspect_bytes().replace(b'[{', b'[{"Id":"duplicate",', 1)
        duplicate_layers = _inspect_bytes().replace(b'"Layers":', b'"Layers":[],"Layers":', 1)
        for raw in (b"", b"[]", b"[null]", b"\xff", b" " * (64 * 1024 + 1),
                    b"[" * 2000 + b"]" * 2000, duplicate_id, duplicate_layers,
                    json.dumps(_inspect()).encode(), json.dumps([_inspect(), _inspect()]).encode(),
                    _inspect_bytes(Digest=_REQUESTED_DIGEST)):
            with self.subTest(length=len(raw)), self.assertRaises(ReceiptError):
                build_source_receipt(raw, _PULL)


if __name__ == "__main__":
    unittest.main()
