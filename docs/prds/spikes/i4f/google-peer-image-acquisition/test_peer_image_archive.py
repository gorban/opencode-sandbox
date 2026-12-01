"""Offline OCI export controls; no image import, Podman or network access."""

import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import peer_image_archive

from peer_image_archive import ArchiveError, verify_archive


def _json(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode()


def _digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _descriptor(data, media_type):
    return {"digest": _digest(data), "size": len(data), "mediaType": media_type}


def _fixture(*, raw_layer=False, extra_blob=False, plain=b"synthetic layer bytes only\n",
             packed=None, change_index=None, change_manifest=None, extra_members=(),
             directories=False, symlink=False):
    if packed is None:
        packed = plain if raw_layer else gzip.compress(plain)
    layer_type = "application/vnd.oci.image.layer.v1.tar"
    if not raw_layer:
        layer_type += "+gzip"
    layer = _descriptor(packed, layer_type)
    config = _json({
        "os": "linux", "architecture": "amd64",
        "rootfs": {"type": "layers", "diff_ids": [_digest(plain)]},
    }) + b"\n"
    config_desc = _descriptor(config, "application/vnd.oci.image.config.v1+json")
    manifest_record = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": config_desc, "layers": [layer],
    }
    if change_manifest is not None:
        change_manifest(manifest_record)
    manifest = _json(manifest_record)
    manifest_desc = _descriptor(manifest, "application/vnd.oci.image.manifest.v1+json")
    manifest_desc["platform"] = {"os": "linux", "architecture": "amd64"}
    index_record = {
        "schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [manifest_desc],
    }
    if change_index is not None:
        change_index(index_record)
    index = _json(index_record)
    entries = {
        "oci-layout": _json({"imageLayoutVersion": "1.0.0"}),
        "index.json": index,
        "blobs/sha256/" + _digest(manifest)[7:]: manifest,
        "blobs/sha256/" + _digest(config)[7:]: config,
        "blobs/sha256/" + _digest(packed)[7:]: packed,
    }
    if extra_blob:
        entries["blobs/sha256/" + "0" * 64] = b"unreferenced"
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:", format=tarfile.USTAR_FORMAT) as archive:
        if directories:
            for name in ("blobs", "blobs/sha256"):
                member = tarfile.TarInfo(name)
                member.type = tarfile.DIRTYPE
                archive.addfile(member)
        if symlink:
            member = tarfile.TarInfo("unexpected-link")
            member.type = tarfile.SYMTYPE
            member.linkname = "oci-layout"
            archive.addfile(member)
        for name, body in [*entries.items(), *extra_members]:
            member = tarfile.TarInfo(name)
            member.size = len(body)
            member.mode = 0o600
            archive.addfile(member, io.BytesIO(body))
    source = {
        "schema": "google-peer-source-image-v1",
        "requested_digest": "sha256:6d43704baacd1bfbe7c295d7f13079d5d8104ed33568873133f8fc69980419df",
        "image_id": _digest(config)[7:], "os": "linux", "architecture": "amd64",
        "diff_ids": [_digest(plain)],
    }
    return output.getvalue(), source


class OCIArchiveTests(unittest.TestCase):
    def _verify(self, raw, source):
        with tempfile.TemporaryDirectory(prefix="oc-peer-oci-offline-") as temporary:
            path = Path(temporary) / "image.tar"
            path.write_bytes(raw)
            path.chmod(0o600)
            return self._verify_path(path, raw, source)

    def _verify_path(self, path, raw, source, *, archive_sha=None, source_sha=None):
        if type(source) is dict:
            source = _json(source)
        archive_sha = hashlib.sha256(raw).hexdigest() if archive_sha is None else archive_sha
        source_sha = hashlib.sha256(source).hexdigest() if source_sha is None else source_sha
        return verify_archive(str(path), len(raw), archive_sha, source,
                              expected_source_sha256=source_sha)

    def test_gzip_and_uncompressed_layers_bind_to_source_diff_ids(self):
        for raw_layer in (False, True):
            with self.subTest(raw_layer=raw_layer):
                raw, source = _fixture(raw_layer=raw_layer)
                result = self._verify(raw, source)
                self.assertEqual(result["config_digest"], "sha256:" + source["image_id"])
                self.assertEqual(result["source_receipt_sha256"], hashlib.sha256(_json(source)).hexdigest())
                self.assertEqual(result["diff_ids"], source["diff_ids"])

    def test_wrong_source_diff_id_and_unreferenced_blob_are_refused(self):
        raw, source = _fixture()
        source["diff_ids"] = ["sha256:" + "f" * 64]
        with self.assertRaises(ArchiveError):
            self._verify(raw, source)
        raw, source = _fixture(extra_blob=True)
        with self.assertRaises(ArchiveError):
            self._verify(raw, source)

    def test_source_image_id_must_match_the_verified_config(self):
        raw, source = _fixture()
        wrong_source = source | {"image_id": "0" * 64}
        with self.assertRaisesRegex(ArchiveError, "OCI config does not match source image"):
            self._verify(raw, wrong_source)

    def test_config_descriptor_hashes_exact_metadata_bytes(self):
        raw, source = _fixture()
        config_name = "blobs/sha256/" + source["image_id"]
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
            member = archive.getmember(config_name)
        end = member.offset_data + member.size
        self.assertEqual(raw[end - 1:end], b"\n")
        # Change only the config's final JSON whitespace; size and parsed content match.
        changed = raw[:end - 1] + b" " + raw[end:]
        with self.assertRaisesRegex(ArchiveError, "OCI metadata digest mismatch"):
            self._verify(changed, source)

    def test_well_formed_layer_must_match_independently_pinned_diff_id(self):
        plain = b"original content\n"
        _, source = _fixture(plain=plain)
        rewritten_layer = gzip.compress(b"modified content\n")
        # The new manifest binds the rewritten layer's compressed size and digest.
        raw, _ = _fixture(plain=plain, packed=rewritten_layer)
        with self.assertRaisesRegex(ArchiveError, "OCI layer digest or diff ID mismatch"):
            self._verify(raw, source)

    def test_archive_byte_pin_is_required(self):
        raw, source = _fixture()
        with tempfile.TemporaryDirectory(prefix="oc-peer-oci-offline-") as temporary:
            path = Path(temporary) / "image.tar"
            path.write_bytes(raw)
            path.chmod(0o600)
            with self.assertRaises(ArchiveError):
                self._verify_path(path, raw, source, archive_sha="0" * 64)

    def test_source_record_uses_exact_calibration_bytes_and_schema(self):
        raw, source = _fixture()
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "image.tar"
            path.write_bytes(raw)
            path.chmod(0o600)
            source_bytes = _json(source)
            source_pin = hashlib.sha256(source_bytes).hexdigest()
            with self.assertRaisesRegex(ArchiveError, "receipt SHA-256 mismatch"):
                self._verify_path(path, raw, source_bytes + b"\n", source_sha=source_pin)
        for changed in (
            source | {"requested_digest": "sha256:" + "0" * 64},
            source | {"image_id": "sha256:" + source["image_id"]},
            source | {"architecture": "arm64"},
            source | {"path": "/image.tar"},
        ):
            with self.subTest(changed=changed), self.assertRaisesRegex(ArchiveError, "Invalid source"):
                self._verify(raw, changed)
        with self.assertRaisesRegex(ArchiveError, "Duplicate OCI JSON key"):
            self._verify(raw, source_bytes[:-1] + b',"os":"linux"}')

    def test_index_may_omit_optional_media_type(self):
        raw, source = _fixture(change_index=lambda index: index.pop("mediaType"), directories=True)
        self.assertEqual(self._verify(raw, source)["schema"], "google-peer-oci-export-v1")

    def test_graph_rejects_invalid_descriptor_and_extra_graph_edges(self):
        def change_descriptor(index):
            index["manifests"][0]["mediaType"] = []

        def add_subject(manifest):
            manifest["subject"] = manifest["config"]

        for label, change in (
            ("descriptor media type", {"change_index": change_descriptor}),
            ("optional platform set to null",
             {"change_index": lambda index: index["manifests"][0].update(platform=None)}),
            ("nonintegral schema version",
             {"change_index": lambda index: index.update(schemaVersion=2.0)}),
            ("additional edge", {"change_manifest": add_subject}),
        ):
            fixture = _fixture(**change)
            with self.subTest(label=label), self.assertRaises(ArchiveError):
                self._verify(*fixture)

    def test_duplicate_tar_members_and_nonzero_padding_are_refused(self):
        linked_member = _fixture(symlink=True)
        with self.assertRaisesRegex(ArchiveError, "outer OCI header"):
            self._verify(*linked_member)
        duplicate_member = _fixture(extra_members=[("oci-layout", b"duplicate")])
        with self.assertRaisesRegex(ArchiveError, "Unexpected OCI file"):
            self._verify(*duplicate_member)
        raw, source = _fixture()
        changed = bytearray(raw)
        changed[1023] = 1
        with self.assertRaisesRegex(ArchiveError, "padding"):
            self._verify(bytes(changed), source)
        with self.assertRaisesRegex(ArchiveError, "trailer"):
            self._verify(raw[:-1], source)

    def test_gzip_member_and_expansion_bounds(self):
        plain = b"part-one" + b"a" * (2 * 1024 * 1024)
        packed = gzip.compress(plain[:8]) + gzip.compress(plain[8:])
        raw, source = _fixture(plain=plain, packed=packed)
        self.assertEqual(self._verify(raw, source)["diff_ids"], [_digest(plain)])
        with (
            patch.object(peer_image_archive, "_MAX_GZIP_MEMBERS", 1),
            self.assertRaisesRegex(ArchiveError, "Too many OCI gzip members"),
        ):
            self._verify(raw, source)
        with (
            patch.object(peer_image_archive, "_MAX_TOTAL_EXPANDED", 9),
            self.assertRaisesRegex(ArchiveError, "expansion exceeded"),
        ):
            self._verify(raw, source)

    def test_damaged_gzip_is_refused_with_matching_archive_and_blob_pins(self):
        plain = b"synthetic layer bytes"
        packed = gzip.compress(plain)
        for damaged in (packed[:-1], packed + b"trailing", packed[:-8] + bytes(8)):
            fixture = _fixture(plain=plain, packed=damaged)
            with self.subTest(damaged=damaged), self.assertRaises(ArchiveError):
                self._verify(*fixture)

    def test_custody_rejects_symlink_ancestors_nonprivate_parents_and_special_files(self):
        raw, source = _fixture()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            private = root / "private"
            private.mkdir(mode=0o700)
            path = private / "image.tar"
            path.write_bytes(raw)
            path.chmod(0o600)
            link = root / "link"
            link.symlink_to(private, target_is_directory=True)
            fifo = private / "fifo"
            os.mkfifo(fifo, mode=0o600)
            for invalid in (link / path.name, fifo):
                with self.subTest(invalid=invalid), self.assertRaises(ArchiveError):
                    self._verify_path(invalid, raw, source)
            private.chmod(0o755)
            with self.assertRaisesRegex(ArchiveError, "directory lacks private ownership"):
                self._verify_path(path, raw, source)

    def test_same_byte_replacement_during_graph_read_is_refused(self):
        raw, source = _fixture()
        verify_graph = peer_image_archive._verify_graph
        for replace_parent in (False, True):
            with self.subTest(replace_parent=replace_parent), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                private = root / "private"
                private.mkdir(mode=0o700)
                path = private / "image.tar"
                path.write_bytes(raw)
                path.chmod(0o600)

                def replace_and_verify(
                    *args, replace_parent=replace_parent, root=root, private=private, path=path,
                ):
                    if replace_parent:
                        private.rename(root / "prior")
                        private.mkdir(mode=0o700)
                    else:
                        path.rename(private / "prior.tar")
                    path.write_bytes(raw)
                    path.chmod(0o600)
                    return verify_graph(*args)

                with (
                    patch.object(peer_image_archive, "_verify_graph", side_effect=replace_and_verify),
                    self.assertRaisesRegex(ArchiveError, "changed during verification"),
                ):
                    self._verify_path(path, raw, source)


if __name__ == "__main__":
    unittest.main()
