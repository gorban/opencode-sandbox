"""Synthetic, offline coverage for the acquisition preflight plan."""

from dataclasses import FrozenInstanceError
import hashlib
import json
import unittest
from unittest.mock import patch

from peer_acquisition_plan import AcquisitionPlanError, load_plan
from peer_image_archive import _source_record
from peer_image_receipt import build_source_receipt
from peer_origin_proxy import parse_connect
import peer_origin_server


def _record(**overrides):
    return {
        "schema": "google-peer-image-acquisition-v1",
        "image": "docker.io/library/python:3.12-alpine",
        "image_digest": "sha256:6d43704baacd1bfbe7c295d7f13079d5d8104ed33568873133f8fc69980419df",
        "platform": "linux/amd64",
        "acquisition_uid": 33001,
        "proxy_uid": 33002,
        "proxy_address": "127.0.0.1",
        "proxy_port": 32181,
        "origins": {
            "registry.example": ["1.1.1.1", "2606:4700::1111"],
            "token.example": ["8.8.8.8"],
            "blob.example": ["1.1.1.1"],
        },
        **overrides,
    }


def _raw(record):
    return json.dumps(record).encode("utf-8")


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _load(raw):
    return load_plan(raw, _sha(raw))


class AcquisitionPlanTests(unittest.TestCase):
    def test_same_origin_map_covers_connect_and_exact_firewall_addresses(self):
        plan = _load(_raw(_record()))
        for host in plan.origins:
            request = f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode("ascii")
            self.assertEqual(parse_connect(request, plan.origins), host)

        rendered_origins = [
            line.split(" daddr ")[1].split()[0]
            for line in plan.firewall.splitlines()
            if " tcp dport 443 " in line
        ]
        self.assertCountEqual(rendered_origins, ("1.1.1.1", "8.8.8.8", "2606:4700::1111"))
        self.assertIn("meta skuid 33001 drop", plan.firewall)
        self.assertIn("meta skuid 33002 drop", plan.firewall)
        self.assertEqual(dict(plan.proxy_environment), {"HTTPS_PROXY": "http://127.0.0.1:32181"})

    def test_exact_plan_sha256_even_if_json_only_differs_in_whitespace(self):
        raw = _raw(_record())
        sha = _sha(raw)
        self.assertEqual(load_plan(raw, sha).sha256, sha)
        different_bytes = raw + b"\n"
        with self.assertRaisesRegex(AcquisitionPlanError, "SHA-256 mismatch"):
            load_plan(different_bytes, sha)

    def test_immutable_plan_origin_map_and_proxy_environment(self):
        plan = _load(_raw(_record()))
        with self.assertRaises(FrozenInstanceError):
            plan.proxy_port = 12345
        with self.assertRaises(TypeError):
            plan.origins["other.example"] = ("1.1.1.1",)
        self.assertIsInstance(plan.origins["registry.example"], tuple)
        proxy_environment = plan.proxy_environment
        with self.assertRaises(TypeError):
            proxy_environment["NO_PROXY"] = "*"

    def test_proxy_environment_uses_only_validated_endpoint(self):
        ambient = {"http_proxy": "ambient", "HTTPS_PROXY": "ambient", "ALL_PROXY": "ambient", "HOME": "/tmp"}
        with patch.dict("os.environ", ambient, clear=True):
            plan = _load(_raw(_record(proxy_port=43210)))
            self.assertEqual(dict(plan.proxy_environment), {"HTTPS_PROXY": "http://127.0.0.1:43210"})
        self.assertIn("ip daddr 127.0.0.1 tcp dport 43210", plan.firewall)

    def test_rejects_loopback_alias_server_cannot_bind(self):
        raw = _raw(_record(proxy_address="127.0.0.2"))
        with self.assertRaisesRegex(AcquisitionPlanError, "exact proxy listener"):
            _load(raw)

    def test_plan_origin_policy_hands_off_directly_to_server(self):
        plan = _load(_raw(_record()))
        endpoint = (plan.proxy_address, plan.proxy_port)
        with (patch.object(peer_origin_server.socket, "socket") as socket_factory,
              patch.object(peer_origin_server.signal, "signal"),
              patch.object(peer_origin_server, "_check_supervisor"),
              patch.object(peer_origin_server, "_serve", return_value=0) as serve):
            listener = socket_factory.return_value.__enter__.return_value
            listener.getsockname.return_value = endpoint
            peer_origin_server.serve_loopback(*endpoint, plan.origins)

        listener.bind.assert_called_once_with(endpoint)
        serve.assert_called_once()
        self.assertIs(serve.call_args.args[2], plan.origins)

    def test_plan_image_and_platform_match_archive_source_receipt(self):
        plan = _load(_raw(_record()))
        os_name, arch = plan.platform.split("/")
        image_id = "1" * 64
        diff_ids = ["sha256:" + "2" * 64]
        inspect = _raw([{
            "Id": image_id,
            "RepoDigests": [plan.pull_reference],
            "Os": os_name,
            "Architecture": arch,
            "RootFS": {"Type": "layers", "Layers": diff_ids},
        }])
        source = build_source_receipt(inspect, image_id.encode("ascii"))
        record = _source_record(source, _sha(source))
        self.assertEqual(record["requested_digest"], plan.image_digest)
        self.assertEqual((record["os"], record["architecture"]), (os_name, arch))
        self.assertEqual(record["image_id"], image_id)
        self.assertEqual(record["diff_ids"], diff_ids)

    def test_rejects_extra_missing_and_unreviewed_fields(self):
        missing = _record()
        del missing["origins"]
        cases = (missing, _record(schema="google-peer-image-acquisition-v2"), _record(firewall_origins=[]),
                 _record(image_digest="sha256:" + "0" * 64), _record(platform="linux/arm64"),
                 _record(image="docker.io/library/python:latest"), _record(proxy_uid=33001),
                 _record(proxy_address="::1"), _record(proxy_port=True), _record(acquisition_uid="33001"),
                 _record(origins={"registry.example": ["10.0.0.1"]}))
        for record in cases:
            with self.subTest(record=record):
                with self.assertRaises(AcquisitionPlanError):
                    _load(_raw(record))

    def test_rejects_repeated_json_keys_at_root_and_inside_origin_map(self):
        raw = _raw(_record())
        for duplicate in (raw[:-1] + b', "proxy_port": 32181}',
                          raw.replace(b'"origins": {', b'"origins": {"registry.example": ["1.1.1.1"],')):
            with self.subTest(duplicate=duplicate):
                with self.assertRaisesRegex(AcquisitionPlanError, "Repeated plan key"):
                    _load(duplicate)

    def test_rejects_oversized_malformed_and_unsupported_json(self):
        for raw in (b"[", b"\xff", b"[" * 2000 + b"]" * 2000, b"[]", b"[NaN]", b"[1.5]", b" " * 16385):
            with self.subTest(length=len(raw)):
                with self.assertRaises(AcquisitionPlanError):
                    _load(raw)


if __name__ == "__main__":
    unittest.main()
