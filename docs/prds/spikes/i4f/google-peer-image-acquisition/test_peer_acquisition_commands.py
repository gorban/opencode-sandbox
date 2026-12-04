"""Synthetic argv and environment checks without running Podman."""

from dataclasses import FrozenInstanceError, replace
import unittest
from unittest.mock import patch

from peer_acquisition_commands import (
    EMPTY_AUTHFILE_BYTES,
    AcquisitionCommandError,
    GuestPaths,
    build_inspect,
    build_pull,
    build_save,
)
from test_peer_acquisition_plan import _load, _raw, _record


_IMAGE_ID = "6" * 64
_FULL_ID = "sha256:" + _IMAGE_ID
_REFERENCE = (
    "docker.io/library/python@"
    "sha256:6d43704baacd1bfbe7c295d7f13079d5d8104ed33568873133f8fc69980419df"
)


def _paths(**overrides):
    return GuestPaths(**{
        "podman": "/usr/bin/podman",
        "home": "/var/tmp/acquisition/home",
        "runtime_dir": "/var/tmp/acquisition/runtime",
        "temp_dir": "/var/tmp/acquisition/tmp",
        "authfile": "/var/tmp/acquisition/auth.json",
        "archive": "/var/tmp/acquisition/image.tar",
        **overrides,
    })


class AcquisitionCommandTests(unittest.TestCase):
    def test_exact_digest_pull_with_tls_platform_and_empty_authfile_pin(self):
        plan = _load(_raw(_record(proxy_port=18443)))
        pull = build_pull(plan, _paths())
        self.assertEqual(pull.argv, (
            "/usr/bin/podman", "image", "pull", "--quiet", "--policy=always", "--tls-verify=true",
            "--platform=linux/amd64", "--authfile=/var/tmp/acquisition/auth.json", _REFERENCE,
        ))
        self.assertEqual(pull.env["HTTPS_PROXY"], "http://127.0.0.1:18443")
        self.assertEqual(EMPTY_AUTHFILE_BYTES, b'{"auths":{}}\n')

    def test_rejects_modified_pins_on_an_exact_plan_instance(self):
        plan = _load(_raw(_record()))
        paths = _paths()
        changes = (
            {"image": "docker.io/library/python:latest"}, {"image_digest": "sha256:" + "0" * 64},
            {"platform": "linux/arm64"}, {"proxy_address": "127.0.0.2"}, {"proxy_port": True},
            {"proxy_port": "32181"}, {"proxy_port": 443}, {"proxy_port": 65536},
        )
        for pins in changes:
            modified = replace(plan, **pins)
            with self.subTest(pins=pins), self.assertRaises(AcquisitionCommandError):
                build_pull(modified, paths)

    def test_inspect_and_oci_save_use_the_full_config_id_only(self):
        paths = _paths()
        self.assertEqual(build_inspect(paths, _IMAGE_ID).argv,
                         ("/usr/bin/podman", "image", "inspect", _FULL_ID))
        self.assertEqual(build_save(paths, _FULL_ID).argv, (
            "/usr/bin/podman", "image", "save", "--format=oci-archive",
            "--output=/var/tmp/acquisition/image.tar", _FULL_ID,
        ))

    def test_environments_are_complete_and_proxy_is_pull_only(self):
        plan = _load(_raw(_record()))
        paths = _paths()
        ambient = {
            "HOME": "/other/home", "HTTPS_PROXY": "ambient", "http_proxy": "ambient",
            "NO_PROXY": "ambient", "ALL_PROXY": "ambient", "REGISTRY_AUTH_FILE": "ambient",
            "CONTAINER_HOST": "ambient", "XDG_CONFIG_HOME": "ambient",
            "PODMAN_NO_PAUSE_PROCESS": "0",
        }
        expected = {
            "HOME": paths.home, "XDG_RUNTIME_DIR": paths.runtime_dir, "TMPDIR": paths.temp_dir,
            "PATH": "/usr/bin", "LC_ALL": "C",
            "PODMAN_NO_PAUSE_PROCESS": "1",
        }
        with patch.dict("os.environ", ambient, clear=True):
            pull = build_pull(plan, paths)
            inspect = build_inspect(paths, _FULL_ID)
            save = build_save(paths, _FULL_ID)

        self.assertEqual(dict(pull.env), expected | dict(plan.proxy_environment))
        self.assertEqual(dict(inspect.env), expected)
        self.assertEqual(dict(save.env), expected)
        with self.assertRaises(TypeError):
            scan_env = inspect.env
            scan_env["HTTPS_PROXY"] = "ambient"
        with self.assertRaises(FrozenInstanceError):
            pull.argv = ()

    def test_rejects_noncanonical_or_reused_guest_path_pins(self):
        cases = (
            {"podman": "podman"}, {"home": "/"}, {"runtime_dir": "//var/tmp/runtime"},
            {"temp_dir": "/var/./tmp"}, {"archive": "/var/tmp/../image.tar"},
            {"authfile": "/var/tmp/auth.json/"}, {"authfile": "/var/tmp/auth.json\n"},
            {"archive": None}, {"archive": "/" + "a" * 256}, {"archive": "/var/tmp/acquisition/auth.json"},
        )
        for pins in cases:
            with self.subTest(pins=pins), self.assertRaises(AcquisitionCommandError):
                _paths(**pins)

    def test_inspect_and_save_reject_ambiguous_non_config_selectors(self):
        paths = _paths()
        bad_ids = (None, 1, "6" * 12, "6" * 65, "A" * 64, "sha256:" + "6" * 63,
                   "sha256:" + _FULL_ID, _REFERENCE, _FULL_ID + "\n")
        for build in (build_inspect, build_save):
            for image_id in bad_ids:
                with self.subTest(build=build, image_id=image_id), self.assertRaises(AcquisitionCommandError):
                    build(paths, image_id)


if __name__ == "__main__":
    unittest.main()
