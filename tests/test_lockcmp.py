"""Offline unit tests for tools/lockcmp.py and committed tools/mise.{toml,lock} pins."""

from __future__ import annotations

import io
import os
from pathlib import Path
import runpy
import sys
import tempfile
import tomllib
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import host_tools, lockcmp


SAMPLE_LOCK_V3 = """lockfile_version = 3

[conda-packages.linux-x64."libz-1.0-0"]
url = "https://conda.anaconda.org/conda-forge/linux-64/libz-1.0-0.conda"
checksum = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

[[tools."conda:nss"]]
version = "3.118"
backend = "conda:nss"
specifiers = ["3.118"]

[tools."conda:nss".options]
channel = "conda-forge"

[tools."conda:nss"."platforms.linux-x64"]
url = "https://conda.anaconda.org/conda-forge/linux-64/nss-3.118.conda"
checksum = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
conda_deps = ["libz-1.0-0"]
"""


class LockcmpTests(unittest.TestCase):
    def test_committed_tools_mise_manifest_and_lock_valid(self) -> None:
        tools_dir = ROOT / "tools"
        manifest = tomllib.loads((tools_dir / "mise.toml").read_text(encoding="utf-8"))
        self.assertEqual(manifest["tool_config"], {"locked": True})
        self.assertIs(manifest["tool_config"]["locked"], True)
        self.assertEqual(manifest["settings"]["lockfile"], True)
        self.assertEqual(manifest["settings"]["lockfile_platforms"], ["linux-x64", "linux-arm64"])
        self.assertEqual(manifest["tools"], host_tools.PINNED_TOOLS)
        self.assertNotIn("aqua:FiloSottile/mkcert", manifest["tools"])
        # Comparing committed mise.lock to itself passes in both default and --strict mode.
        lock_path = str(tools_dir / "mise.lock")
        with mock.patch("sys.stdout", new_callable=io.StringIO):
            self.assertEqual(lockcmp.main(["lockcmp.py", lock_path, lock_path]), 0)
            self.assertEqual(lockcmp.main(["lockcmp.py", "--strict", lock_path, lock_path]), 0)

    def test_v3_and_v4_compare_equal_and_extra_fields_behavior(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oc-lockcmp-") as tmp:
            root = Path(tmp)
            a = root / "a.lock"
            b = root / "b.lock"
            a.write_text(SAMPLE_LOCK_V3, encoding="utf-8")
            b.write_text(
                'provenance = "sigstore"\n'
                + SAMPLE_LOCK_V3.replace("lockfile_version = 3", "lockfile_version = 4"),
                encoding="utf-8",
            )
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = lockcmp.main(["lockcmp.py", str(a), str(b)])
            self.assertEqual(rc, 0)
            self.assertIn("non-artifact field(s)", buf.getvalue())

            buf_strict = io.StringIO()
            with mock.patch("sys.stdout", buf_strict):
                rc_strict = lockcmp.main(["lockcmp.py", "--strict", str(a), str(b)])
            self.assertEqual(rc_strict, 1)
            self.assertIn("DIFF ('extra', 'top-level', 'provenance')", buf_strict.getvalue())

    def test_strict_empty_table_and_non_core_platform_field_diff(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oc-lockcmp-") as tmp:
            root = Path(tmp)
            a = root / "a.lock"
            b = root / "b.lock"
            a.write_text(SAMPLE_LOCK_V3, encoding="utf-8")
            b.write_text(SAMPLE_LOCK_V3 + "\n[tools.empty]\n", encoding="utf-8")
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                self.assertEqual(lockcmp.main(["lockcmp.py", "--strict", str(a), str(b)]), 1)
            self.assertIn("DIFF complete lock structures differ", buf.getvalue())

            # Non-core platform field (e.g. url_api) ignored without --strict, caught with --strict.
            b.write_text(
                SAMPLE_LOCK_V3 + 'url_api = "https://api.example.invalid"\n',
                encoding="utf-8",
            )
            with mock.patch("sys.stdout", new_callable=io.StringIO):
                self.assertEqual(lockcmp.main(["lockcmp.py", str(a), str(b)]), 0)
                self.assertEqual(lockcmp.main(["lockcmp.py", "--strict", str(a), str(b)]), 1)

    def test_multi_version_checksum_diff_and_single_dict_tool_entry(self) -> None:
        fixture = (
            'lockfile_version = 3\n'
            '[[tools.demo]]\nversion = "1"\nbackend = "conda:demo"\n'
            '[tools.demo."platforms.linux-x64"]\nurl = "https://e.invalid/1"\nchecksum = "sha256:11"\n'
            '[[tools.demo]]\nversion = "2"\nbackend = "conda:demo"\n'
            '[tools.demo."platforms.linux-x64"]\nurl = "https://e.invalid/2"\nchecksum = "sha256:22"\n'
        )
        with tempfile.TemporaryDirectory(prefix="oc-lockcmp-") as tmp:
            root = Path(tmp)
            a = root / "a.lock"
            b = root / "b.lock"
            a.write_text(fixture, encoding="utf-8")
            b.write_text(fixture.replace("sha256:11", "sha256:evil"), encoding="utf-8")
            for flags in ([], ["--strict"]):
                with mock.patch("sys.stdout", new_callable=io.StringIO):
                    self.assertEqual(lockcmp.main(["lockcmp.py", *flags, str(a), str(b)]), 1)

            # Single-dict (non-list) tool shape also flattens cleanly.
            single = '[tools.one]\nversion = "1"\nbackend = "conda:one"\n'
            a.write_text(single, encoding="utf-8")
            b.write_text(single, encoding="utf-8")
            with mock.patch("sys.stdout", new_callable=io.StringIO):
                self.assertEqual(lockcmp.main(["lockcmp.py", str(a), str(b)]), 0)

    def test_cli_flags_end_of_options_and_errors(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oc-lockcmp-") as tmp:
            root = Path(tmp)
            dash_file = root / "-odd.lock"
            normal = root / "normal.lock"
            dash_file.write_text(SAMPLE_LOCK_V3, encoding="utf-8")
            normal.write_text(SAMPLE_LOCK_V3, encoding="utf-8")
            with mock.patch("sys.stdout", new_callable=io.StringIO):
                self.assertEqual(lockcmp.main(["lockcmp.py", "--", str(dash_file), str(normal)]), 0)
            with mock.patch("sys.stderr", new_callable=io.StringIO):
                self.assertEqual(lockcmp.main(["lockcmp.py", "--unknown", str(normal), str(normal)]), 2)
                self.assertEqual(lockcmp.main(["lockcmp.py", str(normal)]), 2)

    def test_bounded_regular_file_refusals_and_bad_toml_shapes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oc-lockcmp-") as tmp:
            root = Path(tmp)
            real = root / "real.lock"
            real.write_text(SAMPLE_LOCK_V3, encoding="utf-8")
            link = root / "link.lock"
            link.symlink_to(real)
            subdir = root / "subdir"
            subdir.mkdir()

            with self.assertRaises(OSError):
                lockcmp.read_bounded_regular(link)
            with self.assertRaisesRegex(ValueError, "regular file"):
                lockcmp.read_bounded_regular(subdir)
            with self.assertRaisesRegex(ValueError, "exceeds"):
                lockcmp.read_bounded_regular(real, limit=8)

            # Simulate file growing after fstat (second size check).
            fake_stat = mock.Mock(st_mode=os.stat(real).st_mode, st_size=4)
            with mock.patch("os.fstat", return_value=fake_stat):
                with self.assertRaisesRegex(ValueError, "exceeds"):
                    lockcmp.read_bounded_regular(real, limit=8)

            # Malformed TOML and invalid table shapes return exit 2 cleanly.
            bad = root / "bad.lock"
            for content in (
                "not = [valid toml",
                'tools = "not-a-table"\n',
                'tools.demo = ["not-a-table"]\n',
                'conda-packages = "bad"\n',
                '[tools.demo]\noptions = "bad"\n',
                '[tools.demo]\n"platforms.linux-x64" = "bad"\n',
            ):
                bad.write_text(content, encoding="utf-8")
                with mock.patch("sys.stderr", new_callable=io.StringIO):
                    self.assertEqual(lockcmp.main(["lockcmp.py", str(bad), str(real)]), 2)

    def test_main_entrypoint_via_runpy(self) -> None:
        lock_path = str(ROOT / "tools" / "mise.lock")
        with mock.patch.object(sys, "argv", ["lockcmp.py", lock_path, lock_path]), \
             mock.patch("sys.stdout", new_callable=io.StringIO):
            with self.assertRaises(SystemExit) as cm:
                runpy.run_path(str(ROOT / "tools" / "lockcmp.py"), run_name="__main__")
            self.assertEqual(cm.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
