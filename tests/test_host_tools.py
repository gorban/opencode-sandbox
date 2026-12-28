"""Offline unit tests for tools/host_tools.py and tools/oc_pg_migrate.py (100% statement and branch coverage)."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import host_tools as ht
from tools import oc_pg_migrate as pgm


def _make_fake_mise(bin_dir: Path, script_body: str) -> Path:
    mise_path = bin_dir / "mise"
    mise_path.write_text("#!/usr/bin/env bash\nset -euo pipefail\n" + script_body, encoding="utf-8")
    mise_path.chmod(0o700)
    return mise_path


def _copy_valid_tools(dst_tools: Path) -> None:
    dst_tools.mkdir(mode=0o700, exist_ok=True)
    for name in ("mise.toml", "mise.lock"):
        shutil.copy2(ROOT / "tools" / name, dst_tools / name)
        (dst_tools / name).chmod(0o600)


class HostToolsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="oc-host-tools-")
        self.root = Path(self._tmp.name)
        self.root.chmod(0o700)
        self.home = self.root / "home"
        self.home.mkdir(mode=0o700)
        self.sandbox = self.home / "opencode-sandbox"
        self.sandbox.mkdir(mode=0o700)
        self.mise_root = self.root / "state" / "mise"
        self.tools_dir = self.root / "repo" / "tools"
        self.tools_dir.parent.mkdir(mode=0o700)
        _copy_valid_tools(self.tools_dir)
        self.bin_dir = self.root / "bin"
        self.bin_dir.mkdir(mode=0o700)
        self.base_env = {
            "HOME": str(self.home),
            "PATH": f"{self.bin_dir}:/usr/bin:/bin",
            "XDG_DATA_HOME": str(self.home / ".local" / "share"),
            "XDG_CONFIG_HOME": "",
        }

    def tearDown(self) -> None:
        # Ensure chmod-hardened dirs are removable.
        for cur, dirs, files in os.walk(self.root):
            os.chmod(cur, 0o700)
            for name in files:
                p = Path(cur) / name
                if not p.is_symlink():
                    p.chmod(0o600)
        self._tmp.cleanup()

    def test_sandbox_roots_and_control_char_checks(self) -> None:
        self.assertTrue(ht.has_control_chars("a\nb"))
        self.assertTrue(ht.has_control_chars("a\x7fb"))
        self.assertFalse(ht.has_control_chars("/safe/path"))
        extra_home = self.root / "extra-home"
        extra_home.mkdir(mode=0o700)
        roots = ht.sandbox_roots(
            self.sandbox,
            {"HOME": str(self.home)},
            {"HOME": str(extra_home)},
            extra_homes=(self.home, extra_home, "relative-ignored"),
        )
        self.assertIn(self.sandbox.resolve(), roots)
        self.assertIn((extra_home / "opencode-sandbox").resolve(), roots)
        with self.assertRaises(ht.UnsafePathError):
            ht.sandbox_roots("relative/sb", self.base_env)
        # Non-absolute pw_dir / HOME ignored cleanly.
        fake_pw = mock.Mock(pw_dir="relative")
        with mock.patch("pwd.getpwuid", return_value=fake_pw):
            minimal = ht.sandbox_roots(self.sandbox, {"HOME": "relative"})
            self.assertTrue(minimal)

    def test_trusted_walk_edge_cases(self) -> None:
        sb = ht.sandbox_roots(self.sandbox, self.base_env)
        # Root path and parent traversal refused.
        with self.assertRaises(ht.UnsafePathError):
            ht.trusted_walk(Path("/"), sb)
        with self.assertRaises(ht.UnsafePathError):
            ht.trusted_walk(Path("/tmp/../etc"), sb)

        # Normal existing file + symlink parent outside sandbox + relative symlink with ..
        real_dir = self.root / "real"
        real_dir.mkdir(mode=0o700)
        (real_dir / "file").write_text("ok", encoding="utf-8")
        link_dir = self.root / "linkdir"
        link_dir.symlink_to("./real")
        w = ht.trusted_walk(link_dir / "file", sb, follow_final=False)
        self.assertEqual(w.leaf, real_dir / "file")

        # Dot and dotdot inside symlink target.
        rel_link = self.root / "rellink"
        rel_link.symlink_to("./real/../real")
        w2 = ht.trusted_walk(rel_link / "file", sb, follow_final=False)
        self.assertEqual(w2.leaf, real_dir / "file")

        # Leaf symlink and dangling leaf symlink refused when follow_final=False.
        leaf_link = self.root / "leaf_link"
        leaf_link.symlink_to(real_dir / "file")
        with self.assertRaisesRegex(ht.UnsafePathError, "leaf symlink"):
            ht.trusted_walk(leaf_link, sb, follow_final=False)
        dangling = self.root / "dangling"
        dangling.symlink_to(self.root / "does-not-exist")
        with self.assertRaisesRegex(ht.UnsafePathError, "leaf symlink"):
            ht.trusted_walk(dangling, sb, follow_final=False)

        # follow_final=True resolves leaf symlink outside sandbox.
        wf = ht.trusted_walk(leaf_link, sb, follow_final=True)
        self.assertEqual(wf.leaf, real_dir / "file")
        wf_no_mode = ht.trusted_walk(leaf_link, sb, follow_final=True, check_ancestor_modes=False)
        self.assertEqual(wf_no_mode.leaf, real_dir / "file")

        # Symlink loop exceeds hop cap.
        loop_a = self.root / "loop_a"
        loop_b = self.root / "loop_b"
        loop_a.symlink_to(loop_b)
        loop_b.symlink_to(loop_a)
        with self.assertRaisesRegex(ht.UnsafePathError, "too many symlink hops"):
            ht.trusted_walk(loop_a, sb, follow_final=True)

        # Symlink target with control character refused.
        ctrl_link = self.root / "ctrl_link"
        ctrl_link.symlink_to("/tmp/bad\nname")
        with self.assertRaisesRegex(ht.UnsafePathError, "unsafe symlink target"):
            ht.trusted_walk(ctrl_link, sb, follow_final=True)

        # Intermediate sandbox symlink refused even when resolving outside sandbox.
        sb_link = self.sandbox / "escape"
        sb_link.symlink_to(real_dir)
        with self.assertRaisesRegex(ht.UnsafePathError, "forbidden root"):
            ht.trusted_walk(sb_link / "file", sb)
        with self.assertRaisesRegex(ht.UnsafePathError, "leaf enters forbidden root"):
            ht.trusted_walk(self.sandbox, sb)

        # Missing intermediate / missing leaf handling.
        with self.assertRaises(FileNotFoundError):
            ht.trusted_walk(self.root / "missing" / "leaf", sb, allow_missing_tail=False)
        with self.assertRaises(FileNotFoundError):
            ht.trusted_walk(self.root / "missing_leaf", sb, allow_missing_tail=False)
        wm = ht.trusted_walk(self.root / "missing" / "sub" / "leaf", sb, allow_missing_tail=True)
        self.assertEqual(wm.missing_tail, ("missing", "sub", "leaf"))
        wm2 = ht.trusted_walk(self.root / "missing" / "sub", sb, follow_final=True, allow_missing_tail=True, check_ancestor_modes=False)
        self.assertEqual(wm2.missing_tail, ("missing", "sub"))
        wm_leaf = ht.trusted_walk(self.root / "missing_leaf", sb, allow_missing_tail=True)
        self.assertEqual(wm_leaf.missing_tail, ("missing_leaf",))
        wm_leaf2 = ht.trusted_walk(self.root / "missing_leaf", sb, allow_missing_tail=True, check_ancestor_modes=False)
        self.assertEqual(wm_leaf2.missing_tail, ("missing_leaf",))

        # Cumulative missing-tail check catches sandbox entry & bad tail components.
        sb_absent = self.root / "missing" / "future-sb"
        with self.assertRaisesRegex(ht.UnsafePathError, "missing tail enters forbidden root"):
            ht.trusted_walk(sb_absent / "sub" / "leaf", (*sb, sb_absent), allow_missing_tail=True)
        with self.assertRaisesRegex(ht.UnsafePathError, "invalid tail component"):
            ht._check_missing_tail(self.root, ("..",), sb)

    def test_ancestor_mode_and_owner_refusals(self) -> None:
        sb = ht.sandbox_roots(self.sandbox, self.base_env)
        # Non-directory ancestor, untrusted owner, and world-writable ancestor.
        fake_file_stat = mock.Mock(st_mode=stat.S_IFREG | 0o600, st_uid=os.geteuid())
        with mock.patch("os.lstat", return_value=fake_file_stat):
            with self.assertRaisesRegex(ht.UnsafePathError, "not a directory"):
                ht._validate_ancestor_modes(self.root)
        fake_foreign = mock.Mock(st_mode=stat.S_IFDIR | 0o755, st_uid=os.geteuid() + 1)
        with mock.patch("os.lstat", return_value=fake_foreign):
            with self.assertRaisesRegex(ht.UnsafePathError, "untrusted ancestor owner"):
                ht._validate_ancestor_modes(self.root)
        fake_writable = mock.Mock(st_mode=stat.S_IFDIR | 0o777, st_uid=os.geteuid())
        with mock.patch("os.lstat", return_value=fake_writable):
            with self.assertRaisesRegex(ht.UnsafePathError, "group/world writable"):
                ht._validate_ancestor_modes(self.root)
        # World-writable child inside private 0o700 owner ancestor is allowed by private_owner rule.
        child = self.root / "wide_child"
        child.mkdir(mode=0o777)
        child.chmod(0o777)
        ht._validate_ancestor_modes(child)
        # Exercise ancestor check failing via trusted_walk.
        with mock.patch("tools.host_tools._validate_ancestor_modes", side_effect=ht.UnsafePathError("bad")):
            with self.assertRaises(ht.UnsafePathError):
                ht.trusted_walk(self.root / "home", sb)

    def test_validate_forwarded_host_dir_private_dir_and_regular(self) -> None:
        sb = ht.sandbox_roots(self.sandbox, self.base_env)
        # Forwarded host dir: existing, missing tail under user-owned anchor, root anchor refused, foreign owner refused.
        self.assertEqual(ht.validate_forwarded_host_dir(str(self.home), sb), self.home.resolve())
        missing_xdg = self.home / ".local" / "new-xdg"
        self.assertEqual(
            ht.validate_forwarded_host_dir(str(missing_xdg), sb, allow_missing_tail=True),
            missing_xdg.resolve(),
        )
        with self.assertRaisesRegex(ht.UnsafePathError, "cannot anchor at /"):
            ht.validate_forwarded_host_dir("/definitely-nonexistent-oc-root-xyz", sb, allow_missing_tail=True)
        fake_foreign = mock.Mock(st_mode=stat.S_IFDIR | 0o700, st_uid=os.geteuid() + 1)
        with mock.patch("os.fstat", return_value=fake_foreign):
            with self.assertRaisesRegex(ht.UnsafePathError, "not owned by current user"):
                ht.validate_forwarded_host_dir(str(self.home), sb)

        # Private dir: creates missing tail 0o700, handles FileExistsError race, refuses wide mode or containing sandbox.
        created = ht.validate_private_dir(self.mise_root, sb, create=True)
        self.assertEqual(created, self.mise_root.resolve())
        self.assertEqual(ht.validate_private_dir(self.mise_root, sb, create=False), self.mise_root.resolve())
        with self.assertRaisesRegex(ht.UnsafePathError, "contains sandbox root"):
            ht.validate_private_dir(self.home, sb, create=False)
        wide = self.root / "wide_private"
        wide.mkdir(mode=0o755)
        wide.chmod(0o755)
        with self.assertRaisesRegex(ht.UnsafePathError, "unsafe mode/owner"):
            ht.validate_private_dir(wide, sb, create=False)

        # Concurrent FileExistsError during _create_private_tail + unsafe mode on created tail.
        raced = self.root / "raced_parent" / "child"
        raced.parent.mkdir(mode=0o700)
        real_mkdir = os.mkdir

        def racing_mkdir(path, mode=0o777, *, dir_fd=None):
            real_mkdir(path, 0o700, dir_fd=dir_fd)
            raise FileExistsError

        with mock.patch("os.mkdir", side_effect=racing_mkdir):
            ht._create_private_tail(raced.parent, ("child",))
        raced2 = self.root / "raced_parent" / "wide_child2"
        raced2.mkdir(mode=0o755)
        raced2.chmod(0o755)
        with self.assertRaisesRegex(ht.UnsafePathError, "created private dir has unsafe mode"):
            ht._create_private_tail(raced.parent, ("wide_child2",))

        # Private regular: create_empty, read existing, max_bytes check, wide mode refused.
        empty = self.mise_root / "empty.toml"
        ht.validate_private_regular(empty, create_empty=True, max_bytes=0)
        ht.validate_private_regular(empty, create_empty=False, max_bytes=0)
        empty.write_text("x", encoding="utf-8")
        with self.assertRaisesRegex(ht.UnsafePathError, "exceeds 0 bytes"):
            ht.validate_private_regular(empty, create_empty=False, max_bytes=0)
        empty.chmod(0o644)
        with self.assertRaisesRegex(ht.UnsafePathError, "unsafe mode/owner"):
            ht.validate_private_regular(empty, create_empty=False)

        # persistent_flock: normal lock + unsafe mode refused.
        lock = self.mise_root / "install.lock"
        with ht.persistent_flock(lock):
            self.assertTrue(lock.is_file())
        lock.chmod(0o644)
        with self.assertRaisesRegex(ht.UnsafePathError, "lock file has unsafe mode"):
            with ht.persistent_flock(lock):
                self.fail("expected UnsafePathError")

    def test_read_dir_bounded_regular_and_validate_tools_dir(self) -> None:
        sb = ht.sandbox_roots(self.sandbox, self.base_env)
        self.assertEqual(ht.validate_tools_dir(self.tools_dir, sb), self.tools_dir.resolve())

        # Unsafe tools_dir mode (group/world writable).
        self.tools_dir.chmod(0o775)
        with self.assertRaisesRegex(ht.UnsafePathError, "tools directory has unsafe mode"):
            ht.validate_tools_dir(self.tools_dir, sb)
        self.tools_dir.chmod(0o700)

        # read_dir_bounded_regular error paths: subdir, wide file, oversized fstat, oversized stream growth.
        dfd = os.open(self.tools_dir, os.O_RDONLY | os.O_DIRECTORY)
        try:
            sub = self.tools_dir / "sub"
            sub.mkdir(mode=0o700)
            with self.assertRaisesRegex(ht.UnsafePathError, "expected regular file"):
                ht.read_dir_bounded_regular(dfd, "sub")
            (self.tools_dir / "wide.txt").write_text("hi", encoding="utf-8")
            (self.tools_dir / "wide.txt").chmod(0o666)
            with self.assertRaisesRegex(ht.UnsafePathError, "unsafe owner/mode"):
                ht.read_dir_bounded_regular(dfd, "wide.txt")
            (self.tools_dir / "big.txt").write_text("0123456789", encoding="utf-8")
            (self.tools_dir / "big.txt").chmod(0o600)
            with self.assertRaisesRegex(ht.UnsafePathError, "exceeds 4 bytes"):
                ht.read_dir_bounded_regular(dfd, "big.txt", limit=4)
            fake_small = mock.Mock(st_mode=stat.S_IFREG | 0o600, st_uid=os.geteuid(), st_size=2)
            with mock.patch("os.fstat", return_value=fake_small):
                with self.assertRaisesRegex(ht.UnsafePathError, "exceeds 4 bytes"):
                    ht.read_dir_bounded_regular(dfd, "big.txt", limit=4)
        finally:
            os.close(dfd)

        # Manifest & lockfile schema validation failure cases.
        bad_dir = self.root / "bad_tools"
        _copy_valid_tools(bad_dir)
        (bad_dir / "mise.toml").write_text("bad = [toml", encoding="utf-8")
        with self.assertRaises(ht.MiseConfigError):
            ht.validate_tools_dir(bad_dir, sb)

        valid_manifest = {
            "min_version": "2026.10.21",
            "tool_config": {"locked": True},
            "settings": {"lockfile": True, "lockfile_platforms": ["linux-x64", "linux-arm64"]},
            "tools": {"conda:nss": "3.118", "conda:openssl": "3.5.9"},
        }
        for mutated in (
            {**valid_manifest, "env": {}},
            {**valid_manifest, "min_version": "bad"},
            {**valid_manifest, "tool_config": {"locked": 1}},
            {**valid_manifest, "settings": {"lockfile": 1, "lockfile_platforms": ["linux-x64", "linux-arm64"]}},
            {**valid_manifest, "tools": {"conda:nss": "3.119", "conda:openssl": "3.5.9"}},
        ):
            with self.assertRaises(ht.MiseConfigError):
                ht._validate_manifest_schema(mutated)

        good_lock = tomllib.loads((self.tools_dir / "mise.lock").read_text(encoding="utf-8"))
        # Mutate lock schema fields one by one.
        with self.assertRaises(ht.MiseConfigError):
            ht._validate_lock_schema({**good_lock, "lockfile_version": True})
        with self.assertRaises(ht.MiseConfigError):
            ht._validate_lock_schema({**good_lock, "tools": {}})
        with self.assertRaises(ht.MiseConfigError):
            ht._validate_lock_schema({**good_lock, "conda-packages": "bad"})
        with self.assertRaises(ht.MiseConfigError):
            ht._validate_lock_schema({**good_lock, "tools": {**good_lock["tools"], "conda:nss": []}})
        bad_ver_entry = [{**good_lock["tools"]["conda:nss"][0], "version": "3.119"}]
        with self.assertRaises(ht.MiseConfigError):
            ht._validate_lock_schema({**good_lock, "tools": {**good_lock["tools"], "conda:nss": bad_ver_entry}})
        with self.assertRaises(ht.MiseConfigError):
            ht._validate_https_sha256("not-dict", "x")
        with self.assertRaises(ht.MiseConfigError):
            ht._validate_https_sha256({"url": "http://insecure", "checksum": "sha256:" + "a" * 64}, "x")
        with self.assertRaises(ht.MiseConfigError):
            ht._validate_https_sha256({"url": "https://ok", "checksum": "md5:123"}, "x")
        with self.assertRaises(ht.MiseConfigError):
            ht._validate_conda_deps("linux-x64", {"conda_deps": "bad"}, {})
        with self.assertRaises(ht.MiseConfigError):
            ht._validate_conda_deps("linux-x64", {"conda_deps": ["pkg"]}, {})
        with self.assertRaises(ht.MiseConfigError):
            ht._validate_conda_deps("linux-x64", {"conda_deps": ["pkg"]}, {"linux-x64": {}})

    def test_validate_mise_bin_and_build_mise_env(self) -> None:
        sb = ht.sandbox_roots(self.sandbox, self.base_env)
        with self.assertRaisesRegex(ht.MiseMissingError, "mise is required for local HTTPS"):
            ht.validate_mise_bin({"PATH": str(self.root / "empty-path")}, sb)

        mise_bin = _make_fake_mise(self.bin_dir, "exit 0\n")
        self.assertEqual(ht.validate_mise_bin(self.base_env, sb), mise_bin.resolve())

        mise_bin.chmod(0o775)
        with self.assertRaisesRegex(ht.UnsafePathError, "mise binary has unsafe mode"):
            ht.validate_mise_bin(self.base_env, sb)
        mise_bin.chmod(0o700)
        with mock.patch("shutil.which", return_value=str(mise_bin)), mock.patch("os.access", return_value=False):
            with self.assertRaisesRegex(ht.UnsafePathError, "not executable"):
                ht.validate_mise_bin(self.base_env, sb)

        # build_mise_env scrubs MISE_/LD_/OPENSSL_/NSS_/TMPDIR, rejects TMPDIR in extra_env, validates HOME/XDG.
        mise_root = ht.validate_private_dir(self.mise_root, sb, create=True)
        dirty_env = {
            **self.base_env,
            "MISE_GLOBAL_CONFIG_FILE": "/tmp/evil.toml",
            "LD_PRELOAD": "/tmp/evil.so",
            "OPENSSL_CONF": "/tmp/evil.cnf",
            "NSS_DEFAULT_DB_TYPE": "dbm",
            "TMPDIR": "/tmp/caller-tmp",
        }
        built = ht.build_mise_env(mise_root, self.tools_dir, dirty_env, sb)
        for key in ("LD_PRELOAD", "OPENSSL_CONF", "NSS_DEFAULT_DB_TYPE", "XDG_CONFIG_HOME"):
            self.assertNotIn(key, built)
        self.assertEqual(built["TMPDIR"], str(mise_root / "tmp"))
        self.assertEqual(built["MISE_TMP_DIR"], str(mise_root / "tmp"))
        self.assertEqual(built["MISE_CEILING_PATHS"], str(self.tools_dir.parent))
        self.assertEqual(built["MISE_PARANOID"], "1")
        self.assertEqual(built["MISE_LOCKED"], "1")
        self.assertEqual(built["MISE_GLOBAL_CONFIG_FILE"], str(mise_root / "empty.toml"))

        # Disallowed extra_env key (including TMPDIR).
        with self.assertRaisesRegex(ValueError, "disallowed extra_env keys"):
            ht.build_mise_env(mise_root, self.tools_dir, self.base_env, sb, extra_env={"TMPDIR": "/tmp"})
        # Valid extra_env overrides HOME and XDG_DATA_HOME.
        alt_home = self.root / "alt_home"
        alt_home.mkdir(mode=0o700)
        built2 = ht.build_mise_env(
            mise_root,
            self.tools_dir,
            self.base_env,
            sb,
            extra_env={"HOME": str(alt_home), "XDG_DATA_HOME": str(alt_home / "xdg")},
        )
        self.assertEqual(built2["HOME"], str(alt_home.resolve()))
        self.assertEqual(built2["XDG_DATA_HOME"], str((alt_home / "xdg").resolve()))
        # Empty ambient HOME is rejected (never silently dropped).
        with self.assertRaises(ht.UnsafePathError):
            ht.build_mise_env(mise_root, self.tools_dir, {**self.base_env, "HOME": ""}, sb)
        # Missing ambient HOME is allowed (base_env without HOME key).
        built_no_home = ht.build_mise_env(mise_root, self.tools_dir, {"PATH": self.base_env["PATH"]}, sb)
        self.assertNotIn("HOME", built_no_home)
        # Caller-supplied additional sb_roots[1:] are preserved in build_mise_env.
        extra_sb = self.root / "extra-sandbox"
        extra_sb.mkdir(mode=0o700)
        with self.assertRaises(ht.UnsafePathError):
            ht.build_mise_env(
                mise_root,
                self.tools_dir,
                self.base_env,
                (*sb, extra_sb.resolve()),
                extra_env={"XDG_DATA_HOME": str(extra_sb / "sub")},
            )

    def test_verify_effective_config_and_pinned_tool_path(self) -> None:
        sb = ht.sandbox_roots(self.sandbox, self.base_env)
        mise_root = ht.validate_private_dir(self.mise_root, sb, create=True)
        env = ht.build_mise_env(mise_root, self.tools_dir, self.base_env, sb)
        empty_toml = mise_root / "empty.toml"
        installs = mise_root / "installs"

        # Duplicate JSON key hook.
        with self.assertRaisesRegex(ht.MiseConfigError, "duplicate key"):
            json.loads('{"a": 1, "a": 2}', object_pairs_hook=ht.unique_json_object)

        # verify_effective_config error cases.
        fail_mise = _make_fake_mise(self.bin_dir, 'echo "boom" >&2; exit 1\n')
        with self.assertRaisesRegex(ht.MiseConfigError, "config ls failed"):
            ht.verify_effective_config(fail_mise, self.tools_dir, empty_toml, env)

        bad_json = _make_fake_mise(self.bin_dir, 'echo "not-json"\n')
        with self.assertRaisesRegex(ht.MiseConfigError, "invalid mise config ls JSON"):
            ht.verify_effective_config(bad_json, self.tools_dir, empty_toml, env)

        wrong_count = _make_fake_mise(self.bin_dir, 'echo "[]"\n')
        with self.assertRaisesRegex(ht.MiseConfigError, "unexpected effective mise config files"):
            ht.verify_effective_config(wrong_count, self.tools_dir, empty_toml, env)

        wrong_entry = _make_fake_mise(
            self.bin_dir,
            'printf \'[{"path":"%s","tools":[],"override":true},{"path":"%s","tools":[],"override":false}]\\n\' '
            '"$1" "$2"\n',
        )
        with self.assertRaisesRegex(ht.MiseConfigError, "unexpected effective mise config entry"):
            ht.verify_effective_config(wrong_entry, self.tools_dir, empty_toml, env)

        # verify_pinned_tool_path failure cases.
        fail_which = _make_fake_mise(self.bin_dir, 'echo "boom" >&2; exit 1\n')
        with self.assertRaisesRegex(ht.MiseConfigError, "mise which openssl failed"):
            ht.verify_pinned_tool_path(fail_which, self.tools_dir, installs, "openssl", env)

        multi_line = _make_fake_mise(self.bin_dir, 'printf "/a\\n/b\\n"\n')
        with self.assertRaisesRegex(ht.MiseConfigError, "single path"):
            ht.verify_pinned_tool_path(multi_line, self.tools_dir, installs, "openssl", env)

        outside_bin = _make_fake_mise(self.bin_dir, 'printf "/usr/bin/openssl\\n"\n')
        with self.assertRaisesRegex(ht.MiseConfigError, "outside"):
            ht.verify_pinned_tool_path(outside_bin, self.tools_dir, installs, "openssl", env)

    def test_runner_full_lifecycle_and_failure_modes(self) -> None:
        # Build a realistic fake mise binary that records calls and installs fake certutil/openssl under MISE_INSTALLS_DIR.
        log_file = self.root / "mise-calls.log"
        mode_file = self.root / "mise-mode"
        mode_file.write_text("ok", encoding="utf-8")
        fake_mise = _make_fake_mise(
            self.bin_dir,
            f"""
printf '%s | cwd=%s | ceiling=%s | tmp=%s\\n' "$*" "$PWD" "${{MISE_CEILING_PATHS:-}}" "${{TMPDIR:-}}" >> "{log_file}"
mode=$(cat "{mode_file}")
shift 2  # --cd <tools_dir>
case "$1" in
  trust)
    [[ "$mode" = fail_trust ]] && {{ echo "trust refused" >&2; exit 1; }}
    exit 0
    ;;
  config)
    printf '[{{"path":"%s/mise.toml","tools":["conda:nss","conda:openssl"],"override":false}},{{"path":"%s","tools":[],"override":false}}]\\n' "$PWD" "$MISE_GLOBAL_CONFIG_FILE"
    ;;
  install)
    [[ "$mode" = fail_checksum ]] && {{ echo "checksum mismatch for nss" >&2; exit 1; }}
    [[ "$mode" = fail_network ]] && {{ echo "connection refused" >&2; exit 1; }}
    for tool in certutil openssl; do
      mkdir -p "$MISE_INSTALLS_DIR/$tool"
      printf '#!/usr/bin/env bash\\necho "%s:$*"\\n' "$tool" > "$MISE_INSTALLS_DIR/$tool/$tool"
      chmod 700 "$MISE_INSTALLS_DIR/$tool/$tool"
    done
    ;;
  which)
    printf '%s/%s/%s\\n' "$MISE_INSTALLS_DIR" "$2" "$2"
    ;;
  exec)
    shift 2  # exec --
    tool=$1; shift
    exec "$MISE_INSTALLS_DIR/$tool/$tool" "$@"
    ;;
esac
""",
        )
        self.assertTrue(fake_mise.is_file())

        # Failure modes first: trust fail, checksum mismatch (no retry), network failure.
        for mode, exc_type, pattern in (
            ("fail_trust", ht.MiseInstallError, "mise trust failed"),
            ("fail_checksum", ht.ChecksumMismatchError, "checksum mismatch"),
            ("fail_network", ht.MiseInstallError, "conda.anaconda.org"),
        ):
            mode_file.write_text(mode, encoding="utf-8")
            r = ht.HostToolsRunner(
                tools_dir=self.tools_dir,
                mise_root=self.mise_root,
                sandbox_home=self.sandbox,
                base_env=self.base_env,
            )
            with mock.patch("sys.stderr", new_callable=io.StringIO):
                with self.assertRaisesRegex(exc_type, pattern):
                    r.ensure_installed()

        # Happy path: once-per-command install + exec_tool + disallowed tool refusal.
        mode_file.write_text("ok", encoding="utf-8")
        log_file.unlink(missing_ok=True)
        runner = ht.HostToolsRunner(
            tools_dir=self.tools_dir,
            mise_root=self.mise_root,
            sandbox_home=self.sandbox,
            base_env=self.base_env,
        )
        stderr_buf = io.StringIO()
        with mock.patch("sys.stderr", stderr_buf):
            res1 = runner.exec_tool("openssl", ["version"])
            res2 = runner.exec_tool("certutil", ["-H"])
        self.assertEqual(res1.returncode, 0)
        self.assertIn(b"openssl:version", res1.stdout)
        self.assertIn(b"certutil:-H", res2.stdout)
        self.assertEqual(stderr_buf.getvalue().count(ht.INSTALL_NOTICE), 1)
        log_text = log_file.read_text(encoding="utf-8")
        self.assertEqual(log_text.count("install --locked"), 1)
        self.assertIn(f"cwd={self.tools_dir.resolve()}", log_text)
        self.assertIn(f"ceiling={self.tools_dir.resolve().parent}", log_text)

        with self.assertRaisesRegex(ValueError, "disallowed host tool"):
            runner.exec_tool("mkcert", ["-version"])



def _base_pg_migrate_cfg(root: Path, **overrides: object) -> dict[str, object]:
    cfg: dict[str, object] = {
        "src_ilabel": "default",
        "src_vol": "oc-pg",
        "from_image_id": "a" * 64,
        "from_layout": "legacy-data",
        "from_major": "17",
        "from_mount": "/var/lib/postgresql/data",
        "src_mcs": "s0:c100,c200",
        "src_mountpoint": str(root / "vols" / "oc-pg" / "_data"),
        "src_user": "app_owner",
        "src_password": "secret:src\\pass",
        "dst_ilabel": "default-pg19",
        "dst_vol": "oc-default-pg19-pg",
        "to_image_id": "b" * 64,
        "to_layout": "versioned-root",
        "to_major": "19",
        "to_mount": "/var/lib/postgresql",
        "dst_sig": "k1:0123456789abcdef",
        "dst_user": "app_owner",
        "dst_password": "secret:dst\\pass",
        "dst_db": "app",
        "seccomp": "/tmp/seccomp.json",
        "agent_img": "oc-agent",
        "prog": "oc-sandbox",
    }
    cfg.update(overrides)
    return cfg


def _db_entry(
    name: str,
    *,
    owner: str = "app_owner",
    encoding: str = "UTF8",
    provider: str = "c",
    collate: str = "en_US.utf8",
    ctype: str = "en_US.utf8",
    locale: str = "",
    connlimit: int = -1,
    acl: list[str] | None = None,
    default_acl: list[str] | None = None,
    comment: str = "",
    allowconn: bool = True,
) -> dict[str, object]:
    eff_default = list(default_acl) if default_acl is not None else [f"=Tc/{owner}", f"{owner}=CTc/{owner}"]
    eff_acl = list(acl) if acl is not None else list(eff_default)
    return {
        "name": name,
        "owner": owner,
        "encoding": encoding,
        "provider": provider,
        "collate": collate,
        "ctype": ctype,
        "locale": locale,
        "connlimit": connlimit,
        "acl": eff_acl,
        "default_acl": eff_default,
        "comment": comment,
        "allowconn": allowconn,
    }


def _default_t1_meta(owner: str = "app_owner") -> dict[str, object]:
    return {
        "owner": owner,
        "acl": [
            {"grantee": "PUBLIC", "priv": "CONNECT", "grantable": False},
            {"grantee": owner, "priv": "CONNECT", "grantable": False},
            {"grantee": owner, "priv": "CREATE", "grantable": False},
            {"grantee": owner, "priv": "TEMPORARY", "grantable": False},
        ],
        "settings": [],
    }


class _FakePipeProc:
    """Minimal Popen double with real BytesIO pipes for deterministic _stream_database tests."""

    def __init__(
        self,
        *,
        rc: int = 0,
        stdout_bytes: bytes = b"",
        stderr_bytes: bytes = b"",
        wait_timeouts: int = 0,
        interrupt_on_wait: bool = False,
        initially_alive: bool = False,
    ) -> None:
        self.returncode: int | None = None if initially_alive else rc
        self._final_rc = rc
        self.stdout = io.BytesIO(stdout_bytes)
        self.stderr = io.BytesIO(stderr_bytes)
        self._wait_timeouts = wait_timeouts
        self._interrupt = interrupt_on_wait
        self.terminated = False
        self.killed = False
        self.waited = False

    def poll(self) -> int | None:
        return self.returncode

    def terminate(self) -> None:
        self.terminated = True
        self.returncode = -15

    def kill(self) -> None:
        self.killed = True
        self.returncode = -9

    def wait(self, timeout: float | None = None) -> int:
        if self._interrupt and timeout is not None:
            raise KeyboardInterrupt("user-ctrl-c")
        if self._wait_timeouts > 0 and timeout is not None:
            self._wait_timeouts -= 1
            raise subprocess.TimeoutExpired(cmd=["proc"], timeout=timeout)
        self.waited = True
        if self.returncode is None:
            self.returncode = self._final_rc
        return self.returncode


class _FakeMigrationPodman:
    """Stateful PodmanClient double for exercising all PostgresMigrator paths offline."""

    def __init__(self, *, overrides: dict[str, object] | None = None) -> None:
        self.overrides: dict[str, object] = dict(overrides or {})
        self.calls: list[tuple[list[str], str | None]] = []
        self.secrets_to_redact = ("secret:src\\pass", "secret:dst\\pass")
        self.volume_labels: dict[str, dict[str, str]] = {}
        self.pg_isready_calls = 0

    def run(
        self,
        args: list[str],
        *,
        stdin_text: str | None = None,
        check: bool = True,
        timeout: int = pgm.PODMAN_TIMEOUT_SEC,
    ) -> subprocess.CompletedProcess[str]:
        self.calls.append((list(args), stdin_text))
        res = self._dispatch_run(args, stdin_text)
        if check and res.returncode != 0:
            err = pgm.sanitize_error_text(res.stderr.strip(), self.secrets_to_redact)
            raise pgm.MigrationError(f"podman {' '.join(args[:2])} failed (exit {res.returncode}): {err}")
        return res

    def _dispatch_run(self, args: list[str], stdin_text: str | None) -> subprocess.CompletedProcess[str]:
        cmd = args[0]
        if cmd == "run" and "--rm" in args:
            if any("pg_config --sharedir" in a for a in args):
                raw_exts = self.overrides.get("target_ext_files", "plpgsql.control\npgcrypto.control\nREADME.txt\n")
                return subprocess.CompletedProcess(args, 0, str(raw_exts), "")
            return subprocess.CompletedProcess(args, 0, str(self.overrides.get("size_out", "2048\n")), "")
        if cmd == "pod" and args[1] == "create":
            return subprocess.CompletedProcess(args, 0, str(self.overrides.get("pod_id", "pod1234567890ab\n")), "")
        if cmd == "secret" and args[1] == "create":
            out = str(self.overrides.get("secret_id", f"sec-{len(self.calls)}\n"))
            return subprocess.CompletedProcess(args, 0, out, "")
        if cmd == "volume" and args[1] == "create":
            labels: dict[str, str] = {}
            for idx, item in enumerate(args):
                if item == "--label" and idx + 1 < len(args):
                    k, _, v = args[idx + 1].partition("=")
                    labels[k] = v
            self.volume_labels[args[-1]] = labels
            return subprocess.CompletedProcess(args, 0, args[-1] + "\n", "")
        if cmd == "volume" and args[1] == "inspect":
            if "vol_inspect_rc" in self.overrides:
                return subprocess.CompletedProcess(args, int(self.overrides["vol_inspect_rc"]), "", "inspect err")
            if "vol_inspect_raw" in self.overrides:
                return subprocess.CompletedProcess(args, 0, str(self.overrides["vol_inspect_raw"]), "")
            labels = self.overrides.get("vol_inspect_labels", self.volume_labels.get(args[-1], {}))
            return subprocess.CompletedProcess(args, 0, json.dumps(labels), "")
        if cmd == "volume" and args[1] == "rm":
            rc = int(self.overrides.get("vol_rm_rc", 0))
            return subprocess.CompletedProcess(args, rc, "", "" if rc == 0 else "rm failed")
        if cmd == "run" and "-d" in args:
            name = args[args.index("--name") + 1]
            if name.endswith("-dst"):
                return subprocess.CompletedProcess(args, 0, str(self.overrides.get("dst_cid", "dst1234567890ab\n")), "")
            if name.endswith("-src"):
                return subprocess.CompletedProcess(args, 0, str(self.overrides.get("src_cid", "src1234567890ab\n")), "")
            return subprocess.CompletedProcess(args, 0, str(self.overrides.get("verify_cid", "ver1234567890ab\n")), "")
        if cmd == "container" and args[1] == "inspect":
            return subprocess.CompletedProcess(
                args,
                int(self.overrides.get("ctr_inspect_rc", 0)),
                str(self.overrides.get("ctr_status", "running\n")),
                "",
            )
        if cmd == "stop":
            cid = args[-1]
            if cid.startswith("src") and "src_stop_rc" in self.overrides:
                return subprocess.CompletedProcess(args, int(self.overrides["src_stop_rc"]), "", "stop failed")
            return subprocess.CompletedProcess(args, 0, "", "")
        if cmd == "exec":
            return self._dispatch_exec(args, stdin_text)
        return subprocess.CompletedProcess(args, 0, "", "")

    def _default_src_dbs(self) -> list[dict[str, object]]:
        return [
            _db_entry("postgres", owner="app_owner", connlimit=-1, comment=pgm.PG_DEFAULT_COMMENT),
            _db_entry("app", owner="app_owner", collate="C", ctype="C", acl=["=T/app_owner"]),
            _db_entry('extra db"1', owner="app_owner", collate="C", ctype="C", comment="note"),
        ]

    def _dispatch_exec(self, args: list[str], stdin_text: str | None) -> subprocess.CompletedProcess[str]:
        if "pg_isready" in args:
            self.pg_isready_calls += 1
            fail_first = int(self.overrides.get("pg_isready_fail_count", 0))
            rc = 1 if self.pg_isready_calls <= fail_first else 0
            return subprocess.CompletedProcess(args, rc, "", "")
        if "pg_dumpall" in args:
            globals_sql = str(
                self.overrides.get(
                    "globals_sql",
                    "\\restrict tok1\nCREATE ROLE app_owner;\n"
                    "ALTER ROLE app_owner WITH PASSWORD 'old';\n"
                    "CREATE ROLE extra_role;\n\\unrestrict tok1\n",
                )
            )
            return subprocess.CompletedProcess(args, 0, globals_sql, "")
        sql = args[-1]
        is_src = (pgm.ENV_SRC_PGPASS in args) or ("src1234567890ab" in args)
        is_t1 = "PGDATABASE=template1" in args
        if sql == "SELECT 1":
            return subprocess.CompletedProcess(args, 0, str(self.overrides.get("src_select_1", "1")), "")
        if "pg_tablespace" in sql:
            return subprocess.CompletedProcess(args, 0, json.dumps(self.overrides.get("tablespaces", [])), "")
        if "WHERE datistemplate" in sql:
            return subprocess.CompletedProcess(args, 0, json.dumps(self.overrides.get("custom_templates", [])), "")
        if "pg_subscription" in sql:
            return subprocess.CompletedProcess(args, 0, json.dumps(self.overrides.get("subscriptions", [])), "")
        if "pg_replication_slots" in sql:
            return subprocess.CompletedProcess(args, 0, json.dumps(self.overrides.get("repl_slots", [])), "")
        if "rolpassword LIKE 'md5%'" in sql:
            return subprocess.CompletedProcess(args, 0, json.dumps(self.overrides.get("md5_roles", [])), "")
        if "pg_language" in sql and "lanispl" in sql:
            return subprocess.CompletedProcess(args, 0, json.dumps(self.overrides.get("non_plpgsql_langs", [])), "")
        if "c.oid >= 16384" in sql:
            return subprocess.CompletedProcess(args, 0, str(self.overrides.get("t1_custom_objs", 0)), "")
        if "pg_proc" in sql:
            return subprocess.CompletedProcess(args, 0, json.dumps(self.overrides.get("c_funcs", [])), "")
        if "template1" in sql and "aclexplode" in sql:
            return subprocess.CompletedProcess(
                args, 0, json.dumps(self.overrides.get("t1_meta", _default_t1_meta())), ""
            )
        if "pg_extension" in sql:
            if is_t1:
                return subprocess.CompletedProcess(args, 0, json.dumps(self.overrides.get("t1_exts", ["plpgsql"])), "")
            key = "src_exts" if is_src else "dst_exts"
            return subprocess.CompletedProcess(args, 0, json.dumps(self.overrides.get(key, ["plpgsql", "pgcrypto"])), "")
        if "pg_largeobject_metadata" in sql:
            key = "src_lo_count" if is_src else "dst_lo_count"
            return subprocess.CompletedProcess(args, 0, str(self.overrides.get(key, "1")), "")
        if "pg_class" in sql:
            key = "src_rel_counts" if is_src else "dst_rel_counts"
            return subprocess.CompletedProcess(args, 0, json.dumps(self.overrides.get(key, {"r": 2, "S": 1})), "")
        if "pg_db_role_setting" in sql:
            key = "src_settings" if is_src else "dst_settings"
            default_settings = [
                {"db": "", "role": "extra_role", "config": ["statement_timeout=60s"]},
                {"db": "app", "role": "", "config": ["work_mem=8MB"]},
            ]
            return subprocess.CompletedProcess(args, 0, json.dumps(self.overrides.get(key, default_settings)), "")
        if "pg_roles" in sql:
            key = "src_roles" if is_src else "dst_roles"
            default = ["app_owner", "extra_role"]
            if not is_src and self.overrides.get("dst_roles_before_migrate") is not None:
                prev = sum(1 for c, _ in self.calls[:-1] if "exec" in c and pgm.ENV_SRC_PGPASS not in c and "src1234567890ab" not in c and "pg_roles" in c[-1])
                if prev == 0:
                    return subprocess.CompletedProcess(args, 0, json.dumps(self.overrides["dst_roles_before_migrate"]), "")
            return subprocess.CompletedProcess(args, 0, json.dumps(self.overrides.get(key, default)), "")
        if "pg_database d WHERE NOT d.datistemplate" in sql:
            src_default = self.overrides.get("src_dbs", self._default_src_dbs())
            if is_src:
                return subprocess.CompletedProcess(args, 0, json.dumps(src_default), "")
            prev = sum(
                1 for c, _ in self.calls[:-1]
                if "exec" in c and pgm.ENV_SRC_PGPASS not in c and "src1234567890ab" not in c and "pg_database d WHERE NOT d.datistemplate" in c[-1]
            )
            if prev == 0 and "dst_dbs_preflight" in self.overrides:
                return subprocess.CompletedProcess(args, 0, json.dumps(self.overrides["dst_dbs_preflight"]), "")
            return subprocess.CompletedProcess(args, 0, json.dumps(self.overrides.get("dst_dbs_after", src_default)), "")
        if "SHOW server_version_num" in sql:
            return subprocess.CompletedProcess(args, 0, str(self.overrides.get("ver_num", "190001")), "")
        if "SCRAM-SHA-256" in sql:
            return subprocess.CompletedProcess(args, 0, str(self.overrides.get("scram_ok", "ok")), "")
        return subprocess.CompletedProcess(args, 0, "", "")

    def popen(
        self,
        args: list[str],
        *,
        stdin: object = subprocess.DEVNULL,
        stdout: object = subprocess.PIPE,
        stderr: object = subprocess.PIPE,
    ) -> _FakePipeProc:
        self.calls.append((list(args), None))
        if "pg_dump" in args:
            return _FakePipeProc(
                rc=int(self.overrides.get("dump_rc", 0)),
                stdout_bytes=b"SELECT 1;\n",
                stderr_bytes=bytes(self.overrides.get("dump_stderr", b"")),
                wait_timeouts=int(self.overrides.get("dump_wait_timeouts", 0)),
            )
        if self.overrides.get("restore_popen_error"):
            raise OSError("restore spawn failed")
        return _FakePipeProc(
            rc=int(self.overrides.get("restore_rc", 0)),
            stderr_bytes=bytes(self.overrides.get("restore_stderr", b"")),
            wait_timeouts=int(self.overrides.get("restore_wait_timeouts", 0)),
            interrupt_on_wait=bool(self.overrides.get("stream_interrupt")),
        )


class PgMigrateTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="oc-pg-migrate-")
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_formatting_escaping_and_redaction(self) -> None:
        self.assertEqual(pgm.pgpass_escape("a:b\\c"), "a\\:b\\\\c")
        self.assertEqual(pgm.quote_ident('db "1"'), '"db ""1"""')
        self.assertEqual(pgm.quote_literal("it's"), "'it''s'")
        self.assertEqual(pgm.format_bytes(0), "1 MiB")
        self.assertEqual(pgm.format_bytes(5 * 1024 * 1024), "5 MiB")
        self.assertEqual(pgm.format_bytes(3 * 1024 * 1024 * 1024), "3.00 GiB")
        self.assertEqual(
            pgm.sanitize_error_text("pw=abc err", ("", "abc")),
            "pw=<redacted> err",
        )

    def test_sql_lexer_metacommands_escape_strings_and_globals_filter(self) -> None:
        self.assertEqual(pgm._scan_dollar_tag("$$x$$", 0), "$$")
        self.assertEqual(pgm._scan_dollar_tag("$t_1$x$t_1$", 0), "$t_1$")
        self.assertIsNone(pgm._scan_dollar_tag("$1$x$1$", 0))
        self.assertIsNone(pgm._scan_dollar_tag("$abc", 0))
        self.assertIsNone(pgm._scan_dollar_tag("$", 0))

        self.assertTrue(pgm._is_escape_string_start("E'a'", 0, 4))
        self.assertTrue(pgm._is_escape_string_start(" e'a'", 1, 5))
        self.assertFalse(pgm._is_escape_string_start("VALUE'a'", 4, 8))
        self.assertFalse(pgm._is_escape_string_start("E", 0, 1))

        self.assertEqual(pgm._skip_block_comment("/* a /* b */ c */x", 0, 18), 17)
        self.assertEqual(pgm._skip_block_comment("/* unclosed", 0, 11), 11)
        self.assertEqual(pgm._skip_quoted("'a''b'x", 0, 7, "'"), 6)
        self.assertEqual(pgm._skip_quoted("'abc'", 0, 5, "'"), 5)
        self.assertEqual(pgm._skip_quoted("'unclosed", 0, 9, "'"), 9)
        self.assertEqual(pgm._skip_quoted("'it\\'s\\\\ok'x", 0, 12, "'", escape_backslash=True), 11)
        self.assertEqual(pgm._skip_quoted("'trail\\", 0, 7, "'", escape_backslash=True), 7)

        self.assertEqual(pgm._read_quoted_ident('"a""b"x', 0, 7), ('a"b', 6))
        self.assertEqual(pgm._read_quoted_ident('"abc"', 0, 5), ("abc", 5))
        self.assertEqual(pgm._read_quoted_ident('"unclosed', 0, 9), ("unclosed", 9))

        self.assertEqual(pgm._skip_ws_and_comments("  -- c\n/* b */ -- eof", 0, 21), 21)
        toks = pgm._scan_sql_tokens("SELECT _priv \"a\" E'x\\'y' 'z' $q$body$q$ $q$eof")
        self.assertEqual([t[0] for t in toks], ["word", "word", "ident", "str", "str", "str", "str"])
        self.assertEqual(len(pgm._scan_sql_tokens("a b c d", limit=2)), 2)
        self.assertEqual(pgm._scan_sql_tokens("$1;")[0][:2], ("sym", "$"))

        script = (
            "\\restrict tok_abc\n"
            "  ; -- empty stmt\n"
            "COMMENT ON ROLE r1 IS E'it\\'s; CREATE TABLESPACE fake;';\n"
            "SELECT $$semi;inside$$, $u$unterminated"
        )
        stmts = pgm.split_pg_statements(script)
        self.assertEqual(stmts[0], "\\restrict tok_abc")
        self.assertTrue(any(s.endswith("COMMENT ON ROLE r1 IS E'it\\'s; CREATE TABLESPACE fake;';") for s in stmts))
        self.assertTrue(any("$u$unterminated" in s for s in stmts))
        self.assertEqual(pgm.split_pg_statements("SELECT 1\n\\unrestrict tok_abc"), ["SELECT 1", "\\unrestrict tok_abc"])
        self.assertEqual(pgm.split_pg_statements("   "), [])
        self.assertEqual(pgm.split_pg_statements("SELECT $foo; -- eof"), ["SELECT $foo;", "-- eof"])
        self.assertEqual(pgm.split_pg_statements("/* only comment */"), ["/* only comment */"])

        globals_sql = "\n".join([
            "\\restrict r123",
            ";",
            'CREATE "obj";',
            "CREATE TABLE t1 (id int);",
            "CREATE ROLE;",
            "CREATE ROLE app_owner;",
            "CREATE ROLE app_extra WITH LOGIN;",
            "ALTER TABLE t1 OWNER TO app_owner;",
            "ALTER ROLE app_owner;",
            'ALTER ROLE app_owner "custom";',
            "ALTER ROLE app_owner WITH PASSWORD 'legacy_md5';",
            "ALTER ROLE app_owner WITH ENCRYPTED PASSWORD 'legacy' SUPERUSER;",
            "ALTER ROLE app_owner UNENCRYPTED PASSWORD NULL;",
            "ALTER ROLE app_owner PASSWORD E'x\\'y' CREATEDB;",
            "ALTER ROLE app_owner SUPERUSER;",
            "ALTER ROLE app_owner ENCRYPTED;",
            "ALTER ROLE app_owner ENCRYPTED SUPERUSER;",
            "ALTER ROLE app_owner ENCRYPTED PASSWORD 123;",
            "ALTER ROLE app_owner PASSWORD;",
            "ALTER ROLE app_owner PASSWORD 123;",
            "ALTER ROLE app_owner SET app.note = 'rotate PASSWORD ''abc'' soon';",
            "ALTER ROLE app_owner IN DATABASE app SET app.note = 'PASSWORD NULL';",
            "ALTER ROLE app_owner RESET all;",
            "ALTER ROLE app_owner RENAME TO app_owner;",
            "ALTER ROLE app_extra WITH PASSWORD 'keep_me';",
            "\\unrestrict r123",
        ])
        filtered = pgm.filter_globals_sql(globals_sql, {"app_owner"}, "app_owner")
        self.assertIn("\\restrict r123", filtered)
        self.assertNotIn("CREATE ROLE app_owner;", filtered)
        self.assertIn("CREATE ROLE app_extra WITH LOGIN;", filtered)
        self.assertNotIn("legacy_md5", filtered)
        self.assertIn("ALTER ROLE app_owner WITH SUPERUSER;", filtered)
        self.assertIn("ALTER ROLE app_owner CREATEDB;", filtered)
        self.assertIn("ALTER ROLE app_owner SUPERUSER;", filtered)
        self.assertIn("ALTER ROLE app_owner SET app.note = 'rotate PASSWORD ''abc'' soon';", filtered)
        self.assertIn("ALTER ROLE app_owner IN DATABASE app SET app.note = 'PASSWORD NULL';", filtered)
        self.assertIn("ALTER ROLE app_owner RESET all;", filtered)
        self.assertIn("ALTER ROLE app_owner RENAME TO app_owner;", filtered)
        self.assertIn("ALTER ROLE app_extra WITH PASSWORD 'keep_me';", filtered)
        self.assertEqual(pgm.filter_globals_sql("/* only comment */", {"app_owner"}, "app_owner"), "")
        self.assertEqual(pgm.filter_globals_sql("CREATE ROLE", {"app_owner"}, "app_owner"), "CREATE ROLE\n")
        self.assertEqual(pgm.filter_globals_sql("ALTER ROLE app_owner", {"app_owner"}, "app_owner"), "ALTER ROLE app_owner\n")
        self.assertEqual(pgm.filter_globals_sql("ALTER ROLE app_owner PASSWORD", {"app_owner"}, "app_owner"), "ALTER ROLE app_owner PASSWORD\n")
        self.assertEqual(pgm.filter_globals_sql("CREATE ROLE app_owner;", {"app_owner"}, "app_owner"), "")
        self.assertEqual(
            pgm.filter_globals_sql("ALTER ROLE app_owner WITH PASSWORD 'x'", {"app_owner"}, "app_owner"),
            "ALTER ROLE app_owner WITH\n",
        )
        with self.assertRaisesRegex(pgm.MigrationError, "Custom tablespaces"):
            pgm.filter_globals_sql("\\restrict tok\nCREATE TABLESPACE fast LOCATION '/mnt/fast';\n", {"app_owner"}, "app_owner")

    def test_drain_bounded_reap_progress_and_podman_client(self) -> None:
        chunks: list[bytes] = []
        big = b"x" * (pgm.MAX_STDERR_BYTES + 10000)
        stream = io.BytesIO(big)
        pgm._drain_bounded(stream, chunks)
        self.assertEqual(len(b"".join(chunks)), pgm.MAX_STDERR_BYTES)
        self.assertEqual(stream.read(), b"")

        pgm._reap_process(None)
        pgm._close_proc_stderr(None)
        pgm._join_thread(None)
        done_p = _FakePipeProc(rc=0, initially_alive=False)
        pgm._reap_process(done_p)
        self.assertFalse(done_p.killed)
        self.assertTrue(done_p.waited)
        live_p = _FakePipeProc(rc=0, initially_alive=True)
        pgm._reap_process(live_p)
        self.assertTrue(live_p.killed)
        self.assertTrue(live_p.waited)

        hb_proc = _FakePipeProc(rc=0, wait_timeouts=1)
        out_buf = io.StringIO()
        with mock.patch("sys.stdout", out_buf):
            self.assertEqual(pgm._wait_with_progress(hb_proc, "mydb"), 0)
        self.assertIn("still migrating database 'mydb'", out_buf.getvalue())

        slow_proc = _FakePipeProc(rc=0, wait_timeouts=5)
        with mock.patch.object(pgm, "STREAM_TIMEOUT_SEC", 1), mock.patch.object(pgm.time, "monotonic", side_effect=[0.0, 0.0, 2.0, 2.0]):
            with mock.patch("sys.stdout", new_callable=io.StringIO):
                with self.assertRaisesRegex(pgm.MigrationError, "timed out"):
                    pgm._wait_with_progress(slow_proc, "slowdb")

        client = pgm.PodmanClient(("topsecret",), podman_bin=sys.executable)
        ok = client.run(["-c", "import sys; print(sys.stdin.read().strip())"], stdin_text="hello")
        self.assertEqual(ok.stdout.strip(), "hello")
        unchecked = client.run(["-c", "import sys; sys.exit(3)"], check=False)
        self.assertEqual(unchecked.returncode, 3)
        with self.assertRaisesRegex(pgm.MigrationError, "<redacted>"):
            client.run(["-c", "import sys; print('leak topsecret', file=sys.stderr); sys.exit(2)"])
        proc = client.popen(["-c", "print('ok')"])
        out, _ = proc.communicate(timeout=10)
        self.assertEqual(out.strip(), b"ok")

    def test_estimate_and_storage_ancestor_walk(self) -> None:
        existing_dir = self.root / "vols"
        existing_dir.mkdir()
        nested_missing = existing_dir / "missing1" / "missing2" / "_data"
        pm = _FakeMigrationPodman()
        mig = pgm.PostgresMigrator(_base_pg_migrate_cfg(self.root, src_mountpoint=str(nested_missing)), pm=pm)
        self.assertEqual(mig.estimate_source_bytes(), 2048)
        self.assertGreater(mig.available_storage_bytes(), 0)

        mig_rel = pgm.PostgresMigrator(_base_pg_migrate_cfg(self.root, src_mountpoint="relative/path"), pm=pm)
        self.assertGreaterEqual(mig_rel.available_storage_bytes(), 0)

        mig_bad_size = pgm.PostgresMigrator(
            _base_pg_migrate_cfg(self.root),
            pm=_FakeMigrationPodman(overrides={"size_out": "not-a-number"}),
        )
        with self.assertRaisesRegex(pgm.MigrationError, "Could not estimate"):
            mig_bad_size.estimate_source_bytes()

    def test_wait_ready_retry_fast_fail_and_timeout(self) -> None:
        pm_retry = _FakeMigrationPodman(overrides={"pg_isready_fail_count": 1, "ctr_status": "running\n"})
        mig = pgm.PostgresMigrator(_base_pg_migrate_cfg(self.root), pm=pm_retry)
        with mock.patch.object(pgm.time, "sleep"):
            mig._wait_ready("dst1234567890ab", pgm.PG_LOOPBACK, pgm.SRC_PG_PORT, "app_owner", server_cid="src1234567890ab")
        self.assertEqual(pm_retry.pg_isready_calls, 2)

        pm_dead = _FakeMigrationPodman(overrides={"pg_isready_fail_count": 5, "ctr_status": "exited\n"})
        mig_dead = pgm.PostgresMigrator(_base_pg_migrate_cfg(self.root), pm=pm_dead)
        with self.assertRaisesRegex(pgm.MigrationError, "exited before becoming ready"):
            mig_dead._wait_ready("dst1234567890ab", pgm.PG_LOOPBACK, pgm.SRC_PG_PORT, "app_owner", server_cid="src1234567890ab")
        self.assertEqual(pm_dead.pg_isready_calls, 1)

        pm_to = _FakeMigrationPodman(overrides={"pg_isready_fail_count": 10, "ctr_inspect_rc": 1})
        mig_to = pgm.PostgresMigrator(_base_pg_migrate_cfg(self.root), pm=pm_to)
        with mock.patch.object(pgm, "READY_ATTEMPTS", 2), mock.patch.object(pgm.time, "sleep"):
            with self.assertRaisesRegex(pgm.MigrationError, "did not become ready"):
                mig_to._wait_ready("dst1234567890ab", pgm.PG_SOCKET_DIR, pgm.DST_PG_PORT, "app_owner")

    def test_stream_database_real_pipes_large_stderr_and_interrupt_reaping(self) -> None:
        dump_script = (
            "import sys\n"
            "sys.stderr.buffer.write(b'W' * 131072)\n"
            "sys.stderr.buffer.flush()\n"
            "sys.stdout.buffer.write(b'SELECT 1;\\n' * 64)\n"
            "sys.stdout.buffer.flush()\n"
        )
        restore_script = (
            "import sys\n"
            "_ = sys.stdin.buffer.read()\n"
            "sys.stderr.buffer.write(b'R' * 131072)\n"
            "sys.stderr.buffer.flush()\n"
            "sys.exit(0)\n"
        )

        class _RealPipePodman:
            secrets_to_redact = ()

            def popen(self, args: list[str], *, stdin: object = subprocess.DEVNULL, stdout: object = subprocess.PIPE, stderr: object = subprocess.PIPE) -> subprocess.Popen[bytes]:
                code = dump_script if "pg_dump" in args else restore_script
                return subprocess.Popen([sys.executable, "-c", code], stdin=stdin, stdout=stdout, stderr=stderr)

        mig_real = pgm.PostgresMigrator(_base_pg_migrate_cfg(self.root), pm=_RealPipePodman())  # type: ignore[arg-type]
        mig_real.dst_cid = "dst1234567890ab"
        mig_real._stream_database("bigdb", with_create=True)

        dump_p = _FakePipeProc(rc=0, initially_alive=True)
        restore_p = _FakePipeProc(rc=0, interrupt_on_wait=True, initially_alive=True)
        pm_int = _FakeMigrationPodman()
        with mock.patch.object(pm_int, "popen", side_effect=[dump_p, restore_p]):
            mig_int = pgm.PostgresMigrator(_base_pg_migrate_cfg(self.root), pm=pm_int)
            mig_int.dst_cid = "dst1234567890ab"
            with self.assertRaises(KeyboardInterrupt):
                mig_int._stream_database("intdb", with_create=True)
        self.assertTrue(dump_p.killed and dump_p.waited)
        self.assertTrue(restore_p.killed and restore_p.waited)

        dump_p2 = _FakePipeProc(rc=0, initially_alive=True)
        pm_os = _FakeMigrationPodman()
        with mock.patch.object(pm_os, "popen", side_effect=[dump_p2, OSError("spawn err")]):
            mig_os = pgm.PostgresMigrator(_base_pg_migrate_cfg(self.root), pm=pm_os)
            mig_os.dst_cid = "dst1234567890ab"
            with self.assertRaises(OSError):
                mig_os._stream_database("osdb", with_create=False)
        self.assertTrue(dump_p2.killed and dump_p2.waited)

        pm_dto = _FakeMigrationPodman(overrides={"dump_wait_timeouts": 1})
        mig_dto = pgm.PostgresMigrator(_base_pg_migrate_cfg(self.root), pm=pm_dto)
        mig_dto.dst_cid = "dst1234567890ab"
        with self.assertRaisesRegex(pgm.MigrationError, "pg_dump did not exit"):
            mig_dto._stream_database("hangdump", with_create=True)

        dump_alive = _FakePipeProc(rc=0, initially_alive=True, stderr_bytes=b"")
        restore_fail = _FakePipeProc(rc=2, stderr_bytes=b"psql err secret:dst\\pass")
        pm_rf = _FakeMigrationPodman()
        with mock.patch.object(pm_rf, "popen", side_effect=[dump_alive, restore_fail]):
            mig_rf = pgm.PostgresMigrator(_base_pg_migrate_cfg(self.root), pm=pm_rf)
            mig_rf.dst_cid = "dst1234567890ab"
            with self.assertRaisesRegex(pgm.MigrationError, "<redacted>"):
                mig_rf._stream_database("badrestore", with_create=True)
        self.assertTrue(dump_alive.terminated)

        pm_rf2 = _FakeMigrationPodman(overrides={"restore_rc": 2, "restore_stderr": b"psql err"})
        mig_rf2 = pgm.PostgresMigrator(_base_pg_migrate_cfg(self.root), pm=pm_rf2)
        mig_rf2.dst_cid = "dst1234567890ab"
        with self.assertRaisesRegex(pgm.MigrationError, "psql err"):
            mig_rf2._stream_database("badrestore2", with_create=True)

        pm_df = _FakeMigrationPodman(overrides={"dump_rc": 1, "dump_stderr": b"pg_dump secret:src\\pass"})
        mig_df = pgm.PostgresMigrator(_base_pg_migrate_cfg(self.root), pm=pm_df)
        mig_df.dst_cid = "dst1234567890ab"
        with self.assertRaisesRegex(pgm.MigrationError, "<redacted>"):
            mig_df._stream_database("baddump", with_create=True)

    def test_execute_happy_path_collected_preflight_and_error_branches(self) -> None:
        pm = _FakeMigrationPodman(overrides={"dst_roles_before_migrate": ["app_owner"]})
        mig = pgm.PostgresMigrator(_base_pg_migrate_cfg(self.root), pm=pm)
        out_buf = io.StringIO()
        with mock.patch("sys.stdout", out_buf):
            rc = mig.execute()
        self.assertEqual(rc, 0)
        text = out_buf.getvalue()
        self.assertIn("Postgres migration complete and verified", text)
        self.assertIn("row counts are not compared", text)
        self.assertIn("no user data changed; old volume kept", text)
        self.assertNotIn("secret:src\\pass", text)
        self.assertNotIn("secret:dst\\pass", text)

        # Target server used -c port=5433 and POSTGRES_DB=postgres (never PGPORT).
        dst_run = next(c for c, _ in pm.calls if c[:2] == ["run", "-d"] and any(a.endswith("-dst") for a in c))
        self.assertIn("port=5433", dst_run)
        self.assertIn("POSTGRES_DB=postgres", dst_run)
        self.assertFalse(any(a.startswith("PGPORT=") for a in dst_run))
        # Non-postgres DBs use pg_dump --create; postgres uses --clean --if-exists.
        dump_calls = [c for c, _ in pm.calls if "pg_dump" in c]
        self.assertTrue(any("PGDATABASE=postgres" in c and "--clean" in c and "--create" not in c for c in dump_calls))
        self.assertTrue(any("PGDATABASE=app" in c and "--create" in c and "--clean" not in c for c in dump_calls))
        # Source volume must never be passed to volume rm.
        self.assertFalse(any(c[:2] == ["volume", "rm"] and "oc-pg" in c for c, _ in pm.calls))

        # Single-pass preflight collects ALL blockers together BEFORE creating dst_vol!
        pm_all_blockers = _FakeMigrationPodman(
            overrides={
                "tablespaces": ["fast_ts"],
                "custom_templates": ["my_tpl"],
                "subscriptions": ["sub1"],
                "repl_slots": ["slot1"],
                "md5_roles": ["legacy_ro"],
                "t1_custom_objs": 2,
                "non_plpgsql_langs": ["plpython3u"],
                "c_funcs": ["public.my_c_fn"],
                "target_ext_files": "plpgsql.control\n",
                "src_dbs": [
                    _db_entry("postgres", owner="other", connlimit=10, acl=["=C/other"], comment="c"),
                    _db_entry("bad\ndb"),
                    _db_entry("bad\rdb"),
                    _db_entry("locked_db", allowconn=False),
                    _db_entry("app"),
                ],
                "src_settings": [{"db": "postgres", "role": "", "config": ["work_mem=8MB"]}],
            }
        )
        mig_blk = pgm.PostgresMigrator(_base_pg_migrate_cfg(self.root), pm=pm_all_blockers)
        err_buf = io.StringIO()
        with mock.patch("sys.stdout", new_callable=io.StringIO), mock.patch("sys.stderr", err_buf):
            self.assertEqual(mig_blk.execute(), 1)
        blk_err = err_buf.getvalue()
        for expected in (
            "docs/services.md",
            "custom tablespaces",
            "custom template databases",
            "logical replication subscriptions",
            "replication slots",
            "legacy MD5 passwords",
            "changed 'template1'",
            "CR/LF newlines",
            "datallowconn=false",
            "'postgres' database customizations",
            "unsupported procedural languages",
            "standalone C functions",
            "extensions missing from target image",
        ):
            self.assertIn(expected, blk_err)
        # Target volume must NOT have been created when preflight failed!
        self.assertFalse(mig_blk.dst_vol_created)
        self.assertFalse(any(c[:2] == ["volume", "create"] for c, _ in pm_all_blockers.calls))

        # Additional template1 blocker variants (owner, extensions, acl, settings) and dst_db == 'postgres'.
        for t1_ov in (
            {"t1_exts": ["plpgsql", "pgcrypto"]},
            {"t1_meta": _default_t1_meta("other_owner")},
            {"t1_meta": {**_default_t1_meta(), "acl": [{"grantee": "PUBLIC", "priv": "CREATE", "grantable": False}]}},
            {"t1_meta": {**_default_t1_meta(), "settings": [["work_mem=4MB"]]}},
        ):
            mig_t1 = pgm.PostgresMigrator(_base_pg_migrate_cfg(self.root), pm=_FakeMigrationPodman(overrides=t1_ov))
            with mock.patch("sys.stdout", new_callable=io.StringIO), mock.patch("sys.stderr", new_callable=io.StringIO):
                self.assertEqual(mig_t1.execute(), 1)
            self.assertFalse(mig_t1.dst_vol_created)

        # Cleared postgres comment (empty string) is also refused up front to match PG 19 initdb parity.
        mig_clr = pgm.PostgresMigrator(
            _base_pg_migrate_cfg(self.root),
            pm=_FakeMigrationPodman(overrides={"src_dbs": [_db_entry("postgres", comment="")]}),
        )
        err_clr = io.StringIO()
        with mock.patch("sys.stdout", new_callable=io.StringIO), mock.patch("sys.stderr", err_clr):
            self.assertEqual(mig_clr.execute(), 1)
        self.assertIn("custom comment", err_clr.getvalue())
        self.assertFalse(mig_clr.dst_vol_created)

        pm_pg_dst = _FakeMigrationPodman(
            overrides={"src_dbs": [_db_entry("postgres", comment=pgm.PG_DEFAULT_COMMENT)], "src_settings": [], "dst_settings": []}
        )
        mig_pg_dst = pgm.PostgresMigrator(_base_pg_migrate_cfg(self.root, dst_db="postgres"), pm=pm_pg_dst)
        with mock.patch("sys.stdout", new_callable=io.StringIO):
            self.assertEqual(mig_pg_dst.execute(), 0)

        # Cross-user migration (src_user != dst_user): postgres DB owner/default ACL match dst_user and MD5 check excludes dst_user.
        pm_xuser = _FakeMigrationPodman(
            overrides={
                "src_dbs": [
                    _db_entry("postgres", owner="old_admin", comment=pgm.PG_DEFAULT_COMMENT),
                    _db_entry("app", owner="old_admin"),
                ],
                "dst_dbs_preflight": [_db_entry("postgres", owner="new_admin", comment=pgm.PG_DEFAULT_COMMENT)],
                "dst_dbs_after": [
                    _db_entry("postgres", owner="new_admin", comment=pgm.PG_DEFAULT_COMMENT),
                    _db_entry("app", owner="old_admin"),
                ],
                "t1_meta": _default_t1_meta("old_admin"),
                "src_roles": ["old_admin"],
                "dst_roles": ["old_admin", "new_admin"],
                "src_settings": [],
                "dst_settings": [],
            }
        )
        mig_xuser = pgm.PostgresMigrator(
            _base_pg_migrate_cfg(self.root, src_user="old_admin", dst_user="new_admin"),
            pm=pm_xuser,
        )
        with mock.patch("sys.stdout", new_callable=io.StringIO):
            self.assertEqual(mig_xuser.execute(), 0)
        self.assertTrue(any("rolname != 'new_admin'" in c[-1] for c, _ in pm_xuser.calls if c and c[0] == "exec"))

        # Edge cases: empty filtered globals, no postgres DB in src, dst_db absent from src_dbs.
        pm_min = _FakeMigrationPodman(
            overrides={
                "globals_sql": "CREATE ROLE app_owner;",
                "src_dbs": [_db_entry("other_db")],
                "src_settings": [],
                "dst_settings": [],
            }
        )
        mig_min = pgm.PostgresMigrator(_base_pg_migrate_cfg(self.root, dst_db="brand_new_db"), pm=pm_min)
        with mock.patch("sys.stdout", new_callable=io.StringIO):
            self.assertEqual(mig_min.execute(), 0)
        self.assertTrue(any(s and 'CREATE DATABASE "brand_new_db"' in s for _, s in pm_min.calls))

        # Target/server/parity/SCRAM error branches.
        error_cases: list[tuple[dict[str, object], str]] = [
            ({"pod_id": ""}, "returned no ID"),
            ({"secret_id": ""}, "returned empty ID"),
            ({"src_cid": ""}, "Source Postgres container"),
            ({"dst_cid": ""}, "Target Postgres container"),
            ({"src_select_1": "0"}, "SCRAM login to ephemeral source"),
            ({"dst_dbs_preflight": []}, "missing the 'postgres' database"),
            ({"dst_dbs_preflight": [_db_entry("postgres", collate="C")]}, "does not match target 'postgres'"),
            ({"ver_num": "bad"}, "unexpected server_version_num"),
            ({"ver_num": "170001"}, "unexpected server_version_num"),
            ({"dst_dbs_after": [_db_entry("postgres")]}, "databases missing"),
            (
                {
                    "dst_dbs_after": [
                        _db_entry("postgres", comment=pgm.PG_DEFAULT_COMMENT),
                        _db_entry("app", collate="en_US.utf8", ctype="C", acl=["=T/app_owner"]),
                        _db_entry('extra db"1', collate="C", ctype="C", comment="note"),
                    ]
                },
                "metadata mismatch on collate",
            ),
            ({"dst_settings": []}, "pg_db_role_setting mismatch"),
            ({"dst_roles": ["app_owner"]}, "roles missing"),
            ({"dst_exts": ["plpgsql"]}, "missing extensions"),
            ({"dst_lo_count": "0"}, "large-object count"),
            ({"dst_rel_counts": {"r": 1}}, "object counts per kind"),
            ({"verify_cid": ""}, "Final SCRAM verification container"),
            ({"scram_ok": "non-scram"}, "SCRAM-SHA-256 verification failed"),
            ({"src_stop_rc": 1}, "Clean shutdown"),
        ]
        for overrides, expected_re in error_cases:
            pm_err = _FakeMigrationPodman(overrides=overrides)
            mig_err = pgm.PostgresMigrator(_base_pg_migrate_cfg(self.root), pm=pm_err)
            err_buf = io.StringIO()
            with mock.patch("sys.stdout", new_callable=io.StringIO), mock.patch("sys.stderr", err_buf):
                rc = mig_err.execute()
            self.assertEqual(rc, 1, msg=f"case {overrides} should fail")
            self.assertRegex(err_buf.getvalue(), expected_re)
            self.assertFalse(any(c[:2] == ["volume", "rm"] and "oc-pg" in c for c, _ in pm_err.calls))

    def test_cleanup_signal_shielding_and_rollback_ownership_gates(self) -> None:
        pm = _FakeMigrationPodman()
        mig = pgm.PostgresMigrator(_base_pg_migrate_cfg(self.root), pm=pm)
        mig._stop_source_cleanly()
        mig.src_cid = "src1234567890ab"
        mig.src_stopped = True
        mig._stop_source_cleanly()
        self.assertEqual(pm.calls, [])

        observed_handlers: list[tuple[object, object]] = []
        pm_stuck = _FakeMigrationPodman(overrides={"src_stop_rc": 1})
        orig_run = pm_stuck.run

        def _spy_run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            observed_handlers.append((signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM)))
            return orig_run(args, **kwargs)  # type: ignore[arg-type]

        pm_stuck.run = _spy_run  # type: ignore[method-assign]
        mig_stuck = pgm.PostgresMigrator(_base_pg_migrate_cfg(self.root), pm=pm_stuck)
        mig_stuck.pod_id = "pod1234567890ab"
        mig_stuck.src_cid = "src1234567890ab"
        mig_stuck.dst_cid = "dst1234567890ab"
        mig_stuck.verify_cid = "ver1234567890ab"
        prev_int = signal.getsignal(signal.SIGINT)
        prev_term = signal.getsignal(signal.SIGTERM)
        err_buf = io.StringIO()
        with mock.patch("sys.stdout", new_callable=io.StringIO), mock.patch("sys.stderr", err_buf):
            mig_stuck._cleanup()
        self.assertTrue(observed_handlers)
        self.assertTrue(all(h == (signal.SIG_IGN, signal.SIG_IGN) for h in observed_handlers))
        self.assertEqual(signal.getsignal(signal.SIGINT), prev_int)
        self.assertEqual(signal.getsignal(signal.SIGTERM), prev_term)
        self.assertIn("source container retained", err_buf.getvalue())
        self.assertIn("retaining ephemeral pod", err_buf.getvalue())
        self.assertFalse(any(c[:2] == ["pod", "rm"] for c, _ in pm_stuck.calls))

        rollback_cases: list[tuple[dict[str, object], str]] = [
            ({"vol_inspect_rc": 1}, "could not inspect labels"),
            ({"vol_inspect_raw": "{bad json"}, "malformed labels"),
            ({"vol_inspect_raw": "null"}, "ownership/nonce labels"),
            ({"vol_inspect_raw": "[1]"}, "ownership/nonce labels"),
            ({"vol_inspect_labels": {"oc.sandbox": "1"}}, "ownership/nonce labels"),
            ({"vol_rm_rc": 1}, "failed to remove"),
            ({"vol_rm_rc": 0}, "removed incomplete volume"),
        ]
        for ov, expected in rollback_cases:
            pm_rb = _FakeMigrationPodman(overrides=ov)
            mig_rb = pgm.PostgresMigrator(_base_pg_migrate_cfg(self.root), pm=pm_rb)
            mig_rb.dst_vol_created = True
            pm_rb.volume_labels["oc-default-pg19-pg"] = {
                "oc.sandbox": "1",
                "oc.instance": "default-pg19",
                "oc.pg.migrated_from": "oc-pg",
                "oc.pg.migrate_run": mig_rb.run_nonce,
            }
            mig_rb._rollback_dst_volume_if_owned()
            self.assertIn(expected, mig_rb.rollback_status)

    def test_cli_main_signal_and_entry_point(self) -> None:
        with self.assertRaises(KeyboardInterrupt):
            pgm._raise_interrupted(signal.SIGTERM, None)

        with mock.patch("sys.stdin", io.StringIO("[]")):
            with self.assertRaisesRegex(pgm.MigrationError, "JSON object"):
                pgm.load_config_from_stdin()

        with mock.patch("sys.stderr", new_callable=io.StringIO):
            self.assertEqual(pgm.main([]), 2)
            self.assertEqual(pgm.main(["invalid"]), 2)

        with mock.patch("sys.stdin", io.StringIO("{bad")), mock.patch("sys.stderr", new_callable=io.StringIO):
            self.assertEqual(pgm.main(["run"]), 1)

        cfg_json = json.dumps(_base_pg_migrate_cfg(self.root))
        out_buf = io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(cfg_json)), mock.patch("sys.stdout", out_buf):
            with mock.patch.object(pgm.PostgresMigrator, "estimate_source_bytes", return_value=4096):
                with mock.patch.object(pgm.PostgresMigrator, "available_storage_bytes", return_value=1024 * 1024 * 512):
                    self.assertEqual(pgm.main(["estimate"]), 0)
        self.assertEqual(json.loads(out_buf.getvalue())["src_bytes"], 4096)

        with mock.patch("sys.stdin", io.StringIO(cfg_json)), mock.patch("sys.stderr", new_callable=io.StringIO):
            with mock.patch.object(pgm.PostgresMigrator, "estimate_source_bytes", side_effect=pgm.MigrationError("boom")):
                self.assertEqual(pgm.main(["estimate"]), 1)

        with mock.patch("sys.stdin", io.StringIO(cfg_json)):
            with mock.patch.object(pgm.PostgresMigrator, "execute", return_value=0) as exec_mock:
                self.assertEqual(pgm.main(["run"]), 0)
        exec_mock.assert_called_once()

        with mock.patch.object(sys, "argv", [pgm.__file__]), mock.patch("sys.stderr", new_callable=io.StringIO):
            with self.assertRaises(SystemExit) as cm:
                runpy.run_path(pgm.__file__, run_name="__main__")
        self.assertEqual(cm.exception.code, 2)

    def test_sql_prefix_filters_preserve_pg_prefixed_user_roles_and_schemas(self) -> None:
        # Evaluate both NOT LIKE '<pat>' and NOT starts_with(<col>, '<pfx>') clauses directly so
        # any unescaped SQL LIKE '_' wildcard regresses on pgtest, pgadmin, pg, and pgxtemp.
        def eval_sql_filters(sql: str, column: str, value: str) -> bool:
            col_re = re.escape(column)
            for pat in re.findall(rf"{col_re}\s+NOT\s+LIKE\s+'([^']*)'", sql, flags=re.IGNORECASE):
                regex = "^" + "".join(".*" if ch == "%" else ("." if ch == "_" else re.escape(ch)) for ch in pat) + "$"
                if re.match(regex, value):
                    return False
            for pfx in re.findall(rf"NOT\s+starts_with\(\s*{col_re}\s*,\s*'([^']*)'\s*\)", sql, flags=re.IGNORECASE):
                if value.startswith(pfx):
                    return False
            return True

        for query in (pgm.SQL_ROLES, pgm.SQL_RELKIND_COUNTS, pgm.SQL_TEMPLATE1_CUSTOM_OBJECTS):
            self.assertNotIn("NOT LIKE", query)
            self.assertIn("NOT starts_with(", query)

        kept_roles = [r for r in ("pgtest", "pgadmin", "pg", "pg_monitor", "pg_read_all_data")
                      if eval_sql_filters(pgm.SQL_ROLES, "rolname", r)]
        self.assertEqual(kept_roles, ["pgtest", "pgadmin", "pg"])

        schemas = ("public", "pgxtemp", "pg_temp_1", "pg_toast", "pg_toast_temp_1")
        kept_relkind = [s for s in schemas if eval_sql_filters(pgm.SQL_RELKIND_COUNTS, "n.nspname", s)]
        self.assertEqual(kept_relkind, ["public", "pgxtemp"])
        kept_t1 = [s for s in schemas if eval_sql_filters(pgm.SQL_TEMPLATE1_CUSTOM_OBJECTS, "n.nspname", s)]
        self.assertEqual(kept_t1, ["public", "pgxtemp", "pg_toast"])

    def test_migration_pod_shares_only_net_never_disables_selinux_and_probes_without_anon_volume(self) -> None:
        pm = _FakeMigrationPodman()
        mig = pgm.PostgresMigrator(_base_pg_migrate_cfg(self.root), pm=pm)
        with mock.patch("sys.stdout", new_callable=io.StringIO):
            self.assertEqual(mig.execute(), 0)
        pod_creates = [args for args, _ in pm.calls if args[:2] == ["pod", "create"]]
        self.assertEqual(len(pod_creates), 1)
        pod_args = pod_creates[0]
        self.assertIn("--share", pod_args)
        self.assertEqual(pod_args[pod_args.index("--share") + 1], "net")
        for args, _ in pm.calls:
            self.assertFalse(any("label=disable" in tok for tok in args), f"label=disable in {args!r}")
        # The volume size, the extension list and the three servers. Postgres quotes failing rows in its log.
        starts = [args for args, _ in pm.calls if args[0] == "run"]
        self.assertGreaterEqual({args[1] for args in starts}, {"--rm", "-d"})
        self.assertEqual([args for args in starts if "--log-driver=none" not in args], [])
        ext_probes = [args for args, _ in pm.calls if args[:2] == ["run", "--rm"] and any("pg_config --sharedir" in tok for tok in args)]
        self.assertEqual(len(ext_probes), 1)
        self.assertIn("--tmpfs", ext_probes[0])
        self.assertEqual(ext_probes[0][ext_probes[0].index("--tmpfs") + 1], "/var/lib/postgresql:rw,noexec,nosuid,size=1m")

    def test_config_validation_ignores_host_prefix_and_rejects_unsafe_fields(self) -> None:
        cfg = _base_pg_migrate_cfg(self.root, host_prefix=["/bin/sh", "-c"])
        mig = pgm.PostgresMigrator(cfg)
        self.assertEqual(mig.pm.base_cmd, [pgm.PODMAN_BIN])

        est_cfg = pgm.validate_config(
            {
                "src_vol": "oc-pg",
                "src_mcs": "s0:c10,c20",
                "seccomp": "/tmp/seccomp.json",
                "agent_img": "oc-agent",
                "src_mountpoint": "",
            },
            is_estimate=True,
        )
        self.assertEqual(est_cfg["src_mountpoint"], "")

        full_cfg = pgm.validate_config(_base_pg_migrate_cfg(self.root), is_estimate=False)
        self.assertEqual(full_cfg["from_layout"], "legacy-data")
        self.assertEqual(full_cfg["to_mount"], "/var/lib/postgresql")
        self.assertEqual(full_cfg["from_major"], "17")

        for overrides, msg in (
            ({"src_vol": "not-an-oc-vol"}, "Invalid src_vol"),
            ({"src_mcs": "s0;evil"}, "Invalid src_mcs"),
            ({"seccomp": 123}, "Invalid seccomp"),
            ({"seccomp": "relative/seccomp.json"}, "Invalid seccomp"),
            ({"seccomp": "/tmp/../etc/passwd"}, "Invalid seccomp"),
            ({"agent_img": "--evil-flag"}, "Invalid agent_img"),
            ({"from_layout": "custom-layout"}, "Unsupported from_layout"),
            ({"to_mount": "/etc"}, "Unsupported to_mount"),
            ({"from_major": "0"}, "Invalid from_major"),
            ({"dst_ilabel": "../bad"}, "Invalid dst_ilabel"),
        ):
            with self.assertRaisesRegex(pgm.MigrationError, msg):
                pgm.validate_config(_base_pg_migrate_cfg(self.root, **overrides), is_estimate=False)


if __name__ == "__main__":
    unittest.main()
