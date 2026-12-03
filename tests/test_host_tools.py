"""Offline unit tests for tools/host_tools.py (100% statement and branch coverage)."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import shutil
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


if __name__ == "__main__":
    unittest.main()
