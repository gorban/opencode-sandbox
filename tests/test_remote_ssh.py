"""Offline unit tests for oc_remote.config and oc_remote.ssh (fake ssh/keeper/keygen)."""

import base64
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

from oc_remote import (
    ALLOWED_KEYS,
    HardenedSshClient,
    ManagedAgent,
    RemoteConfigError,
    RemoteProfile,
    SshRunResult,
    SshTransportError,
    attach_ssh_argv,
    base_ssh_argv,
    build_verified_attach_loader_urlsafe_b64,
    control_ssh_argv,
    exec_ssh_argv,
    host_key_alias,
    load_remote_profile,
    managed_ssh_agent,
    parse_and_validate_target,
    parse_plain_kv,
    parse_port,
    resolve_and_pin_host_ip,
    stripped_ssh_env,
    terminate_process_group,
    tunnel_ssh_argv,
    validate_instance_name,
    validate_remote_abs_path,
    validate_remote_name,
    validate_ssh_option_path,
    verify_known_hosts_active_pin,
    walk_trusted_path,
)
from oc_remote import config as config_mod
from oc_remote import ssh as ssh_mod


_SAMPLE_ED25519 = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
_HASH_64 = "a" * 64
_SESS_32 = "b" * 32


def _write_script(path: Path, body: str, mode: int = 0o700) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(mode)
    return path


def _make_unix_sock(sock_path: Path, *, dir_mode: int = 0o700, sock_mode: int = 0o600) -> socket.socket:
    sock_path.parent.mkdir(parents=True, exist_ok=True)
    sock_path.parent.chmod(dir_mode)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_path))
    sock_path.chmod(sock_mode)
    srv.listen(1)
    return srv


class RemoteConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self._stack = ExitStack()
        raw_tmp = tempfile.mkdtemp(prefix="oc-rssh-cfg-", dir="/tmp")
        self._stack.callback(shutil.rmtree, raw_tmp, True)
        self.root = Path(raw_tmp)
        self.cfg_dir = self.root / "cfg"
        self.cfg_dir.mkdir(mode=0o700)
        self.sb_dir = self.root / "sb"
        self.sb_dir.mkdir(mode=0o700)
        self.kh = self.root / "known_hosts"
        self.kh.write_text(f"build.example ssh-ed25519 {_SAMPLE_ED25519}\n", encoding="utf-8")
        self.kh.chmod(0o600)

    def tearDown(self) -> None:
        self._stack.close()

    def _make_fake_keygen(self, stdout: str = "", rc: int = 0) -> Path:
        script = self.root / f"fake-keygen-{rc}-{abs(hash(stdout)) % 10000}.py"
        return _write_script(
            script,
            f"#!{sys.executable}\nimport sys\nsys.stdout.write({stdout!r})\nsys.exit({rc})\n",
        )

    def test_validate_names(self) -> None:
        self.assertIsNone(validate_remote_name(None))
        self.assertEqual(validate_remote_name("prod-1.eu_0"), "prod-1.eu_0")
        for bad in ("", "../bad", "a..b", "bad.", "Bad", "-bad", "a" * 33, 123):
            with self.assertRaises(RemoteConfigError):
                validate_remote_name(bad)  # type: ignore[arg-type]

        self.assertEqual(validate_instance_name("default"), "default")
        self.assertEqual(validate_instance_name("dev_01-a"), "dev_01-a")
        for bad in ("", "Bad", "a.b", "-a", "a" * 33, 99):
            with self.assertRaises(RemoteConfigError):
                validate_instance_name(bad)  # type: ignore[arg-type]

    def test_walk_trusted_path_checks(self) -> None:
        good = self.cfg_dir / "item"
        good.write_text("ok", encoding="utf-8")
        self.assertEqual(walk_trusted_path(good, forbid_under=self.sb_dir), Path(os.path.realpath(good)))

        # NUL/control bytes, relative paths, '..' segments, root path, missing component
        with self.assertRaises(RemoteConfigError):
            walk_trusted_path(Path("/tmp/bad\x00file"), forbid_under=self.sb_dir)
        with self.assertRaises(RemoteConfigError):
            walk_trusted_path(Path("rel/path"), forbid_under=self.sb_dir)
        with self.assertRaises(RemoteConfigError):
            walk_trusted_path(good, forbid_under=Path("rel/sb"))
        with self.assertRaises(RemoteConfigError):
            walk_trusted_path(self.cfg_dir / ".." / "cfg" / "item", forbid_under=self.sb_dir)
        with self.assertRaises(RemoteConfigError):
            walk_trusted_path(Path("/"), forbid_under=self.sb_dir)
        with self.assertRaises(RemoteConfigError):
            walk_trusted_path(self.cfg_dir / "missing", forbid_under=self.sb_dir)

        # Group/world-writable ancestor directory refused
        gw_dir = self.root / "gw"
        gw_dir.mkdir(mode=0o700)
        gw_file = gw_dir / "item"
        gw_file.write_text("x", encoding="utf-8")
        gw_dir.chmod(0o775)
        with self.assertRaises(RemoteConfigError):
            walk_trusted_path(gw_file, forbid_under=self.sb_dir)
        gw_dir.chmod(0o700)

        # Direct /tmp immediate parent refused (sticky root dir allowed only as non-immediate ancestor)
        direct_fd, direct_name = tempfile.mkstemp(prefix="oc-rssh-direct-", dir="/tmp")
        os.close(direct_fd)
        tmp_direct = Path(direct_name)
        self._stack.callback(tmp_direct.unlink, True)
        with self.assertRaises(RemoteConfigError):
            walk_trusted_path(tmp_direct, forbid_under=self.sb_dir)

        # Ancestor owned by another user or non-dir ancestor refused
        with mock.patch("os.geteuid", return_value=os.geteuid() + 1):
            with self.assertRaises(RemoteConfigError):
                walk_trusted_path(good, forbid_under=self.sb_dir)
        with self.assertRaises(RemoteConfigError):
            config_mod._check_ancestor_dir(os.lstat(good), current=good, is_immediate_parent=True)

        # User-owned intermediate symlink and leaf symlink both refused
        link_dir = self.root / "linkdir"
        link_dir.symlink_to(self.cfg_dir)
        with self.assertRaises(RemoteConfigError):
            walk_trusted_path(link_dir / "item", forbid_under=self.sb_dir)
        leaf_link = self.cfg_dir / "leaf"
        leaf_link.symlink_to(good)
        with self.assertRaises(RemoteConfigError):
            walk_trusted_path(leaf_link, forbid_under=self.sb_dir)

        # Path inside sandbox_root refused
        inside = self.sb_dir / "secret"
        inside.write_text("x", encoding="utf-8")
        with self.assertRaises(RemoteConfigError):
            walk_trusted_path(inside, forbid_under=self.sb_dir)

        # Root-owned intermediate symlink walks resolved ancestors and passes when safe, fails if target dir writable
        real_lstat = os.lstat

        def fake_lstat(path: Path) -> os.stat_result:
            st = real_lstat(path)
            if Path(path) == link_dir:
                return os.stat_result(
                    (st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 0, st.st_gid, st.st_size, st.st_atime, st.st_mtime, st.st_ctime)
                )
            return st

        with mock.patch("os.lstat", side_effect=fake_lstat):
            self.assertEqual(
                walk_trusted_path(link_dir / "item", forbid_under=self.sb_dir),
                Path(os.path.realpath(good)),
            )
            self.cfg_dir.chmod(0o775)
            try:
                with self.assertRaises(RemoteConfigError):
                    walk_trusted_path(link_dir / "item", forbid_under=self.sb_dir)
            finally:
                self.cfg_dir.chmod(0o700)

    def test_read_regular_owner_only_edge_cases_and_fifo(self) -> None:
        # Missing file & directory
        with self.assertRaises(RemoteConfigError):
            config_mod._read_regular_owner_only(self.cfg_dir / "nope", max_bytes=100)
        with self.assertRaises(RemoteConfigError):
            config_mod._read_regular_owner_only(self.cfg_dir, max_bytes=100)

        # FIFO must fail immediately via O_NONBLOCK (no hang!)
        fifo = self.cfg_dir / "hang.fifo"
        os.mkfifo(fifo, 0o600)
        with self.assertRaises(RemoteConfigError):
            config_mod._read_regular_owner_only(fifo, max_bytes=100, require_exact_mode=0o600)

        # Wrong mode, group-writable, hard link, oversized, short-read EOF loop, growth past cap, wrong uid
        f = self.cfg_dir / "f.env"
        f.write_text("OC_SSH_TARGET=u@h\n", encoding="utf-8")
        f.chmod(0o644)
        with self.assertRaises(RemoteConfigError):
            config_mod._read_regular_owner_only(f, max_bytes=100, require_exact_mode=0o600)
        f.chmod(0o620)
        with self.assertRaises(RemoteConfigError):
            config_mod._read_regular_owner_only(f, max_bytes=100, max_group_other_write=True)
        f.chmod(0o600)
        hard = self.cfg_dir / "hard.env"
        os.link(f, hard)
        with self.assertRaises(RemoteConfigError):
            config_mod._read_regular_owner_only(f, max_bytes=100, require_nlink_one=True)
        hard.unlink()
        with self.assertRaises(RemoteConfigError):
            config_mod._read_regular_owner_only(f, max_bytes=4, require_exact_mode=0o600)

        # Multi-chunk short reads concatenate cleanly until EOF
        f.write_bytes(b"abcd")
        with mock.patch("os.read", side_effect=[b"ab", b"cd", b""]):
            self.assertEqual(config_mod._read_regular_owner_only(f, max_bytes=10), b"abcd")

        # File growing between fstat and read fails closed
        with mock.patch("os.read", side_effect=[b"123", b"456"]):
            with self.assertRaises(RemoteConfigError):
                config_mod._read_regular_owner_only(f, max_bytes=5)

        with mock.patch("os.geteuid", return_value=os.geteuid() + 1):
            with self.assertRaises(RemoteConfigError):
                config_mod._read_regular_owner_only(f, max_bytes=100)

    def test_check_executable_edge_cases(self) -> None:
        with self.assertRaises(RemoteConfigError):
            config_mod._check_executable(self.cfg_dir, sandbox_root=self.sb_dir)
        exe = _write_script(self.cfg_dir / "tool", "#!/bin/sh\n", mode=0o700)
        self.assertEqual(config_mod._check_executable(exe, sandbox_root=self.sb_dir), Path(os.path.realpath(exe)))
        # Open failure after walk_trusted_path
        with mock.patch("os.open", side_effect=OSError("race")):
            with self.assertRaises(RemoteConfigError):
                config_mod._check_executable(exe, sandbox_root=self.sb_dir)
        # FIFO executable fails immediately without hanging
        efifo = self.cfg_dir / "exec.fifo"
        os.mkfifo(efifo, 0o700)
        with self.assertRaises(RemoteConfigError):
            config_mod._check_executable(efifo, sandbox_root=self.sb_dir)
        exe.chmod(0o720)
        with self.assertRaises(RemoteConfigError):
            config_mod._check_executable(exe, sandbox_root=self.sb_dir)
        exe.chmod(0o600)
        with self.assertRaises(RemoteConfigError):
            config_mod._check_executable(exe, sandbox_root=self.sb_dir)
        exe.chmod(0o700)
        # Wrong owner uid on fstat
        real_fstat = os.fstat

        def bad_uid_fstat(fd: int) -> os.stat_result:
            st = real_fstat(fd)
            return os.stat_result(
                (st.st_mode, st.st_ino, st.st_dev, st.st_nlink, os.geteuid() + 1, st.st_gid, st.st_size, st.st_atime, st.st_mtime, st.st_ctime)
            )

        with mock.patch("os.fstat", side_effect=bad_uid_fstat):
            with self.assertRaises(RemoteConfigError):
                config_mod._check_executable(exe, sandbox_root=self.sb_dir)

    def test_parse_kv_target_port_paths_and_tilde(self) -> None:
        kv = parse_plain_kv("# comment\n\nOC_SSH_TARGET=alice@Build.Example\nOC_SSH_PORT=2222\n")
        self.assertEqual(kv, {"OC_SSH_TARGET": "alice@Build.Example", "OC_SSH_PORT": "2222"})
        self.assertIn("OC_SSH_TARGET", ALLOWED_KEYS)

        for bad_raw in (
            "OC_SSH_TARGET=a\0b\n",
            "NOT_A_KV_LINE\n",
            "UNKNOWN_KEY=1\n",
            "OC_SSH_PORT=22\nOC_SSH_PORT=23\n",
            "OC_SSH_TARGET=$(whoami)@host\n",
            "OC_SSH_TARGET=u@host\x7f\n",
        ):
            with self.assertRaises(RemoteConfigError):
                parse_plain_kv(bad_raw)

        # Hostnames and IPv6 literals normalized to lowercase; IPv6 %scope_id rejected!
        self.assertEqual(parse_and_validate_target("alice@Build.Example"), ("alice", "build.example"))
        self.assertEqual(parse_and_validate_target("alice@2001:DB8::1"), ("alice", "2001:db8::1"))
        self.assertEqual(parse_and_validate_target("alice@10.0.0.5"), ("alice", "10.0.0.5"))
        for bad_t in (
            "noat", "a@b@c", "-u@host", "u@", "u@-bad", "u@bad host",
            f"u@{'a'*254}", "alice@2001:db8::1%h", "alice@2001:db8::1%eth0",
        ):
            with self.assertRaises(RemoteConfigError):
                parse_and_validate_target(bad_t)

        self.assertEqual(parse_port("22"), 22)
        self.assertEqual(parse_port("65535"), 65535)
        for bad_p in ("0", "65536", "-1", "22a", "٢٢"):
            with self.assertRaises(RemoteConfigError):
                parse_port(bad_p)

        self.assertEqual(validate_ssh_option_path(Path("/tmp/kh")), Path("/tmp/kh"))
        for bad_path in (Path("rel/kh"), Path("/tmp/a b"), Path("/tmp/%h/kh"), Path("/tmp/a'b")):
            with self.assertRaises(RemoteConfigError):
                validate_ssh_option_path(bad_path)

        self.assertEqual(validate_remote_abs_path("/usr/bin/podman"), "/usr/bin/podman")
        for bad_r in ("podman", "/usr/../bin/podman", "/usr/bin/pod man", "/" + "a" * 260, "/bin/$x"):
            with self.assertRaises(RemoteConfigError):
                validate_remote_abs_path(bad_r)

        # Tilde expansion allows ~/ and rejects ~otheruser/
        with mock.patch("pathlib.Path.home", return_value=self.root):
            self.assertEqual(config_mod._expand_user_path("~/.ssh/known_hosts"), self.root / ".ssh" / "known_hosts")
        with self.assertRaises(RemoteConfigError):
            config_mod._expand_user_path("~other/.ssh/known_hosts")

    def test_verify_known_hosts_active_pin_case_insensitive_and_revoked(self) -> None:
        ok_out = (
            "# Host build.example found: line 1\n"
            "\n"
            "short\n"
            "build.example unknown-type AAA\n"
            f"*.example ssh-ed25519 {_SAMPLE_ED25519}\n"
            f"@cert-authority build.example ssh-ed25519 {_SAMPLE_ED25519}\n"
            f"build.example ssh-ed25519 {_SAMPLE_ED25519}\n"
            f"build.example ssh-ed25519 {_SAMPLE_ED25519}\n"
        )
        kg_ok = self._make_fake_keygen(ok_out, rc=0)
        # Mixed-case host matches lowercase known_hosts entry
        pin = verify_known_hosts_active_pin(self.kh, host="Build.Example", port=22, ssh_keygen_bin=str(kg_ok))
        self.assertIn("build.example ssh-ed25519", pin)

        hashed_out = f"|1|abc=|def= ssh-ed25519 {_SAMPLE_ED25519}\n"
        kg_hash = self._make_fake_keygen(hashed_out, rc=0)
        pin_h = verify_known_hosts_active_pin(self.kh, host="build.example", port=2222, ssh_keygen_bin=str(kg_hash))
        self.assertTrue(pin_h.startswith("|1|"))

        revoked_out = (
            f"build.example ssh-ed25519 {_SAMPLE_ED25519}\n"
            f"@revoked build.example ssh-ed25519 {_SAMPLE_ED25519}\n"
        )
        with self.assertRaises(RemoteConfigError):
            verify_known_hosts_active_pin(
                self.kh, host="build.example", port=22, ssh_keygen_bin=str(self._make_fake_keygen(revoked_out, rc=0)),
            )

        for out, rc in (
            (f"* ssh-ed25519 {_SAMPLE_ED25519}\n", 0),
            (f"@cert-authority build.example ssh-ed25519 {_SAMPLE_ED25519}\n", 0),
            ("", 1),
        ):
            with self.assertRaises(RemoteConfigError):
                verify_known_hosts_active_pin(
                    self.kh, host="build.example", port=22, ssh_keygen_bin=str(self._make_fake_keygen(out, rc=rc)),
                )
        with self.assertRaises(RemoteConfigError):
            verify_known_hosts_active_pin(
                self.kh, host="build.example", port=22, ssh_keygen_bin=str(self.root / "missing-keygen"),
            )
        self.assertEqual(config_mod._match_active_pin_line("   ", "build.example"), (False, False))

        if Path("/usr/bin/ssh-keygen").is_file():
            kh_real = self.root / "kh_real"
            kh_real.write_text(
                f"[build.example]:2222 ssh-ed25519 {_SAMPLE_ED25519}\n"
                f"@revoked bad.example ssh-ed25519 {_SAMPLE_ED25519}\n"
                f"* ssh-ed25519 {_SAMPLE_ED25519}\n",
                encoding="utf-8",
            )
            kh_real.chmod(0o600)
            self.assertIn("[build.example]:2222", verify_known_hosts_active_pin(kh_real, host="Build.Example", port=2222))
            with self.assertRaises(RemoteConfigError):
                verify_known_hosts_active_pin(kh_real, host="bad.example", port=22)
            with self.assertRaises(RemoteConfigError):
                verify_known_hosts_active_pin(kh_real, host="wildcard-only.example", port=22)

    def test_load_remote_profile_default_named_tilde_and_keeper(self) -> None:
        kg = self._make_fake_keygen(f"build.example ssh-ed25519 {_SAMPLE_ED25519}\n", rc=0)

        fake_home = self.root / "home"
        fake_home.mkdir(mode=0o700)
        (fake_home / ".ssh").mkdir(parents=True, mode=0o700)
        default_kh = fake_home / ".ssh" / "known_hosts"
        default_kh.write_text(f"build.example ssh-ed25519 {_SAMPLE_ED25519}\n", encoding="utf-8")
        default_kh.chmod(0o600)
        default_cfg = self.cfg_dir / "remote-ssh.env"
        default_cfg.write_text("OC_SSH_TARGET=alice@Build.Example\nOC_SSH_KNOWN_HOSTS=~/.ssh/known_hosts\n", encoding="utf-8")
        default_cfg.chmod(0o600)
        with mock.patch("pathlib.Path.home", return_value=fake_home):
            prof = load_remote_profile(None, config_dir=self.cfg_dir, sandbox_root=self.sb_dir, ssh_keygen_bin=str(kg))
        self.assertEqual(prof.profile_key, "default")
        self.assertEqual(prof.host, "build.example")
        self.assertEqual(prof.port, 22)
        self.assertEqual(prof.agent_mode, "env")
        self.assertIsNone(prof.keeper_bin)

        # Default known_hosts omitted in config file uses Path.home()/.ssh/known_hosts
        default_cfg.write_text("OC_SSH_TARGET=alice@build.example\n", encoding="utf-8")
        with mock.patch("pathlib.Path.home", return_value=fake_home):
            prof_def = load_remote_profile(None, config_dir=self.cfg_dir, sandbox_root=self.sb_dir, ssh_keygen_bin=str(kg))
        self.assertEqual(prof_def.known_hosts_path, Path(os.path.realpath(default_kh)))

        kbin = _write_script(self.root / "keeper", "#!/bin/sh\n", mode=0o700)
        kcfg = self.root / "keeper.json"
        kcfg.write_text("{}", encoding="utf-8")
        kcfg.chmod(0o600)
        named_cfg = self.cfg_dir / "remote-ssh.lab1.env"
        named_cfg.write_text(
            f"OC_SSH_TARGET=bob@build.example\n"
            f"OC_SSH_PORT=2222\n"
            f"OC_SSH_KNOWN_HOSTS={self.kh}\n"
            f"OC_SSH_PODMAN_BIN=/opt/podman/bin/podman\n"
            f"OC_SSH_AGENT_MODE=keeper\n"
            f"OC_SSH_KEEPER_BIN={kbin}\n"
            f"OC_SSH_KEEPER_CONFIG={kcfg}\n",
            encoding="utf-8",
        )
        named_cfg.chmod(0o600)
        kg2222 = self._make_fake_keygen(f"[build.example]:2222 ssh-ed25519 {_SAMPLE_ED25519}\n", rc=0)
        prof2 = load_remote_profile("lab1", config_dir=self.cfg_dir, sandbox_root=self.sb_dir, ssh_keygen_bin=str(kg2222))
        self.assertEqual(prof2.profile_key, "lab1")
        self.assertEqual(prof2.port, 2222)
        self.assertEqual(prof2.agent_mode, "keeper")
        self.assertEqual(prof2.keeper_bin, Path(os.path.realpath(kbin)))

        for bad_bytes in (
            b"\xff\xfe",
            b"OC_SSH_TARGET=u@build.example\nOC_SSH_PODMAN_MACHINE=pm-default\n",
            f"OC_SSH_KNOWN_HOSTS={self.kh}\n".encode(),
            f"OC_SSH_TARGET=u@build.example\nOC_SSH_KNOWN_HOSTS={self.kh}\nOC_SSH_AGENT_MODE=bad\n".encode(),
            f"OC_SSH_TARGET=u@build.example\nOC_SSH_KNOWN_HOSTS={self.kh}\nOC_SSH_AGENT_MODE=keeper\n".encode(),
        ):
            bad_cfg = self.cfg_dir / "remote-ssh.bad.env"
            bad_cfg.write_bytes(bad_bytes)
            bad_cfg.chmod(0o600)
            with self.assertRaises(RemoteConfigError):
                load_remote_profile("bad", config_dir=self.cfg_dir, sandbox_root=self.sb_dir, ssh_keygen_bin=str(kg))


class RemoteSshTransportTests(unittest.TestCase):
    def setUp(self) -> None:
        self._stack = ExitStack()
        self.addCleanup(self._stack.close)
        self._kill_log: list[tuple[str, int, int]] = []
        real_kill = os.kill
        real_killpg = os.killpg

        def guarded_kill(pid: int, sig: int) -> None:
            if type(pid) is not int or pid <= 1:
                raise AssertionError(f"Unsafe os.kill target: {pid!r}")
            self._kill_log.append(("kill", pid, sig))
            real_kill(pid, sig)

        def guarded_killpg(pgid: int, sig: int) -> None:
            if type(pgid) is not int or pgid <= 1 or pgid == os.getpgrp():
                raise AssertionError(f"Unsafe os.killpg target: {pgid!r}")
            self._kill_log.append(("killpg", pgid, sig))
            real_killpg(pgid, sig)

        self._stack.enter_context(mock.patch("os.kill", side_effect=guarded_kill))
        self._stack.enter_context(mock.patch("os.killpg", side_effect=guarded_killpg))
        raw_tmp = tempfile.mkdtemp(prefix="oc-rssh-trn-", dir="/tmp")
        self._stack.callback(shutil.rmtree, raw_tmp, True)
        self.root = Path(raw_tmp)
        self.sb_dir = self.root / "sb"
        self.sb_dir.mkdir(mode=0o700)
        self.kh = self.root / "known_hosts"
        self.kh.write_text(f"build.example ssh-ed25519 {_SAMPLE_ED25519}\n", encoding="utf-8")
        self.kh.chmod(0o600)
        self.sock_dir = self.root / "ag"
        self.sock_path = self.sock_dir / "a.sock"
        srv = _make_unix_sock(self.sock_path)
        self._stack.callback(srv.close)
        self.profile = RemoteProfile(
            profile_key="default",
            config_path=self.root / "remote-ssh.env",
            user="alice",
            host="build.example",
            port=2222,
            known_hosts_path=self.kh,
            podman_bin="/usr/bin/podman",
            agent_mode="env",
            keeper_bin=None,
            keeper_config=None,
        )

    def tearDown(self) -> None:
        self._stack.close()

    def test_host_key_alias_and_dns_pinning(self) -> None:
        self.assertEqual(host_key_alias("build.example", 22), "build.example")
        self.assertEqual(host_key_alias("build.example", 2222), "[build.example]:2222")

        self.assertEqual(resolve_and_pin_host_ip("10.1.2.3"), "10.1.2.3")
        self.assertEqual(resolve_and_pin_host_ip("100.64.0.1"), "100.64.0.1")
        self.assertEqual(resolve_and_pin_host_ip("2001:db8::1"), "2001:db8::1")
        self.assertEqual(resolve_and_pin_host_ip("127.0.0.1", allow_test_loopback=True), "127.0.0.1")
        self.assertEqual(resolve_and_pin_host_ip("::ffff:10.0.0.2"), "10.0.0.2")

        for bad_ip in (
            "127.0.0.1", "::1", "::ffff:127.0.0.1",
            "0.0.0.0", "::", "169.254.169.254", "::ffff:169.254.169.254",
            "fe80::1", "224.0.0.1", "ff02::1", "255.255.255.255", "240.0.0.1",
            "2001:db8::1%h", "2001:db8::1%eth0",
        ):
            with self.assertRaises(SshTransportError):
                resolve_and_pin_host_ip(bad_ip)

        # Multi-record DNS: all allowed passes; mixed valid + disallowed fails closed!
        self.assertEqual(
            resolve_and_pin_host_ip(
                "build.example",
                resolver=lambda h, p, type=0: [
                    (0, 0, 0, "", ("192.168.1.9", 0)),
                    (0, 0, 0, "", ("10.0.0.8", 0)),
                ],
            ),
            "192.168.1.9",
        )
        with self.assertRaises(SshTransportError):
            resolve_and_pin_host_ip(
                "build.example",
                resolver=lambda h, p, type=0: [
                    (0, 0, 0, "", ("192.168.1.9", 0)),
                    (0, 0, 0, "", ("169.254.169.254", 0)),
                ],
            )
        with self.assertRaises(SshTransportError):
            resolve_and_pin_host_ip(
                "build.example",
                resolver=lambda h, p, type=0: [(0, 0, 0, "", ("2001:db8::1%h", 0))],
            )
        with self.assertRaises(SshTransportError):
            resolve_and_pin_host_ip("build.example", resolver=lambda h, p, type=0: [])
        with self.assertRaises(SshTransportError):
            resolve_and_pin_host_ip("build.example", resolver=mock.Mock(side_effect=OSError("dns down")))
        with self.assertRaises(SshTransportError):
            resolve_and_pin_host_ip("build.example", resolver=lambda h, p, type=0: [(0, 0, 0, "", ("not-an-ip", 0))])

    def test_ssh_argv_builders_and_env(self) -> None:
        env = stripped_ssh_env(home=self.root, ssh_auth_sock=self.sock_path)
        self.assertEqual(
            env,
            {
                "PATH": "/usr/bin:/bin",
                "HOME": str(self.root),
                "SSH_AUTH_SOCK": str(self.sock_path),
                "LC_ALL": "C",
                "SSH_ASKPASS_REQUIRE": "never",
            },
        )
        env_term = stripped_ssh_env(home=self.root, ssh_auth_sock=self.sock_path, term="xterm-256color")
        self.assertEqual(env_term["TERM"], "xterm-256color")
        for bad_term in ("", "-bad", ".bad", "xterm;id", "xterm\n256", "a" * 65):
            with self.assertRaises(SshTransportError):
                stripped_ssh_env(home=self.root, ssh_auth_sock=self.sock_path, term=bad_term)
        base = base_ssh_argv(self.profile, "10.0.0.9")
        for opt in (
            "IdentityAgent=SSH_AUTH_SOCK",
            "IdentityFile=none",
            "BatchMode=yes",
            "PreferredAuthentications=publickey",
            "ForwardAgent=no",
            "ForwardX11=no",
            "PermitLocalCommand=no",
            "Tunnel=no",
            "ControlMaster=no",
            "ControlPath=none",
            "ControlPersist=no",
            "ProxyCommand=none",
            "ProxyJump=none",
            "StrictHostKeyChecking=yes",
            "GlobalKnownHostsFile=/dev/null",
            "UpdateHostKeys=no",
            "VerifyHostKeyDNS=no",
            "CanonicalizeHostname=no",
            "CheckHostIP=no",
            "EnableEscapeCommandline=no",
            "EscapeChar=none",
            "HostName=10.0.0.9",
            "HostKeyAlias=[build.example]:2222",
        ):
            self.assertIn(opt, base)

        ex = exec_ssh_argv(self.profile, "10.0.0.9")
        self.assertIn("ClearAllForwardings=yes", ex)
        self.assertIn("RequestTTY=no", ex)
        self.assertIn("exec python3 -IBS -", ex[-1])
        with tempfile.TemporaryDirectory() as empty_path:
            missing = subprocess.run(
                ["/bin/sh", "-c", ex[-1]], env={"PATH": empty_path},
                capture_output=True, timeout=5,
            )
        self.assertEqual(missing.returncode, 127)
        self.assertEqual(missing.stderr, b"python3_missing\n")

        ctrl = control_ssh_argv(self.profile, "10.0.0.9")
        self.assertIn("ClearAllForwardings=yes", ctrl)
        self.assertEqual(ctrl[-1], 'python3 -IBS -c "import sys;exec(sys.stdin.buffer.raw.readline(131072))"')

        tun = tunnel_ssh_argv(
            self.profile,
            "10.0.0.9",
            [("/run/user/1000/oc-rs/abc/ssh-in/s0.sock", str(self.sock_path))],
        )
        self.assertIn("-N", tun)
        self.assertIn("ClearAllForwardings=no", tun)
        self.assertIn("ExitOnForwardFailure=yes", tun)
        self.assertIn("GatewayPorts=no", tun)
        self.assertIn(f"/run/user/1000/oc-rs/abc/ssh-in/s0.sock:{self.sock_path}", tun)

        attach = attach_ssh_argv(
            self.profile, "10.0.0.9", bundle_hash=_HASH_64, subcmd="attach-tui", target_id=_SESS_32,
        )
        for builder, argv in (("exec", ex), ("control", ctrl), ("tunnel", tun), ("attach", attach)):
            with self.subTest(builder=builder):
                keepalive_options = [
                    value for flag, value in zip(argv, argv[1:])
                    if flag == "-o" and value.startswith("ServerAlive")
                ]
                self.assertCountEqual(keepalive_options, ["ServerAliveInterval=10", "ServerAliveCountMax=3"])

        with self.assertRaises(SshTransportError):
            tunnel_ssh_argv(self.profile, "10.0.0.9", [])
        with self.assertRaises(SshTransportError):
            tunnel_ssh_argv(self.profile, "10.0.0.9", [("rel.sock", str(self.sock_path))])
        for bad_sock in ("/tmp/a:b.sock", "/tmp/%h.sock", "/tmp/a'b.sock", '/tmp/a"b.sock'):
            with self.assertRaises(SshTransportError):
                tunnel_ssh_argv(self.profile, "10.0.0.9", [(bad_sock, str(self.sock_path))])
        with self.assertRaises(SshTransportError):
            tunnel_ssh_argv(self.profile, "10.0.0.9", [("/" + "a" * 96, str(self.sock_path))])
        with self.assertRaises(SshTransportError):
            tunnel_ssh_argv(self.profile, "10.0.0.9", [("/tmp/s0.sock", str(self.sock_path)), ("/tmp/s0.sock", str(self.sock_path))])

    def _run_attach_loader(self, fake_home: Path, b64: str) -> subprocess.CompletedProcess[str]:
        run_env = {"PATH": "/usr/bin:/bin", "HOME": str(fake_home), "LC_ALL": "C"}
        return subprocess.run(
            [sys.executable, "-IBS", "-c", "import base64,sys;exec(base64.urlsafe_b64decode(sys.argv[1]))", b64],
            capture_output=True, text=True, check=False, env=run_env, timeout=5.0,
        )

    def test_last_remote_error_line_reads_only_whole_lines_of_the_tail(self) -> None:
        known = {b"first_marker", b"second_marker"}
        limit = ssh_mod._MAX_REMOTE_ERROR_BYTES
        padding = limit - len(b"first_marker\n")
        for label, stderr, expected in (
            ("last known line wins", b"first_marker\nsecond_marker\nother text\n", b"second_marker"),
            ("part of a line does not count", b"banner first_marker\n", None),
            ("unfinished line does not count", b"banner\nfirst_marker", None),
            ("tail starts exactly at the marker", b"banner\nfirst_marker\n" + b"x" * padding, b"first_marker"),
            ("tail starts inside the marker line", b"banner\nfirst_marker\n" + b"x" * (padding + 1), None),
            ("tail starts inside a longer line", b"y" * 10 + b"first_marker\n" + b"x" * padding, None),
            ("marker after a cut line", b"y" * limit + b"\nfirst_marker\n", b"first_marker"),
            ("tail without any line end", b"first_marker\n" + b"x" * (limit + 1), None),
        ):
            with self.subTest(label):
                self.assertEqual(ssh_mod.last_remote_error_line(stderr, known), expected)

    def test_attach_loader_validation_hardening_and_real_execution(self) -> None:
        with self.assertRaises(SshTransportError):
            build_verified_attach_loader_urlsafe_b64(bundle_hash="bad", subcmd="attach-tui", target_id=_SESS_32)
        with self.assertRaises(SshTransportError):
            build_verified_attach_loader_urlsafe_b64(bundle_hash=_HASH_64, subcmd="attach-tui", target_id="bad")
        with self.assertRaises(SshTransportError):
            build_verified_attach_loader_urlsafe_b64(bundle_hash=_HASH_64, subcmd="attach-shell", target_id="Bad!")
        with self.assertRaises(SshTransportError):
            build_verified_attach_loader_urlsafe_b64(bundle_hash=_HASH_64, subcmd="unknown", target_id="default")

        argv_tui = attach_ssh_argv(
            self.profile, "10.0.0.9", bundle_hash=_HASH_64, subcmd="attach-tui", target_id=_SESS_32,
        )
        self.assertIn("-tt", argv_tui)
        self.assertIn("ClearAllForwardings=yes", argv_tui)
        for forbidden in ("$", "`", "'", "\\", "!"):
            self.assertNotIn(forbidden, argv_tui[-1])

        # Build a valid bundle matching canonical oc_remote/worker.py layout
        fake_home = self.root / "rhome"
        fake_home.mkdir(mode=0o700)
        worker_src = b"print(f'ATTACH_OK:{OC_ATTACH_SUBCMD}:{OC_ATTACH_TARGET}:{sorted(OC_VERIFIED_BUNDLE)}')\n"
        worker_sha = hashlib.sha256(worker_src).hexdigest()
        manifest_bytes = f"{worker_sha}  oc_remote/worker.py\n".encode("ascii")
        bhash = hashlib.sha256(manifest_bytes).hexdigest()
        bundles_parent = fake_home / ".local" / "share" / "oc-sandbox-remote" / "bundles"
        for d_path, d_mode in (
            (fake_home / ".local", 0o700),
            (fake_home / ".local" / "share", 0o700),
            (fake_home / ".local" / "share" / "oc-sandbox-remote", 0o700),
            (bundles_parent, 0o700),
            (bundles_parent / bhash, 0o700),
            (bundles_parent / bhash / "oc_remote", 0o700),
        ):
            d_path.mkdir(mode=d_mode)
            d_path.chmod(d_mode)
        bdir = bundles_parent / bhash
        wfile = bdir / "oc_remote" / "worker.py"
        wfile.write_bytes(worker_src)
        wfile.chmod(0o400)
        mfile = bdir / "MANIFEST.sha256"
        mfile.write_bytes(manifest_bytes)
        mfile.chmod(0o400)

        b64 = build_verified_attach_loader_urlsafe_b64(bundle_hash=bhash, subcmd="attach-shell", target_id="work-1")
        ok = self._run_attach_loader(fake_home, b64)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(ok.stdout.strip(), "ATTACH_OK:attach-shell:work-1:['oc_remote/worker.py']")

        # Regression: group-writable bundle file rejected
        wfile.chmod(0o620)
        self.assertNotEqual(self._run_attach_loader(fake_home, b64).returncode, 0)
        wfile.chmod(0o400)

        # Regression: group-writable bundle dir rejected
        bdir.chmod(0o720)
        self.assertNotEqual(self._run_attach_loader(fake_home, b64).returncode, 0)
        bdir.chmod(0o700)

        # Regression: extra shadowing file rejected
        shadow = bdir / "shadow.py"
        shadow.write_bytes(b"bad")
        bad_extra = self._run_attach_loader(fake_home, b64)
        self.assertNotEqual(bad_extra.returncode, 0)
        self.assertIn("membership mismatch", bad_extra.stderr)
        shadow.unlink()

        # Regression: symlinked intermediate subdir (oc_remote -> elsewhere) rejected via O_DIRECTORY|O_NOFOLLOW
        alt_dir = self.root / "alt_oc"
        alt_dir.mkdir(mode=0o700)
        (alt_dir / "worker.py").write_bytes(worker_src)
        (alt_dir / "worker.py").chmod(0o400)
        shutil.rmtree(bdir / "oc_remote")
        (bdir / "oc_remote").symlink_to(alt_dir)
        self.assertNotEqual(self._run_attach_loader(fake_home, b64).returncode, 0)
        (bdir / "oc_remote").unlink()

        # Regression: FIFO at worker.py fails immediately via O_NONBLOCK (no hang!)
        (bdir / "oc_remote").mkdir(mode=0o700)
        os.mkfifo(bdir / "oc_remote" / "worker.py", 0o600)
        self.assertNotEqual(self._run_attach_loader(fake_home, b64).returncode, 0)
        (bdir / "oc_remote" / "worker.py").unlink()

        # Regression: symlinked ancestor dir (.local -> elsewhere) rejected
        sym_home = self.root / "symhome"
        sym_home.mkdir(mode=0o700)
        (sym_home / ".local").symlink_to(fake_home / ".local")
        self.assertNotEqual(self._run_attach_loader(sym_home, b64).returncode, 0)

    def test_managed_ssh_agent_env_and_keeper_pty(self) -> None:
        ssh_add_ok = _write_script(
            self.root / "ssh-add-ok",
            f"#!{sys.executable}\nimport os, sys\nassert os.environ.get('SSH_ASKPASS_REQUIRE') == 'never'\nsys.exit(0)\n",
        )
        ssh_add_fail = _write_script(self.root / "ssh-add-fail", f"#!{sys.executable}\nimport sys; sys.exit(1)\n")

        with managed_ssh_agent(
            self.profile, sandbox_root=self.sb_dir, env={"SSH_AUTH_SOCK": str(self.sock_path)}, ssh_add_bin=str(ssh_add_ok),
        ) as ag:
            self.assertEqual(ag.mode, "env")
            self.assertEqual(ag.ssh_auth_sock, Path(os.path.realpath(self.sock_path)))
            self.assertIsNone(ag.pid)

        with mock.patch.dict(os.environ, {"SSH_AUTH_SOCK": str(self.sock_path)}):
            with managed_ssh_agent(self.profile, sandbox_root=self.sb_dir, ssh_add_bin=str(ssh_add_ok)) as ag:
                self.assertEqual(ag.mode, "env")

        # NUL/control bytes, unset, inside sandbox, non-socket, bad modes, ssh-add fail/missing
        for bad_sock in ("", f"{self.sock_path}\x00x", str(self.sb_dir / "x")):
            with self.assertRaises(SshTransportError):
                with managed_ssh_agent(self.profile, sandbox_root=self.sb_dir, env={"SSH_AUTH_SOCK": bad_sock}, ssh_add_bin=str(ssh_add_ok)):
                    pass
        not_sock = self.sock_dir / "file"
        not_sock.write_text("x", encoding="utf-8")
        not_sock.chmod(0o600)
        with self.assertRaises(SshTransportError):
            with managed_ssh_agent(self.profile, sandbox_root=self.sb_dir, env={"SSH_AUTH_SOCK": str(not_sock)}, ssh_add_bin=str(ssh_add_ok)):
                pass
        self.sock_path.chmod(0o660)
        with self.assertRaises(SshTransportError):
            with managed_ssh_agent(self.profile, sandbox_root=self.sb_dir, env={"SSH_AUTH_SOCK": str(self.sock_path)}, ssh_add_bin=str(ssh_add_ok)):
                pass
        self.sock_path.chmod(0o600)
        self.sock_dir.chmod(0o755)
        with self.assertRaises(SshTransportError):
            with managed_ssh_agent(self.profile, sandbox_root=self.sb_dir, env={"SSH_AUTH_SOCK": str(self.sock_path)}, ssh_add_bin=str(ssh_add_ok)):
                pass
        self.sock_dir.chmod(0o700)
        with self.assertRaises(SshTransportError):
            with managed_ssh_agent(self.profile, sandbox_root=self.sb_dir, env={"SSH_AUTH_SOCK": str(self.sock_path)}, ssh_add_bin=str(ssh_add_fail)):
                pass
        with self.assertRaises(SshTransportError):
            with managed_ssh_agent(self.profile, sandbox_root=self.sb_dir, env={"SSH_AUTH_SOCK": str(self.sock_path)}, ssh_add_bin=str(self.root / "missing-ssh-add")):
                pass

        bad_keeper_prof = RemoteProfile(**{**self.profile.__dict__, "agent_mode": "keeper"})
        with self.assertRaises(SshTransportError):
            with managed_ssh_agent(bad_keeper_prof, sandbox_root=self.sb_dir, ssh_add_bin=str(ssh_add_ok)):
                pass

        # Regression: benign "Login OK" banner + SSH_AUTH_SOCK split mid-path across two PTY writes + post-start output drained
        kcfg = self.root / "k.json"
        kcfg.write_text("{}", encoding="utf-8")
        kcfg.chmod(0o600)
        sock_str = str(self.sock_path)
        half = len(sock_str) // 2
        k_split = _write_script(
            self.root / "keeper-split",
            f"#!{sys.executable}\n"
            f"import sys, time\n"
            f"sys.stdout.write('Login OK\\n'); sys.stdout.flush()\n"
            f"time.sleep(0.03)\n"
            f"sys.stdout.write('SSH_AUTH_SOCK=' + {sock_str[:half]!r}); sys.stdout.flush()\n"
            f"time.sleep(0.05)\n"
            f"sys.stdout.write({sock_str[half:]!r} + '\\n'); sys.stdout.flush()\n"
            f"sys.stdout.write('signed key request\\n' * 10); sys.stdout.flush()\n"
            f"sys.stdin.readline()\n",
        )
        k_prof = RemoteProfile(**{**self.profile.__dict__, "agent_mode": "keeper", "keeper_bin": k_split, "keeper_config": kcfg})
        with managed_ssh_agent(k_prof, sandbox_root=self.sb_dir, ssh_add_bin=str(ssh_add_ok), timeout_s=5.0) as ag:
            self.assertEqual(ag.mode, "keeper")
            self.assertEqual(ag.ssh_auth_sock, Path(os.path.realpath(self.sock_path)))
            self.assertIsNotNone(ag.pid)

        # Keeper expired session fails with actionable error
        k_exp = _write_script(
            self.root / "keeper-exp",
            f"#!{sys.executable}\nimport time\nprint('Session expired, please login', flush=True)\ntime.sleep(5)\n",
        )
        k_exp_prof = RemoteProfile(**{**k_prof.__dict__, "keeper_bin": k_exp})
        with self.assertRaises(SshTransportError):
            with managed_ssh_agent(k_exp_prof, sandbox_root=self.sb_dir, ssh_add_bin=str(ssh_add_ok), timeout_s=2.0):
                pass

        k_exit = _write_script(self.root / "keeper-exit", f"#!{sys.executable}\nimport sys\nsys.exit(1)\n")
        k_exit_prof = RemoteProfile(**{**k_prof.__dict__, "keeper_bin": k_exit})
        with self.assertRaises(SshTransportError):
            with managed_ssh_agent(k_exit_prof, sandbox_root=self.sb_dir, ssh_add_bin=str(ssh_add_ok), timeout_s=2.0):
                pass

        k_hang = _write_script(
            self.root / "keeper-hang",
            f"#!{sys.executable}\nimport signal, time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\ntime.sleep(30)\n",
        )
        k_hang_prof = RemoteProfile(**{**k_prof.__dict__, "keeper_bin": k_hang})
        with mock.patch.object(ssh_mod, "_stop_keeper", side_effect=lambda p, fd: terminate_process_group(p, grace_s=0.05)):
            with self.assertRaises(SshTransportError):
                with managed_ssh_agent(k_hang_prof, sandbox_root=self.sb_dir, ssh_add_bin=str(ssh_add_ok), timeout_s=0.15):
                    pass

        fake_proc = mock.MagicMock()
        fake_proc.pid = 999991
        fake_proc.wait.side_effect = subprocess.TimeoutExpired(cmd="k", timeout=3.0)
        with mock.patch("os.write", side_effect=OSError("closed")), mock.patch.object(ssh_mod, "terminate_process_group") as term:
            ssh_mod._stop_keeper(fake_proc, 999)
            term.assert_called_once()

        fake_p2 = mock.MagicMock()
        fake_p2.pid = 999992
        fake_p2.poll.side_effect = [None, 1]
        with mock.patch("select.select", return_value=([1], [], [])), mock.patch("os.read", side_effect=[OSError("eio"), b""]):
            with self.assertRaises(SshTransportError):
                ssh_mod._wait_for_keeper_sock(fake_p2, 1, timeout_s=1.0)

        # Direct _drain_keeper_pty branches (ready + empty EOF, OSError on select)
        stop_ev = threading.Event()
        with mock.patch("select.select", return_value=([1], [], [])), mock.patch("os.read", return_value=b""):
            ssh_mod._drain_keeper_pty(1, stop_ev)
        with mock.patch("select.select", side_effect=OSError("closed")):
            ssh_mod._drain_keeper_pty(1, stop_ev)

        with mock.patch("subprocess.Popen", side_effect=OSError("spawn failed")):
            with self.assertRaises(OSError):
                with managed_ssh_agent(k_prof, sandbox_root=self.sb_dir, ssh_add_bin=str(ssh_add_ok), timeout_s=1.0):
                    pass

    def test_terminate_process_group_edge_cases(self) -> None:
        terminate_process_group(None)
        done_proc = mock.MagicMock()
        done_proc.pid = 999993
        done_proc.poll.return_value = 0
        terminate_process_group(done_proc)

        p_term = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], start_new_session=True)
        terminate_process_group(p_term, grace_s=1.0)
        self.assertIsNotNone(p_term.poll())

        # getpgid OSError falls back to proc.terminate(); OSError from terminate() exits cleanly
        p_err = mock.MagicMock()
        p_err.poll.return_value = None
        p_err.pid = 999999
        p_err.terminate.side_effect = OSError("no proc")
        with mock.patch("os.getpgid", side_effect=OSError("no proc")):
            terminate_process_group(p_err)
        p_err.terminate.assert_called_once()

        # Group-leader killpg timeout -> SIGKILL OSError exits cleanly
        p_err2 = mock.MagicMock()
        p_err2.poll.return_value = None
        p_err2.pid = 12345
        p_err2.wait.side_effect = subprocess.TimeoutExpired(cmd="x", timeout=0.01)
        with mock.patch("os.getpgid", return_value=12345), mock.patch("os.killpg", side_effect=[None, OSError("gone")]):
            terminate_process_group(p_err2, grace_s=0.01)

        # Non-group-leader process: signals via proc.terminate() then proc.kill(), never os.killpg
        p_direct = mock.MagicMock()
        p_direct.poll.return_value = None
        p_direct.pid = 12346
        p_direct.wait.side_effect = [subprocess.TimeoutExpired(cmd="x", timeout=0.01), 0]
        killpg_calls: list[tuple[int, int]] = []
        with mock.patch("os.getpgid", return_value=12300), mock.patch("os.killpg", side_effect=lambda g, s: killpg_calls.append((g, s))):
            terminate_process_group(p_direct, grace_s=0.01)
        self.assertEqual(killpg_calls, [])
        p_direct.terminate.assert_called_once()
        p_direct.kill.assert_called_once()

    def test_terminate_process_group_refuses_unsafe_pids_without_killpg(self) -> None:
        # Strict recorder: fails immediately if terminate_process_group ever attempts os.killpg
        killpg_calls: list[tuple[int, int]] = []

        def fail_on_killpg(pgid: int, sig: int) -> None:
            killpg_calls.append((pgid, sig))
            raise AssertionError(f"os.killpg must not be called for unsafe pid/pgid: pgid={pgid!r}, sig={sig!r}")

        with mock.patch("os.killpg", side_effect=fail_on_killpg):
            for bad_pid in (1, 0, -1, True, False, None, mock.MagicMock()):
                with self.subTest(bad_pid=bad_pid):
                    p = mock.MagicMock()
                    p.poll.return_value = None
                    p.pid = bad_pid
                    terminate_process_group(p, grace_s=0.01)
                    p.terminate.assert_called_once()
            # Also refuse when pgid == caller's own process group
            p_same = mock.MagicMock()
            p_same.poll.return_value = None
            p_same.pid = os.getpgrp()
            terminate_process_group(p_same, grace_s=0.01)
            p_same.terminate.assert_called_once()
        self.assertEqual(killpg_calls, [])

    def test_hardened_ssh_client_exec_control_and_tunnel(self) -> None:
        agent = ManagedAgent(ssh_auth_sock=self.sock_path, mode="env", pid=None)

        fake_ssh = _write_script(
            self.root / "fake-ssh",
            f"#!{sys.executable}\n"
            f"import subprocess, sys\n"
            f"if '-N' in sys.argv:\n"
            f"    import time; time.sleep(30); sys.exit(0)\n"
            f"p = subprocess.run(['/bin/sh', '-c', sys.argv[-1]])\n"
            f"sys.exit(p.returncode)\n",
        )
        client = HardenedSshClient(self.profile, "10.0.0.9", agent, home=self.root, ssh_bin=str(fake_ssh))

        res = client.run_exec(stdin_bytes=b"import sys; sys.stdout.write('HI'); sys.stderr.write('EW')\n")
        self.assertEqual(res, SshRunResult(returncode=0, stdout=b"HI", stderr=b"EW"))

        # Persistent-stdin control process proves zero BufferedReader read-ahead
        ctrl = client.open_control_process()
        try:
            assert ctrl.stdin is not None and ctrl.stdout is not None
            bootstrap = (
                b"import json,os,sys\n"
                b"raw=os.read(0,64)\n"
                b"sys.stdout.buffer.write(json.dumps({'echo':raw.decode().strip()}).encode()+b'\\n')\n"
                b"sys.stdout.buffer.flush()\n"
            )
            one_line = f"import base64;exec(base64.urlsafe_b64decode({base64.urlsafe_b64encode(bootstrap)!r}))\n".encode("ascii")
            ctrl.stdin.write(one_line + b"ping-before-eof\n")
            ctrl.stdin.flush()
            self.assertEqual(ctrl.stdout.readline().strip(), b'{"echo": "ping-before-eof"}')
            ctrl.stdin.close()
            self.assertEqual(ctrl.wait(timeout=5.0), 0)
        finally:
            terminate_process_group(ctrl)
            for stream in (ctrl.stdin, ctrl.stdout, ctrl.stderr):
                if stream is not None:
                    stream.close()

        tun = client.start_reverse_tunnel([("/run/user/1000/oc-rs/abc/ssh-in/s0.sock", str(self.sock_path))])
        try:
            self.assertIsNone(tun.poll())
        finally:
            terminate_process_group(tun)
            if tun.stderr is not None:
                tun.stderr.close()

        res_empty = client.run_exec(stdin_bytes=b"")
        self.assertEqual(res_empty, SshRunResult(returncode=0, stdout=b"", stderr=b""))

        big_comment = b"#" + (b"a" * 130_000) + b"\nimport sys; sys.stdout.write('BIG_OK')\n"
        self.assertEqual(client.run_exec(stdin_bytes=big_comment), SshRunResult(returncode=0, stdout=b"BIG_OK", stderr=b""))

        with self.assertRaises(SshTransportError):
            client.run_exec(stdin_bytes=b"import sys; sys.stdout.write('x' * 50)\n", max_stdout=10)
        with self.assertRaises(SshTransportError):
            client.run_exec(stdin_bytes=b"import sys; sys.stderr.write('e' * 50)\n", max_stderr=10)
        with self.assertRaises(SshTransportError):
            client.run_exec(stdin_bytes=b"import time; time.sleep(5)\n", timeout_s=0.1)

        # Regression: BlockingIOError on non-blocking write/read retries cleanly
        fake_stream = mock.MagicMock()
        fake_stream.fileno.return_value = 99
        with mock.patch("os.write", side_effect=BlockingIOError()):
            self.assertEqual(ssh_mod._write_stdin_step(fake_stream, memoryview(b"abc"), 0), (0, False))
        with mock.patch("os.read", side_effect=BlockingIOError()):
            self.assertFalse(ssh_mod._read_stream_step(99, bytearray(), limit=10, label="stdout"))

        # Regression: TimeoutExpired on proc.wait wrapped in SshTransportError (both cleanup orders)
        fake_exit_early = _write_script(self.root / "fake-ssh-early", f"#!{sys.executable}\nimport sys; sys.exit(0)\n")
        client_bp = HardenedSshClient(self.profile, "10.0.0.9", agent, home=self.root, ssh_bin=str(fake_exit_early))
        with mock.patch("os.write", side_effect=BrokenPipeError()):
            self.assertEqual(client_bp.run_exec(stdin_bytes=b"abc").returncode, 0)

        real_wait = subprocess.Popen.wait
        real_poll = subprocess.Popen.poll

        def _timeout_first_wait_only():
            wait_calls = [0]

            def _wait(proc_self: subprocess.Popen[bytes], timeout: float | None = None) -> int:
                wait_calls[0] += 1
                if wait_calls[0] == 1:
                    raise subprocess.TimeoutExpired(cmd="ssh", timeout=2.0 if timeout is None else timeout)
                return real_wait(proc_self, timeout=timeout)

            return wait_calls, _wait

        # Order 1: child has already exited before terminate_process_group() polls it (early return).
        def _poll_after_reap(proc_self: subprocess.Popen[bytes]) -> int | None:
            real_wait(proc_self, timeout=5.0)
            return real_poll(proc_self)

        calls_exited, wait_exited = _timeout_first_wait_only()
        kills_before_exited = len(self._kill_log)
        with (
            mock.patch.object(subprocess.Popen, "wait", autospec=True, side_effect=wait_exited),
            mock.patch.object(subprocess.Popen, "poll", autospec=True, side_effect=_poll_after_reap),
        ):
            with self.assertRaises(SshTransportError):
                client_bp.run_exec(stdin_bytes=b"")
        self.assertEqual(calls_exited[0], 1)
        self.assertEqual(len(self._kill_log), kills_before_exited)

        # Order 2: child closes streams and stays running so terminate_process_group() signals and reaps it.
        fake_linger = _write_script(
            self.root / "fake-ssh-linger",
            f"#!{sys.executable}\nimport os, time\nfor fd in (0, 1, 2):\n    os.close(fd)\ntime.sleep(30)\n",
        )
        client_linger = HardenedSshClient(self.profile, "10.0.0.9", agent, home=self.root, ssh_bin=str(fake_linger))
        calls_running, wait_running = _timeout_first_wait_only()
        kills_before_running = len(self._kill_log)
        with mock.patch.object(subprocess.Popen, "wait", autospec=True, side_effect=wait_running):
            with self.assertRaises(SshTransportError):
                client_linger.run_exec(stdin_bytes=b"")
        self.assertGreaterEqual(calls_running[0], 2)
        self.assertGreater(len(self._kill_log), kills_before_running)

    def test_ancestor_dir_sticky_65534_policy(self) -> None:
        sticky_65534 = os.stat_result((stat.S_IFDIR | 0o1777, 0, 0, 1, 65534, 65534, 0, 0, 0, 0))
        non_sticky_65534 = os.stat_result((stat.S_IFDIR | 0o0755, 0, 0, 1, 65534, 65534, 0, 0, 0, 0))
        non_sticky_65534_world = os.stat_result((stat.S_IFDIR | 0o0777, 0, 0, 1, 65534, 65534, 0, 0, 0, 0))
        sticky_other = os.stat_result((stat.S_IFDIR | 0o1777, 0, 0, 1, os.geteuid() + 1, 0, 0, 0, 0, 0))
        tmp_path = Path("/", "tmp")
        other_path = Path("/", "var", "tmp")

        # 65534 + sticky + /tmp + non-immediate ancestor (e.g. /tmp inside rootless devbox): accepted
        config_mod._check_ancestor_dir(sticky_65534, current=tmp_path, is_immediate_parent=False)
        # 65534 + sticky at any path other than /tmp: refused
        with self.assertRaises(RemoteConfigError):
            config_mod._check_ancestor_dir(sticky_65534, current=other_path, is_immediate_parent=False)
        # 65534 + sticky as immediate parent: refused
        with self.assertRaises(RemoteConfigError):
            config_mod._check_ancestor_dir(sticky_65534, current=tmp_path, is_immediate_parent=True)
        # 65534 without sticky bit: refused regardless of mode
        with self.assertRaises(RemoteConfigError):
            config_mod._check_ancestor_dir(non_sticky_65534, current=tmp_path, is_immediate_parent=False)
        with self.assertRaises(RemoteConfigError):
            config_mod._check_ancestor_dir(non_sticky_65534_world, current=tmp_path, is_immediate_parent=False)
        # Other unrelated UID even with sticky bit on /tmp: refused
        with self.assertRaises(RemoteConfigError):
            config_mod._check_ancestor_dir(sticky_other, current=tmp_path, is_immediate_parent=False)

    def test_walk_trusted_path_rejects_sticky_65534_outside_tmp(self) -> None:
        real_lstat = os.lstat
        sticky_dir = self.root / "sticky65534"
        sticky_dir.mkdir(mode=0o755)
        sticky_dir.chmod(0o1777)
        nested = sticky_dir / "nested"
        nested.mkdir(mode=0o700)
        leaf = nested / "file.env"
        leaf.write_text("ok", encoding="utf-8")
        leaf.chmod(0o600)

        def fake_lstat(path: Path) -> os.stat_result:
            st = real_lstat(path)
            if Path(path) == sticky_dir:
                return os.stat_result((
                    stat.S_IFDIR | 0o1777, st.st_ino, st.st_dev, st.st_nlink,
                    65534, 65534, st.st_size, st.st_atime, st.st_mtime, st.st_ctime,
                ))
            return st

        with mock.patch("os.lstat", side_effect=fake_lstat):
            with self.assertRaises(RemoteConfigError):
                walk_trusted_path(leaf, forbid_under=self.sb_dir)


    def test_auth_sock_regex_equivalence_table(self) -> None:
        from oc_remote import ssh as ssh_mod

        cases: tuple[tuple[str, str | None], ...] = (
            ("SSH_AUTH_SOCK=/tmp/a;", "/tmp/a"),
            ("SSH_AUTH_SOCK=a;", "a"),
            ("SSH_AUTH_SOCK=/Tmp/Agent.SOCK; export SSH_AUTH_SOCK;", "/Tmp/Agent.SOCK"),
            ("SSH_AUTH_SOCK=/tmp/agent.sock'\n", "/tmp/agent.sock"),
            ('SSH_AUTH_SOCK="/tmp/agent.sock"', None),
            ('SSH_AUTH_SOCK=/tmp/agent.sock"', "/tmp/agent.sock"),
            ("SSH_AUTH_SOCK=/tmp/agent.sock ", "/tmp/agent.sock"),
            ("SSH_AUTH_SOCK=/tmp/agent.sock\t", "/tmp/agent.sock"),
            ("SSH_AUTH_SOCK=/tmp/agent.sock\r", "/tmp/agent.sock"),
            ("SSH_AUTH_SOCK=/tmp/agent.sock\n", "/tmp/agent.sock"),
            ("SSH_AUTH_SOCK=/tmp/agent.sock\f", "/tmp/agent.sock"),
            ("SSH_AUTH_SOCK=/tmp/agent.sock\u00a0", "/tmp/agent.sock"),
            ("SSH_AUTH_SOCK=/tmp/agent.sock\u2000", "/tmp/agent.sock"),
            ("SSH_AUTH_SOCK=/tmp/a\r/b;", "/tmp/a"),
            ("SSH_AUTH_SOCK=/tmp/a\n/b;", "/tmp/a"),
            ("SSH_AUTH_SOCK=/tmp/a\f/b;", "/tmp/a"),
            ("SSH_AUTH_SOCK=/tmp/a\u00a0/b;", "/tmp/a"),
            ("SSH_AUTH_SOCK=/tmp/a\u2000/b;", "/tmp/a"),
            ("SSH_AUTH_SOCK=/tmp/no-delimiter", None),
            ("SSH_AUTH_SOCK=;", None),
            ("SSH_AUTH_SOCK=\r", None),
            ("SSH_AUTH_SOCK=\n", None),
            ("SSH_AUTH_SOCK=\f", None),
            ("SSH_AUTH_SOCK=\u00a0", None),
            ("ssh_auth_sock=/tmp/lower;", None),
        )
        for sample, expected in cases:
            m = ssh_mod._AUTH_SOCK_RE.search(sample)
            self.assertEqual(m.group(1) if m else None, expected, msg=repr(sample))

if __name__ == "__main__":
    unittest.main()
