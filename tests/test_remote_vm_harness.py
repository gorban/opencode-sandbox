"""Offline unit tests for the locked Tier 2 remote-SSH VM acceptance harness."""

from __future__ import annotations

import hashlib
import io
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from tests.vm import remote_ssh_acceptance as harness

_SAMPLE_PUBKEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyForOfflineUnitTestingOnly tester@vm"
_SAMPLE_HOST_PUBKEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHostKeyForOfflineUnitTestingOnly"
_GOOD_ATTACH_ARGV = [
    "/usr/bin/ssh",
    "-F", "/dev/null",
    "-tt",
    "-o", "ClearAllForwardings=yes",
    "-o", "EscapeChar=none",
    "-o", "EnableEscapeCommandline=no",
    "-o", "ForwardAgent=no",
    "-o", "ForwardX11=no",
    "--", "tester@127.0.0.1", "python3 -IBS -c ...",
]


def _relay_inspect(seccomp: str, mcs: str) -> dict[str, object]:
    return {
        "HostConfig": {
            "SecurityOpt": ["no-new-privileges", f"seccomp={seccomp}", f"label=level:{mcs}"],
            "Ulimits": [{"Name": "RLIMIT_CORE", "Soft": 0, "Hard": 0}],
            "CapDrop": ["ALL"],
            "ReadonlyRootfs": True,
            "IpcMode": "private",
            "PidMode": "private",
            "CgroupnsMode": "private",
        },
        "Mounts": [
            {"Source": "/run/user/1000/s0/p", "Destination": "/provider", "RW": False, "Propagation": "rprivate", "Options": ["ro", "nosuid", "nodev", "noexec"]},
        ],
    }


def _agent_inspect(seccomp: str, mcs: str) -> dict[str, object]:
    return {
        "ProcessLabel": f"system_u:system_r:container_t:{mcs}",
        "HostConfig": {
            "SecurityOpt": ["no-new-privileges", f"seccomp={seccomp}", f"label=level:{mcs}"],
            "Ulimits": [{"Name": "RLIMIT_CORE", "Soft": 0, "Hard": 0}],
            "CapDrop": ["ALL"],
        },
        "Config": {"Env": ["PATH=/usr/bin:/bin", "OPENCODE_PORT=8401"]},
        "Mounts": [{"Source": "/var/home/tester/work/ws-1", "Destination": "/sandbox"}],
    }


def _make_valid_hooks(
    *,
    include_transfer: bool = False,
    missing_agent_inspect: bool = False,
    slot_count: int = 2,
    bad_phase_a: bool = False,
    bad_phase_b: bool = False,
    revoke_ok: bool = True,
    broker_missing_sock: bool = False,
    bad_preflight: bool = False,
    fail_cleanup: str | None = None,
):
    events: list[str] = []
    tunnel_cut = {"cut": False}

    def preflight(identity):
        events.append(f"preflight:{identity.host_key_alias}")
        if bad_preflight:
            return {"selinux_enforcing": False, "rootless_podman": True, "setsockcreatecon_ok": True}
        return {"selinux_enforcing": True, "rootless_podman": True, "setsockcreatecon_ok": True}

    def start_local_brokers():
        events.append("start_local_brokers")
        out = []
        for idx in range(slot_count):
            entry: dict[str, object] = {"index": idx, "port": 8401 + idx}
            if not (broker_missing_sock and idx == 0):
                entry["socket_path"] = f"/tmp/b{idx}.sock"
            out.append(entry)
        return out

    def open_control(_identity):
        events.append("open_control")
        return {"handle": "ctrl"}

    def control_call(_ctrl, op, _params):
        events.append(f"rpc:{op}")
        seccomp = "/run/user/1000/seccomp.json"
        if op == "prepare-session":
            return {
                "pod_id": "a" * 64,
                "seccomp_path": seccomp,
                "agent_mcs_level": "s0:c10,c20",
                "relay_mcs_levels": [f"s0:c{30 + i},c{40 + i}" for i in range(slot_count)],
                "remote_ssh_in_socks": [f"/run/user/1000/oc-rs/s{i}.sock" for i in range(slot_count)],
            }
        if op == "bind-bridges-and-create-relays":
            return {"relay_container_ids": [f"{i}" * 64 for i in range(slot_count)]}
        if op == "inspect-relays-prestart":
            if bad_phase_a:
                return {"pod": {"PortBindings": {"8401/tcp": [{"HostPort": "8401"}]}}, "relays": []}
            return {
                "pod": {"PortBindings": {}},
                "relays": [{"index": i, "inspect": _relay_inspect(seccomp, f"s0:c{30 + i},c{40 + i}")} for i in range(slot_count)],
            }
        if op == "start-relays-and-verify":
            if bad_phase_b:
                return {
                    "relays": [
                        {"index": i, "ready_mac_verified": True, "process_label": f"unconfined_u:unconfined_r:unconfined_t:s0:c{30 + i},c{40 + i}"}
                        for i in range(slot_count)
                    ]
                }
            return {
                "relays": [
                    {"index": i, "ready_mac_verified": True, "process_label": f"system_u:system_r:container_t:s0:c{30 + i},c{40 + i}"}
                    for i in range(slot_count)
                ]
            }
        if op == "start-agent-and-activate-grants":
            if missing_agent_inspect:
                return {"agent_container_id": "b" * 64}
            return {"agent_container_id": "b" * 64, "agent_inspect": _agent_inspect(seccomp, "s0:c10,c20")}
        raise AssertionError(f"unexpected op {op}")

    def start_tunnel(_identity, forwards):
        events.append(f"start_tunnel:{len(forwards)}")
        return {"tunnel": "active"}

    def cut_tunnel(_tunnel):
        events.append("cut_tunnel")
        tunnel_cut["cut"] = True
        if fail_cleanup == "cut_tunnel":
            raise RuntimeError("cut_tunnel boom")

    def invoke_prompt(_ctrl, prompt):
        events.append(f"prompt:{prompt}")
        if tunnel_cut["cut"]:
            return {"ok": False, "error": "tunnel_revoked"}
        return {"ok": True, "providers": ["openai", "google", "claude"]}

    def invoke_tool_round_trip(_ctrl):
        events.append("tool_round_trip")
        return {"ok": True, "sandbox_executed": True}

    def list_instances(_identity):
        events.append("list_instances")
        return {"instances": [{"instance": "vmtest", "state": "disconnected"}]}

    def attach_shell(_identity, _inst):
        events.append("attach_shell")
        return {"ok": True, "ssh_argv": list(_GOOD_ATTACH_ARGV)}

    def delete_instance(_identity, _inst, purge):
        events.append(f"delete:{purge}")
        return {"removed": True, "workspace_purged": purge}

    def revoke_local_slots(_brokers):
        events.append("revoke_local_slots")
        if fail_cleanup == "revoke":
            raise RuntimeError("revoke boom")
        return revoke_ok

    def close_control(_ctrl):
        events.append("close_control")
        if fail_cleanup == "close_control":
            raise RuntimeError("close_control boom")

    def pull_patch(_identity, _inst):
        events.append("pull_patch")
        return {"hostile_git_config_safe": True, "untracked_files": ["new_file.txt"]}

    def pull_files(_identity, _inst):
        events.append("pull_files")
        return {"rejected_dot_git": True}

    hooks = harness.RemoteRuntimeHooks(
        preflight=preflight,
        start_local_brokers=start_local_brokers,
        open_control=open_control,
        control_call=control_call,
        start_tunnel=start_tunnel,
        cut_tunnel=cut_tunnel,
        invoke_prompt=invoke_prompt,
        invoke_tool_round_trip=invoke_tool_round_trip,
        list_instances=list_instances,
        attach_shell=attach_shell,
        delete_instance=delete_instance,
        revoke_local_slots=revoke_local_slots,
        close_control=close_control,
        pull_patch=pull_patch if include_transfer else None,
        pull_files=pull_files if include_transfer else None,
    )
    return hooks, events


class TestRemoteVmAcceptanceHarness(unittest.TestCase):
    def test_locked_by_default_and_main_leaves_out_root_untouched(self):
        self.assertFalse(harness.QUEUE_EXECUTION_APPROVED)
        with self.assertRaises(harness.HarnessLockedError):
            harness.require_execution_approved()
        with tempfile.TemporaryDirectory(prefix="vm-ssh-main-") as td:
            out_dir = Path(td).resolve() / "out"
            out_dir.mkdir()
            stderr = io.StringIO()
            with patch("sys.stderr", stderr):
                rc = harness.main([
                    "--image-dir", str(Path(td).resolve()),
                    "--image-name", "fedora.qcow2",
                    "--image-sha256", "a" * 64,
                    "--out-root", str(out_dir),
                ])
            self.assertEqual(rc, 2)
            self.assertIn("locked", stderr.getvalue())
            self.assertEqual(list(out_dir.iterdir()), [])

    def test_main_unlocked_validates_inputs_and_refuses_without_binding(self):
        with tempfile.TemporaryDirectory(prefix="vm-ssh-u-") as td:
            base = Path(td).resolve()
            img_dir = base / "img"
            out_dir = base / "out"
            img_dir.mkdir(mode=0o700)
            out_dir.mkdir(mode=0o700)
            img_path = img_dir / "fedora.qcow2"
            data = b"fake-qcow2-content"
            img_path.write_bytes(data)
            img_path.chmod(0o444)
            digest = hashlib.sha256(data).hexdigest()
            stderr = io.StringIO()
            with patch.object(harness, "QUEUE_EXECUTION_APPROVED", True), patch("sys.stderr", stderr):
                rc = harness.main([
                    "--image-dir", str(img_dir),
                    "--image-name", "fedora.qcow2",
                    "--image-sha256", digest,
                    "--out-root", str(out_dir),
                ])
            self.assertEqual(rc, 3)
            self.assertIn("explicit execution binding", stderr.getvalue())

    def test_validate_out_root_guards_ancestors_immutable_and_af_unix_boundary(self):
        with self.assertRaises(harness.HarnessError):
            harness.validate_out_root(Path("relative/path"))
        with self.assertRaises(harness.HarnessError):
            harness.validate_out_root(Path("/tmp/../tmp"))
        with tempfile.TemporaryDirectory(prefix="vm-ssh-o-") as td:
            base = Path(td).resolve()
            real_dir = base / "real"
            real_dir.mkdir()
            sym = base / "sym"
            sym.symlink_to(real_dir)
            with self.assertRaises(harness.HarnessError):
                harness.validate_out_root(sym)
            with self.assertRaises(harness.HarnessError):
                harness.validate_out_root(sym / "child")
            with self.assertRaises(harness.HarnessError):
                harness.validate_out_root(base / "missing")
            with self.assertRaises(harness.HarnessError):
                harness.validate_out_root(real_dir, immutable_roots=(base,))

            max_base_len = harness.UNIX_PATH_MAX - harness.WORK_SOCK_SUFFIX_BYTES
            pad_len = max_base_len - len(str(base)) - 1
            exact_ok = base / ("a" * pad_len)
            exact_ok.mkdir()
            other_root = base / "other"
            other_root.mkdir()
            self.assertEqual(harness.validate_out_root(exact_ok, immutable_roots=(other_root,)), exact_ok)
            too_long = base / ("b" * (pad_len + 1))
            too_long.mkdir()
            with self.assertRaises(harness.HarnessError):
                harness.validate_out_root(too_long)

    def test_verify_held_image_dir_fd_ownership_and_digest_checks(self):
        with tempfile.TemporaryDirectory(prefix="vm-ssh-i-") as td:
            root = Path(td).resolve()
            img_dir = root / "img"
            img_dir.mkdir(mode=0o700)
            img = img_dir / "f45.qcow2"
            payload = b"qcow2-bytes"
            img.write_bytes(payload)
            img.chmod(0o444)
            digest = hashlib.sha256(payload).hexdigest()

            self.assertEqual(harness.verify_held_image(img_dir, image_name="f45.qcow2", expected_sha256=digest), img)

            with self.assertRaises(harness.HarnessError):
                harness.verify_held_image(img_dir, image_name="../escape", expected_sha256=digest)
            with self.assertRaises(harness.HarnessError):
                harness.verify_held_image(img_dir, image_name="f45.qcow2", expected_sha256="not-hex")

            img_dir.chmod(0o775)
            with self.assertRaises(harness.HarnessError):
                harness.verify_held_image(img_dir, image_name="f45.qcow2", expected_sha256=digest)
            img_dir.chmod(0o700)

            with self.assertRaises(harness.HarnessError):
                harness.verify_held_image(img_dir, image_name="missing.qcow2", expected_sha256=digest)

            img.chmod(0o664)
            with self.assertRaises(harness.HarnessError):
                harness.verify_held_image(img_dir, image_name="f45.qcow2", expected_sha256=digest)

            img.chmod(0o444)
            with self.assertRaises(harness.HarnessError):
                harness.verify_held_image(img_dir, image_name="f45.qcow2", expected_sha256="0" * 64)

    def test_render_sshd_cloud_init_and_build_qemu_argv_regressions(self):
        with self.assertRaises(harness.HarnessError):
            harness.render_sshd_cloud_init(ssh_user="root", authorized_pubkey=_SAMPLE_PUBKEY)
        with self.assertRaises(harness.HarnessError):
            harness.render_sshd_cloud_init(ssh_user="tester", authorized_pubkey="ssh-ed25519 bad\nkey")
        with self.assertRaises(harness.HarnessError):
            harness.render_sshd_cloud_init(ssh_user="tester", authorized_pubkey="unknown-alg AAAA")

        rendered = harness.render_sshd_cloud_init(ssh_user="tester", authorized_pubkey=_SAMPLE_PUBKEY)
        # Early precedence config (05-*) + StreamLocalBindMask + shell-evaluated getenforce + guarded subuid
        self.assertIn("/etc/ssh/sshd_config.d/05-oc-remote-test.conf", rendered)
        self.assertIn("StreamLocalBindMask 0177", rendered)
        self.assertIn("AllowStreamLocalForwarding yes", rendered)
        self.assertIn("['sh', '-ec', '[ \"$(getenforce)\" = Enforcing ]']", rendered)
        self.assertNotIn("['test', '$(getenforce)'", rendered)
        self.assertIn("grep -q", rendered)
        self.assertNotIn("sudo", rendered)

        argv = harness.build_qemu_argv(
            overlay_path=Path("/tmp/ov.qcow2"),
            seed_iso=Path("/tmp/seed.iso"),
            ssh_port=2222,
            log_sock=Path("/tmp/log.sock"),
        )
        self.assertEqual(argv[:4], ["/usr/bin/prlimit", "--core=0", "--", "/usr/bin/qemu-system-x86_64"])
        self.assertIn("user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22", argv)
        self.assertIn("on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny", argv)

        # Reject bad port, relative path, comma injection, long log_sock, bad mem/cpus
        with self.assertRaises(harness.HarnessError):
            harness.build_qemu_argv(overlay_path=Path("/tmp/o"), seed_iso=Path("/tmp/s"), ssh_port=22, log_sock=Path("/tmp/l"))
        with self.assertRaises(harness.HarnessError):
            harness.build_qemu_argv(overlay_path=Path("rel/o"), seed_iso=Path("/tmp/s"), ssh_port=2222, log_sock=Path("/tmp/l"))
        with self.assertRaises(harness.HarnessError):
            harness.build_qemu_argv(overlay_path=Path("/tmp/o,readonly=off"), seed_iso=Path("/tmp/s"), ssh_port=2222, log_sock=Path("/tmp/l"))
        with self.assertRaises(harness.HarnessError):
            harness.build_qemu_argv(overlay_path=Path("/tmp/o"), seed_iso=Path("/tmp/s"), ssh_port=2222, log_sock=Path("/" + "a" * 110))
        with self.assertRaises(harness.HarnessError):
            harness.build_qemu_argv(overlay_path=Path("/tmp/o"), seed_iso=Path("/tmp/s"), ssh_port=2222, log_sock=Path("/tmp/l"), mem_mb=512)

    def test_ephemeral_ssh_identity_hardening_and_keyboard_interrupt_cleanup(self):
        with tempfile.TemporaryDirectory(prefix="vm-ssh-id-") as td:
            work = Path(td).resolve()
            work.chmod(0o700)
            killed: list[tuple[int, int]] = []
            seen_envs: list[dict[str, str]] = []

            def fake_kill(pid, sig):
                killed.append((pid, sig))

            def fake_runner(cmd, **kwargs):
                seen_envs.append(dict(kwargs.get("env", {})))
                if cmd[0].endswith("ssh-keygen"):
                    key_path = Path(cmd[-1])
                    key_path.write_text("PRIVATE", encoding="ascii")
                    Path(f"{key_path}.pub").write_text(_SAMPLE_PUBKEY + "\n", encoding="ascii")
                    return subprocess.CompletedProcess(cmd, 0, b"", b"")
                if cmd[0].endswith("ssh-agent"):
                    Path(cmd[-1]).write_text("", encoding="ascii")
                    return subprocess.CompletedProcess(cmd, 0, b"SSH_AUTH_SOCK=/x; SSH_AGENT_PID=43210;\n", b"")
                return subprocess.CompletedProcess(cmd, 0, b"", b"")

            ident = harness.prepare_ephemeral_ssh_identity(
                work, ssh_port=2222, host_pubkey_line=_SAMPLE_HOST_PUBKEY, runner=fake_runner, kill_fn=fake_kill,
            )
            self.assertEqual(ident.agent_pid, 43210)
            self.assertFalse((work / "id_ed25519").exists())
            self.assertFalse((work / "id_ed25519.pub").exists())
            for env in seen_envs:
                self.assertEqual(env.get("SSH_ASKPASS_REQUIRE"), "never")
                self.assertEqual(env.get("PATH"), "/usr/bin:/bin")

            # Teardown escalates SIGTERM -> 0 -> SIGKILL when process stays alive
            harness.teardown_ephemeral_ssh_identity(ident, kill_fn=fake_kill)
            self.assertEqual(killed, [(43210, signal.SIGTERM), (43210, 0), (43210, signal.SIGKILL)])

            # ProcessLookupError tolerated; pid <= 1, bool, or MagicMock never reaches kill_fn or os.kill
            def missing_kill(_pid, _sig):
                raise ProcessLookupError

            harness.teardown_ephemeral_ssh_identity(ident, kill_fn=missing_kill)
            from unittest.mock import MagicMock
            bad_kill_calls: list[tuple[object, object]] = []

            def guarded_kill(pid, sig):
                bad_kill_calls.append((pid, sig))
                raise AssertionError(f"unexpected kill({pid!r}, {sig!r})")

            with patch.object(os, "kill", side_effect=guarded_kill):
                for bad_pid in (1, 0, -1, True, MagicMock()):
                    with self.assertRaises(harness.HarnessError):
                        harness._safe_kill(bad_pid, guarded_kill)
            self.assertEqual(bad_kill_calls, [])

            # Error paths: bad port, bad mode on work_dir, long agent.sock, unparseable pid, KeyboardInterrupt kills agent
            with self.assertRaises(harness.HarnessError):
                harness.prepare_ephemeral_ssh_identity(work, ssh_port=80, host_pubkey_line=_SAMPLE_HOST_PUBKEY, runner=fake_runner)
            work.chmod(0o755)
            with self.assertRaises(harness.HarnessError):
                harness.prepare_ephemeral_ssh_identity(work, ssh_port=2222, host_pubkey_line=_SAMPLE_HOST_PUBKEY, runner=fake_runner)
            work.chmod(0o700)
            long_dir = work / ("d" * 80)
            long_dir.mkdir(mode=0o700)
            with self.assertRaises(harness.HarnessError):
                harness.prepare_ephemeral_ssh_identity(long_dir, ssh_port=2222, host_pubkey_line=_SAMPLE_HOST_PUBKEY, runner=fake_runner)

            def bad_agent_runner(cmd, **kwargs):
                if cmd[0].endswith("ssh-keygen"):
                    return fake_runner(cmd, **kwargs)
                return subprocess.CompletedProcess(cmd, 0, b"NO_PID\n", b"")

            with self.assertRaises(harness.HarnessError):
                harness.prepare_ephemeral_ssh_identity(work, ssh_port=2222, host_pubkey_line=_SAMPLE_HOST_PUBKEY, runner=bad_agent_runner, kill_fn=fake_kill)

            killed_ki: list[tuple[int, int]] = []

            def ki_runner(cmd, **kwargs):
                if cmd[0].endswith("ssh-add"):
                    raise KeyboardInterrupt
                return fake_runner(cmd, **kwargs)

            with self.assertRaises(KeyboardInterrupt):
                harness.prepare_ephemeral_ssh_identity(
                    work, ssh_port=2222, host_pubkey_line=_SAMPLE_HOST_PUBKEY,
                    runner=ki_runner, kill_fn=lambda pid, sig: killed_ki.append((pid, sig)),
                )
            self.assertIn((43210, signal.SIGTERM), killed_ki)
            self.assertFalse((work / "agent.sock").exists())
            self.assertFalse((work / "id_ed25519").exists())
            self.assertFalse((work / "id_ed25519.pub").exists())

    def test_mcs_equivalence_selinux_domain_attach_argv_and_credential_regressions(self):
        # MCS normalization & range checks
        self.assertIsNone(harness.parse_mcs_pair(123))
        self.assertIsNone(harness.parse_mcs_pair("bad"))
        self.assertIsNone(harness.parse_mcs_pair("s0:c5,c5"))
        self.assertIsNone(harness.parse_mcs_pair("s0:c0,c9999"))
        self.assertEqual(harness.parse_mcs_pair("s0:c10,c20"), harness.parse_mcs_pair("s0:c20,c10"))

        # Unconfined label rejected even with matching MCS suffix
        self.assertFalse(harness._label_matches_container_mcs(123, frozenset((10, 20))))
        self.assertFalse(harness._label_matches_container_mcs("unconfined_u:unconfined_r:unconfined_t:s0:c10,c20", frozenset((10, 20))))
        self.assertTrue(harness._label_matches_container_mcs("system_u:system_r:container_t:s0:c20,c10", frozenset((10, 20))))

        # Relay hardening & mounts checks
        sec = "/sec.json"
        self.assertFalse(harness._relay_mounts_hardened({"Mounts": "bad"}))
        self.assertFalse(harness._relay_mounts_hardened({"Mounts": [{"RW": True}]}))
        self.assertFalse(harness._relay_mounts_hardened({"Mounts": [{"RW": False, "Propagation": "rshared", "Options": ["nosuid", "nodev", "noexec"]}]}))
        self.assertFalse(harness._has_hardening_options({}, sec, expected_mcs="s0:c1,c2", is_relay=False))
        self.assertFalse(harness._has_hardening_options({"HostConfig": {"SecurityOpt": "bad", "Ulimits": [], "CapDrop": []}}, sec, expected_mcs="s0:c1,c2", is_relay=False))
        self.assertFalse(
            harness._has_hardening_options(
                {"HostConfig": {"SecurityOpt": ["no-new-privileges", f"seccomp={sec}", "label=level:s0:c1,c2"], "Ulimits": [{"Name": "RLIMIT_CORE", "Soft": False, "Hard": 0}], "CapDrop": ["ALL"]}},
                sec, expected_mcs="s0:c1,c2", is_relay=False,
            )
        )

        # Agent credential-free checks (env + slot mounts)
        self.assertFalse(harness._agent_is_credential_free({}))
        self.assertFalse(harness._agent_is_credential_free({"Config": {"Env": "bad"}, "Mounts": []}))
        self.assertFalse(harness._agent_is_credential_free({"Config": {"Env": ["CLAUDE_CODE_OAUTH_TOKEN=x"]}, "Mounts": []}))
        self.assertFalse(harness._agent_is_credential_free({"Config": {"Env": []}, "Mounts": ["bad"]}))
        self.assertFalse(harness._agent_is_credential_free({"Config": {"Env": []}, "Mounts": [{"Source": "/run/s0/p", "Destination": "/provider"}]}))

        # Strict shell_attach_no_forwards parser (argv[0], '--', joined -o/-F, bundled flags, -X/-Y/-w)
        self.assertTrue(harness._verify_shell_attach_argv(_GOOD_ATTACH_ARGV))
        joined_good = [
            "/usr/bin/ssh", "-F/dev/null", "-tt", "-p2222",
            "-oClearAllForwardings=yes", "-oEscapeChar=none",
            "-oEnableEscapeCommandline=no", "-oForwardAgent=no", "-oForwardX11=no",
            "--", "tester@127.0.0.1", "cmd",
        ]
        self.assertTrue(harness._verify_shell_attach_argv(joined_good))
        for bad_argv in (
            ["/usr/bin/python3", "-F", "/dev/null", "--", "h"],
            ["/usr/bin/ssh", "-F", "/dev/null", "-o", "ClearAllForwardings=yes", "tester@127.0.0.1"],
            ["/usr/bin/ssh", "-F", "/dev/null", "--"],
            ["/usr/bin/ssh", "tester@127.0.0.1", "-F", "/dev/null", "--", "h"],
            ["/usr/bin/ssh", "-L", "8080:127.0.0.1:80", "--", "h"],
            ["/usr/bin/ssh", "-F", "/dev/null", "-o", "--", "h"],
            ["/usr/bin/ssh", "-F", "/dev/null", "-o", "NoEquals", "--", "h"],
            ["/usr/bin/ssh", "-F", "/dev/null", "-o", "=bad", "--", "h"],
            ["/usr/bin/ssh", "-F", "/dev/null", "-o", "RemoteForward=/a:/b", "--", "h"],
            ["/usr/bin/ssh", "-F", "/dev/null", "-oRemoteForward=/a:/b", "--", "h"],
            ["/usr/bin/ssh", "-F", "/dev/null", "-oClearAllForwardings=yes", "-oClearAllForwardings=no", "--", "h"],
            ["/usr/bin/ssh", "-F", "/dev/null", "-oForwardX11=yes", "--", "h"],
            ["/usr/bin/ssh", "-F", "/dev/null", "-F/tmp/evil", "-oClearAllForwardings=yes", "-oEscapeChar=none", "-oEnableEscapeCommandline=no", "-oForwardAgent=no", "-oForwardX11=no", "--", "h"],
            ["/usr/bin/ssh", "-F", "/tmp/evil", "-F", "/dev/null", "-oClearAllForwardings=yes", "-oEscapeChar=none", "-oEnableEscapeCommandline=no", "-oForwardAgent=no", "-oForwardX11=no", "--", "h"],
            ["/usr/bin/ssh", "-F", "/dev/null", "-ttA", "-oClearAllForwardings=yes", "-oEscapeChar=none", "-oEnableEscapeCommandline=no", "-oForwardAgent=no", "-oForwardX11=no", "--", "h"],
            ["/usr/bin/ssh", "-F", "/dev/null", "-X", "-oClearAllForwardings=yes", "-oEscapeChar=none", "-oEnableEscapeCommandline=no", "-oForwardAgent=no", "-oForwardX11=no", "--", "h"],
            ["/usr/bin/ssh", "-F", "/dev/null", "-Y", "-oClearAllForwardings=yes", "-oEscapeChar=none", "-oEnableEscapeCommandline=no", "-oForwardAgent=no", "-oForwardX11=no", "--", "h"],
            ["/usr/bin/ssh", "-F", "/dev/null", "-w", "0:0", "-oClearAllForwardings=yes", "-oEscapeChar=none", "-oEnableEscapeCommandline=no", "-oForwardAgent=no", "-oForwardX11=no", "--", "h"],
            ["/usr/bin/ssh", "-F", "/dev/null", "-oProxyCommand=id", "-oClearAllForwardings=yes", "-oEscapeChar=none", "-oEnableEscapeCommandline=no", "-oForwardAgent=no", "-oForwardX11=no", "--", "h"],
            ["/usr/bin/ssh", "--", "-F", "/dev/null", "-o", "ClearAllForwardings=yes"],
        ):
            self.assertFalse(harness._verify_shell_attach_argv(bad_argv), msg=f"should reject {bad_argv}")

        # verify_security_invariants fails closed on bad prep (swapped MCS, wrong lengths, bad socks) without IndexError
        bad_preps = [
            {"agent_mcs_level": 123},
            {"agent_mcs_level": "s0:c10,c20", "seccomp_path": "/s.json", "relay_mcs_levels": ["s0:c1,c2"], "remote_ssh_in_socks": ["/a.sock"]},
            {"agent_mcs_level": "s0:c5,c5", "seccomp_path": "/s.json", "relay_mcs_levels": ["s0:c1,c2", "s0:c3,c4"], "remote_ssh_in_socks": ["/a.sock", "/b.sock"]},
            {"agent_mcs_level": "s0:c10,c20", "seccomp_path": "/s.json", "relay_mcs_levels": ["s0:c20,c10", "s0:c3,c4"], "remote_ssh_in_socks": ["/a.sock", "/b.sock"]},
            {"agent_mcs_level": "s0:c10,c20", "seccomp_path": "/s.json", "relay_mcs_levels": ["s0:c1,c2", "s0:c3,c4"], "remote_ssh_in_socks": ["/a.sock", "/a.sock"]},
        ]
        for bp in bad_preps:
            res = harness.verify_security_invariants(
                preflight={"selinux_enforcing": True, "rootless_podman": True, "setsockcreatecon_ok": True},
                prep=bp,
                pre_inspect={"pod": {"PortBindings": {}}, "relays": []},
                post_relays={"relays": []},
                agent_inspect={},
                slot_count=2,
            )
            self.assertFalse(res["distinct_mcs_levels"])

        # Receipt verifier edge refusals
        with self.assertRaises(harness.HarnessError):
            harness.verify_acceptance_receipt({"schema": "wrong", "passed": True})
        with self.assertRaises(harness.HarnessError):
            harness.verify_acceptance_receipt({"schema": harness.RECEIPT_SCHEMA, "passed": True, "checks": "bad"})
        with self.assertRaises(harness.HarnessError):
            harness.verify_acceptance_receipt({"schema": harness.RECEIPT_SCHEMA, "passed": True, "checks": {}})

    def test_run_remote_acceptance_sequence_phases_transfer_and_cleanup(self):
        ident = harness.EphemeralSshIdentity(
            ssh_auth_sock=Path("/tmp/a.sock"),
            known_hosts_path=Path("/tmp/kh"),
            agent_pid=100,
            ssh_port=2222,
            host_key_alias="[127.0.0.1]:2222",
            public_key=_SAMPLE_PUBKEY,
        )
        cfg = harness.AcceptanceConfig(
            image_dir=Path("/tmp"), image_name="f45.qcow2", image_sha256="a" * 64, out_root=Path("/tmp/out"),
        )
        hooks, _events = _make_valid_hooks(include_transfer=False)

        with self.assertRaises(harness.HarnessLockedError):
            harness.run_remote_acceptance_sequence(cfg, ident, hooks)

        with patch.object(harness, "QUEUE_EXECUTION_APPROVED", True):
            receipt = harness.run_remote_acceptance_sequence(cfg, ident, hooks)
            self.assertTrue(receipt["passed"])

            # With transfer enabled
            cfg_tr = harness.AcceptanceConfig(
                image_dir=Path("/tmp"), image_name="f45.qcow2", image_sha256="a" * 64, out_root=Path("/tmp/out"), with_transfer=True,
            )
            hooks_tr, _ = _make_valid_hooks(include_transfer=True)
            receipt_tr = harness.run_remote_acceptance_sequence(cfg_tr, ident, hooks_tr)
            self.assertTrue(receipt_tr["passed"])
            self.assertTrue(receipt_tr["checks"]["pull_patch_hostile_git"])

            # Missing transfer hooks fails closed
            with self.assertRaises(harness.HarnessError):
                harness.run_remote_acceptance_sequence(cfg_tr, ident, hooks)

            # Invalid instance name
            bad_inst = harness.AcceptanceConfig(
                image_dir=Path("/tmp"), image_name="f45.qcow2", image_sha256="a" * 64, out_root=Path("/tmp/out"), instance="../bad",
            )
            with self.assertRaises(harness.HarnessError):
                harness.run_remote_acceptance_sequence(bad_inst, ident, hooks)

            # < 2 brokers, missing broker socket_path, Phase A failure stops BEFORE start-relays, Phase B stops BEFORE start-agent
            hooks_one, ev_one = _make_valid_hooks(slot_count=1)
            with self.assertRaises(harness.HarnessError):
                harness.run_remote_acceptance_sequence(cfg, ident, hooks_one)
            self.assertIn("revoke_local_slots", ev_one)

            hooks_nosock, _ = _make_valid_hooks(broker_missing_sock=True)
            with self.assertRaises(harness.HarnessError):
                harness.run_remote_acceptance_sequence(cfg, ident, hooks_nosock)

            hooks_pa, ev_pa = _make_valid_hooks(bad_phase_a=True)
            with self.assertRaises(harness.HarnessError):
                harness.run_remote_acceptance_sequence(cfg, ident, hooks_pa)
            self.assertNotIn("rpc:start-relays-and-verify", ev_pa)
            self.assertNotIn("rpc:start-agent-and-activate-grants", ev_pa)

            hooks_pb, ev_pb = _make_valid_hooks(bad_phase_b=True)
            with self.assertRaises(harness.HarnessError):
                harness.run_remote_acceptance_sequence(cfg, ident, hooks_pb)
            self.assertNotIn("rpc:start-agent-and-activate-grants", ev_pb)

            # Revoke returning False causes receipt failure (no hardcoded True!)
            hooks_norev, _ = _make_valid_hooks(revoke_ok=False)
            with self.assertRaises(harness.HarnessError):
                harness.run_remote_acceptance_sequence(cfg, ident, hooks_norev)

            # Preflight failure aborts BEFORE start_local_brokers or start_tunnel
            hooks_pf, ev_pf = _make_valid_hooks(bad_preflight=True)
            with self.assertRaises(harness.HarnessError):
                harness.run_remote_acceptance_sequence(cfg, ident, hooks_pf)
            self.assertNotIn("start_local_brokers", ev_pf)
            self.assertNotIn("open_control", ev_pf)
            self.assertNotIn("start_tunnel", ev_pf)

            # Missing agent_inspect triggers full finally cleanup; cleanup failures stay isolated
            hooks_bad_ag, ev_bad_ag = _make_valid_hooks(missing_agent_inspect=True)
            with self.assertRaises(harness.HarnessError):
                harness.run_remote_acceptance_sequence(cfg, ident, hooks_bad_ag)
            self.assertIn("revoke_local_slots", ev_bad_ag)
            self.assertIn("cut_tunnel", ev_bad_ag)
            self.assertIn("close_control", ev_bad_ag)

            hooks_fc1, ev_fc1 = _make_valid_hooks(missing_agent_inspect=True, fail_cleanup="revoke")
            with self.assertRaises(harness.HarnessError):
                harness.run_remote_acceptance_sequence(cfg, ident, hooks_fc1)
            self.assertIn("cut_tunnel", ev_fc1)
            self.assertIn("close_control", ev_fc1)

            hooks_fc2, ev_fc2 = _make_valid_hooks(missing_agent_inspect=True, fail_cleanup="cut_tunnel")
            with self.assertRaises(harness.HarnessError):
                harness.run_remote_acceptance_sequence(cfg, ident, hooks_fc2)
            self.assertIn("close_control", ev_fc2)

            hooks_fc3, ev_fc3 = _make_valid_hooks(fail_cleanup="close_control")
            with self.assertRaises(RuntimeError):
                harness.run_remote_acceptance_sequence(cfg, ident, hooks_fc3)
            self.assertIn("close_control", ev_fc3)


if __name__ == "__main__":
    unittest.main()
