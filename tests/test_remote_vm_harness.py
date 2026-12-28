"""Offline unit tests for the locked Tier 2 remote-SSH VM acceptance harness."""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from unittest.mock import patch

from oc_remote.config import RemoteProfile
from oc_remote.ssh import attach_ssh_argv, tunnel_ssh_argv
from tests.vm import remote_product_acceptance as rpa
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


def _relay_inspect(seccomp: str, mcs: str, *, relay_script: str = "/source/session_relay.py") -> dict[str, object]:
    return {
        "Config": {"Cmd": ["python3", "-B", relay_script, "inc", "1", "999", "8401", "--verify-ready"]},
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


def _agent_inspect(seccomp: str, mcs: str, *, include_claude: bool = False) -> dict[str, object]:
    env = ["PATH=/usr/bin:/bin", "OPENCODE_PORT=8401"]
    mounts: list[dict[str, object]] = [{"Source": "/var/home/tester/work/ws-1", "Destination": "/sandbox"}]
    if include_claude:
        env.extend([
            "OPENCODE_CLAUDE_PATH=/run/oc-claude/shim",
            "CLAUDE_CONFIG_DIR=/run/oc-claude/empty-config",
            "OPENCODE_DISABLE_CLAUDE_CODE=true",
        ])
        mounts.extend([
            {"Source": "/run/user/1000/oc-rs/agent-claude/shim", "Destination": "/run/oc-claude/shim", "RW": False, "Options": ["ro", "nosuid", "nodev"]},
            {"Source": "/run/user/1000/oc-rs/agent-claude/routes.json", "Destination": "/etc/oc-claude/routes.json", "RW": False, "Options": ["ro", "nosuid", "nodev", "noexec"]},
            {"Source": "/run/user/1000/oc-rs/agent-claude/empty-config", "Destination": "/run/oc-claude/empty-config", "RW": False, "Options": ["ro", "nosuid", "nodev", "noexec"]},
        ])
    return {
        "ProcessLabel": f"system_u:system_r:container_t:{mcs}",
        "HostConfig": {
            "SecurityOpt": ["no-new-privileges", f"seccomp={seccomp}", f"label=level:{mcs}"],
            "Ulimits": [{"Name": "RLIMIT_CORE", "Soft": 0, "Hard": 0}],
            "CapDrop": ["ALL"],
        },
        "Config": {"Env": env},
        "Mounts": mounts,
    }


def _make_valid_hooks(
    *,
    include_transfer: bool = False,
    include_claude: bool = False,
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
            entry: dict[str, object] = {
                "index": idx,
                "port": 8401 + idx,
                "relay_kind": "claude_t2c" if (include_claude and idx == slot_count - 1) else "http",
            }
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
                "relays": [
                    {
                        "index": i,
                        "inspect": _relay_inspect(
                            seccomp,
                            f"s0:c{30 + i},c{40 + i}",
                            relay_script="/source/t2c_relay.py" if (include_claude and i == slot_count - 1) else "/source/session_relay.py",
                        ),
                    }
                    for i in range(slot_count)
                ],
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
            resp: dict[str, object] = {
                "agent_container_id": "b" * 64,
                "agent_inspect": _agent_inspect(seccomp, "s0:c10,c20", include_claude=include_claude),
            }
            if include_claude:
                file_lbl = "system_u:object_r:container_file_t:s0:c10,c20"
                resp.update({
                    "claude_empty_config_empty": True,
                    "claude_shim_sha256": harness._local_claude_shim_sha256(),
                    "claude_mount_labels": {
                        "/run/oc-claude/shim": file_lbl,
                        "/etc/oc-claude/routes.json": file_lbl,
                        "/run/oc-claude/empty-config": file_lbl,
                    },
                    "claude_custody": {
                        "uid": 1000,
                        "modes": {
                            "/run/oc-claude/shim": 0o500,
                            "/etc/oc-claude/routes.json": 0o400,
                            "/run/oc-claude/empty-config": 0o500,
                        },
                    },
                })
            return resp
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

    def invoke_claude_tool_round_trip(_ctrl):
        events.append("claude_tool_round_trip")
        return {"ok": True, "fake_claude": True, "sandbox_executed": True, "live_credentials_used": False}

    def verify_claude_tunnel_cut_hold(_brokers):
        events.append("claude_tunnel_cut_hold")
        return {"revoked": True, "fake_claude_stopped": True, "hold_reason": "ambiguous_send_hold"}

    def verify_claude_competing_cred_refused(_identity, _inst):
        events.append("claude_competing_cred_refused")
        return {"refused": True, "error_code": "competing_claude_credentials"}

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
        invoke_claude_tool_round_trip=invoke_claude_tool_round_trip if include_claude else None,
        verify_claude_tunnel_cut_hold=verify_claude_tunnel_cut_hold if include_claude else None,
        verify_claude_competing_cred_refused=verify_claude_competing_cred_refused if include_claude else None,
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
        for directive in (
            "AllowTcpForwarding remote", "AllowStreamLocalForwarding remote", "PermitListen none",
            "PermitOpen none", "GatewayPorts no", "AllowAgentForwarding no", "X11Forwarding no",
        ):
            self.assertIn(f"      {directive}\n", rendered)
        self.assertNotIn("AllowTcpForwarding no", rendered)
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

    def test_claude_t2c_acceptance_checks_custody_mcs_tool_roundtrip_and_negative_controls(self):
        # Locked by default even with --with-claude CLI flag parsed
        self.assertFalse(harness.QUEUE_EXECUTION_APPROVED)
        parsed = harness.parse_args([
            "--image-dir", "/tmp", "--image-name", "f.qcow2", "--image-sha256", "a" * 64,
            "--out-root", "/tmp/out", "--with-claude",
        ])
        self.assertTrue(parsed.with_claude)

        ident = harness.EphemeralSshIdentity(
            ssh_auth_sock=Path("/tmp/a.sock"),
            known_hosts_path=Path("/tmp/kh"),
            agent_pid=100,
            ssh_port=2222,
            host_key_alias="[127.0.0.1]:2222",
            public_key=_SAMPLE_PUBKEY,
        )
        cfg_cl = harness.AcceptanceConfig(
            image_dir=Path("/tmp"), image_name="f45.qcow2", image_sha256="a" * 64,
            out_root=Path("/tmp/out"), with_claude=True,
        )
        hooks_cl, ev_cl = _make_valid_hooks(include_claude=True, slot_count=3)

        with patch.object(harness, "QUEUE_EXECUTION_APPROVED", True):
            receipt = harness.run_remote_acceptance_sequence(cfg_cl, ident, hooks_cl)
            self.assertTrue(receipt["passed"])
            self.assertTrue(receipt["with_claude"])
            for check_name in (
                "claude_t2c_relay_ready",
                "claude_t2c_agent_claude_custody",
                "claude_t2c_tool_round_trip",
                "claude_t2c_zero_remote_creds",
                "claude_t2c_tunnel_cut_revoked_and_held",
                "claude_t2c_competing_cred_refused",
            ):
                self.assertTrue(receipt["checks"][check_name], msg=check_name)
            self.assertIn("claude_tool_round_trip", ev_cl)
            self.assertIn("claude_tunnel_cut_hold", ev_cl)
            self.assertIn("claude_competing_cred_refused", ev_cl)

            # Missing Claude hooks fails closed before any preflight/brokers
            hooks_no_cl, ev_no_cl = _make_valid_hooks(include_claude=False)
            with self.assertRaises(harness.HarnessError):
                harness.run_remote_acceptance_sequence(cfg_cl, ident, hooks_no_cl)
            self.assertEqual(ev_no_cl, [])

        # Unit coverage of every negative branch in Claude T2c helper checks
        agent_pair = frozenset((10, 20))
        relay_pairs = [frozenset((30, 40)), frozenset((31, 41))]
        sec = "/run/user/1000/seccomp.json"
        good_brokers = [{"relay_kind": "http"}, {"relay_kind": "claude_t2c"}]
        good_pre = {
            "relays": [
                {"index": 0, "inspect": _relay_inspect(sec, "s0:c30,c40", relay_script="/source/session_relay.py")},
                {"index": 1, "inspect": _relay_inspect(sec, "s0:c31,c41", relay_script="/source/t2c_relay.py")},
            ]
        }
        good_post = {
            "relays": [
                {"index": 0, "ready_mac_verified": True, "process_label": "system_u:system_r:container_t:s0:c30,c40"},
                {"index": 1, "ready_mac_verified": True, "process_label": "system_u:system_r:container_t:s0:c31,c41"},
            ]
        }
        self.assertTrue(harness._claude_relay_ready_ok(good_brokers, good_pre, good_post, relay_pairs))
        # No claude slot, malformed lists, non-mapping items, wrong Cmd script, bad MAC/label
        self.assertFalse(harness._claude_relay_ready_ok([{"relay_kind": "http"}], good_pre, good_post, relay_pairs))
        self.assertFalse(harness._claude_relay_ready_ok(good_brokers, {"relays": "bad"}, good_post, relay_pairs))
        self.assertFalse(harness._claude_relay_ready_ok(good_brokers, {"relays": [good_pre["relays"][0], "bad"]}, good_post, relay_pairs))
        bad_script_pre = {
            "relays": [
                good_pre["relays"][0],
                {"index": 1, "inspect": _relay_inspect(sec, "s0:c31,c41", relay_script="/source/session_relay.py")},
            ]
        }
        self.assertFalse(harness._claude_relay_ready_ok(good_brokers, bad_script_pre, good_post, relay_pairs))
        bad_post_lbl = {
            "relays": [
                good_post["relays"][0],
                {"index": 1, "ready_mac_verified": True, "process_label": "system_u:system_r:container_t:s0:c99,c100"},
            ]
        }
        self.assertFalse(harness._claude_relay_ready_ok(good_brokers, good_pre, bad_post_lbl, relay_pairs))

        # Container file MCS label helper
        self.assertFalse(harness._label_matches_container_file_mcs(123, agent_pair))
        self.assertFalse(harness._label_matches_container_file_mcs("system_u:system_r:container_t:s0:c10,c20", agent_pair))
        self.assertTrue(harness._label_matches_container_file_mcs("system_u:object_r:container_file_t:s0:c20,c10", agent_pair))

        # Agent mounts & custody negative branches
        good_ag = _agent_inspect(sec, "s0:c10,c20", include_claude=True)
        file_lbl = "system_u:object_r:container_file_t:s0:c10,c20"
        expected_sha = "c" * 64
        good_resp = {
            "claude_empty_config_empty": True,
            "claude_shim_sha256": expected_sha,
            "claude_mount_labels": {
                "/run/oc-claude/shim": file_lbl,
                "/etc/oc-claude/routes.json": file_lbl,
                "/run/oc-claude/empty-config": file_lbl,
            },
            "claude_custody": {
                "uid": 1000,
                "modes": {
                    "/run/oc-claude/shim": 0o500,
                    "/etc/oc-claude/routes.json": 0o400,
                    "/run/oc-claude/empty-config": 0o500,
                },
            },
        }
        self.assertTrue(
            harness._claude_agent_custody_ok(good_ag, good_resp, agent_pair, relay_pairs, expected_shim_sha256=expected_sha)
        )
        # MCS collision with relay
        self.assertFalse(
            harness._claude_agent_custody_ok(good_ag, good_resp, agent_pair, [agent_pair], expected_shim_sha256=expected_sha)
        )
        # Bad mounts shape, missing mount, duplicate mount destination (shadowed RW mount), RW mount, bad options
        self.assertFalse(harness._claude_mounts_match("bad"))
        self.assertFalse(harness._claude_mounts_match([]))
        self.assertFalse(harness._claude_mounts_match([
            {"Destination": "/run/oc-claude/shim", "RW": True, "Options": ["rw"]},
            {"Destination": "/run/oc-claude/shim", "RW": False, "Options": ["ro", "nosuid", "nodev"]},
            {"Destination": "/etc/oc-claude/routes.json", "RW": False, "Options": ["ro", "nosuid", "nodev", "noexec"]},
            {"Destination": "/run/oc-claude/empty-config", "RW": False, "Options": ["ro", "nosuid", "nodev", "noexec"]},
        ]))
        self.assertFalse(harness._claude_mounts_match([
            {"Destination": "/run/oc-claude/shim", "RW": True, "Options": ["ro", "nosuid", "nodev"]},
            {"Destination": "/etc/oc-claude/routes.json", "RW": False, "Options": ["ro", "nosuid", "nodev", "noexec"]},
            {"Destination": "/run/oc-claude/empty-config", "RW": False, "Options": ["ro", "nosuid", "nodev", "noexec"]},
        ]))
        self.assertFalse(harness._claude_mounts_match([
            {"Destination": "/run/oc-claude/shim", "RW": False, "Options": ["ro"]},
            {"Destination": "/etc/oc-claude/routes.json", "RW": False, "Options": ["ro", "nosuid", "nodev", "noexec"]},
            {"Destination": "/run/oc-claude/empty-config", "RW": False, "Options": ["ro", "nosuid", "nodev", "noexec"]},
        ]))
        self.assertFalse(harness._claude_mounts_match([
            {"Destination": "/run/oc-claude/shim", "RW": False, "Options": ["ro", "nosuid", "nodev", "noexec"]},
            {"Destination": "/etc/oc-claude/routes.json", "RW": False, "Options": ["ro", "nosuid", "nodev", "noexec"]},
            {"Destination": "/run/oc-claude/empty-config", "RW": False, "Options": ["ro", "nosuid", "nodev", "noexec"]},
        ]))
        self.assertFalse(harness._claude_mounts_match([
            {"Destination": "/run/oc-claude/shim", "RW": False, "Options": ["ro", "nosuid", "nodev"]},
            {"Destination": "/etc/oc-claude/routes.json", "RW": False, "Options": ["ro", "nosuid", "nodev"]},
            {"Destination": "/run/oc-claude/empty-config", "RW": False, "Options": ["ro", "nosuid", "nodev", "noexec"]},
        ]))
        # Duplicate mount destination, RW relay mount, and bad propagation also rejected in non-Claude relay & agent checks
        dup_relay = _relay_inspect(sec, "s0:c30,c40")
        dup_relay["Mounts"].append(dict(dup_relay["Mounts"][0]))  # type: ignore[union-attr]
        self.assertFalse(harness._relay_mounts_hardened(dup_relay))
        self.assertFalse(harness._relay_mounts_hardened({"Mounts": [{"Destination": "/provider", "RW": True, "Propagation": "rprivate", "Options": ["ro", "nosuid", "nodev", "noexec"]}]}))
        self.assertFalse(harness._relay_mounts_hardened({"Mounts": [{"Destination": "/provider", "RW": False, "Propagation": "rshared", "Options": ["ro", "nosuid", "nodev", "noexec"]}]}))
        dup_ag = _agent_inspect(sec, "s0:c10,c20", include_claude=False)
        dup_ag["Mounts"].append({"Source": "/var/home/tester/work/ws-2", "Destination": "/sandbox"})  # type: ignore[union-attr]
        self.assertFalse(harness._agent_is_credential_free(dup_ag))
        # Bad empty-config, bad/mismatched shim sha, bad uid (bool/root/negative), bad mode (0644), bad file MCS label
        self.assertFalse(harness._claude_agent_custody_ok(good_ag, {**good_resp, "claude_empty_config_empty": False}, agent_pair, relay_pairs, expected_shim_sha256=expected_sha))
        self.assertFalse(harness._claude_agent_custody_ok(good_ag, {**good_resp, "claude_shim_sha256": "short"}, agent_pair, relay_pairs, expected_shim_sha256=expected_sha))
        self.assertFalse(harness._claude_agent_custody_ok(good_ag, {**good_resp, "claude_shim_sha256": "d" * 64}, agent_pair, relay_pairs, expected_shim_sha256=expected_sha))
        self.assertFalse(harness._claude_agent_custody_ok(good_ag, good_resp, agent_pair, relay_pairs, expected_shim_sha256="not-hex"))
        for bad_uid in (True, 0, -1):
            self.assertFalse(harness._claude_agent_custody_ok(good_ag, {**good_resp, "claude_custody": {"uid": bad_uid, "modes": good_resp["claude_custody"]["modes"]}}, agent_pair, relay_pairs, expected_shim_sha256=expected_sha))
        self.assertFalse(harness._claude_agent_custody_ok(good_ag, {**good_resp, "claude_custody": {"uid": 1000, "modes": {**good_resp["claude_custody"]["modes"], "/etc/oc-claude/routes.json": 0o644}}}, agent_pair, relay_pairs, expected_shim_sha256=expected_sha))
        self.assertFalse(harness._claude_agent_custody_ok(good_ag, {**good_resp, "claude_mount_labels": {**good_resp["claude_mount_labels"], "/run/oc-claude/shim": "system_u:object_r:container_file_t:s0:c30,c40"}}, agent_pair, relay_pairs, expected_shim_sha256=expected_sha))

        # Local shim digest helper works through a symlinked home ancestor, and refuses missing/non-regular/symlink leaves
        with tempfile.TemporaryDirectory() as td:
            real_home = Path(td) / "var_home"
            real_home.mkdir(mode=0o700)
            link_home = Path(td) / "home"
            link_home.symlink_to(real_home)
            shim_file = real_home / "t2c_shim.py"
            shim_file.write_bytes(b"#!/usr/bin/env python3\n")
            self.assertEqual(
                harness._local_claude_shim_sha256(link_home / "t2c_shim.py"),
                hashlib.sha256(b"#!/usr/bin/env python3\n").hexdigest(),
            )
            sym_leaf = real_home / "sym_shim.py"
            sym_leaf.symlink_to(shim_file)
            with self.assertRaises(harness.HarnessError):
                harness._local_claude_shim_sha256(sym_leaf)
            subdir = real_home / "dir_shim"
            subdir.mkdir(mode=0o700)
            with self.assertRaises(harness.HarnessError):
                harness._local_claude_shim_sha256(subdir)
            with self.assertRaises(harness.HarnessError):
                harness._local_claude_shim_sha256(real_home / "missing.py")

        # Zero remote creds helper: strict unique-key, exact-value, non-malformed checks for both Claude and non-Claude
        self.assertTrue(harness._claude_zero_remote_creds_ok(good_ag))
        self.assertFalse(harness._claude_zero_remote_creds_ok(_agent_inspect(sec, "s0:c10,c20", include_claude=False)))
        for bad_entry in (
            "ANTHROPIC_API_KEY=sk-ant-test",
            "OPENCODE_CLAUDE_PATH=/sandbox/evil-shim",
            "CLAUDE_CONFIG_DIR=/sandbox/.claude",
            "OPENCODE_DISABLE_CLAUDE_CODE=false",
            "OPENCODE_CONFIG=/tmp/evil.json",
            "NOT_AN_ENV_PAIR",
            123,
        ):
            bad_env_ag = _agent_inspect(sec, "s0:c10,c20", include_claude=True)
            bad_env_ag["Config"]["Env"].append(bad_entry)  # type: ignore[index,union-attr]
            self.assertFalse(harness._claude_zero_remote_creds_ok(bad_env_ag), msg=f"should reject {bad_entry!r}")
        for bad_non_cl in (
            "OPENCODE_CLAUDE_PATH=/run/oc-claude/shim",
            "CLAUDE_CONFIG_DIR=/run/oc-claude/empty-config",
            "OPENCODE_DISABLE_CLAUDE_CODE=false",
            "OPENCODE_CONFIG=/tmp/evil.json",
            "PATH=/tmp/dup",
            "NOT_AN_ENV_PAIR",
        ):
            bad_nc_ag = _agent_inspect(sec, "s0:c10,c20", include_claude=False)
            bad_nc_ag["Config"]["Env"].append(bad_non_cl)  # type: ignore[index,union-attr]
            self.assertFalse(harness._agent_is_credential_free(bad_nc_ag), msg=f"should reject {bad_non_cl!r}")
        # Explicit expected_claude_shim_sha256 override on AcceptanceConfig is honored
        with patch.object(harness, "QUEUE_EXECUTION_APPROVED", True):
            cfg_bad_sha = harness.AcceptanceConfig(
                image_dir=Path("/tmp"), image_name="f45.qcow2", image_sha256="a" * 64,
                out_root=Path("/tmp/out"), with_claude=True, expected_claude_shim_sha256="d" * 64,
            )
            hooks_bad_sha, _ = _make_valid_hooks(include_claude=True, slot_count=3)
            with self.assertRaises(harness.HarnessError):
                harness.run_remote_acceptance_sequence(cfg_bad_sha, ident, hooks_bad_sha)


class RemoteProductAcceptanceTests(unittest.TestCase):
    def test_hard_lock_refuses_cli_and_execution(self) -> None:
        self.assertFalse(rpa.QUEUE_EXECUTION_APPROVED)
        with self.assertRaises(rpa.AcceptanceLockedError):
            rpa.require_execution_approved()
        rc = rpa.main(["--checkout-dir", "/tmp/co", "--out-root", "/tmp/out"])
        self.assertEqual(rc, 2)
        with (
            mock.patch.object(sys, "argv", ["remote_product_acceptance.py", "--checkout-dir", "/tmp/co", "--out-root", "/tmp/out"]),
            self.assertRaises(SystemExit) as cm_ex,
        ):
            runpy.run_path(str(Path(rpa.__file__)), run_name="__main__")
        self.assertEqual(cm_ex.exception.code, 2)
        with mock.patch.object(rpa, "QUEUE_EXECUTION_APPROVED", True):
            rc_unlocked = rpa.main(["--checkout-dir", "/tmp/co", "--out-root", "/tmp/out"])
        self.assertEqual(rc_unlocked, 3)

    def test_topology_sshd_and_profile_validation(self) -> None:
        topo = rpa.ThrowawayVmTopology(checkout_dir=Path("/tmp/co"), out_root=Path("/tmp/out"))
        topo.validate()
        sshd_cfg = rpa.build_hardened_sshd_config(
            topo,
            host_key_path=Path("/tmp/hk"),
            authorized_keys_path=Path("/tmp/ak"),
            pid_file=Path("/tmp/sshd.pid"),
        )
        self.assertIn("ListenAddress 10.200.200.2", sshd_cfg)
        for directive in (
            "AllowTcpForwarding remote", "AllowStreamLocalForwarding remote", "PermitListen none",
            "PermitOpen none", "GatewayPorts no", "AllowAgentForwarding no", "X11Forwarding no",
        ):
            self.assertIn(directive, sshd_cfg.splitlines())
        self.assertNotIn("AllowTcpForwarding no", sshd_cfg)
        env_txt = rpa.build_remote_ssh_profile_env(
            topo,
            known_hosts_file=Path("/tmp/kh"),
        )
        self.assertIn("OC_SSH_TARGET=oc-rt@10.200.200.2", env_txt)
        self.assertIn("OC_SSH_PORT=2222", env_txt)
        self.assertIn("OC_SSH_KNOWN_HOSTS=/tmp/kh", env_txt)
        self.assertIn("OC_SSH_AGENT_MODE=env", env_txt)

        for ok_ip in ("10.200.200.2", "172.16.5.5", "192.168.10.20"):
            rpa.ThrowawayVmTopology(checkout_dir=Path("/tmp/co"), out_root=Path("/tmp/out"), dummy_ip=ok_ip).validate()

        bad_topos = [
            rpa.ThrowawayVmTopology(checkout_dir=Path("rel"), out_root=Path("/tmp/out")),
            rpa.ThrowawayVmTopology(checkout_dir=Path("/tmp/co"), out_root=Path("/tmp/out"), ws_user="BAD"),
            rpa.ThrowawayVmTopology(checkout_dir=Path("/tmp/co"), out_root=Path("/tmp/out"), ws_user="same", rt_user="same"),
            rpa.ThrowawayVmTopology(checkout_dir=Path("/tmp/co"), out_root=Path("/tmp/out"), instance="BAD!"),
            rpa.ThrowawayVmTopology(checkout_dir=Path("/tmp/co"), out_root=Path("/tmp/out"), ssh_port=22),
            rpa.ThrowawayVmTopology(checkout_dir=Path("/tmp/co"), out_root=Path("/tmp/out"), dummy_ip="not-ip"),
            rpa.ThrowawayVmTopology(checkout_dir=Path("/tmp/co"), out_root=Path("/tmp/out"), dummy_ip="127.0.0.1"),
            rpa.ThrowawayVmTopology(checkout_dir=Path("/tmp/co"), out_root=Path("/tmp/out"), dummy_ip="8.8.8.8"),
            rpa.ThrowawayVmTopology(checkout_dir=Path("/tmp/co"), out_root=Path("/tmp/out"), dummy_ip="100.64.0.1"),
            rpa.ThrowawayVmTopology(checkout_dir=Path("/tmp/co"), out_root=Path("/tmp/out"), dummy_ip="fc00::1"),
        ]
        for bad in bad_topos:
            with self.assertRaises(rpa.ProductAcceptanceError):
                bad.validate()

    def test_observed_verifiers_and_receipt_pass_and_fail_closed(self) -> None:
        h_agent, h_relay = "1" * 64, "2" * 64
        id_agent, id_relay = "a" * 64, "b" * 64
        with tempfile.TemporaryDirectory(prefix="oc-rpa-") as tmp:
            tpath = Path(tmp)
            co = tpath / "co"
            co.mkdir()
            script = co / "oc-sandbox"
            script.write_bytes(b"#!/usr/bin/bash -p\n")
            sha = hashlib.sha256(script.read_bytes()).hexdigest()
            self.assertTrue(rpa.verify_unmodified_product_script(co, expected_sha256=sha))
            with self.assertRaises(rpa.ProductAcceptanceError):
                rpa.verify_unmodified_product_script(co, expected_sha256="short")
            with self.assertRaises(rpa.ProductAcceptanceError):
                rpa.verify_unmodified_product_script(tpath / "missing", expected_sha256=sha)
            sym_dir = tpath / "symco"
            sym_dir.mkdir()
            (sym_dir / "oc-sandbox").symlink_to(script)
            with self.assertRaises(rpa.ProductAcceptanceError):
                rpa.verify_unmodified_product_script(sym_dir, expected_sha256=sha)

            rt_state = tpath / "rt-state"
            rt_state.mkdir(mode=0o700)
            before_ok = rpa.verify_before_build_state(
                preflight_rc=0,
                preflight_stdout="Remote preflight OK: images=agent:missing,relay:missing\nNext step: --build-images",
                noninteractive_launch_rc=1,
                rt_state_root=rt_state,
            )
            self.assertTrue(before_ok)

            # Write observed 0600 image-ledger.json
            lpath = rt_state / "image-ledger.json"
            lpath.write_text(
                json.dumps(
                    {
                        f"agent:{h_agent}": {"image_id": id_agent, "built_at_epoch": 1000},
                        f"relay:{h_relay}": {"image_id": id_relay, "built_at_epoch": 1000},
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(lpath, 0o600)
            pod_docs = {
                "agent": {
                    "Id": f"sha256:{id_agent}",
                    "Labels": {"oc.sandbox": "1", "oc.remote": "1", "oc.role": "agent", "oc.build_context_hash": h_agent},
                    "BuildArgs": {"OHMYZSH_DIR": "oh-my-zsh-pinned"},
                },
                "relay": {
                    "Id": f"sha256:{id_relay}",
                    "Labels": {"oc.sandbox": "1", "oc.remote": "1", "oc.role": "relay", "oc.build_context_hash": h_relay},
                },
            }
            build_checks = rpa.verify_observed_image_build(
                build_rc=0,
                rt_state_root=rt_state,
                expected_uid=os.getuid(),
                expected_ctx_hashes={"agent": h_agent, "relay": h_relay},
                podman_inspect_by_role=pod_docs,
                active_proc_cmdlines=[["/usr/sbin/sshd", "-D"]],
                preflight_after_rc=0,
                preflight_after_stdout="Remote preflight OK: images=agent:ok,relay:ok",
            )
            self.assertTrue(all(build_checks.values()))

            # Leftover temp dir & bad BuildArg fail closed
            (rt_state / ".build-0123456789ab").mkdir(mode=0o700)
            bad_docs = {**pod_docs, "agent": {**pod_docs["agent"], "BuildArgs": {"OHMYZSH_DIR": "other"}}}
            bad_build = rpa.verify_observed_image_build(
                build_rc=0,
                rt_state_root=rt_state,
                expected_uid=os.getuid(),
                expected_ctx_hashes={"agent": h_agent, "relay": h_relay},
                podman_inspect_by_role=bad_docs,
                active_proc_cmdlines=[["/usr/bin/podman", "build"]],
                preflight_after_rc=0,
                preflight_after_stdout="images=agent:ok,relay:ok",
            )
            self.assertFalse(bad_build["podman_built_images_and_labels"])
            self.assertFalse(bad_build["zero_build_leftovers_and_processes"])

            # Observed live session checks
            ws_root = tpath / "ws"
            ws_dir = ws_root / "ws-abcdef012345"
            ws_dir.mkdir(parents=True)
            (ws_dir / "accept-tool-proof.txt").write_text("nonce-xyz-999\n", encoding="utf-8")

            def _mk_ctr(img: str, *, bad_env: bool = False, bad_mount: bool = False):
                env = ["PATH=/usr/bin"] + (["OPENAI_API_KEY=leak"] if bad_env else [])
                mnts = [{"Source": "/ws", "Destination": "/sandbox"}] + (
                    [{"Source": "/home/u/.ssh", "Destination": "/ssh"}] if bad_mount else []
                )
                return {
                    "Image": img,
                    "HostConfig": {
                        "CapDrop": ["ALL"],
                        "SecurityOpt": ["no-new-privileges", "seccomp=/seccomp.json"],
                        "Ulimits": [{"Name": "RLIMIT_CORE", "Hard": 0}],
                    },
                    "Config": {"Env": env},
                    "Mounts": mnts,
                }

            live_checks = rpa.verify_observed_live_session(
                expected_image_ids={"agent": id_agent, "relay": id_relay},
                pod_inspect={"PortBindings": {}},
                relay_inspects=[_mk_ctr(id_relay)],
                agent_inspect=_mk_ctr(id_agent),
                relay_proc_labels=["system_u:system_r:container_t:s0:c10,c20"],
                agent_proc_label="system_u:system_r:container_t:s0:c30,c40",
                mount_xattrs={"/sandbox": "system_u:object_r:container_file_t:s0:c30,c40"},
                fake_server_events=[
                    {"method": "GET", "path": "/v1/models"},
                    {"method": "POST", "path": "/v1/responses", "emitted_tool_call": True},
                    {"method": "POST", "path": "/v1/responses", "received_tool_output": True},
                ],
                workspace_root=ws_root,
                expected_nonce="nonce-xyz-999",
                pty_transcript="Assistant: TOOL_CONFIRMED_999\n",
                expected_answer="TOOL_CONFIRMED_999",
            )
            self.assertTrue(all(live_checks.values()))

            # Leaked cred / bad mount fails closed
            bad_live = rpa.verify_observed_live_session(
                expected_image_ids={"agent": id_agent, "relay": id_relay},
                pod_inspect={"PortBindings": {}},
                relay_inspects=[_mk_ctr(id_relay, bad_mount=True)],
                agent_inspect=_mk_ctr(id_agent, bad_env=True),
                relay_proc_labels=["system_u:system_r:container_t:s0:c10,c10"],
                agent_proc_label="bad",
                mount_xattrs={},
                fake_server_events=[],
                workspace_root=tpath / "none",
                expected_nonce="x",
                pty_transcript="",
                expected_answer="y",
            )
            self.assertFalse(bad_live["distinct_mcs_and_zero_host_creds"])

            # Empty mount_xattrs or empty relay_inspects must never pass vacuously.
            empty_xattrs_live = rpa.verify_observed_live_session(
                expected_image_ids={"agent": id_agent, "relay": id_relay},
                pod_inspect={"PortBindings": {}},
                relay_inspects=[_mk_ctr(id_relay)],
                agent_inspect=_mk_ctr(id_agent),
                relay_proc_labels=["system_u:system_r:container_t:s0:c10,c20"],
                agent_proc_label="system_u:system_r:container_t:s0:c30,c40",
                mount_xattrs={},
                fake_server_events=[],
                workspace_root=ws_root,
                expected_nonce="nonce-xyz-999",
                pty_transcript="TOOL_CONFIRMED_999",
                expected_answer="TOOL_CONFIRMED_999",
            )
            self.assertFalse(empty_xattrs_live["distinct_mcs_and_zero_host_creds"])
            empty_relays_live = rpa.verify_observed_live_session(
                expected_image_ids={"agent": id_agent, "relay": id_relay},
                pod_inspect={"PortBindings": {}},
                relay_inspects=[],
                agent_inspect=_mk_ctr(id_agent),
                relay_proc_labels=[],
                agent_proc_label="system_u:system_r:container_t:s0:c30,c40",
                mount_xattrs={"/sandbox": "system_u:object_r:container_file_t:s0:c30,c40"},
                fake_server_events=[],
                workspace_root=ws_root,
                expected_nonce="nonce-xyz-999",
                pty_transcript="TOOL_CONFIRMED_999",
                expected_answer="TOOL_CONFIRMED_999",
            )
            self.assertFalse(empty_relays_live["pod_and_container_hardening"])
            self.assertFalse(empty_relays_live["distinct_mcs_and_zero_host_creds"])

            # Shell attach zero-forwards + teardown against real oc_remote.ssh.attach_ssh_argv()
            real_prof = RemoteProfile(
                profile_key="default",
                config_path=tpath / "remote-ssh.env",
                user="oc-rt",
                host="10.200.200.2",
                port=2222,
                known_hosts_path=tpath / "known_hosts",
                podman_bin="/usr/bin/podman",
                agent_mode="env",
                keeper_bin=None,
                keeper_config=None,
            )
            good_ssh = attach_ssh_argv(
                real_prof,
                "10.200.200.2",
                bundle_hash="a" * 64,
                subcmd="attach-shell",
                target_id="vmtest",
            )
            td = rpa.verify_observed_teardown(
                post_cut_ws_rc=1,
                remaining_broker_socks=[],
                post_cut_running_relays=[],
                shell_ssh_argv=good_ssh,
                post_delete_pods=[],
                workspace_dir_exists=False,
            )
            self.assertTrue(all(td.values()))
            self.assertTrue(
                rpa.verify_shell_attach_zero_forwards(
                    ["/usr/bin/ssh", "-i/tmp/R/id_ed25519", "-oLogLevel=ERROR", *good_ssh[1:]]
                )
            )
            real_tunnel = tunnel_ssh_argv(real_prof, "10.200.200.2", [("/tmp/r.sock", "/tmp/l.sock")])
            for bad_ssh in (
                real_tunnel,
                ["/usr/bin/ssh", "-R", "/a:/b"],
                ["/usr/bin/ssh", "-L8080:127.0.0.1:80", *good_ssh[1:]],
                ["/usr/bin/ssh", "-R/tmp/a:/tmp/b", *good_ssh[1:]],
                ["/usr/bin/ssh", "-D1080", *good_ssh[1:]],
                ["/usr/bin/ssh", "-Whost:22", *good_ssh[1:]],
                ["/usr/bin/ssh", "-NR", "/a:/b", *good_ssh[1:]],
                ["/usr/bin/ssh", "-ttL8080:127.0.0.1:80", *good_ssh[1:]],
                ["/usr/bin/ssh", "-Jjump", *good_ssh[1:]],
                ["/usr/bin/ssh", "-w0:0", *good_ssh[1:]],
                ["/usr/bin/ssh", "-o", "RemoteForward=/a /b"],
                ["/usr/bin/ssh", "-oLocalForward=1:2"],
                ["/usr/bin/ssh", "-noRemoteForward=1:2"],
                ["/usr/bin/ssh", "-o", "PermitLocalCommand=yes", *good_ssh[1:]],
                ["/usr/bin/ssh", "-o", "PermitLocalCommand=none", *good_ssh[1:]],
                ["/usr/bin/ssh", "-o", "Tunnel=yes", *good_ssh[1:]],
                ["/usr/bin/ssh", "-o", "Tunnel=point-to-point", *good_ssh[1:]],
                ["/usr/bin/ssh", "-o", "Tunnel=none", *good_ssh[1:]],
                ["/usr/bin/ssh", "-o", "ControlMaster=auto", *good_ssh[1:]],
                ["/usr/bin/ssh", "-o", "ControlMaster=none", *good_ssh[1:]],
                ["/usr/bin/ssh", "-o", "ControlPath=/tmp/ctl.sock", *good_ssh[1:]],
                ["/usr/bin/ssh", "-o", "ControlPath=no", *good_ssh[1:]],
                ["/usr/bin/ssh", "-o", "ControlPersist=10m", *good_ssh[1:]],
                ["/usr/bin/ssh", "-o", "ControlPersist=none", *good_ssh[1:]],
                ["/usr/bin/ssh", "-o", "ProxyCommand=nc 127.0.0.1 22", *good_ssh[1:]],
                ["/usr/bin/ssh", "-o", "ProxyCommand=no", *good_ssh[1:]],
                ["/usr/bin/ssh", "-o", "ProxyJump=bastion", *good_ssh[1:]],
                ["/usr/bin/ssh", "-o", "ProxyJump=no", *good_ssh[1:]],
                ["/usr/bin/ssh", "-o", "ForwardAgent=yes", *good_ssh[1:]],
                ["/usr/bin/ssh", "-o", "ForwardX11=yes", *good_ssh[1:]],
                ["/usr/bin/ssh", "-o", "ClearAllForwardings=no", *good_ssh[1:]],
                ["/usr/bin/ssh", "-o", "EscapeChar=~", *good_ssh[1:]],
                ["/usr/bin/ssh", "-o", "EnableEscapeCommandline=yes", *good_ssh[1:]],
                ["/usr/bin/ssh", "-oBadNoEquals"],
                ["/usr/bin/ssh", "-o"],
                ["/usr/bin/ssh", "-F"],
                ["/usr/bin/python3"],
            ):
                self.assertFalse(rpa.verify_shell_attach_zero_forwards(bad_ssh), msg=f"should reject {bad_ssh!r}")

            tui_checks = rpa.verify_observed_tui_and_workspace(
                pty_rows=40,
                pty_cols=120,
                observed_initial_size=(40, 120),
                initial_screen_complete=True,
                resized_size=(50, 140),
                resize_redraw_observed=True,
                answer_observed=True,
                tool_file_observed=True,
                clean_exit_rc=0,
                second_start_saw_tool_file=True,
            )
            self.assertTrue(all(tui_checks.values()))
            self.assertFalse(
                rpa.verify_observed_tui_and_workspace(
                    pty_rows=40, pty_cols=120, observed_initial_size=(24, 80), initial_screen_complete=True,
                    resized_size=(24, 80), resize_redraw_observed=False, answer_observed=True,
                    tool_file_observed=True, clean_exit_rc=1, second_start_saw_tool_file=False,
                )["first_screen_at_pty_size"]
            )
            disc_checks = rpa.verify_observed_disconnect_checks(
                attach_kill_rc=255,
                attach_kill_slots_revoked=True,
                attach_kill_relays_revoked=True,
                attach_kill_pod_kept=True,
                attach_kill_workspace_kept=True,
                attach_kill_recovery_cmds=[
                    "oc-sandbox --remote -l",
                    "oc-sandbox --remote -i vmtest -x",
                    "oc-sandbox --remote -i vmtest -d",
                ],
                opencode_before=(4242, 987654),
                opencode_after_10s=(4242, 987654),
                post_cut_seconds=10.5,
                full_cut_local_revoked=True,
                full_cut_remote_revoked=True,
                full_cut_pod_and_ws_kept=True,
            )
            self.assertTrue(all(disc_checks.values()))
            # Changed OpenCode PID or starttime or <10s wait fails attach_only_kill_disconnected
            for bad_after, bad_wait in (
                ((4243, 987654), 10.5),
                ((4242, 999999), 10.5),
                ((4242, 987654), 5.0),
            ):
                bad_disc = rpa.verify_observed_disconnect_checks(
                    attach_kill_rc=255,
                    attach_kill_slots_revoked=True,
                    attach_kill_relays_revoked=True,
                    attach_kill_pod_kept=True,
                    attach_kill_workspace_kept=True,
                    attach_kill_recovery_cmds=["oc-sandbox --remote -l", "oc-sandbox --remote -i vmtest -x", "oc-sandbox --remote -i vmtest -d"],
                    opencode_before=(4242, 987654),
                    opencode_after_10s=bad_after,
                    post_cut_seconds=bad_wait,
                    full_cut_local_revoked=True,
                    full_cut_remote_revoked=True,
                    full_cut_pod_and_ws_kept=True,
                )
                self.assertFalse(bad_disc["attach_only_kill_disconnected"])
            ctrl_p_checks = rpa.verify_observed_ctrl_p_and_inside_env(
                ctrl_p_reached_tui=True,
                ctrl_p_detached_podman=False,
                ctrl_c_observed=True,
                inside_term="xterm-256color",
                expected_term="xterm-256color",
                inside_xdg_config_home="/etc/opencode-xdg",
                inside_xdg_ro=True,
                child_shell_xdg_unset=True,
            )
            self.assertTrue(all(ctrl_p_checks.values()))
            self.assertFalse(
                rpa.verify_observed_ctrl_p_and_inside_env(
                    ctrl_p_reached_tui=True, ctrl_p_detached_podman=True, ctrl_c_observed=False,
                    inside_term="xterm", expected_term="xterm-256color", inside_xdg_config_home="/tmp",
                    inside_xdg_ro=False, child_shell_xdg_unset=False,
                )["ctrl_p_and_inside_term_and_ro_xdg"]
            )

            all_checks = {
                "unmodified_product_script": True,
                "before_build_refusal_and_zero_writes": before_ok,
                **build_checks,
                **live_checks,
                **td,
                **tui_checks,
                **disc_checks,
                **ctrl_p_checks,
            }
            receipt = {"schema": rpa.RECEIPT_SCHEMA, "passed": True, "checks": all_checks}
            rpa.verify_observed_receipt(receipt)

            with self.assertRaises(rpa.ProductAcceptanceError):
                rpa.verify_observed_receipt({"schema": rpa.RECEIPT_SCHEMA, "passed": False, "checks": all_checks})
            with self.assertRaises(rpa.ProductAcceptanceError):
                rpa.verify_observed_receipt({"schema": rpa.RECEIPT_SCHEMA, "passed": True, "checks": "bad"})
            with self.assertRaises(rpa.ProductAcceptanceError):
                rpa.verify_observed_receipt({"schema": rpa.RECEIPT_SCHEMA, "passed": True, "checks": {}})

            # Cover remaining edge/error branches cleanly.
            self.assertIsNone(rpa._extract_mcs_pair(123, rpa._MCS_RE))
            self.assertFalse(rpa._container_has_hardening({}, expected_image_id=id_agent))
            self.assertFalse(rpa._container_has_zero_host_creds({}))
            self.assertFalse(rpa._container_has_zero_host_creds({"Config": {"Env": "bad"}, "Mounts": []}))
            self.assertFalse(rpa._container_has_zero_host_creds({"Config": {"Env": [123]}, "Mounts": []}))
            self.assertFalse(rpa._container_has_zero_host_creds({"Config": {"Env": []}, "Mounts": ["not-a-dict"]}))
            # Non-dict JSON in ledger + bad entry + missing role doc in podman_inspect_by_role.
            lpath.write_text("[]", encoding="utf-8")
            b_list = rpa.verify_observed_image_build(
                build_rc=0,
                rt_state_root=rt_state,
                expected_uid=os.getuid(),
                expected_ctx_hashes={"agent": h_agent, "relay": h_relay},
                podman_inspect_by_role={},
                active_proc_cmdlines=[],
                preflight_after_rc=1,
                preflight_after_stdout="",
            )
            self.assertFalse(b_list["image_ledger_0600_and_hashes"])
            lpath.write_text(json.dumps({f"agent:{h_agent}": {"image_id": "bad"}}), encoding="utf-8")
            b_badent = rpa.verify_observed_image_build(
                build_rc=0,
                rt_state_root=rt_state,
                expected_uid=os.getuid(),
                expected_ctx_hashes={"agent": h_agent, "relay": h_relay},
                podman_inspect_by_role={},
                active_proc_cmdlines=[],
                preflight_after_rc=1,
                preflight_after_stdout="",
            )
            self.assertFalse(b_badent["image_ledger_0600_and_hashes"])
            lpath.write_text(
                json.dumps(
                    {
                        f"agent:{h_agent}": {"image_id": id_agent, "built_at_epoch": 1},
                        f"relay:{h_relay}": {"image_id": id_relay, "built_at_epoch": 1},
                    }
                ),
                encoding="utf-8",
            )
            b_nodoc = rpa.verify_observed_image_build(
                build_rc=0,
                rt_state_root=rt_state,
                expected_uid=os.getuid(),
                expected_ctx_hashes={"agent": h_agent, "relay": h_relay},
                podman_inspect_by_role={"agent": "not-dict"},  # type: ignore[dict-item]
                active_proc_cmdlines=[],
                preflight_after_rc=0,
                preflight_after_stdout="images=agent:ok,relay:ok",
            )
            self.assertFalse(b_nodoc["podman_built_images_and_labels"])
            # Workspace with symlink or non-matching proof file.
            ws_dir2 = ws_root / "ws-999999999999"
            ws_dir2.mkdir()
            (ws_dir2 / "accept-tool-proof.txt").write_text("other-content\n", encoding="utf-8")
            r_no_match = rpa.verify_observed_live_session(
                expected_image_ids={"agent": id_agent, "relay": id_relay},
                pod_inspect={"PortBindings": {}},
                relay_inspects=[_mk_ctr(id_relay)],
                agent_inspect=_mk_ctr(id_agent),
                relay_proc_labels=["system_u:system_r:container_t:s0:c10,c20"],
                agent_proc_label="system_u:system_r:container_t:s0:c30,c40",
                mount_xattrs={},
                fake_server_events=[],
                workspace_root=ws_root,
                expected_nonce="never-present",
                pty_transcript="ok",
                expected_answer="ok",
            )
            self.assertFalse(r_no_match["remote_sandbox_tool_file_observed"])
            # SSH argv without -- (both flag-only and with positional host token) reaches end of loop cleanly.
            dash_idx = good_ssh.index("--")
            self.assertTrue(rpa.verify_shell_attach_zero_forwards(good_ssh[:dash_idx]))
            self.assertTrue(rpa.verify_shell_attach_zero_forwards([*good_ssh[:dash_idx], "oc-rt@10.200.200.2"]))
            # Cover build_rc != 0, bad ledger mode, bad mount without bad env, and empty ws dir.
            b_rc1 = rpa.verify_observed_image_build(
                build_rc=1,
                rt_state_root=rt_state,
                expected_uid=os.getuid(),
                expected_ctx_hashes={"agent": h_agent, "relay": h_relay},
                podman_inspect_by_role={},
                active_proc_cmdlines=[],
                preflight_after_rc=1,
                preflight_after_stdout="",
            )
            self.assertFalse(b_rc1["image_ledger_0600_and_hashes"])
            os.chmod(lpath, 0o644)
            b_mode = rpa.verify_observed_image_build(
                build_rc=0,
                rt_state_root=rt_state,
                expected_uid=os.getuid(),
                expected_ctx_hashes={"agent": h_agent, "relay": h_relay},
                podman_inspect_by_role={},
                active_proc_cmdlines=[],
                preflight_after_rc=1,
                preflight_after_stdout="",
            )
            self.assertFalse(b_mode["image_ledger_0600_and_hashes"])
            self.assertFalse(rpa._container_has_zero_host_creds(_mk_ctr(id_agent, bad_mount=True)))
            ws_empty = ws_root / "ws-000000000000"
            ws_empty.mkdir()
            r_empty = rpa.verify_observed_live_session(
                expected_image_ids={"agent": id_agent, "relay": id_relay},
                pod_inspect={"PortBindings": {}},
                relay_inspects=[_mk_ctr(id_relay)],
                agent_inspect=_mk_ctr(id_agent),
                relay_proc_labels=["system_u:system_r:container_t:s0:c10,c20"],
                agent_proc_label="system_u:system_r:container_t:s0:c30,c40",
                mount_xattrs={},
                fake_server_events=[],
                workspace_root=ws_root,
                expected_nonce="never-present-2",
                pty_transcript="ok",
                expected_answer="ok",
            )
            self.assertFalse(r_empty["remote_sandbox_tool_file_observed"])


if __name__ == "__main__":
    unittest.main()
