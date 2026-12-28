#!/usr/bin/env python3
"""Locked real-product throwaway-VM acceptance runner for `oc-sandbox --remote`.

NOT EXECUTION-QUALIFIED: ``QUEUE_EXECUTION_APPROVED`` is ``False`` and refuses
any VM launch until an explicit execution booking is granted. Every check in
this module validates directly observed OS, Podman, filesystem, `/proc`, PTY,
and test-owned fake OpenAI server artifacts — never self-reported hook flags.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys

QUEUE_EXECUTION_APPROVED = False

RECEIPT_SCHEMA = "remote-product-acceptance-receipt-v1"
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
_USER_RE = re.compile(r"\A[a-z_][a-z0-9_-]{0,31}\Z", re.ASCII)
_INSTANCE_RE = re.compile(r"\A[a-z0-9][a-z0-9_-]{0,31}\Z", re.ASCII)
_MCS_RE = re.compile(r"\Asystem_u:system_r:container_t:s0:c(\d{1,4}),c(\d{1,4})\Z", re.ASCII)
_FILE_MCS_RE = re.compile(r"\Asystem_u:object_r:container_file_t:s0:c(\d{1,4}),c(\d{1,4})\Z", re.ASCII)
_TEMP_REMNANT_RE = re.compile(r"\A(?:\.build-[0-9a-f]{12}|\.omz-(?:stage|old)-[0-9a-f]{12})\Z", re.ASCII)

_FORBIDDEN_ENV_PREFIXES = ("OPENAI_", "ANTHROPIC_", "GOOGLE_", "GEMINI_", "CLAUDE_", "SSH_AUTH_SOCK")
_FORBIDDEN_MOUNT_SUBSTRINGS = ("/.ssh", "remote-ssh", "credentials.json", "auth.json", "provider.sock")
_RFC1918_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
_FORBIDDEN_SSH_SHORT_FLAGS = frozenset("RLDWJw")
_SSH_ARG_SHORT_FLAGS = frozenset("BbcEeFIilmOPpQS")
_FORBIDDEN_SSH_OPTS = frozenset({
    "remoteforward",
    "localforward",
    "dynamicforward",
    "permitremoteopen",
    "localcommand",
})
_DISABLED_ONLY_SSH_OPTS = {
    "permitlocalcommand": "no",
    "tunnel": "no",
    "controlmaster": "no",
    "controlpath": "none",
    "controlpersist": "no",
    "proxycommand": "none",
    "proxyjump": "none",
}
_REQUIRED_SSH_OPTS = {
    "clearallforwardings": "yes",
    "escapechar": "none",
    "enableescapecommandline": "no",
    "forwardagent": "no",
    "forwardx11": "no",
}
REQUIRED_OBSERVED_CHECKS = frozenset({
    "unmodified_product_script",
    "before_build_refusal_and_zero_writes",
    "image_ledger_0600_and_hashes",
    "podman_built_images_and_labels",
    "zero_build_leftovers_and_processes",
    "preflight_after_build_ok",
    "pod_and_container_hardening",
    "distinct_mcs_and_zero_host_creds",
    "fake_provider_prompt_and_tool_round_trip",
    "remote_sandbox_tool_file_observed",
    "pty_answer_observed",
    "tunnel_cut_revoked_local_and_remote",
    "shell_attach_zero_forwards",
    "delete_purge_workspace_observed",
    "first_screen_at_pty_size",
    "pty_resize_observed",
    "answer_tool_and_clean_exit",
    "second_start_reuses_workspace",
    "attach_only_kill_disconnected",
    "full_cut_revoked_local_and_remote",
    "ctrl_p_and_inside_term_and_ro_xdg",
})


class ProductAcceptanceError(RuntimeError):
    """Raised when observed real-product VM acceptance checks fail."""


class AcceptanceLockedError(ProductAcceptanceError):
    """Raised when invoked while QUEUE_EXECUTION_APPROVED is False."""


@dataclass(frozen=True, slots=True)
class ThrowawayVmTopology:
    """Validated single-VM two-user topology using real sshd on an RFC1918 dummy IP."""

    checkout_dir: Path
    out_root: Path
    ws_user: str = "oc-ws"
    rt_user: str = "oc-rt"
    dummy_ip: str = "10.200.200.2"
    ssh_port: int = 2222
    instance: str = "vmtest"

    def validate(self) -> None:
        if not self.checkout_dir.is_absolute() or not self.out_root.is_absolute():
            raise ProductAcceptanceError("checkout_dir and out_root must be absolute paths")
        if not _USER_RE.fullmatch(self.ws_user) or not _USER_RE.fullmatch(self.rt_user):
            raise ProductAcceptanceError("invalid Linux user name in topology")
        if self.ws_user == self.rt_user:
            raise ProductAcceptanceError("workstation and remote target users must be distinct")
        if not _INSTANCE_RE.fullmatch(self.instance):
            raise ProductAcceptanceError("invalid instance name")
        if not 1024 <= self.ssh_port <= 65535 or self.ssh_port == 22:
            raise ProductAcceptanceError("ssh_port must be a non-22 unprivileged port (1024..65535)")
        try:
            addr = ipaddress.ip_address(self.dummy_ip)
        except ValueError as exc:
            raise ProductAcceptanceError(f"invalid dummy_ip: {self.dummy_ip}") from exc
        if not isinstance(addr, ipaddress.IPv4Address) or not any(addr in net for net in _RFC1918_NETWORKS):
            raise ProductAcceptanceError("dummy_ip must be a non-loopback RFC1918 address (no loopback backdoor)")


def require_execution_approved() -> None:
    """Refuse VM execution while the hard execution lock is closed."""
    if not QUEUE_EXECUTION_APPROVED:
        raise AcceptanceLockedError("real-product remote VM acceptance is locked (QUEUE_EXECUTION_APPROVED is False)")


def build_hardened_sshd_config(
    topology: ThrowawayVmTopology,
    *,
    host_key_path: Path,
    authorized_keys_path: Path,
    pid_file: Path,
) -> str:
    """Render minimal hardened sshd_config for the throwaway VM's local remote target."""
    topology.validate()
    return (
        f"ListenAddress {topology.dummy_ip}\n"
        f"Port {topology.ssh_port}\n"
        f"HostKey {host_key_path}\n"
        f"PidFile {pid_file}\n"
        f"AllowUsers {topology.rt_user}\n"
        f"AuthorizedKeysFile {authorized_keys_path}\n"
        "PermitRootLogin no\n"
        "PasswordAuthentication no\n"
        "KbdInteractiveAuthentication no\n"
        "PubkeyAuthentication yes\n"
        # OpenSSH requires the remote forwarding bit for reverse Unix sockets.
        "AllowTcpForwarding remote\n"
        "AllowStreamLocalForwarding remote\n"
        "PermitListen none\n"  # No TCP listen ports.
        "PermitOpen none\n"  # No TCP forwarding destinations.
        "GatewayPorts no\n"
        "X11Forwarding no\n"
        "AllowAgentForwarding no\n"
        "StreamLocalBindUnlink yes\n"
    )


def build_remote_ssh_profile_env(
    topology: ThrowawayVmTopology,
    *,
    known_hosts_file: Path,
    podman_bin: str = "/usr/bin/podman",
    agent_mode: str = "env",
) -> str:
    """Render ~/.config/oc-sandbox/remote-ssh.env matching oc_remote.config.ALLOWED_KEYS."""
    topology.validate()
    return (
        f"OC_SSH_TARGET={topology.rt_user}@{topology.dummy_ip}\n"
        f"OC_SSH_PORT={topology.ssh_port}\n"
        f"OC_SSH_KNOWN_HOSTS={known_hosts_file}\n"
        f"OC_SSH_AGENT_MODE={agent_mode}\n"
        f"OC_SSH_PODMAN_BIN={podman_bin}\n"
    )


def verify_unmodified_product_script(checkout_dir: Path, *, expected_sha256: str) -> bool:
    """Verify checkout_dir/oc-sandbox is an unmodified regular file matching expected_sha256."""
    if not _HEX64_RE.fullmatch(expected_sha256):
        raise ProductAcceptanceError("expected_sha256 must be 64 lowercase hex")
    script = checkout_dir / "oc-sandbox"
    try:
        st = os.lstat(script)
    except OSError as exc:
        raise ProductAcceptanceError(f"missing oc-sandbox script: {exc}") from exc
    if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
        raise ProductAcceptanceError("oc-sandbox must be a regular file")
    digest = hashlib.sha256(script.read_bytes()).hexdigest()
    return digest == expected_sha256


def verify_before_build_state(
    *,
    preflight_rc: int,
    preflight_stdout: str,
    noninteractive_launch_rc: int,
    rt_state_root: Path,
) -> bool:
    """Verify read-only preflight reports missing images, zero writes occurred, and launch refuses."""
    ledger_path = rt_state_root / "image-ledger.json"
    bundles_dir = rt_state_root / "bundles"
    return (
        preflight_rc == 0
        and "agent:missing" in preflight_stdout
        and "relay:missing" in preflight_stdout
        and "--build-images" in preflight_stdout
        and noninteractive_launch_rc != 0
        and not ledger_path.exists()
        and not bundles_dir.exists()
    )


def _extract_mcs_pair(label: object, pattern: re.Pattern[str]) -> frozenset[int] | None:
    if not isinstance(label, str):
        return None
    match = pattern.fullmatch(label.strip())
    if not match:
        return None
    c1, c2 = int(match.group(1)), int(match.group(2))
    return None if c1 == c2 else frozenset((c1, c2))


def verify_observed_image_build(
    *,
    build_rc: int,
    rt_state_root: Path,
    expected_uid: int,
    expected_ctx_hashes: Mapping[str, str],
    podman_inspect_by_role: Mapping[str, Mapping[str, object]],
    active_proc_cmdlines: Sequence[Sequence[str]],
    preflight_after_rc: int,
    preflight_after_stdout: str,
) -> dict[str, bool]:
    """Independently verify image-ledger.json custody, podman image inspect, zero leftovers, and preflight."""
    ledger_path = rt_state_root / "image-ledger.json"
    ledger_ok = False
    recorded_ids: dict[str, str] = {}
    if build_rc == 0 and ledger_path.exists():
        st = os.lstat(ledger_path)
        if (
            stat.S_ISREG(st.st_mode)
            and st.st_uid == expected_uid
            and st.st_nlink == 1
            and stat.S_IMODE(st.st_mode) == 0o600
        ):
            parsed = json.loads(ledger_path.read_text(encoding="utf-8"))
            if isinstance(parsed, dict):
                role_hits = True
                for role in ("agent", "relay"):
                    key = f"{role}:{expected_ctx_hashes[role]}"
                    ent = parsed.get(key)
                    if (
                        not isinstance(ent, dict)
                        or not isinstance(ent.get("image_id"), str)
                        or not _HEX64_RE.fullmatch(ent["image_id"])
                        or type(ent.get("built_at_epoch")) is not int
                    ):
                        role_hits = False
                        break
                    recorded_ids[role] = ent["image_id"]
                ledger_ok = role_hits

    images_ok = ledger_ok
    if images_ok:
        for role in ("agent", "relay"):
            doc = podman_inspect_by_role.get(role)
            if not isinstance(doc, Mapping):
                images_ok = False
                break
            img_id = str(doc.get("Id", "")).removeprefix("sha256:")
            labels = doc.get("Labels") if isinstance(doc.get("Labels"), Mapping) else {}
            ok_role = (
                img_id == recorded_ids[role]
                and labels.get("oc.sandbox") == "1"
                and labels.get("oc.remote") == "1"
                and labels.get("oc.role") == role
                and labels.get("oc.build_context_hash") == expected_ctx_hashes[role]
            )
            if role == "agent":
                build_args = doc.get("BuildArgs") if isinstance(doc.get("BuildArgs"), Mapping) else {}
                if build_args and build_args.get("OHMYZSH_DIR") != "oh-my-zsh-pinned":
                    ok_role = False
            if not ok_role:
                images_ok = False
                break

    leftover_dirs = [p.name for p in rt_state_root.iterdir() if _TEMP_REMNANT_RE.fullmatch(p.name)] if rt_state_root.is_dir() else []
    stray_procs = [
        cmd
        for cmd in active_proc_cmdlines
        if (len(cmd) >= 2 and os.path.basename(cmd[0]) == "podman" and cmd[1] == "build")
        or (len(cmd) >= 1 and os.path.basename(cmd[0]) == "git")
    ]
    clean_ok = not leftover_dirs and not stray_procs
    pf_ok = preflight_after_rc == 0 and "images=agent:ok,relay:ok" in preflight_after_stdout
    return {
        "image_ledger_0600_and_hashes": ledger_ok,
        "podman_built_images_and_labels": images_ok,
        "zero_build_leftovers_and_processes": clean_ok,
        "preflight_after_build_ok": pf_ok,
    }


def _container_has_hardening(inspect_doc: Mapping[str, object], *, expected_image_id: str) -> bool:
    host_cfg = inspect_doc.get("HostConfig")
    if not isinstance(host_cfg, Mapping):
        return False
    img = str(inspect_doc.get("Image", "")).removeprefix("sha256:")
    cap_drop = host_cfg.get("CapDrop") or []
    sec_opt = host_cfg.get("SecurityOpt") or []
    ulimits = host_cfg.get("Ulimits") or []
    core0 = any(isinstance(u, Mapping) and u.get("Name") == "RLIMIT_CORE" and u.get("Hard") == 0 for u in ulimits)
    has_seccomp = any(isinstance(s, str) and s.startswith("seccomp=") and s != "seccomp=unconfined" for s in sec_opt)
    return (
        img == expected_image_id
        and "ALL" in cap_drop
        and "no-new-privileges" in sec_opt
        and has_seccomp
        and core0
    )


def _container_has_zero_host_creds(inspect_doc: Mapping[str, object]) -> bool:
    cfg = inspect_doc.get("Config")
    if not isinstance(cfg, Mapping):
        return False
    env_list = cfg.get("Env")
    mounts = inspect_doc.get("Mounts")
    if not isinstance(env_list, list) or not isinstance(mounts, list):
        return False
    for entry in env_list:
        if not isinstance(entry, str) or any(entry.startswith(pref) for pref in _FORBIDDEN_ENV_PREFIXES):
            return False
    for mnt in mounts:
        if not isinstance(mnt, Mapping):
            return False
        src = str(mnt.get("Source", ""))
        dst = str(mnt.get("Destination", ""))
        if any(sub in src or sub in dst for sub in _FORBIDDEN_MOUNT_SUBSTRINGS):
            return False
    return True


def verify_observed_live_session(
    *,
    expected_image_ids: Mapping[str, str],
    pod_inspect: Mapping[str, object],
    relay_inspects: Sequence[Mapping[str, object]],
    agent_inspect: Mapping[str, object],
    relay_proc_labels: Sequence[str],
    agent_proc_label: str,
    mount_xattrs: Mapping[str, str],
    fake_server_events: Sequence[Mapping[str, object]],
    workspace_root: Path,
    expected_nonce: str,
    pty_transcript: str,
    expected_answer: str,
) -> dict[str, bool]:
    """Verify pod/container hardening, distinct MCS, zero creds, fake-server log, tool file, and answer."""
    infra = pod_inspect.get("InfraConfig") if isinstance(pod_inspect.get("InfraConfig"), Mapping) else {}
    port_bindings = pod_inspect.get("PortBindings") if "PortBindings" in pod_inspect else infra.get("PortBindings")
    pod_ok = port_bindings == {} and bool(relay_inspects)
    hardening_ok = (
        pod_ok
        and _container_has_hardening(agent_inspect, expected_image_id=expected_image_ids["agent"])
        and all(_container_has_hardening(r, expected_image_id=expected_image_ids["relay"]) for r in relay_inspects)
    )

    agent_mcs = _extract_mcs_pair(agent_proc_label, _MCS_RE)
    relay_mcs = [_extract_mcs_pair(lbl, _MCS_RE) for lbl in relay_proc_labels]
    all_pairs = [agent_mcs, *relay_mcs]
    mcs_ok = (
        agent_mcs is not None
        and bool(relay_mcs)
        and len(relay_mcs) == len(relay_inspects)
        and all(p is not None for p in all_pairs)
        and len(set(all_pairs)) == len(all_pairs)
        and bool(mount_xattrs)
        and all(_extract_mcs_pair(v, _FILE_MCS_RE) in all_pairs for v in mount_xattrs.values())
    )
    creds_ok = (
        bool(relay_inspects)
        and _container_has_zero_host_creds(agent_inspect)
        and all(_container_has_zero_host_creds(r) for r in relay_inspects)
    )

    saw_models = any(e.get("method") == "GET" and e.get("path") == "/v1/models" for e in fake_server_events)
    saw_tool_call = any(
        e.get("method") == "POST" and e.get("path") == "/v1/responses" and e.get("emitted_tool_call") is True
        for e in fake_server_events
    )
    saw_tool_output = any(
        e.get("method") == "POST" and e.get("path") == "/v1/responses" and e.get("received_tool_output") is True
        for e in fake_server_events
    )
    provider_ok = saw_models and saw_tool_call and saw_tool_output

    tool_file_ok = False
    if workspace_root.is_dir():
        for ws_dir in sorted(workspace_root.glob("ws-*")):
            proof_file = ws_dir / "accept-tool-proof.txt"
            if proof_file.is_file() and not proof_file.is_symlink():
                if expected_nonce in proof_file.read_text(encoding="utf-8", errors="ignore"):
                    tool_file_ok = True
                    break

    return {
        "pod_and_container_hardening": hardening_ok,
        "distinct_mcs_and_zero_host_creds": mcs_ok and creds_ok,
        "fake_provider_prompt_and_tool_round_trip": provider_ok,
        "remote_sandbox_tool_file_observed": tool_file_ok,
        "pty_answer_observed": bool(expected_answer) and expected_answer in pty_transcript,
    }


def _record_ssh_opt(raw: str, seen_opts: dict[str, str]) -> bool:
    if "=" not in raw:
        return False
    key, val = raw.split("=", 1)
    kl = key.strip().lower()
    vl = val.strip().lower()
    if kl in _FORBIDDEN_SSH_OPTS:
        return False
    disabled_val = _DISABLED_ONLY_SSH_OPTS.get(kl)
    if disabled_val is not None and vl != disabled_val:
        return False
    req_val = _REQUIRED_SSH_OPTS.get(kl)
    if req_val is not None and vl != req_val:
        return False
    seen_opts[kl] = vl
    return True


def _consume_ssh_short_flags(
    tok: str, ssh_argv: Sequence[str], idx: int, seen_opts: dict[str, str],
) -> int | None:
    flags = tok[1:]
    for pos, ch in enumerate(flags):
        if ch in _FORBIDDEN_SSH_SHORT_FLAGS:
            return None
        if ch == "o":
            rest = flags[pos + 1 :]
            if rest:
                return (idx + 1) if _record_ssh_opt(rest, seen_opts) else None
            if idx + 1 >= len(ssh_argv) or not _record_ssh_opt(ssh_argv[idx + 1], seen_opts):
                return None
            return idx + 2
        if ch in _SSH_ARG_SHORT_FLAGS:
            if flags[pos + 1 :]:
                return idx + 1
            return (idx + 2) if idx + 1 < len(ssh_argv) else None
    return idx + 1


def verify_shell_attach_zero_forwards(ssh_argv: Sequence[str]) -> bool:
    """Verify observed `--remote -x` ssh argv carries zero port/socket forwards and required hardening."""
    if not ssh_argv or os.path.basename(ssh_argv[0]) != "ssh":
        return False
    seen_opts: dict[str, str] = {}
    idx = 1
    while idx < len(ssh_argv):
        tok = ssh_argv[idx]
        if tok == "--":
            break
        if tok.startswith("-") and tok != "-":
            nxt = _consume_ssh_short_flags(tok, ssh_argv, idx, seen_opts)
            if nxt is None:
                return False
            idx = nxt
            continue
        idx += 1
    return all(seen_opts.get(k) == v for k, v in _REQUIRED_SSH_OPTS.items())


def verify_observed_teardown(
    *,
    post_cut_ws_rc: int,
    remaining_broker_socks: Sequence[Path],
    post_cut_running_relays: Sequence[str],
    shell_ssh_argv: Sequence[str],
    post_delete_pods: Sequence[str],
    workspace_dir_exists: bool,
) -> dict[str, bool]:
    """Verify observed tunnel-cut revocation, zero-forward shell attach, and workspace purge."""
    return {
        "tunnel_cut_revoked_local_and_remote": (
            post_cut_ws_rc != 0 and not remaining_broker_socks and not post_cut_running_relays
        ),
        "shell_attach_zero_forwards": verify_shell_attach_zero_forwards(shell_ssh_argv),
        "delete_purge_workspace_observed": not post_delete_pods and not workspace_dir_exists,
    }


def verify_observed_tui_and_workspace(
    *,
    pty_rows: int,
    pty_cols: int,
    observed_initial_size: tuple[int, int],
    initial_screen_complete: bool,
    resized_size: tuple[int, int],
    resize_redraw_observed: bool,
    answer_observed: bool,
    tool_file_observed: bool,
    clean_exit_rc: int,
    second_start_saw_tool_file: bool,
) -> dict[str, bool]:
    """Verify first-screen PTY sizing, live TIOCSWINSZ/SIGWINCH redraw, tool round-trip, and reuse."""
    return {
        "first_screen_at_pty_size": (
            pty_rows > 0
            and pty_cols > 0
            and observed_initial_size == (pty_rows, pty_cols)
            and initial_screen_complete
        ),
        "pty_resize_observed": (
            resized_size != observed_initial_size
            and resized_size[0] > 0
            and resized_size[1] > 0
            and resize_redraw_observed
        ),
        "answer_tool_and_clean_exit": answer_observed and tool_file_observed and clean_exit_rc == 0,
        "second_start_reuses_workspace": second_start_saw_tool_file,
    }


def verify_observed_disconnect_checks(
    *,
    attach_kill_rc: int,
    attach_kill_slots_revoked: bool,
    attach_kill_relays_revoked: bool,
    attach_kill_pod_kept: bool,
    attach_kill_workspace_kept: bool,
    attach_kill_recovery_cmds: Sequence[str],
    opencode_before: tuple[int, int],
    opencode_after_10s: tuple[int, int],
    post_cut_seconds: float,
    full_cut_local_revoked: bool,
    full_cut_remote_revoked: bool,
    full_cut_pod_and_ws_kept: bool,
) -> dict[str, bool]:
    """Verify attach-only kill preserves exact OpenCode PID+starttime 10s post-cut and full cut revokes all relays."""
    joined_cmds = "\n".join(attach_kill_recovery_cmds)
    has_recovery = all(flag in joined_cmds for flag in (" -l", " -x", " -d"))
    same_opencode = (
        post_cut_seconds >= 10.0
        and opencode_before[0] > 0
        and opencode_before[1] > 0
        and opencode_after_10s == opencode_before
    )
    return {
        "attach_only_kill_disconnected": (
            attach_kill_rc == 255
            and attach_kill_slots_revoked
            and attach_kill_relays_revoked
            and attach_kill_pod_kept
            and attach_kill_workspace_kept
            and has_recovery
            and same_opencode
        ),
        "full_cut_revoked_local_and_remote": (
            full_cut_local_revoked and full_cut_remote_revoked and full_cut_pod_and_ws_kept
        ),
    }


def verify_observed_ctrl_p_and_inside_env(
    *,
    ctrl_p_reached_tui: bool,
    ctrl_p_detached_podman: bool,
    ctrl_c_observed: bool,
    inside_term: str,
    expected_term: str,
    inside_xdg_config_home: str,
    inside_xdg_ro: bool,
    child_shell_xdg_unset: bool,
) -> dict[str, bool]:
    """Verify Ctrl-P, Ctrl-C under --sig-proxy=false, TERM, RO /etc/opencode-xdg, and child shell XDG restore."""
    return {
        "ctrl_p_and_inside_term_and_ro_xdg": (
            ctrl_p_reached_tui
            and not ctrl_p_detached_podman
            and ctrl_c_observed
            and bool(expected_term)
            and inside_term == expected_term
            and inside_xdg_config_home == "/etc/opencode-xdg"
            and inside_xdg_ro
            and child_shell_xdg_unset
        ),
    }


def verify_observed_receipt(receipt: Mapping[str, object]) -> None:
    """Validate an observed-artifact acceptance receipt fail-closed."""
    if receipt.get("schema") != RECEIPT_SCHEMA or receipt.get("passed") is not True:
        raise ProductAcceptanceError("real-product remote acceptance receipt did not pass")
    checks = receipt.get("checks")
    if not isinstance(checks, Mapping):
        raise ProductAcceptanceError("acceptance receipt missing checks map")
    missing = sorted(name for name in REQUIRED_OBSERVED_CHECKS if checks.get(name) is not True)
    if missing:
        raise ProductAcceptanceError(f"observed acceptance checks failed: {', '.join(missing)}")


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Locked real-product remote-SSH throwaway-VM acceptance runner")
    parser.add_argument("--checkout-dir", type=Path, required=True)
    parser.add_argument("--out-root", type=Path, required=True)
    parser.add_argument("--ws-user", default="oc-ws")
    parser.add_argument("--rt-user", default="oc-rt")
    parser.add_argument("--dummy-ip", default="10.200.200.2")
    parser.add_argument("--ssh-port", type=int, default=2222)
    parser.add_argument("--instance", default="vmtest")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point; refuses to touch disk or launch VM tasks while locked."""
    args = parse_args(argv)
    topology = ThrowawayVmTopology(
        checkout_dir=args.checkout_dir,
        out_root=args.out_root,
        ws_user=args.ws_user,
        rt_user=args.rt_user,
        dummy_ip=args.dummy_ip,
        ssh_port=args.ssh_port,
        instance=args.instance,
    )
    try:
        require_execution_approved()
        topology.validate()
    except ProductAcceptanceError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print("error: unlocked real-product throwaway-VM run requires an explicit execution booking", file=sys.stderr)
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
