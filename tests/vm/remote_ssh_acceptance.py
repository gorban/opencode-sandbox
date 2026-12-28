#!/usr/bin/env python3
"""Locked Tier 2 Fedora SELinux-Enforcing QEMU/KVM remote-SSH acceptance harness.

NOT EXECUTION-QUALIFIED: ``QUEUE_EXECUTION_APPROVED`` is ``False`` and refuses
any VM launch until an explicit execution slot is assigned. All unit tests
exercise this module offline using fake subprocesses and fake runtime hooks
with zero dependency on any specific host path or configured remote machine.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys

QUEUE_EXECUTION_APPROVED = False

RECEIPT_SCHEMA = "remote-ssh-acceptance-receipt-v1"
UNIX_PATH_MAX = 107
REMOTE_SOCK_MAX = 95
WORK_SOCK_SUFFIX_BYTES = len(b"/work-XXXXXXXX/agent.sock")

_SSH_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}\Z", re.ASCII)
_INSTANCE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}\Z", re.ASCII)
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z", re.ASCII)
_MCS_PAIR_RE = re.compile(r"^s0:c([0-9]{1,4}),c([0-9]{1,4})\Z", re.ASCII)
_CONTAINER_LABEL_PREFIX = "system_u:system_r:container_t:"
_CONTAINER_FILE_LABEL_PREFIX = "system_u:object_r:container_file_t:"
_CLAUDE_SHIM_DEST = "/run/oc-claude/shim"
_CLAUDE_ROUTES_DEST = "/etc/oc-claude/routes.json"
_CLAUDE_EMPTY_CFG_DEST = "/run/oc-claude/empty-config"
_CLAUDE_REQUIRED_ENV_VALUES: Mapping[str, str] = {
    "OPENCODE_CLAUDE_PATH": _CLAUDE_SHIM_DEST,
    "CLAUDE_CONFIG_DIR": _CLAUDE_EMPTY_CFG_DEST,
    "OPENCODE_DISABLE_CLAUDE_CODE": "true",
}
_AGENT_EXACT_ENV_VALUES: Mapping[str, str] = {
    "OPENCODE_CONFIG": "/etc/opencode/opencode.json",
    "OPENCODE_CONFIG_PROJECT_DISABLE": "true",
    "OPENCODE_DISABLE_MODELS_FETCH": "true",
    "OPENCODE_DISABLE_FREE_MODELS": "true",
    "OPENCODE_DISABLE_AUTOUPDATE": "true",
    "OPENCODE_DISABLE_CLAUDE_CODE": "true",
    "OPENCODE_CLAUDE_PATH": _CLAUDE_SHIM_DEST,
}
_CLAUDE_CUSTODY_MODES = {
    _CLAUDE_SHIM_DEST: 0o500,
    _CLAUDE_ROUTES_DEST: 0o400,
    _CLAUDE_EMPTY_CFG_DEST: 0o500,
}
_AGENT_PID_RE = re.compile(r"SSH_AGENT_PID=([1-9][0-9]*);")
_PUBKEY_PREFIXES = ("ssh-ed25519 ", "ecdsa-sha2-nistp256 ", "ecdsa-sha2-nistp384 ", "ssh-rsa ")
_FORBIDDEN_ENV_PREFIXES = ("OPENAI_", "ANTHROPIC_", "GOOGLE_", "GEMINI_", "CLAUDE_", "SSH_AUTH_SOCK")
_FORBIDDEN_MOUNT_SUBSTRINGS = (
    "remote-ssh",
    "/.ssh",
    "credentials.json",
    "auth.json",
    "/provider",
    "/proof",
    "/grant",
    "provider.sock",
    "ssh-in",
)
_QEMU_SANDBOX = "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"
_STRIPPED_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "SSH_ASKPASS_REQUIRE": "never"}
_OPEN_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_OPEN_REG = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_REQUIRED_CHECKS = frozenset({
    "non22_known_hosts",
    "selinux_enforcing",
    "rootless_podman",
    "setsockcreatecon_bridge",
    "distinct_mcs_levels",
    "zero_port_bindings",
    "seccomp_and_core0",
    "relay_ready_mac",
    "zero_remote_credentials",
    "multi_provider_models",
    "tool_round_trip",
    "tunnel_cut_revoked_local",
    "tunnel_cut_stopped_remote",
    "list_rediscovery",
    "shell_attach_no_forwards",
    "delete_preserved_workspace",
    "delete_purged_workspace",
})
_TRANSFER_CHECKS = frozenset({
    "pull_patch_hostile_git",
    "pull_patch_untracked_reported",
    "pull_files_rejected_git",
})
_CLAUDE_T2C_CHECKS = frozenset({
    "claude_t2c_relay_ready",
    "claude_t2c_agent_claude_custody",
    "claude_t2c_tool_round_trip",
    "claude_t2c_zero_remote_creds",
    "claude_t2c_tunnel_cut_revoked_and_held",
    "claude_t2c_competing_cred_refused",
})
_SAFE_SHORT_FLAGS = frozenset("tTnNqvpiFo")
_SHORT_FLAGS_WITH_ARG = frozenset("piFo")
_FORBIDDEN_SSH_OPTS = frozenset({
    "remoteforward",
    "localforward",
    "dynamicforward",
    "permitremoteopen",
    "forwardx11trusted",
    "localcommand",
    "permitlocalcommand",
    "proxycommand",
    "proxyjump",
    "controlmaster",
    "controlpath",
    "tunnel",
})
_REQUIRED_SSH_OPTS = {
    "clearallforwardings": "yes",
    "escapechar": "none",
    "enableescapecommandline": "no",
    "forwardagent": "no",
    "forwardx11": "no",
}


class HarnessError(RuntimeError):
    """Raised when VM acceptance prechecks, invariants, or receipts fail."""


class HarnessLockedError(HarnessError):
    """Raised when the locked acceptance harness is invoked without approval."""


@dataclass(frozen=True, slots=True)
class EphemeralSshIdentity:
    """Throwaway Ed25519 identity loaded into a scratch ssh-agent."""

    ssh_auth_sock: Path
    known_hosts_path: Path
    agent_pid: int
    ssh_port: int
    host_key_alias: str
    public_key: str


@dataclass(frozen=True, slots=True)
class AcceptanceConfig:
    """Validated caller configuration for one local VM remote-SSH acceptance run."""

    image_dir: Path
    image_name: str
    image_sha256: str
    out_root: Path
    instance: str = "vmtest"
    ssh_user: str = "tester"
    ssh_port: int = 2222
    with_transfer: bool = False
    with_claude: bool = False
    expected_claude_shim_sha256: str | None = None
    mem_mb: int = 4096
    cpus: int = 4
    immutable_roots: tuple[Path, ...] = ()


@dataclass(frozen=True, slots=True)
class RemoteRuntimeHooks:
    """Injectable runtime hooks matching the ``oc_remote`` workstation/worker contract."""

    preflight: Callable[[EphemeralSshIdentity], Mapping[str, object]]
    start_local_brokers: Callable[[], Sequence[Mapping[str, object]]]
    open_control: Callable[[EphemeralSshIdentity], object]
    control_call: Callable[[object, str, Mapping[str, object]], Mapping[str, object]]
    start_tunnel: Callable[[EphemeralSshIdentity, Sequence[tuple[str, str]]], object]
    cut_tunnel: Callable[[object], None]
    invoke_prompt: Callable[[object, str], Mapping[str, object]]
    invoke_tool_round_trip: Callable[[object], Mapping[str, object]]
    list_instances: Callable[[EphemeralSshIdentity], Mapping[str, object]]
    attach_shell: Callable[[EphemeralSshIdentity, str], Mapping[str, object]]
    delete_instance: Callable[[EphemeralSshIdentity, str, bool], Mapping[str, object]]
    revoke_local_slots: Callable[[Sequence[Mapping[str, object]]], bool]
    close_control: Callable[[object], None]
    pull_patch: Callable[[EphemeralSshIdentity, str], Mapping[str, object]] | None = None
    pull_files: Callable[[EphemeralSshIdentity, str], Mapping[str, object]] | None = None
    invoke_claude_tool_round_trip: Callable[[object], Mapping[str, object]] | None = None
    verify_claude_tunnel_cut_hold: Callable[[Sequence[Mapping[str, object]]], Mapping[str, object]] | None = None
    verify_claude_competing_cred_refused: Callable[[EphemeralSshIdentity, str], Mapping[str, object]] | None = None


def require_execution_approved() -> None:
    """Refuse execution while the hard inert lock is closed."""
    if not QUEUE_EXECUTION_APPROVED:
        raise HarnessLockedError("remote SSH VM acceptance harness is locked (QUEUE_EXECUTION_APPROVED is False)")


def _is_within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _verify_no_symlink_ancestors(path: Path) -> Path:
    if not path.is_absolute():
        raise HarnessError(f"path must be absolute: {path}")
    cur = Path("/")
    for part in path.parts[1:]:
        if part in ("", ".", ".."):
            raise HarnessError(f"unsafe path segment in {path}")
        nxt = cur / part
        try:
            st = os.lstat(nxt)
        except OSError as exc:
            raise HarnessError(f"missing or inaccessible path component {nxt}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise HarnessError(f"symlink or non-directory component refused: {nxt}")
        cur = nxt
    return cur


def validate_out_root(out_root: Path, *, immutable_roots: Sequence[Path] = ()) -> Path:
    """Validate writable output root, rejecting symlinked ancestors, immutable trees, and long AF_UNIX paths."""
    verified = _verify_no_symlink_ancestors(out_root)
    for root in immutable_roots:
        if _is_within(verified, root.resolve()):
            raise HarnessError(f"out_root must not overlap immutable root: {root}")
    if len(os.fsencode(verified)) + WORK_SOCK_SUFFIX_BYTES > UNIX_PATH_MAX:
        raise HarnessError(f"out_root exceeds AF_UNIX 107-byte socket budget: {verified}")
    return verified


def verify_held_image(image_dir: Path, *, image_name: str, expected_sha256: str) -> Path:
    """Verify a read-only Fedora Cloud image via dir_fd + O_NOFOLLOW with ownership and digest checks."""
    if not image_name or "/" in image_name or image_name in (".", ".."):
        raise HarnessError("invalid image_name")
    if not _HEX64_RE.fullmatch(expected_sha256):
        raise HarnessError("expected_sha256 must be 64 lowercase hex characters")
    dir_verified = _verify_no_symlink_ancestors(image_dir)
    allowed_uids = (0, os.geteuid())
    dir_fd = os.open(dir_verified, _OPEN_DIR)
    try:
        dir_st = os.fstat(dir_fd)
        if dir_st.st_uid not in allowed_uids or (dir_st.st_mode & 0o022):
            raise HarnessError("image_dir must be owned by root or current user and not group/world-writable")
        try:
            fd = os.open(image_name, _OPEN_REG, dir_fd=dir_fd)
        except OSError as exc:
            raise HarnessError(f"cannot open held image: {exc}") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid not in allowed_uids or (st.st_mode & 0o022):
                raise HarnessError("held image must be a trusted regular non-group/world-writable file")
            digest = hashlib.sha256()
            with os.fdopen(fd, "rb", closefd=False) as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    digest.update(chunk)
        finally:
            os.close(fd)
    finally:
        os.close(dir_fd)
    if digest.hexdigest() != expected_sha256:
        raise HarnessError("held image SHA-256 mismatch")
    return dir_verified / image_name


def _validate_single_line_pubkey(pubkey: str, *, field: str) -> str:
    stripped = pubkey.strip()
    if not stripped or any(ord(ch) < 32 or ord(ch) == 127 for ch in stripped):
        raise HarnessError(f"{field} must be a single printable ASCII line")
    if not stripped.startswith(_PUBKEY_PREFIXES):
        raise HarnessError(f"{field} has an unsupported SSH key algorithm prefix")
    return stripped


def render_sshd_cloud_init(*, ssh_user: str, authorized_pubkey: str) -> str:
    """Render Fedora Cloud user-data with early-precedence sshd config, enforcing SELinux, and zero sudo."""
    if not _SSH_USER_RE.fullmatch(ssh_user) or ssh_user == "root":
        raise HarnessError("invalid ssh_user")
    pubkey = _validate_single_line_pubkey(authorized_pubkey, field="authorized_pubkey")
    sshd_conf = "\n".join([
        "      PermitRootLogin no",
        "      PasswordAuthentication no",
        "      KbdInteractiveAuthentication no",
        "      PubkeyAuthentication yes",
        "      AllowStreamLocalForwarding remote",
        "      StreamLocalBindMask 0177",
        "      AllowTcpForwarding remote",  # OpenSSH also checks this bit for reverse Unix sockets.
        "      PermitListen none",  # No TCP listen ports.
        "      PermitOpen none",  # No TCP forwarding destinations.
        "      GatewayPorts no",
        "      X11Forwarding no",
        "      AllowAgentForwarding no",
        "      AuthorizedKeysFile .ssh/authorized_keys",
    ])
    subuid_cmd = (
        f'grep -q "^{ssh_user}:" /etc/subuid || '
        f"usermod --add-subuids 100000-165535 --add-subgids 100000-165535 {ssh_user}"
    )
    return "\n".join([
        "#cloud-config",
        "users:",
        f"  - name: {ssh_user}",
        "    shell: /bin/bash",
        "    lock_passwd: true",
        "    ssh_authorized_keys:",
        f"      - {json.dumps(pubkey)}",
        "write_files:",
        "  - path: /etc/ssh/sshd_config.d/05-oc-remote-test.conf",
        "    permissions: '0644'",
        "    content: |",
        sshd_conf,
        "runcmd:",
        "  - ['sh', '-ec', '[ \"$(getenforce)\" = Enforcing ]']",
        f"  - ['sh', '-ec', {json.dumps(subuid_cmd)}]",
        "  - ['systemctl', 'restart', 'sshd']",
        "",
    ])


def _validate_qemu_option_path(path: Path, *, field: str) -> str:
    if not path.is_absolute():
        raise HarnessError(f"{field} must be an absolute path")
    text = str(path)
    if "," in text or any(ord(ch) <= 32 or ord(ch) == 127 for ch in text):
        raise HarnessError(f"{field} contains forbidden QEMU option character")
    return text


def build_qemu_argv(
    *,
    overlay_path: Path,
    seed_iso: Path,
    ssh_port: int,
    log_sock: Path,
    mem_mb: int = 4096,
    cpus: int = 4,
) -> list[str]:
    """Build hardened QEMU/KVM argv with absolute binaries, safe option paths, and loopback-only SSH."""
    if not 1024 <= ssh_port <= 65535:
        raise HarnessError("ssh_port must be an unprivileged port in 1024..65535")
    ov = _validate_qemu_option_path(overlay_path, field="overlay_path")
    iso = _validate_qemu_option_path(seed_iso, field="seed_iso")
    sock = _validate_qemu_option_path(log_sock, field="log_sock")
    if len(os.fsencode(log_sock)) > UNIX_PATH_MAX:
        raise HarnessError("log_sock exceeds AF_UNIX 107-byte limit")
    if mem_mb < 1024 or cpus < 1:
        raise HarnessError("invalid VM resource sizing")
    return [
        "/usr/bin/prlimit",
        "--core=0",
        "--",
        "/usr/bin/qemu-system-x86_64",
        "-sandbox",
        _QEMU_SANDBOX,
        "-machine",
        "q35,accel=kvm",
        "-cpu",
        "host",
        "-m",
        str(mem_mb),
        "-smp",
        str(cpus),
        "-nographic",
        "-device",
        "virtio-rng-pci",
        "-drive",
        f"file={ov},if=virtio,format=qcow2",
        "-drive",
        f"file={iso},if=virtio,format=raw,readonly=on",
        "-netdev",
        f"user,id=net0,hostfwd=tcp:127.0.0.1:{ssh_port}-:22",
        "-device",
        "virtio-net-pci,netdev=net0",
        "-chardev",
        f"socket,id=con0,path={sock},server=on,wait=off",
        "-serial",
        "chardev:con0",
    ]


def _safe_kill(pid: object, kill_fn: Callable[[int, int], None]) -> None:
    if not isinstance(pid, int) or type(pid) is not int or pid <= 1:
        raise HarnessError(f"invalid agent pid: {pid!r}")
    try:
        kill_fn(pid, signal.SIGTERM)
        kill_fn(pid, 0)
        kill_fn(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    offset = 0
    while offset < len(view):
        written = os.write(fd, view[offset:])
        offset += written


def prepare_ephemeral_ssh_identity(
    work_dir: Path,
    *,
    ssh_port: int,
    host_pubkey_line: str,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
    kill_fn: Callable[[int, int], None] = os.kill,
) -> EphemeralSshIdentity:
    """Create a throwaway Ed25519 key in a scratch ssh-agent inside a 0700 work_dir."""
    if not 1024 <= ssh_port <= 65535:
        raise HarnessError("ssh_port must be in 1024..65535")
    verified_dir = _verify_no_symlink_ancestors(work_dir)
    dir_st = os.lstat(verified_dir)
    if dir_st.st_uid != os.geteuid() or stat.S_IMODE(dir_st.st_mode) != 0o700:
        raise HarnessError("work_dir must be owned by current user with mode 0700")
    host_pubkey = _validate_single_line_pubkey(host_pubkey_line, field="host_pubkey_line")
    agent_sock = verified_dir / "agent.sock"
    if len(os.fsencode(agent_sock)) > UNIX_PATH_MAX:
        raise HarnessError("agent.sock exceeds AF_UNIX 107-byte limit")
    key_path = verified_dir / "id_ed25519"
    pub_path = verified_dir / "id_ed25519.pub"
    known_hosts = verified_dir / "known_hosts"
    alias = f"[127.0.0.1]:{ssh_port}"

    agent_pid: int | None = None
    try:
        runner(
            ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key_path)],
            check=True,
            env=dict(_STRIPPED_ENV),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        public_key = _validate_single_line_pubkey(pub_path.read_text(encoding="ascii"), field="ephemeral_pubkey")
        agent_proc = runner(
            ["/usr/bin/ssh-agent", "-s", "-a", str(agent_sock)],
            check=True,
            env=dict(_STRIPPED_ENV),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        match = _AGENT_PID_RE.search(agent_proc.stdout.decode("ascii", errors="replace"))
        if match is None:
            raise HarnessError("could not parse SSH_AGENT_PID from ssh-agent output")
        agent_pid = int(match.group(1))
        runner(
            ["/usr/bin/ssh-add", str(key_path)],
            check=True,
            env={**_STRIPPED_ENV, "SSH_AUTH_SOCK": str(agent_sock)},
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        fd = os.open(known_hosts, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            _write_all(fd, f"{alias} {host_pubkey}\n".encode("ascii"))
        finally:
            os.close(fd)
    except BaseException:
        if agent_pid is not None:
            _safe_kill(agent_pid, kill_fn)
            agent_sock.unlink(missing_ok=True)
        raise
    finally:
        key_path.unlink(missing_ok=True)
        pub_path.unlink(missing_ok=True)
    return EphemeralSshIdentity(
        ssh_auth_sock=agent_sock,
        known_hosts_path=known_hosts,
        agent_pid=agent_pid,
        ssh_port=ssh_port,
        host_key_alias=alias,
        public_key=public_key,
    )


def teardown_ephemeral_ssh_identity(
    identity: EphemeralSshIdentity,
    *,
    kill_fn: Callable[[int, int], None] = os.kill,
) -> None:
    """Terminate the scratch ssh-agent and remove ephemeral socket and known_hosts."""
    _safe_kill(identity.agent_pid, kill_fn)
    identity.ssh_auth_sock.unlink(missing_ok=True)
    identity.known_hosts_path.unlink(missing_ok=True)


def parse_mcs_pair(level: object) -> frozenset[int] | None:
    """Parse an SELinux MCS pair 's0:cA,cB' into a normalized 2-element category set in 0..1023."""
    if not isinstance(level, str):
        return None
    match = _MCS_PAIR_RE.fullmatch(level)
    if match is None:
        return None
    c1, c2 = int(match.group(1)), int(match.group(2))
    if c1 == c2 or not (0 <= c1 <= 1023 and 0 <= c2 <= 1023):
        return None
    return frozenset((c1, c2))


def _label_matches_container_mcs(label: object, expected_pair: frozenset[int]) -> bool:
    if not isinstance(label, str) or not label.startswith(_CONTAINER_LABEL_PREFIX):
        return False
    return parse_mcs_pair(label[len(_CONTAINER_LABEL_PREFIX):]) == expected_pair


def _collect_unique_mounts(mounts: object) -> dict[str, Mapping[str, object]] | None:
    if not isinstance(mounts, Sequence) or isinstance(mounts, (str, bytes)):
        return None
    by_dest: dict[str, Mapping[str, object]] = {}
    for mount in mounts:
        if not isinstance(mount, Mapping):
            return None
        dest = mount.get("Destination")
        if not isinstance(dest, str) or not dest or dest in by_dest:
            return None
        by_dest[dest] = mount
    return by_dest


def _relay_mounts_hardened(inspect_obj: Mapping[str, object]) -> bool:
    by_dest = _collect_unique_mounts(inspect_obj.get("Mounts"))
    if by_dest is None:
        return False
    for mount in by_dest.values():
        if mount.get("RW") is not False:
            return False
        opts = set(mount.get("Options", ())) if isinstance(mount.get("Options"), Sequence) else set()
        if mount.get("Propagation") != "rprivate" or not {"nosuid", "nodev", "noexec"}.issubset(opts):
            return False
    return True


def _has_hardening_options(
    inspect_obj: Mapping[str, object],
    seccomp_path: str,
    *,
    expected_mcs: str,
    is_relay: bool,
) -> bool:
    host_cfg = inspect_obj.get("HostConfig")
    if not isinstance(host_cfg, Mapping):
        return False
    sec_opts = host_cfg.get("SecurityOpt")
    ulimits = host_cfg.get("Ulimits")
    cap_drop = host_cfg.get("CapDrop")
    if any(not isinstance(seq, Sequence) or isinstance(seq, (str, bytes)) for seq in (sec_opts, ulimits, cap_drop)):
        return False
    sec_ok = (
        "no-new-privileges" in sec_opts
        and f"seccomp={seccomp_path}" in sec_opts
        and f"label=level:{expected_mcs}" in sec_opts
        and "ALL" in cap_drop
    )
    core_ok = any(
        isinstance(entry, Mapping)
        and entry.get("Name") == "RLIMIT_CORE"
        and type(entry.get("Soft")) is int
        and type(entry.get("Hard")) is int
        and entry.get("Soft") == 0
        and entry.get("Hard") == 0
        for entry in ulimits
    )
    if not (sec_ok and core_ok):
        return False
    if not is_relay:
        return True
    return (
        host_cfg.get("ReadonlyRootfs") is True
        and host_cfg.get("IpcMode") == "private"
        and host_cfg.get("PidMode") == "private"
        and host_cfg.get("CgroupnsMode") == "private"
        and _relay_mounts_hardened(inspect_obj)
    )


# Independent stdlib-only verifier (deliberately not imported from oc_remote.session
# so VM acceptance does not share verification bugs with the code under test).
def _agent_env_ok(env_list: object, *, expect_claude: bool) -> bool:
    if not isinstance(env_list, Sequence) or isinstance(env_list, (str, bytes)):
        return False
    seen: dict[str, str] = {}
    for item in env_list:
        if not isinstance(item, str):
            return False
        key, sep, val = item.partition("=")
        if not sep or not key or key in seen:
            return False
        seen[key] = val
        if expect_claude and key == "CLAUDE_CONFIG_DIR" and val == _CLAUDE_EMPTY_CFG_DEST:
            continue
        if (not expect_claude and key == "OPENCODE_CLAUDE_PATH") or any(
            key.startswith(pref) for pref in _FORBIDDEN_ENV_PREFIXES
        ):
            return False
        expected_val = _AGENT_EXACT_ENV_VALUES.get(key)
        if expected_val is not None and val != expected_val:
            return False
    return not expect_claude or all(seen.get(k) == v for k, v in _CLAUDE_REQUIRED_ENV_VALUES.items())


def _agent_is_credential_free(agent_inspect: Mapping[str, object], *, expect_claude: bool = False) -> bool:
    cfg = agent_inspect.get("Config")
    by_dest = _collect_unique_mounts(agent_inspect.get("Mounts"))
    if not isinstance(cfg, Mapping) or by_dest is None:
        return False
    if not _agent_env_ok(cfg.get("Env", ()), expect_claude=expect_claude):
        return False
    for mount in by_dest.values():
        text = f"{mount.get('Source', '')} {mount.get('Destination', '')}"
        if any(bad in text for bad in _FORBIDDEN_MOUNT_SUBSTRINGS):
            return False
    return True


def _parse_ssh_option_kv(kv: str, found_opts: dict[str, str]) -> bool:
    if "=" not in kv:
        return False
    key, val = kv.split("=", 1)
    k_low = key.strip().lower()
    v_low = val.strip().lower()
    if not k_low or k_low in _FORBIDDEN_SSH_OPTS:
        return False
    if k_low in found_opts and found_opts[k_low] != v_low:
        return False
    found_opts[k_low] = v_low
    return True


def _consume_short_flag_token(
    opts: Sequence[str], idx: int, found_opts: dict[str, str], cfg_vals: list[str],
) -> int | None:
    tok = opts[idx]
    if not tok.startswith("-") or len(tok) < 2 or tok.startswith("--"):
        return None
    pos = 1
    while pos < len(tok):
        flag = tok[pos]
        if flag not in _SAFE_SHORT_FLAGS:
            return None
        if flag in _SHORT_FLAGS_WITH_ARG:
            if pos + 1 < len(tok):
                arg = tok[pos + 1:]
                next_idx = idx + 1
            elif idx + 1 < len(opts):
                arg = opts[idx + 1]
                next_idx = idx + 2
            else:
                return None
            if flag == "F":
                cfg_vals.append(arg)
            elif flag == "o" and not _parse_ssh_option_kv(arg, found_opts):
                return None
            return next_idx
        pos += 1
    return idx + 1


def _verify_shell_attach_argv(argv: Sequence[object]) -> bool:
    str_argv = [str(tok) for tok in argv]
    if len(str_argv) < 3 or os.path.basename(str_argv[0]) != "ssh" or "--" not in str_argv[1:]:
        return False
    end = str_argv.index("--", 1)
    if end + 1 >= len(str_argv):
        return False
    opts = str_argv[1:end]
    found_opts: dict[str, str] = {}
    cfg_vals: list[str] = []
    idx = 0
    while idx < len(opts):
        next_idx = _consume_short_flag_token(opts, idx, found_opts, cfg_vals)
        if next_idx is None:
            return False
        idx = next_idx
    if not cfg_vals or any(val != "/dev/null" for val in cfg_vals):
        return False
    return all(found_opts.get(k) == v for k, v in _REQUIRED_SSH_OPTS.items())


def _extract_prep_contract(
    prep: Mapping[str, object], slot_count: int,
) -> tuple[str, frozenset[int], list[str], list[frozenset[int]], list[str], str]:
    agent_mcs = prep.get("agent_mcs_level")
    relay_mcs = prep.get("relay_mcs_levels")
    ssh_socks = prep.get("remote_ssh_in_socks")
    seccomp_path = prep.get("seccomp_path")
    if (
        not isinstance(agent_mcs, str)
        or not isinstance(seccomp_path, str)
        or not seccomp_path.startswith("/")
        or not isinstance(relay_mcs, Sequence)
        or isinstance(relay_mcs, (str, bytes))
        or not isinstance(ssh_socks, Sequence)
        or isinstance(ssh_socks, (str, bytes))
    ):
        raise HarnessError("malformed prepare-session response")
    if len(relay_mcs) != slot_count or len(ssh_socks) != slot_count:
        raise HarnessError("prepare-session slot count mismatch")
    agent_pair = parse_mcs_pair(agent_mcs)
    relay_pairs = [parse_mcs_pair(lvl) for lvl in relay_mcs]
    if agent_pair is None or any(p is None for p in relay_pairs):
        raise HarnessError("invalid MCS level in prepare-session response")
    all_pairs = [agent_pair, *(p for p in relay_pairs if p is not None)]
    if len(set(all_pairs)) != slot_count + 1:
        raise HarnessError("non-distinct MCS category sets in prepare-session response")
    socks = [str(s) for s in ssh_socks]
    if len(set(socks)) != slot_count or any(
        not isinstance(s, str) or not s.startswith("/") or len(s.encode("utf-8")) > REMOTE_SOCK_MAX for s in ssh_socks
    ):
        raise HarnessError("invalid or oversized remote_ssh_in_socks in prepare-session response")
    return agent_mcs, agent_pair, [str(x) for x in relay_mcs], [p for p in relay_pairs if p is not None], socks, seccomp_path


def verify_security_invariants(
    *,
    preflight: Mapping[str, object],
    prep: Mapping[str, object],
    pre_inspect: Mapping[str, object],
    post_relays: Mapping[str, object],
    agent_inspect: Mapping[str, object],
    slot_count: int,
    with_claude: bool = False,
) -> dict[str, bool]:
    """Verify remote SELinux, normalized MCS, seccomp, RLIMIT_CORE, PortBindings, MAC, and credential invariants."""
    try:
        agent_mcs, agent_pair, relay_mcs, relay_pairs, _socks, seccomp_path = _extract_prep_contract(prep, slot_count)
        distinct_mcs = True
        sockets_ok = preflight.get("setsockcreatecon_ok") is True
    except HarnessError:
        agent_mcs, agent_pair, relay_mcs, relay_pairs, seccomp_path = "", frozenset(), [], [], ""
        distinct_mcs = False
        sockets_ok = False

    pod_info = pre_inspect.get("pod")
    zero_ports = isinstance(pod_info, Mapping) and pod_info.get("PortBindings") == {}

    pre_relays = pre_inspect.get("relays")
    relays_hardened = (
        distinct_mcs
        and isinstance(pre_relays, Sequence)
        and not isinstance(pre_relays, (str, bytes))
        and len(pre_relays) == slot_count
        and all(
            isinstance(r, Mapping)
            and isinstance(r.get("inspect"), Mapping)
            and _has_hardening_options(r["inspect"], seccomp_path, expected_mcs=relay_mcs[idx], is_relay=True)
            for idx, r in enumerate(pre_relays)
        )
    )
    agent_hardened = (
        distinct_mcs
        and _has_hardening_options(agent_inspect, seccomp_path, expected_mcs=agent_mcs, is_relay=False)
        and _label_matches_container_mcs(agent_inspect.get("ProcessLabel"), agent_pair)
    )

    post_list = post_relays.get("relays")
    mac_ok = (
        distinct_mcs
        and isinstance(post_list, Sequence)
        and not isinstance(post_list, (str, bytes))
        and len(post_list) == slot_count
        and all(
            isinstance(r, Mapping)
            and r.get("ready_mac_verified") is True
            and _label_matches_container_mcs(r.get("process_label"), relay_pairs[idx])
            for idx, r in enumerate(post_list)
        )
    )
    return {
        "selinux_enforcing": preflight.get("selinux_enforcing") is True,
        "rootless_podman": preflight.get("rootless_podman") is True,
        "setsockcreatecon_bridge": sockets_ok,
        "distinct_mcs_levels": distinct_mcs,
        "zero_port_bindings": zero_ports,
        "seccomp_and_core0": relays_hardened and agent_hardened,
        "relay_ready_mac": mac_ok,
        "zero_remote_credentials": _agent_is_credential_free(agent_inspect, expect_claude=with_claude),
    }


def _label_matches_container_file_mcs(label: object, expected_pair: frozenset[int]) -> bool:
    if not isinstance(label, str) or not label.startswith(_CONTAINER_FILE_LABEL_PREFIX):
        return False
    return parse_mcs_pair(label[len(_CONTAINER_FILE_LABEL_PREFIX):]) == expected_pair


def _claude_relay_ready_ok(
    brokers: Sequence[Mapping[str, object]],
    pre_inspect: Mapping[str, object],
    post_relays: Mapping[str, object],
    relay_pairs: Sequence[frozenset[int]],
) -> bool:
    claude_indices = [idx for idx, b in enumerate(brokers) if b.get("relay_kind") == "claude_t2c"]
    pre_list = pre_inspect.get("relays")
    post_list = post_relays.get("relays")
    if (
        not claude_indices
        or not isinstance(pre_list, Sequence)
        or isinstance(pre_list, (str, bytes))
        or not isinstance(post_list, Sequence)
        or isinstance(post_list, (str, bytes))
        or len(pre_list) != len(brokers)
        or len(post_list) != len(brokers)
    ):
        return False
    for idx in claude_indices:
        pre_item = pre_list[idx]
        post_item = post_list[idx]
        if not isinstance(pre_item, Mapping) or not isinstance(post_item, Mapping):
            return False
        insp = pre_item.get("inspect")
        cfg = insp.get("Config") if isinstance(insp, Mapping) else None
        cmd = cfg.get("Cmd") if isinstance(cfg, Mapping) else None
        if (
            not isinstance(cmd, Sequence)
            or isinstance(cmd, (str, bytes))
            or list(cmd[:3]) != ["python3", "-B", "/source/t2c_relay.py"]
            or post_item.get("ready_mac_verified") is not True
            or not _label_matches_container_mcs(post_item.get("process_label"), relay_pairs[idx])
        ):
            return False
    return True


def _local_claude_shim_sha256(shim_path: Path | None = None) -> str:
    """Hash local trusted oc_claude/t2c_shim.py once resolving ancestor symlinks while enforcing O_NOFOLLOW on leaf."""
    target = (
        Path(__file__).resolve().parents[2] / "oc_claude" / "t2c_shim.py"
        if shim_path is None
        else shim_path.parent.resolve() / shim_path.name
    )
    try:
        fd = os.open(target, _OPEN_REG)
    except OSError as exc:
        raise HarnessError(f"cannot open local claude shim for digest verification: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise HarnessError("local claude shim is not a regular file")
        digest = hashlib.sha256()
        with os.fdopen(fd, "rb", closefd=False) as fh:
            while chunk := fh.read(65536):
                digest.update(chunk)
    finally:
        os.close(fd)
    return digest.hexdigest()


def _claude_mounts_match(mounts: object) -> bool:
    by_dest = _collect_unique_mounts(mounts)
    if by_dest is None or not set(_CLAUDE_CUSTODY_MODES).issubset(by_dest):
        return False
    for dest in _CLAUDE_CUSTODY_MODES:
        mount = by_dest[dest]
        opts = mount.get("Options")
        if mount.get("RW") is not False or not isinstance(opts, Sequence) or isinstance(opts, (str, bytes)):
            return False
        opt_set = set(opts)
        if not {"nosuid", "nodev"}.issubset(opt_set):
            return False
        if (dest == _CLAUDE_SHIM_DEST) == ("noexec" in opt_set):
            return False
    return True


def _claude_agent_custody_ok(
    agent_inspect: Mapping[str, object],
    agent_resp: Mapping[str, object],
    agent_pair: frozenset[int],
    relay_pairs: Sequence[frozenset[int]],
    *,
    expected_shim_sha256: str,
) -> bool:
    if agent_pair in relay_pairs or not _claude_mounts_match(agent_inspect.get("Mounts")):
        return False
    shim_sha = agent_resp.get("claude_shim_sha256")
    labels = agent_resp.get("claude_mount_labels")
    custody = agent_resp.get("claude_custody")
    if (
        agent_resp.get("claude_empty_config_empty") is not True
        or not isinstance(expected_shim_sha256, str)
        or not _HEX64_RE.fullmatch(expected_shim_sha256)
        or not isinstance(shim_sha, str)
        or not hmac.compare_digest(shim_sha, expected_shim_sha256)
        or not isinstance(labels, Mapping)
        or not isinstance(custody, Mapping)
    ):
        return False
    expected_uid = custody.get("uid")
    modes = custody.get("modes")
    if (
        type(expected_uid) is not int
        or expected_uid <= 0
        or not isinstance(modes, Mapping)
        or set(labels) != set(_CLAUDE_CUSTODY_MODES)
        or set(modes) != set(_CLAUDE_CUSTODY_MODES)
    ):
        return False
    return all(
        _label_matches_container_file_mcs(labels.get(dest), agent_pair)
        and type(modes.get(dest)) is int
        and modes.get(dest) == mode
        for dest, mode in _CLAUDE_CUSTODY_MODES.items()
    )


def _claude_zero_remote_creds_ok(agent_inspect: Mapping[str, object]) -> bool:
    return _agent_is_credential_free(agent_inspect, expect_claude=True)


def verify_acceptance_receipt(
    receipt: Mapping[str, object],
    *,
    with_transfer: bool = False,
    with_claude: bool = False,
) -> None:
    """Fail-closed verifier for a completed Tier 2 remote-SSH acceptance receipt."""
    if receipt.get("schema") != RECEIPT_SCHEMA or receipt.get("passed") is not True:
        raise HarnessError("acceptance receipt did not pass")
    checks = receipt.get("checks")
    if not isinstance(checks, Mapping):
        raise HarnessError("acceptance receipt missing checks map")
    required = (
        _REQUIRED_CHECKS
        | (_TRANSFER_CHECKS if with_transfer else frozenset())
        | (_CLAUDE_T2C_CHECKS if with_claude else frozenset())
    )
    missing_or_false = sorted(name for name in required if checks.get(name) is not True)
    if missing_or_false:
        raise HarnessError(f"acceptance checks failed: {', '.join(missing_or_false)}")


def _require_claude_hooks(hooks: RemoteRuntimeHooks) -> None:
    if (
        hooks.invoke_claude_tool_round_trip is None
        or hooks.verify_claude_tunnel_cut_hold is None
        or hooks.verify_claude_competing_cred_refused is None
    ):
        raise HarnessError("with_claude requires Claude T2c acceptance hooks")


def _run_claude_pre_cut_checks(
    *,
    hooks: RemoteRuntimeHooks,
    brokers: Sequence[Mapping[str, object]],
    control: object,
    pre_inspect: Mapping[str, object],
    post_relays: Mapping[str, object],
    agent_resp: Mapping[str, object],
    agent_inspect: Mapping[str, object],
    agent_pair: frozenset[int],
    relay_pairs: Sequence[frozenset[int]],
    expected_shim_sha256: str,
) -> dict[str, bool]:
    assert hooks.invoke_claude_tool_round_trip is not None
    rt = hooks.invoke_claude_tool_round_trip(control)
    return {
        "claude_t2c_relay_ready": _claude_relay_ready_ok(brokers, pre_inspect, post_relays, relay_pairs),
        "claude_t2c_agent_claude_custody": _claude_agent_custody_ok(
            agent_inspect, agent_resp, agent_pair, relay_pairs, expected_shim_sha256=expected_shim_sha256,
        ),
        "claude_t2c_tool_round_trip": (
            rt.get("ok") is True
            and rt.get("fake_claude") is True
            and rt.get("sandbox_executed") is True
            and rt.get("live_credentials_used") is False
        ),
        "claude_t2c_zero_remote_creds": _claude_zero_remote_creds_ok(agent_inspect),
    }


def _run_claude_post_cut_checks(
    config: AcceptanceConfig,
    identity: EphemeralSshIdentity,
    hooks: RemoteRuntimeHooks,
    brokers: Sequence[Mapping[str, object]],
) -> dict[str, bool]:
    assert hooks.verify_claude_tunnel_cut_hold is not None
    assert hooks.verify_claude_competing_cred_refused is not None
    hold = hooks.verify_claude_tunnel_cut_hold(brokers)
    comp = hooks.verify_claude_competing_cred_refused(identity, config.instance)
    return {
        "claude_t2c_tunnel_cut_revoked_and_held": (
            hold.get("revoked") is True
            and hold.get("fake_claude_stopped") is True
            and hold.get("hold_reason") == "ambiguous_send_hold"
        ),
        "claude_t2c_competing_cred_refused": (
            comp.get("refused") is True
            and comp.get("error_code") == "competing_claude_credentials"
        ),
    }


def _run_transfer_checks(
    config: AcceptanceConfig,
    identity: EphemeralSshIdentity,
    hooks: RemoteRuntimeHooks,
) -> dict[str, bool]:
    if hooks.pull_patch is None or hooks.pull_files is None:
        raise HarnessError("with_transfer requires pull_patch and pull_files hooks")
    patch_res = hooks.pull_patch(identity, config.instance)
    files_res = hooks.pull_files(identity, config.instance)
    return {
        "pull_patch_hostile_git": patch_res.get("hostile_git_config_safe") is True,
        "pull_patch_untracked_reported": bool(patch_res.get("untracked_files")),
        "pull_files_rejected_git": files_res.get("rejected_dot_git") is True,
    }


def _build_socket_forwards(brokers: Sequence[Mapping[str, object]], remote_socks: Sequence[str]) -> list[tuple[str, str]]:
    forwards: list[tuple[str, str]] = []
    for k, broker in enumerate(brokers):
        local_sock = broker.get("socket_path")
        if not isinstance(local_sock, str) or not local_sock.startswith("/"):
            raise HarnessError(f"broker {k} missing valid local socket_path")
        forwards.append((remote_socks[k], local_sock))
    return forwards


def _verify_phase_a_and_b(
    *,
    pre_inspect: Mapping[str, object],
    post_relays: Mapping[str, object] | None,
    relay_mcs: Sequence[str],
    relay_pairs: Sequence[frozenset[int]],
    seccomp_path: str,
) -> None:
    slot_count = len(relay_mcs)
    pod_info = pre_inspect.get("pod")
    pre_relays = pre_inspect.get("relays")
    if (
        not isinstance(pod_info, Mapping)
        or pod_info.get("PortBindings") != {}
        or not isinstance(pre_relays, Sequence)
        or isinstance(pre_relays, (str, bytes))
        or len(pre_relays) != slot_count
        or not all(
            isinstance(r, Mapping)
            and isinstance(r.get("inspect"), Mapping)
            and _has_hardening_options(r["inspect"], seccomp_path, expected_mcs=relay_mcs[i], is_relay=True)
            for i, r in enumerate(pre_relays)
        )
    ):
        raise HarnessError("Phase A pre-start relay/pod verification failed")
    if post_relays is None:
        return
    post_list = post_relays.get("relays")
    if (
        not isinstance(post_list, Sequence)
        or isinstance(post_list, (str, bytes))
        or len(post_list) != slot_count
        or not all(
            isinstance(r, Mapping)
            and r.get("ready_mac_verified") is True
            and _label_matches_container_mcs(r.get("process_label"), relay_pairs[i])
            for i, r in enumerate(post_list)
        )
    ):
        raise HarnessError("Phase B post-start relay MAC/SELinux verification failed")


def run_remote_acceptance_sequence(
    config: AcceptanceConfig,
    identity: EphemeralSshIdentity,
    hooks: RemoteRuntimeHooks,
) -> dict[str, object]:
    """Execute Phases 1-4 in strict Phase A -> Phase B -> Phase C order and verify the receipt."""
    require_execution_approved()
    if not _INSTANCE_RE.fullmatch(config.instance):
        raise HarnessError("invalid instance name")
    expected_shim_sha = ""
    if config.with_claude:
        _require_claude_hooks(hooks)
        expected_shim_sha = (
            _local_claude_shim_sha256()
            if config.expected_claude_shim_sha256 is None
            else config.expected_claude_shim_sha256
        )

    brokers: Sequence[Mapping[str, object]] = ()
    control: object | None = None
    tunnel: object | None = None
    slots_revoked = False
    try:
        preflight = hooks.preflight(identity)
        if not (
            preflight.get("selinux_enforcing") is True
            and preflight.get("rootless_podman") is True
            and preflight.get("setsockcreatecon_ok") is True
        ):
            raise HarnessError("remote preflight invariants failed before session start")
        brokers = hooks.start_local_brokers()
        slot_count = len(brokers)
        if slot_count < 2:
            raise HarnessError("multi-provider acceptance requires at least 2 local broker slots")

        control = hooks.open_control(identity)
        prep = hooks.control_call(control, "prepare-session", {"instance": config.instance, "slot_count": slot_count})
        _amcs, agent_pair, relay_mcs, relay_pairs, remote_socks, seccomp_path = _extract_prep_contract(prep, slot_count)
        forwards = _build_socket_forwards(brokers, remote_socks)
        tunnel = hooks.start_tunnel(identity, forwards)

        hooks.control_call(control, "bind-bridges-and-create-relays", {"slots": list(brokers)})
        pre_inspect = hooks.control_call(control, "inspect-relays-prestart", {})
        _verify_phase_a_and_b(
            pre_inspect=pre_inspect, post_relays=None, relay_mcs=relay_mcs, relay_pairs=relay_pairs, seccomp_path=seccomp_path,
        )

        post_relays = hooks.control_call(control, "start-relays-and-verify", {})
        _verify_phase_a_and_b(
            pre_inspect=pre_inspect, post_relays=post_relays, relay_mcs=relay_mcs, relay_pairs=relay_pairs, seccomp_path=seccomp_path,
        )

        agent_resp = hooks.control_call(control, "start-agent-and-activate-grants", {"instance": config.instance})
        agent_inspect = agent_resp.get("agent_inspect")
        if not isinstance(agent_inspect, Mapping):
            raise HarnessError("missing agent_inspect in start-agent-and-activate-grants response")

        checks = verify_security_invariants(
            preflight=preflight,
            prep=prep,
            pre_inspect=pre_inspect,
            post_relays=post_relays,
            agent_inspect=agent_inspect,
            slot_count=slot_count,
            with_claude=config.with_claude,
        )
        checks["non22_known_hosts"] = identity.host_key_alias == f"[127.0.0.1]:{identity.ssh_port}"

        prompt_res = hooks.invoke_prompt(control, "list-models")
        checks["multi_provider_models"] = len(set(prompt_res.get("providers", ()))) >= 2 and prompt_res.get("ok") is True

        tool_res = hooks.invoke_tool_round_trip(control)
        checks["tool_round_trip"] = tool_res.get("sandbox_executed") is True and tool_res.get("ok") is True

        if config.with_claude:
            checks.update(
                _run_claude_pre_cut_checks(
                    hooks=hooks,
                    brokers=brokers,
                    control=control,
                    pre_inspect=pre_inspect,
                    post_relays=post_relays,
                    agent_resp=agent_resp,
                    agent_inspect=agent_inspect,
                    agent_pair=agent_pair,
                    relay_pairs=relay_pairs,
                    expected_shim_sha256=expected_shim_sha,
                )
            )

        hooks.cut_tunnel(tunnel)
        tunnel = None
        revoked_ok = hooks.revoke_local_slots(brokers)
        slots_revoked = True
        checks["tunnel_cut_revoked_local"] = revoked_ok is True
        post_cut = hooks.invoke_prompt(control, "after-cut")
        checks["tunnel_cut_stopped_remote"] = post_cut.get("ok") is False

        if config.with_claude:
            checks.update(_run_claude_post_cut_checks(config, identity, hooks, brokers))

        listed = hooks.list_instances(identity)
        checks["list_rediscovery"] = any(
            isinstance(item, Mapping) and item.get("instance") == config.instance for item in listed.get("instances", ())
        )

        attach_res = hooks.attach_shell(identity, config.instance)
        attach_argv = attach_res.get("ssh_argv", ())
        checks["shell_attach_no_forwards"] = (
            attach_res.get("ok") is True
            and isinstance(attach_argv, Sequence)
            and not isinstance(attach_argv, (str, bytes))
            and _verify_shell_attach_argv(attach_argv)
        )

        if config.with_transfer:
            checks.update(_run_transfer_checks(config, identity, hooks))

        del_keep = hooks.delete_instance(identity, config.instance, False)
        checks["delete_preserved_workspace"] = (
            del_keep.get("removed") is True and del_keep.get("workspace_purged") is False
        )
        del_purge = hooks.delete_instance(identity, config.instance, True)
        checks["delete_purged_workspace"] = (
            del_purge.get("removed") is True and del_purge.get("workspace_purged") is True
        )
        receipt: dict[str, object] = {
            "schema": RECEIPT_SCHEMA,
            "instance": config.instance,
            "ssh_port": identity.ssh_port,
            "host_key_alias": identity.host_key_alias,
            "with_transfer": config.with_transfer,
            "with_claude": config.with_claude,
            "passed": all(checks.values()),
            "checks": checks,
        }
        verify_acceptance_receipt(receipt, with_transfer=config.with_transfer, with_claude=config.with_claude)
        return receipt
    finally:
        cleanup_errors: list[BaseException] = []
        steps: list[tuple[Callable[..., object], object]] = []
        if brokers and not slots_revoked:
            steps.append((hooks.revoke_local_slots, brokers))
        if tunnel is not None:
            steps.append((hooks.cut_tunnel, tunnel))
        if control is not None:
            steps.append((hooks.close_control, control))
        for fn, arg in steps:
            try:
                fn(arg)
            except BaseException as exc:
                cleanup_errors.append(exc)
        if cleanup_errors and sys.exc_info()[0] is None:
            raise cleanup_errors[0]


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for the locked remote-SSH VM acceptance harness."""
    parser = argparse.ArgumentParser(description="Locked Tier 2 Fedora SELinux-Enforcing remote-SSH VM harness")
    parser.add_argument("--image-dir", type=Path, required=True)
    parser.add_argument("--image-name", required=True)
    parser.add_argument("--image-sha256", required=True)
    parser.add_argument("--out-root", type=Path, required=True)
    parser.add_argument("--instance", default="vmtest")
    parser.add_argument("--ssh-user", default="tester")
    parser.add_argument("--ssh-port", type=int, default=2222)
    parser.add_argument("--with-transfer", action="store_true")
    parser.add_argument("--with-claude", action="store_true")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point; refuses to touch disk or launch QEMU while locked."""
    args = parse_args(argv)
    try:
        require_execution_approved()
        validate_out_root(args.out_root)
        verify_held_image(args.image_dir, image_name=args.image_name, expected_sha256=args.image_sha256)
    except HarnessError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print("error: unlocked live QEMU runner requires an explicit execution binding", file=sys.stderr)
    return 3


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
