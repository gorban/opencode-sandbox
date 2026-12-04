"""Hardened Podman container and build launch argument builders for PRD L1a Slice 1."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import posixpath
import re
import secrets
import subprocess
from typing import Sequence

RELAY_NETWORK_ARG = "--network=pasta:-T,none,-U,none,--no-map-gw,--map-guest-addr,none"
SANDBOX_NETWORK_ARG = "--network=none"
RELAY_EGRESS_MOUNT_TARGET = "/run/egress"
RELAY_CTRL_MOUNT_TARGET = "/run/egress-ctrl"
RELAY_NONCE_MOUNT_TARGET = "/run/egress-nonce"
ROUTER_TUN_MOUNT_TARGET = "/run/egress-tun"
SPLICER_SOCK_MOUNT_TARGET = "/run/egress-splice"
SPLICER_NONCE_MOUNT_TARGET = "/run/egress-splice-nonce"
ROUTER_PING_GROUP_RANGE = "0 65534"
ALLOWED_SANDBOX_MOUNT_OPTIONS: frozenset[str] = frozenset({"ro", "rw", "noexec", "nosuid", "nodev"})
PROTECTED_SANDBOX_DESTINATIONS: tuple[str, ...] = (
    RELAY_EGRESS_MOUNT_TARGET,
    RELAY_CTRL_MOUNT_TARGET,
    RELAY_NONCE_MOUNT_TARGET,
    ROUTER_TUN_MOUNT_TARGET,
    SPLICER_SOCK_MOUNT_TARGET,
    SPLICER_NONCE_MOUNT_TARGET,
    "/proc",
    "/sys",
    "/dev",
    "/etc",
    "/run/secrets",
)

_DEFAULT_PODMAN_CMD: tuple[str, ...] = ("podman",)
_LABEL_LEVEL_OPT = "--security-opt=label=level:"
_SECCOMP_OPT = "--security-opt=seccomp="
_SECCOMP_LABEL = "seccomp_profile"
_NAME_FLAG = "--name"
_READ_ONLY_FLAG = "--read-only"
_VOL_RW_Z = "rw,Z"
_VOL_RO_Z = "ro,Z"
_CAP_DROP_ALL = "--cap-drop=ALL"
_NO_NEW_PRIVS = "--security-opt=no-new-privileges"
_MCS_RE = re.compile(r"^s0:c(\d+),c(\d+)$")
_CONTAINER_ID_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_MAX_MCS_CAT = 1023


def validate_mcs_level(mcs_level: str) -> str:
    """Validate an explicit per-instance SELinux MCS pair s0:cX,cY (distinct, 0..1023)."""
    match = _MCS_RE.match(mcs_level)
    if match is None:
        raise ValueError(f"invalid SELinux MCS level: {mcs_level!r}")
    c1, c2 = int(match.group(1)), int(match.group(2))
    if c1 == c2 or c1 > _MAX_MCS_CAT or c2 > _MAX_MCS_CAT:
        raise ValueError(f"invalid SELinux MCS categories: {mcs_level!r}")
    low, high = (c1, c2) if c1 < c2 else (c2, c1)
    return f"s0:c{low},c{high}"


def allocate_mcs_pair(c1: int | None = None, c2: int | None = None) -> str:
    """Allocate or validate a distinct per-instance SELinux MCS category pair s0:cX,cY."""
    if c1 is None and c2 is None:
        first = secrets.randbelow(_MAX_MCS_CAT + 1)
        second = secrets.randbelow(_MAX_MCS_CAT)
        if second >= first:
            second += 1
        return validate_mcs_level(f"s0:c{first},c{second}")
    if c1 is None or c2 is None:
        raise ValueError("c1 and c2 must both be provided or both omitted")
    return validate_mcs_level(f"s0:c{c1},c{c2}")


def write_launch_nonce(nonce_dir: Path, filename: str = "control.nonce") -> str:
    """Create 0700 nonce_dir and atomically write a 256-bit hex launch nonce (mode 0400)."""
    if not filename or "/" in filename or filename in (".", ".."):
        raise ValueError("nonce filename must be a single segment")
    nonce_dir.mkdir(parents=True, exist_ok=True)
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    dir_fd = os.open(os.fspath(nonce_dir), dir_flags)
    try:
        st = os.fstat(dir_fd)
        if st.st_uid != os.getuid():
            raise PermissionError("nonce_dir owner uid mismatch")
        os.fchmod(dir_fd, 0o700)
        nonce = secrets.token_hex(32)
        tmp_name = f".{filename}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(tmp_name, flags, 0o400, dir_fd=dir_fd)
        try:
            os.fchmod(fd, 0o400)
            os.write(fd, (nonce + "\n").encode("ascii"))
            os.fsync(fd)
        except BaseException:
            os.close(fd)
            os.unlink(tmp_name, dir_fd=dir_fd)
            raise
        os.close(fd)
        os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        return nonce
    finally:
        os.close(dir_fd)


def _validate_container_name(name: str, label: str = "container name") -> str:
    if not _SAFE_NAME_RE.match(name):
        raise ValueError(f"invalid {label}: {name!r}")
    return name


def _validate_non_option_token(value: str, label: str) -> str:
    if not value or value.startswith("-") or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in value):
        raise ValueError(f"invalid {label}: {value!r}")
    return value


def _validate_env_or_build_pairs(pairs: tuple[tuple[str, str], ...], label: str) -> None:
    for key, val in pairs:
        _validate_non_option_token(key, f"{label} key")
        if "=" in key or any(ord(c) < 0x20 or ord(c) == 0x7F for c in val):
            raise ValueError(f"invalid {label} entry: {key!r}")


@dataclass(frozen=True)
class SandboxMount:
    """Typed, validated extra bind mount for a --network=none sandbox container."""

    source: Path
    destination: Path
    options: frozenset[str] = frozenset({"ro"})

    def __post_init__(self) -> None:
        if not isinstance(self.source, Path) or not isinstance(self.destination, Path):
            raise ValueError("SandboxMount source and destination must be Path instances")
        _validate_abs_path(self.source, "mount source")
        _validate_abs_path(self.destination, "mount destination")
        if ".." in self.source.parts or ".." in self.destination.parts:
            raise ValueError("SandboxMount paths cannot contain '..' segments")
        if not isinstance(self.options, frozenset) or not self.options:
            raise ValueError("SandboxMount options must be a non-empty frozenset")
        if not self.options.issubset(ALLOWED_SANDBOX_MOUNT_OPTIONS):
            raise ValueError(f"unsafe SandboxMount options: {sorted(self.options)}")
        if ("ro" in self.options) == ("rw" in self.options):
            raise ValueError("SandboxMount options must specify exactly one of 'ro' or 'rw'")


def _norm_abs_posix(path_str: str) -> str:
    norm = posixpath.normpath(path_str)
    while norm.startswith("//"):
        norm = norm[1:]
    return norm


def _paths_overlap(path_a: str, path_b: str) -> bool:
    if path_a == path_b or path_a == "/" or path_b == "/":
        return True
    return path_a.startswith(path_b + "/") or path_b.startswith(path_a + "/")


def _resolve_trusted_mount_source(source: Path, expected_uid: int) -> str:
    src_str = os.fspath(source)
    lstat_res = os.lstat(src_str)
    if lstat_res.st_uid != expected_uid:
        raise PermissionError(f"untrusted mount source owner uid {lstat_res.st_uid} != {expected_uid}: {src_str}")
    resolved = _norm_abs_posix(os.path.realpath(src_str))
    if ":" in resolved or "," in resolved or any(ord(c) < 0x20 or ord(c) == 0x7F for c in resolved):
        raise ValueError(f"invalid resolved mount source: {resolved!r}")
    if resolved == "/":
        raise ValueError("sandbox mount source cannot resolve to filesystem root")
    st = os.stat(resolved)
    if st.st_uid != expected_uid:
        raise PermissionError(f"untrusted mount source owner uid {st.st_uid} != {expected_uid}: {resolved}")
    return resolved


def _render_validated_sandbox_mounts(
    extra_mounts: tuple[SandboxMount, ...],
    mandatory_protected: tuple[Path, ...],
    extra_protected: tuple[Path, ...],
    expected_uid: int,
) -> list[str]:
    protected_norm: list[str] = []
    for p in (*mandatory_protected, *extra_protected):
        raw_p = _validate_abs_path(p, "protected_source")
        protected_norm.append(_norm_abs_posix(raw_p))
        protected_norm.append(_norm_abs_posix(os.path.realpath(raw_p)))
    rendered: list[str] = []
    for mount in extra_mounts:
        if not isinstance(mount, SandboxMount):
            raise ValueError("sandbox extra_mounts entries must be SandboxMount instances")
        src_resolved = _resolve_trusted_mount_source(mount.source, expected_uid)
        dst_norm = _norm_abs_posix(os.fspath(mount.destination))
        if any(_paths_overlap(dst_norm, t) for t in PROTECTED_SANDBOX_DESTINATIONS):
            raise ValueError(f"sandbox mount destination targets protected path: {dst_norm!r}")
        if any(_paths_overlap(src_resolved, p) for p in protected_norm):
            raise ValueError(f"sandbox mount source overlaps protected host path: {src_resolved!r}")
        opts = ",".join(sorted(mount.options))
        rendered.append(f"{src_resolved}:{dst_norm}:{opts}")
    return rendered


def _validate_abs_path(path: Path, label: str) -> str:
    text = os.fspath(path)
    if not path.is_absolute() or ":" in text or "," in text or any(ord(c) < 0x20 or ord(c) == 0x7F for c in text):
        raise ValueError(f"{label} must be an absolute path without ':', ',' or control chars: {text!r}")
    return text


@dataclass(frozen=True)
class EgressLaunchState:
    """Authoritative per-instance launch custody shared between relay and sandbox containers."""

    mcs_level: str
    seccomp_profile: Path
    egress_dir: Path
    ctrl_dir: Path
    nonce_dir: Path

    def __post_init__(self) -> None:
        normalized_mcs = validate_mcs_level(self.mcs_level)
        object.__setattr__(self, "mcs_level", normalized_mcs)
        seccomp = _validate_abs_path(self.seccomp_profile, _SECCOMP_LABEL)
        egress = _validate_abs_path(self.egress_dir, "egress_dir")
        ctrl = _validate_abs_path(self.ctrl_dir, "ctrl_dir")
        nonce = _validate_abs_path(self.nonce_dir, "nonce_dir")
        resolved_dirs = [_norm_abs_posix(os.path.realpath(p)) for p in (egress, ctrl, nonce)]
        if any(d == "/" for d in resolved_dirs):
            raise ValueError("egress_dir, ctrl_dir, and nonce_dir cannot resolve to filesystem root")
        if (
            _paths_overlap(resolved_dirs[0], resolved_dirs[1])
            or _paths_overlap(resolved_dirs[0], resolved_dirs[2])
            or _paths_overlap(resolved_dirs[1], resolved_dirs[2])
        ):
            raise ValueError("egress_dir, ctrl_dir, and nonce_dir must resolve to non-overlapping paths")
        resolved_seccomp = _norm_abs_posix(os.path.realpath(seccomp))
        if resolved_seccomp == "/" or any(_paths_overlap(resolved_seccomp, d) for d in resolved_dirs):
            raise ValueError("seccomp_profile must not resolve to '/' or overlap egress, ctrl, or nonce directories")

    def mandatory_protected_sources(self) -> tuple[Path, ...]:
        """Authoritative host paths intrinsically excluded from sandbox extra_mounts."""
        return (self.egress_dir, self.ctrl_dir, self.nonce_dir, self.seccomp_profile)


@dataclass(frozen=True)
class RelayContainerSpec:
    """Validated launch specification for the confined Placement 4-D relay container."""

    name: str
    image: str
    launch: EgressLaunchState
    command: tuple[str, ...]
    podman_cmd: tuple[str, ...] = _DEFAULT_PODMAN_CMD


def build_relay_podman_args(spec: RelayContainerSpec) -> list[str]:
    """Build hardened Podman run argv for the confined Placement 4-D relay container."""
    name = _validate_container_name(spec.name)
    image = _validate_non_option_token(spec.image, "relay image")
    if not isinstance(spec.launch, EgressLaunchState):
        raise ValueError("relay spec.launch must be an EgressLaunchState instance")
    if not spec.command:
        raise ValueError("relay spec requires non-empty command")
    seccomp = os.fspath(spec.launch.seccomp_profile)
    egress = os.fspath(spec.launch.egress_dir)
    ctrl = os.fspath(spec.launch.ctrl_dir)
    nonce = os.fspath(spec.launch.nonce_dir)
    return [
        *spec.podman_cmd,
        "run",
        "-d",
        _NAME_FLAG,
        name,
        _READ_ONLY_FLAG,
        _CAP_DROP_ALL,
        _NO_NEW_PRIVS,
        f"{_LABEL_LEVEL_OPT}{spec.launch.mcs_level}",
        f"{_SECCOMP_OPT}{seccomp}",
        RELAY_NETWORK_ARG,
        "-v",
        f"{egress}:{RELAY_EGRESS_MOUNT_TARGET}:{_VOL_RW_Z}",
        "-v",
        f"{ctrl}:{RELAY_CTRL_MOUNT_TARGET}:{_VOL_RW_Z}",
        "-v",
        f"{nonce}:{RELAY_NONCE_MOUNT_TARGET}:{_VOL_RO_Z}",
        image,
        *spec.command,
    ]


def _validate_non_overlapping_paths(items: Sequence[tuple[str, Path]]) -> None:
    resolved: list[tuple[str, str]] = []
    for label, path in items:
        raw = _validate_abs_path(path, label)
        real = _norm_abs_posix(os.path.realpath(raw))
        if real == "/":
            raise ValueError(f"{label} cannot resolve to filesystem root")
        for other_label, other_real in resolved:
            if _paths_overlap(real, other_real):
                raise ValueError(f"{label} and {other_label} must resolve to non-overlapping paths")
        resolved.append((label, real))


@dataclass(frozen=True)
class Slice2LaunchState:
    """Authoritative Slice 2 launch custody with distinct router_mcs != pod_mcs isolation."""

    router_mcs: str
    pod_mcs: str
    seccomp_profile: Path
    ctrl_dir: Path
    tun_dir: Path
    nonce_dir: Path
    splice_dir: Path
    splice_nonce_dir: Path
    dind_seccomp_profile: Path | None = None

    def __post_init__(self) -> None:
        norm_router = validate_mcs_level(self.router_mcs)
        norm_pod = validate_mcs_level(self.pod_mcs)
        if norm_router == norm_pod:
            raise ValueError("Slice 2 router_mcs and pod_mcs must be distinct SELinux MCS pairs")
        object.__setattr__(self, "router_mcs", norm_router)
        object.__setattr__(self, "pod_mcs", norm_pod)
        items: list[tuple[str, Path]] = [
            (_SECCOMP_LABEL, self.seccomp_profile),
            ("ctrl_dir", self.ctrl_dir),
            ("tun_dir", self.tun_dir),
            ("nonce_dir", self.nonce_dir),
            ("splice_dir", self.splice_dir),
            ("splice_nonce_dir", self.splice_nonce_dir),
        ]
        if self.dind_seccomp_profile is not None:
            items.append(("dind_seccomp_profile", self.dind_seccomp_profile))
        _validate_non_overlapping_paths(items)

    def mandatory_protected_sources(self) -> tuple[Path, ...]:
        """Authoritative Slice 2 host paths intrinsically excluded from untrusted pod mounts."""
        base = (
            self.ctrl_dir,
            self.tun_dir,
            self.nonce_dir,
            self.splice_dir,
            self.splice_nonce_dir,
            self.seccomp_profile,
        )
        if self.dind_seccomp_profile is not None:
            return (*base, self.dind_seccomp_profile)
        return base


@dataclass(frozen=True)
class Slice2RouterContainerSpec:
    """Validated launch specification for the confined Placement 4-D Slice 2 L3/L4 router."""

    name: str
    image: str
    launch: Slice2LaunchState
    command: tuple[str, ...]
    podman_cmd: tuple[str, ...] = _DEFAULT_PODMAN_CMD


def build_slice2_router_podman_args(spec: Slice2RouterContainerSpec) -> list[str]:
    """Build hardened Podman run argv for the confined Placement 4-D Slice 2 L3/L4 router."""
    name = _validate_container_name(spec.name)
    image = _validate_non_option_token(spec.image, "router image")
    if not isinstance(spec.launch, Slice2LaunchState):
        raise ValueError("router spec.launch must be a Slice2LaunchState instance")
    if not spec.command:
        raise ValueError("router spec requires non-empty command")
    launch = spec.launch
    return [
        *spec.podman_cmd,
        "run",
        "-d",
        _NAME_FLAG,
        name,
        _READ_ONLY_FLAG,
        _CAP_DROP_ALL,
        _NO_NEW_PRIVS,
        f"{_LABEL_LEVEL_OPT}{launch.router_mcs}",
        f"{_SECCOMP_OPT}{os.fspath(launch.seccomp_profile)}",
        "--sysctl",
        f"net.ipv4.ping_group_range={ROUTER_PING_GROUP_RANGE}",
        RELAY_NETWORK_ARG,
        "-v",
        f"{os.fspath(launch.ctrl_dir)}:{RELAY_CTRL_MOUNT_TARGET}:{_VOL_RW_Z}",
        "-v",
        f"{os.fspath(launch.tun_dir)}:{ROUTER_TUN_MOUNT_TARGET}:{_VOL_RW_Z}",
        "-v",
        f"{os.fspath(launch.nonce_dir)}:{RELAY_NONCE_MOUNT_TARGET}:{_VOL_RO_Z}",
        image,
        *spec.command,
    ]


@dataclass(frozen=True)
class Slice2SplicerContainerSpec:
    """Validated launch specification for the trusted in-pod loopback splicer container."""

    name: str
    pod_id: str
    image: str
    launch: Slice2LaunchState
    command: tuple[str, ...]
    podman_cmd: tuple[str, ...] = _DEFAULT_PODMAN_CMD


def build_slice2_splicer_podman_args(spec: Slice2SplicerContainerSpec) -> list[str]:
    """Build hardened Podman run argv for the trusted in-pod loopback splicer (pod_mcs only)."""
    name = _validate_container_name(spec.name)
    pod_id = _validate_container_name(spec.pod_id, "pod_id")
    image = _validate_non_option_token(spec.image, "splicer image")
    if not isinstance(spec.launch, Slice2LaunchState):
        raise ValueError("splicer spec.launch must be a Slice2LaunchState instance")
    if not spec.command:
        raise ValueError("splicer spec requires non-empty command")
    launch = spec.launch
    return [
        *spec.podman_cmd,
        "run",
        "-d",
        _NAME_FLAG,
        name,
        "--pod",
        pod_id,
        _READ_ONLY_FLAG,
        _CAP_DROP_ALL,
        _NO_NEW_PRIVS,
        f"{_LABEL_LEVEL_OPT}{launch.pod_mcs}",
        f"{_SECCOMP_OPT}{os.fspath(launch.seccomp_profile)}",
        "-v",
        f"{os.fspath(launch.splice_dir)}:{SPLICER_SOCK_MOUNT_TARGET}:{_VOL_RW_Z}",
        "-v",
        f"{os.fspath(launch.splice_nonce_dir)}:{SPLICER_NONCE_MOUNT_TARGET}:{_VOL_RO_Z}",
        image,
        *spec.command,
    ]


@dataclass(frozen=True)
class SandboxContainerSpec:
    """Validated launch specification for a --network=none sandbox container."""

    name: str
    image: str
    launch: EgressLaunchState
    command: tuple[str, ...]
    podman_cmd: tuple[str, ...] = _DEFAULT_PODMAN_CMD
    extra_mounts: tuple[SandboxMount, ...] = ()
    protected_sources: tuple[Path, ...] = ()
    expected_source_uid: int | None = None
    env: tuple[tuple[str, str], ...] = ()


def build_sandbox_podman_args(spec: SandboxContainerSpec) -> list[str]:
    """Build hardened Podman run argv for a --network=none sandbox (never mounts ctrl/nonce or :Z)."""
    name = _validate_container_name(spec.name)
    image = _validate_non_option_token(spec.image, "sandbox image")
    if not isinstance(spec.launch, EgressLaunchState):
        raise ValueError("sandbox spec.launch must be an EgressLaunchState instance")
    if not spec.command:
        raise ValueError("sandbox spec requires non-empty command")
    seccomp = os.fspath(spec.launch.seccomp_profile)
    egress = os.fspath(spec.launch.egress_dir)
    owner_uid = os.getuid() if spec.expected_source_uid is None else spec.expected_source_uid
    validated_mounts = _render_validated_sandbox_mounts(
        spec.extra_mounts,
        spec.launch.mandatory_protected_sources(),
        spec.protected_sources,
        owner_uid,
    )
    _validate_env_or_build_pairs(spec.env, "env")
    args = [
        *spec.podman_cmd,
        "run",
        _NAME_FLAG,
        name,
        _READ_ONLY_FLAG,
        _CAP_DROP_ALL,
        _NO_NEW_PRIVS,
        f"{_LABEL_LEVEL_OPT}{spec.launch.mcs_level}",
        f"{_SECCOMP_OPT}{seccomp}",
        SANDBOX_NETWORK_ARG,
        # Sandbox mounts egress dir :ro ONLY (never :Z, which would relabel away from relay MCS)
        "-v",
        f"{egress}:{RELAY_EGRESS_MOUNT_TARGET}:ro",
    ]
    for mount in validated_mounts:
        args.extend(["-v", mount])
    for key, val in spec.env:
        args.extend(["-e", f"{key}={val}"])
    args.append(image)
    args.extend(spec.command)
    return args


def build_image_podman_args(
    sandbox_key: str,
    mcs_level: str,
    seccomp_profile: Path,
    context_dir: Path,
    containerfile: Path,
    tag: str,
    podman_cmd: Sequence[str] = _DEFAULT_PODMAN_CMD,
    build_args: tuple[tuple[str, str], ...] = (),
) -> list[str]:
    """Build hardened rootless podman build argv joining a --network=none shim netns."""
    if not sandbox_key or not sandbox_key.startswith("/") or any(c.isspace() for c in sandbox_key):
        raise ValueError("sandbox_key must be an absolute network-namespace path")
    mcs = validate_mcs_level(mcs_level)
    seccomp = _validate_abs_path(seccomp_profile, _SECCOMP_LABEL)
    ctx = _validate_abs_path(context_dir, "context_dir")
    cfile = _validate_abs_path(containerfile, "containerfile")
    safe_tag = _validate_non_option_token(tag, "build tag")
    _validate_env_or_build_pairs(build_args, "build_arg")
    args = [
        *podman_cmd,
        "build",
        "--pull=never",
        f"--network=ns:{sandbox_key}",
        f"{_LABEL_LEVEL_OPT}{mcs}",
        f"{_SECCOMP_OPT}{seccomp}",
        "-f",
        cfile,
        "-t",
        safe_tag,
    ]
    for key, val in build_args:
        args.extend(["--build-arg", f"{key}={val}"])
    args.append(ctx)
    return args


def validate_container_id(container_id: str) -> str:
    """Validate an exact 64-character lowercase hex Podman container ID."""
    if not isinstance(container_id, str) or not _CONTAINER_ID_RE.match(container_id):
        raise ValueError(f"expected 64-hex container ID, got {container_id!r}")
    return container_id


def remove_containers_by_id(
    container_ids: Sequence[str],
    podman_cmd: Sequence[str] = _DEFAULT_PODMAN_CMD,
    runner: object = None,
) -> list[str]:
    """Force-remove containers strictly by validated 64-hex container ID."""
    validated = [validate_container_id(cid) for cid in container_ids]
    if not validated:
        return []
    exec_fn = subprocess.run if runner is None else runner
    cmd = [*podman_cmd, "rm", "-f", "--ignore", *validated]
    exec_fn(cmd, check=True, capture_output=True, text=True)
    return validated
