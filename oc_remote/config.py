"""Strict configuration loader and known_hosts pin verifier for SSH remote hosts."""

from dataclasses import dataclass
import ipaddress
import os
from pathlib import Path
import re
import stat
import subprocess


REMOTE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}\Z", re.ASCII)
INSTANCE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}\Z", re.ASCII)
_USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z", re.ASCII)
_HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z", re.ASCII)
_FORBIDDEN_VALUE_CHARS = frozenset("$`;|&<>'\"\\\0\r\n")
_FORBIDDEN_SSH_PATH_CHARS = frozenset(" \t%'\"\0\r\n")
_MAX_CONFIG_BYTES = 16_384
_MAX_KNOWN_HOSTS_BYTES = 262_144
_MAX_REMOTE_PATH_BYTES = 256
_READ_CHUNK_BYTES = 65_536
_DEFAULT_PODMAN_BIN = "/usr/bin/podman"
_DEFAULT_SSH_KEYGEN_BIN = "/usr/bin/ssh-keygen"
_SYSTEM_PATH = "/usr/bin:/bin"
_ACTIVE_KEY_TYPES = frozenset({
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-rsa",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
})

ALLOWED_KEYS = frozenset({
    "OC_SSH_TARGET",
    "OC_SSH_PORT",
    "OC_SSH_KNOWN_HOSTS",
    "OC_SSH_PODMAN_BIN",
    "OC_SSH_PODMAN_MACHINE",
    "OC_SSH_AGENT_MODE",
    "OC_SSH_KEEPER_BIN",
    "OC_SSH_KEEPER_CONFIG",
})


class RemoteConfigError(ValueError):
    """Raised when a remote SSH configuration or prerequisite fails validation."""


@dataclass(frozen=True)
class RemoteProfile:
    """Validated workstation-only profile for one SSH remote Linux host."""

    profile_key: str
    config_path: Path
    user: str
    host: str
    port: int
    known_hosts_path: Path
    podman_bin: str
    agent_mode: str
    keeper_bin: Path | None
    keeper_config: Path | None


def validate_remote_name(name: str | None) -> str | None:
    """Validate optional named profile label, rejecting traversal and dots."""
    if name is None:
        return None
    if (
        not isinstance(name, str)
        or not REMOTE_NAME_RE.fullmatch(name)
        or ".." in name
        or name.endswith(".")
    ):
        raise RemoteConfigError("Invalid remote profile name")
    return name


def validate_instance_name(instance: str) -> str:
    """Validate an instance label before constructing local or remote names."""
    if not isinstance(instance, str) or not INSTANCE_NAME_RE.fullmatch(instance):
        raise RemoteConfigError("Invalid remote instance name")
    return instance


def _is_under(path: Path, root: Path) -> bool:
    return path == root or path.is_relative_to(root)


def _has_control_or_nul(text: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in text)


_TMP_DIR = Path("/", "tmp")


def _check_ancestor_dir(
    info: os.stat_result,
    *,
    current: Path,
    is_immediate_parent: bool,
) -> None:
    euid = os.geteuid()
    mode = stat.S_IMODE(info.st_mode)
    if not stat.S_ISDIR(info.st_mode):
        raise RemoteConfigError("Trusted path ancestor must be a directory")
    is_sticky_shared = (
        not is_immediate_parent
        and bool(mode & stat.S_ISVTX)
        and (info.st_uid == 0 or (info.st_uid == 65534 and current == _TMP_DIR))
    )
    if info.st_uid not in (0, euid) and not is_sticky_shared:
        raise RemoteConfigError("Trusted path ancestor must be owned by root or the current user")
    if (mode & 0o022) and not is_sticky_shared:
        raise RemoteConfigError("Trusted path ancestor must not be group- or world-writable")


def _walk_components(
    target: Path,
    *,
    forbid_under: Path,
    real_forbid: Path,
    allow_root_symlinks: bool,
) -> None:
    current = Path("/")
    parts = target.parts[1:]
    last_idx = len(parts) - 1
    for index, part in enumerate(parts):
        current = current / part
        try:
            info = os.lstat(current)
        except OSError as exc:
            raise RemoteConfigError(f"Trusted path component unavailable: {current.name}") from exc
        is_last = index == last_idx
        if stat.S_ISLNK(info.st_mode):
            if is_last or not allow_root_symlinks or info.st_uid != 0:
                raise RemoteConfigError("Trusted path must not traverse user-owned or leaf symlinks")
            resolved_dir = Path(os.path.realpath(current))
            _walk_components(
                resolved_dir,
                forbid_under=forbid_under,
                real_forbid=real_forbid,
                allow_root_symlinks=False,
            )
            _check_ancestor_dir(os.lstat(resolved_dir), current=resolved_dir, is_immediate_parent=(index == last_idx - 1))
        elif not is_last:
            _check_ancestor_dir(info, current=current, is_immediate_parent=(index == last_idx - 1))
        resolved = Path(os.path.realpath(current))
        if _is_under(current, forbid_under) or _is_under(resolved, real_forbid):
            raise RemoteConfigError("Trusted path must stay outside the sandbox home")


def walk_trusted_path(path: Path, *, forbid_under: Path) -> Path:
    """Validate path ancestors without following user-owned symlinks or sandbox paths."""
    raw_path = str(path)
    raw_forbid = str(forbid_under)
    if _has_control_or_nul(raw_path) or _has_control_or_nul(raw_forbid):
        raise RemoteConfigError("Trusted path must not contain NUL or control characters")
    if not path.is_absolute() or not forbid_under.is_absolute():
        raise RemoteConfigError("Trusted paths must be absolute")
    if ".." in path.parts or len(path.parts) < 2:
        raise RemoteConfigError("Trusted path must be a clean absolute path")
    real_forbid = Path(os.path.realpath(forbid_under))
    _walk_components(path, forbid_under=forbid_under, real_forbid=real_forbid, allow_root_symlinks=True)
    return Path(os.path.realpath(path))


def _read_bounded_fd(fd: int, max_bytes: int) -> bytes:
    buf = bytearray()
    while True:
        chunk = os.read(fd, min(_READ_CHUNK_BYTES, max_bytes - len(buf) + 1))
        if not chunk:
            return bytes(buf)
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise RemoteConfigError("Trusted file exceeds maximum size")


def _read_regular_owner_only(
    path: Path,
    *,
    max_bytes: int,
    require_exact_mode: int | None = None,
    max_group_other_write: bool = False,
    require_nlink_one: bool = False,
) -> bytes:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise RemoteConfigError("Unable to open trusted configuration file") from exc
    try:
        info = os.fstat(fd)
        mode = stat.S_IMODE(info.st_mode)
        if not stat.S_ISREG(info.st_mode):
            raise RemoteConfigError("Configuration path must be a regular file")
        if info.st_uid != os.geteuid():
            raise RemoteConfigError("Configuration file must be owned by the current user")
        if require_exact_mode is not None and mode != require_exact_mode:
            raise RemoteConfigError(f"Configuration file mode must be {oct(require_exact_mode)}")
        if max_group_other_write and mode & 0o022:
            raise RemoteConfigError("Trusted file must not be group- or world-writable")
        if require_nlink_one and info.st_nlink != 1:
            raise RemoteConfigError("Configuration file must not have hard links")
        if info.st_size > max_bytes:
            raise RemoteConfigError("Trusted file exceeds maximum size")
        return _read_bounded_fd(fd, max_bytes)
    finally:
        os.close(fd)


def _check_executable(path: Path, *, sandbox_root: Path) -> Path:
    phys = walk_trusted_path(path, forbid_under=sandbox_root)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    try:
        fd = os.open(phys, flags)
    except OSError as exc:
        raise RemoteConfigError("Unable to open trusted executable") from exc
    try:
        info = os.fstat(fd)
        mode = stat.S_IMODE(info.st_mode)
        euid = os.geteuid()
        if not stat.S_ISREG(info.st_mode):
            raise RemoteConfigError("Executable path must be a regular file")
        if info.st_uid not in (0, euid):
            raise RemoteConfigError("Executable must be owned by root or the current user")
        if mode & 0o022:
            raise RemoteConfigError("Executable must not be group- or world-writable")
        exec_bit = stat.S_IXUSR if info.st_uid == euid else stat.S_IXOTH
        if not mode & exec_bit:
            raise RemoteConfigError("Executable path is not executable")
    finally:
        os.close(fd)
    return phys


def _expand_user_path(raw: str) -> Path:
    if raw.startswith("~/"):
        return Path.home() / raw[2:]
    if raw.startswith("~"):
        raise RemoteConfigError("Cross-user tilde paths (~user) are not supported")
    return Path(raw)


def _has_forbidden_chars(text: str, forbidden: frozenset[str]) -> bool:
    for ch in text:
        code = ord(ch)
        if ch in forbidden or code < 32 or code >= 127:
            return True
    return False


def parse_plain_kv(
    raw: str,
    *,
    allowed_keys: frozenset[str] = ALLOWED_KEYS,
) -> dict[str, str]:
    """Parse plain KEY=VALUE lines without shell evaluation or duplicates."""
    if "\0" in raw:
        raise RemoteConfigError("Configuration must not contain NUL bytes")
    parsed: dict[str, str] = {}
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" not in line:
            raise RemoteConfigError("Invalid configuration line; expected KEY=VALUE")
        key, value = line.split("=", 1)
        if key not in allowed_keys:
            raise RemoteConfigError(f"Unsupported configuration key: {key.strip()}")
        if key in parsed:
            raise RemoteConfigError(f"Duplicate configuration key: {key}")
        if _has_forbidden_chars(value, _FORBIDDEN_VALUE_CHARS):
            raise RemoteConfigError(f"Disallowed characters in value for {key}")
        parsed[key] = value
    return parsed


def _is_valid_host(host: str) -> bool:
    if not host or len(host) > 253 or host.startswith("-") or "%" in host:
        return False
    try:
        parsed = ipaddress.ip_address(host)
        return not (isinstance(parsed, ipaddress.IPv6Address) and parsed.scope_id is not None)
    except ValueError:
        pass
    labels = host.split(".")
    return all(_HOST_LABEL_RE.fullmatch(label) for label in labels)


def parse_and_validate_target(target: str) -> tuple[str, str]:
    """Parse strict ASCII user@host target, normalizing DNS/IPv6 host to lowercase."""
    if target.count("@") != 1:
        raise RemoteConfigError("OC_SSH_TARGET must have the form user@host")
    user, host = target.split("@", 1)
    if not _USER_RE.fullmatch(user):
        raise RemoteConfigError("Invalid SSH username in OC_SSH_TARGET")
    if not _is_valid_host(host):
        raise RemoteConfigError("Invalid SSH hostname or IP in OC_SSH_TARGET")
    return user, host.lower()


def parse_port(raw: str) -> int:
    """Parse strict ASCII decimal TCP port in 1..65535."""
    if not raw.isascii() or not raw.isdecimal():
        raise RemoteConfigError("OC_SSH_PORT must be an integer in 1..65535")
    port = int(raw)
    if not 1 <= port <= 65535:
        raise RemoteConfigError("OC_SSH_PORT must be in 1..65535")
    return port


def validate_ssh_option_path(path: Path) -> Path:
    """Ensure a path passed to OpenSSH options has no whitespace, % tokens, or quotes."""
    raw = str(path)
    if not path.is_absolute() or _has_forbidden_chars(raw, _FORBIDDEN_SSH_PATH_CHARS):
        raise RemoteConfigError("Path contains characters unsafe for OpenSSH options")
    return path


def validate_remote_abs_path(raw: str) -> str:
    """Validate an absolute remote executable path."""
    if (
        not raw.startswith("/")
        or len(raw) > _MAX_REMOTE_PATH_BYTES
        or _has_forbidden_chars(raw, _FORBIDDEN_VALUE_CHARS | frozenset(" \t"))
        or ".." in Path(raw).parts
    ):
        raise RemoteConfigError("Invalid remote absolute executable path")
    return raw


def _match_active_pin_line(line: str, lookup: str) -> tuple[bool, bool]:
    """Return (is_revoked, is_active_pin) for one ssh-keygen -F output line."""
    tokens = line.split()
    if not tokens:
        return False, False
    marker = tokens[0]
    if marker == "@revoked":
        return True, False
    if marker == "@cert-authority" or len(tokens) < 3:
        return False, False
    host_field, key_type = tokens[0], tokens[1]
    if key_type not in _ACTIVE_KEY_TYPES:
        return False, False
    host_entries = host_field.split(",")
    if any(any(ch in entry for ch in "*?!") for entry in host_entries):
        return False, False
    lookup_lower = lookup.lower()
    matched = any(entry.lower() == lookup_lower or entry.startswith("|1|") for entry in host_entries)
    return False, matched


def verify_known_hosts_active_pin(
    known_hosts_path: Path,
    *,
    host: str,
    port: int,
    ssh_keygen_bin: str = _DEFAULT_SSH_KEYGEN_BIN,
) -> str:
    """Verify known_hosts has an active, non-revoked, non-wildcard pin for host:port."""
    lookup = host.lower() if port == 22 else f"[{host.lower()}]:{port}"
    try:
        proc = subprocess.run(
            [ssh_keygen_bin, "-F", lookup, "-f", str(known_hosts_path)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            env={"PATH": _SYSTEM_PATH, "LC_ALL": "C"},
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RemoteConfigError("Failed to verify pinned host key with ssh-keygen") from exc
    if proc.returncode != 0:
        raise RemoteConfigError("Target host key is not pinned in known_hosts")
    active_line = ""
    for raw_line in proc.stdout.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        is_revoked, is_active = _match_active_pin_line(stripped, lookup)
        if is_revoked:
            raise RemoteConfigError("Target host key is marked @revoked in known_hosts")
        if is_active and not active_line:
            active_line = stripped
    if not active_line:
        raise RemoteConfigError("No active non-wildcard host key pin found in known_hosts")
    return active_line


def _load_keeper_settings(
    kv: dict[str, str],
    *,
    sandbox_root: Path,
) -> tuple[Path, Path]:
    raw_bin = kv.get("OC_SSH_KEEPER_BIN", "")
    raw_cfg = kv.get("OC_SSH_KEEPER_CONFIG", "")
    if not raw_bin or not raw_cfg:
        raise RemoteConfigError("OC_SSH_KEEPER_BIN and OC_SSH_KEEPER_CONFIG are required for keeper mode")
    keeper_bin = _check_executable(_expand_user_path(raw_bin), sandbox_root=sandbox_root)
    keeper_cfg = walk_trusted_path(_expand_user_path(raw_cfg), forbid_under=sandbox_root)
    _read_regular_owner_only(
        keeper_cfg,
        max_bytes=_MAX_KNOWN_HOSTS_BYTES,
        require_exact_mode=0o600,
        require_nlink_one=True,
    )
    return keeper_bin, keeper_cfg


def load_remote_profile(
    name: str | None = None,
    *,
    config_dir: Path,
    sandbox_root: Path,
    ssh_keygen_bin: str = _DEFAULT_SSH_KEYGEN_BIN,
) -> RemoteProfile:
    """Load and validate remote-ssh.env or remote-ssh.<NAME>.env."""
    validated = validate_remote_name(name)
    filename = "remote-ssh.env" if validated is None else f"remote-ssh.{validated}.env"
    phys_cfg = walk_trusted_path(config_dir / filename, forbid_under=sandbox_root)
    raw_bytes = _read_regular_owner_only(
        phys_cfg,
        max_bytes=_MAX_CONFIG_BYTES,
        require_exact_mode=0o600,
        require_nlink_one=True,
    )
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RemoteConfigError("Remote SSH configuration must be valid UTF-8") from exc
    kv = parse_plain_kv(raw_text)
    if kv.get("OC_SSH_PODMAN_MACHINE", "").strip():
        raise RemoteConfigError("OC_SSH_PODMAN_MACHINE is not supported for direct Linux remote hosts")
    if "OC_SSH_TARGET" not in kv:
        raise RemoteConfigError("OC_SSH_TARGET is required")
    user, host = parse_and_validate_target(kv["OC_SSH_TARGET"])
    port = parse_port(kv.get("OC_SSH_PORT", "22"))
    default_kh = Path.home() / ".ssh" / "known_hosts"
    raw_kh = _expand_user_path(kv["OC_SSH_KNOWN_HOSTS"]) if "OC_SSH_KNOWN_HOSTS" in kv else default_kh
    kh_path = validate_ssh_option_path(walk_trusted_path(raw_kh, forbid_under=sandbox_root))
    _read_regular_owner_only(
        kh_path,
        max_bytes=_MAX_KNOWN_HOSTS_BYTES,
        max_group_other_write=True,
    )
    verify_known_hosts_active_pin(kh_path, host=host, port=port, ssh_keygen_bin=ssh_keygen_bin)
    podman_bin = validate_remote_abs_path(kv.get("OC_SSH_PODMAN_BIN", _DEFAULT_PODMAN_BIN))
    agent_mode = kv.get("OC_SSH_AGENT_MODE", "env")
    if agent_mode not in ("env", "keeper"):
        raise RemoteConfigError("OC_SSH_AGENT_MODE must be 'env' or 'keeper'")
    keeper_bin: Path | None = None
    keeper_config: Path | None = None
    if agent_mode == "keeper":
        keeper_bin, keeper_config = _load_keeper_settings(kv, sandbox_root=sandbox_root)
    return RemoteProfile(
        profile_key=validated or "default",
        config_path=phys_cfg,
        user=user,
        host=host,
        port=port,
        known_hosts_path=kh_path,
        podman_bin=podman_bin,
        agent_mode=agent_mode,
        keeper_bin=keeper_bin,
        keeper_config=keeper_config,
    )
