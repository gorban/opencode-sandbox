"""Socket-family seccomp profile generator for PRD L1a containers."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import secrets
import stat
from typing import Any

DEFAULT_BASE_SECCOMP = Path("/usr/share/containers/seccomp.json")
MAX_BASE_SECCOMP_BYTES = 2 * 1024 * 1024

AF_UNIX = 1
AF_INET = 2
AF_INET6 = 10
AF_NETLINK = 16
NETLINK_ROUTE = 0
NETLINK_NETFILTER = 12

_SYSCALL_SOCKET = "socket"
_KEY_NAMES = "names"
_KEY_ACTION = "action"
_KEY_INDEX = "index"
_KEY_VALUE = "value"
STRIPPED_SYSCALLS: frozenset[str] = frozenset({_SYSCALL_SOCKET, "socketpair", "socketcall"})
DENIED_EPERM_SYSCALLS: tuple[str, ...] = (
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    "keyctl",
    "add_key",
    "request_key",
)
STRIPPED_BASE_SYSCALLS: frozenset[str] = STRIPPED_SYSCALLS | frozenset(DENIED_EPERM_SYSCALLS)

_ACT_ALLOW = "SCMP_ACT_ALLOW"
_ACT_ERRNO = "SCMP_ACT_ERRNO"
_CMP_EQ = "SCMP_CMP_EQ"


def _read_regular_file_nofollow(path: Path, max_bytes: int | None = None) -> bytes:
    limit = MAX_BASE_SECCOMP_BYTES if max_bytes is None else max_bytes
    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(os.fspath(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"seccomp base must be a regular file: {path}")
        if st.st_size > limit:
            raise ValueError(f"seccomp base exceeds {limit} bytes: {path}")
        data = bytearray()
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            data.extend(chunk)
            if len(data) > limit:
                raise ValueError(f"seccomp base exceeds {limit} bytes: {path}")
        return bytes(data)
    finally:
        os.close(fd)


def _strip_socket_rules(syscalls: list[Any]) -> list[dict[str, Any]]:
    cleaned: list[dict[str, Any]] = []
    for entry in syscalls:
        if not isinstance(entry, dict):
            raise ValueError("seccomp syscalls entries must be JSON objects")
        names = entry.get(_KEY_NAMES)
        if not isinstance(names, list):
            raise ValueError("seccomp syscall rule missing names list")
        kept = [name for name in names if name not in STRIPPED_BASE_SYSCALLS]
        if kept:
            updated = copy.deepcopy(entry)
            updated[_KEY_NAMES] = kept
            cleaned.append(updated)
    return cleaned


def _build_socket_family_rules(extra_netlink_protocols: tuple[int, ...] = ()) -> list[dict[str, Any]]:
    # Exact 64-bit SCMP_CMP_EQ rules:
    # - socket + socketpair for AF_UNIX, AF_INET, AF_INET6
    # - socket ONLY for AF_NETLINK + NETLINK_ROUTE (and optional NETLINK_NETFILTER for dind);
    #   blocks NETLINK_AUDIT=9 and (1<<32)|9
    # - explicit EPERM deny for io_uring_* and kernel keyring syscalls
    # Never append a trailing unconditional SCMP_ACT_ERRNO rule for socket/socketpair;
    # non-matching families fall through to defaultAction == SCMP_ACT_ERRNO.
    netlink_protocols = (NETLINK_ROUTE, *extra_netlink_protocols)
    rules: list[dict[str, Any]] = [
        {
            _KEY_NAMES: [_SYSCALL_SOCKET, "socketpair"],
            _KEY_ACTION: _ACT_ALLOW,
            "args": [{_KEY_INDEX: 0, _KEY_VALUE: family, "op": _CMP_EQ}],
        }
        for family in (AF_UNIX, AF_INET, AF_INET6)
    ]
    for proto in netlink_protocols:
        rules.append(
            {
                _KEY_NAMES: [_SYSCALL_SOCKET],
                _KEY_ACTION: _ACT_ALLOW,
                "args": [
                    {_KEY_INDEX: 0, _KEY_VALUE: AF_NETLINK, "op": _CMP_EQ},
                    {_KEY_INDEX: 2, _KEY_VALUE: proto, "op": _CMP_EQ},
                ],
            }
        )
    rules.append(
        {
            _KEY_NAMES: list(DENIED_EPERM_SYSCALLS),
            _KEY_ACTION: _ACT_ERRNO,
            "errnoRet": 1,
        }
    )
    return rules


def _derive_seccomp(base_profile: dict[str, Any], extra_netlink_protocols: tuple[int, ...]) -> dict[str, Any]:
    if not isinstance(base_profile, dict):
        raise ValueError("seccomp base profile must be a JSON object")
    if base_profile.get("defaultAction") != _ACT_ERRNO:
        raise ValueError("seccomp base defaultAction must be SCMP_ACT_ERRNO")
    syscalls = base_profile.get("syscalls")
    if not isinstance(syscalls, list):
        raise ValueError("seccomp base profile must contain a syscalls list")
    derived = copy.deepcopy(base_profile)
    derived["syscalls"] = _build_socket_family_rules(extra_netlink_protocols) + _strip_socket_rules(syscalls)
    return derived


def build_socket_family_seccomp(base_profile: dict[str, Any]) -> dict[str, Any]:
    """Derive the hardened socket-family seccomp profile from a validated base profile."""
    return _derive_seccomp(base_profile, ())


def build_dind_socket_family_seccomp(base_profile: dict[str, Any]) -> dict[str, Any]:
    """Derive the dind seccomp profile adding only NETLINK_NETFILTER=12 for netavark/nft."""
    return _derive_seccomp(base_profile, (NETLINK_NETFILTER,))


def load_base_seccomp(base_path: Path = DEFAULT_BASE_SECCOMP) -> dict[str, Any]:
    """Safely load and JSON-parse the host base seccomp profile without following symlinks."""
    raw = _read_regular_file_nofollow(base_path)
    parsed = json.loads(raw.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("seccomp base profile JSON root must be an object")
    return parsed


def _write_profile_atomic(dest_path: Path, profile: dict[str, Any]) -> Path:
    encoded = (json.dumps(profile, indent=2, sort_keys=True) + "\n").encode("utf-8")
    tmp_path = dest_path.with_name(f".{dest_path.name}.tmp.{os.getpid()}.{secrets.token_hex(8)}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(os.fspath(tmp_path), flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(encoded)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        tmp_path.unlink(missing_ok=True)
        raise
    os.close(fd)
    os.replace(tmp_path, dest_path)
    return dest_path


def write_seccomp_profile(
    dest_path: Path,
    base_path: Path = DEFAULT_BASE_SECCOMP,
) -> Path:
    """Generate and atomically write the socket-family seccomp JSON profile (mode 0600)."""
    profile = build_socket_family_seccomp(load_base_seccomp(base_path))
    return _write_profile_atomic(dest_path, profile)


def write_dind_seccomp_profile(
    dest_path: Path,
    base_path: Path = DEFAULT_BASE_SECCOMP,
) -> Path:
    """Generate and atomically write the dind socket-family seccomp JSON profile (mode 0600)."""
    profile = build_dind_socket_family_seccomp(load_base_seccomp(base_path))
    return _write_profile_atomic(dest_path, profile)
