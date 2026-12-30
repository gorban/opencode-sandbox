"""Shared seccomp profile derivation, storage, and container hardening verification."""

from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager, suppress
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
from typing import IO, Any

DENIED_SYSCALLS: tuple[str, ...] = ("add_key", "keyctl", "request_key")
DENIED_ERRNO = 38  # ENOSYS, matches oc-sandbox SECCOMP_PY
MAX_PROFILE_BYTES = 256 * 1024  # 256 KiB (>14x host default ~18 KiB; aligns with runtime capture cap)
TOP_KEYS = frozenset({"archMap", "defaultAction", "defaultErrno", "defaultErrnoRet", "syscalls"})
RULE_KEYS = frozenset({"names", "action", "args", "comment", "includes", "excludes", "errnoRet", "errno"})
HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z", re.ASCII)
HARDENING_LABEL_KEY = "oc.hardening"

# Executed on the host under `python3 -IB -c` when running inside a devbox container.
# Enforces O_NOFOLLOW (stricter than oc-sandbox:748); host /usr/share/containers/seccomp.json is a regular file.
HOST_READ_DEFAULT_PROFILE_PY = (
    "import os, stat, sys\n"
    "fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)\n"
    "try:\n"  # the same form as stream_closed_once, which this text cannot import
    "    with os.fdopen(fd, 'rb', closefd=False) as stream:\n"
    "        st = os.fstat(stream.fileno())\n"
    "        if not stat.S_ISREG(st.st_mode) or st.st_uid not in (0, os.geteuid()) or (st.st_mode & 0o022):\n"
    "            raise SystemExit(1)\n"
    f"        data = stream.read({MAX_PROFILE_BYTES + 1})\n"
    "finally:\n"
    "    os.close(fd)\n"
    f"if not data or len(data) > {MAX_PROFILE_BYTES}:\n"
    "    raise SystemExit(1)\n"
    "sys.stdout.buffer.write(data)\n"
)


@dataclass(frozen=True, slots=True)
class PreparedSeccompProfile:
    """Verified derived seccomp profile bound to a run's private 0700 directory."""

    path: Path
    host_path: str
    digest: str
    hardening: str


class SeccompProfileError(ValueError):
    """Fail-closed error when deriving, storing, or verifying a seccomp profile."""


@contextmanager
def stream_closed_once(fd: int, mode: str) -> Iterator[IO[Any]]:
    """Give a stream for this open file, write out what is left in it, and close the file here, exactly once.

    If os.fdopen owned the file and were interrupted, nobody could know whether it is closed already. A second
    close would hide the interrupt, or close a file of another thread that got the same number in between.
    """
    try:
        with os.fdopen(fd, mode, closefd=False) as stream:
            yield stream
    finally:
        os.close(fd)


def _filter_seccomp_rule(rule: object) -> dict[str, Any] | None:
    if not isinstance(rule, dict) or set(rule) - RULE_KEYS:
        raise SeccompProfileError("unexpected seccomp rule keys")
    names = rule.get("names")
    if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
        raise SeccompProfileError("unexpected seccomp rule names")
    filtered = [n for n in names if n not in DENIED_SYSCALLS]
    return dict(rule, names=filtered) if filtered else None


def derive_seccomp_profile(raw_bytes: bytes) -> tuple[bytes, str]:
    """Derive a keyring-stripped seccomp profile byte-for-byte equal to oc-sandbox SECCOMP_PY."""
    if not raw_bytes or len(raw_bytes) > MAX_PROFILE_BYTES:
        raise SeccompProfileError("invalid default seccomp profile size")
    try:
        profile = json.loads(raw_bytes.decode("utf-8"))
    except ValueError as exc:
        raise SeccompProfileError("invalid default seccomp profile JSON") from exc
    if not isinstance(profile, dict) or set(profile) - TOP_KEYS:
        raise SeccompProfileError("unexpected seccomp profile keys")
    rules = profile.get("syscalls")
    if profile.get("defaultAction") != "SCMP_ACT_ERRNO" or not isinstance(rules, list):
        raise SeccompProfileError("unexpected seccomp profile layout")
    kept = [entry for rule in rules if (entry := _filter_seccomp_rule(rule)) is not None]
    kept.append({"names": list(DENIED_SYSCALLS), "action": "SCMP_ACT_ERRNO", "errnoRet": DENIED_ERRNO})
    profile["syscalls"] = kept
    body = json.dumps(profile, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(body) > MAX_PROFILE_BYTES:
        raise SeccompProfileError("derived seccomp profile exceeds size limit")
    return body, hashlib.sha256(body).hexdigest()


def read_checked_source_file(path: Path) -> bytes:
    """Read a host default seccomp profile directly with O_NOFOLLOW and ownership/mode checks."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with stream_closed_once(fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid not in (0, os.geteuid())
            or st.st_mode & 0o022
        ):
            raise SeccompProfileError("unsafe default seccomp profile")
        data = stream.read(MAX_PROFILE_BYTES + 1)
    if not data or len(data) > MAX_PROFILE_BYTES:
        raise SeccompProfileError("default seccomp profile exceeds size limit")
    return data


def _open_private_dir_fd(run_dir: Path) -> int:
    dir_fd = os.open(run_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(dir_fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
            raise SeccompProfileError("unsafe run directory for seccomp profile")
        return dir_fd
    except BaseException:
        os.close(dir_fd)
        raise


def verify_profile_file(path: Path, expected_digest: str) -> os.stat_result:
    """Re-verify a stored seccomp profile through its pinned private parent dir_fd."""
    if not HEX64_RE.fullmatch(expected_digest):
        raise SeccompProfileError("invalid seccomp digest")
    expected_name = f"seccomp-{expected_digest[:32]}.json"
    if path.name != expected_name:
        raise SeccompProfileError("unexpected derived seccomp profile filename")
    dir_fd = _open_private_dir_fd(path.parent)
    try:
        file_fd = os.open(
            expected_name,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            dir_fd=dir_fd,
        )
    finally:
        os.close(dir_fd)
    with stream_closed_once(file_fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != os.geteuid()
            or st.st_nlink != 1
            or stat.S_IMODE(st.st_mode) != 0o600
        ):
            raise SeccompProfileError("unsafe derived seccomp profile")
        data = stream.read(MAX_PROFILE_BYTES + 1)
    if not data or len(data) > MAX_PROFILE_BYTES or hashlib.sha256(data).hexdigest() != expected_digest:
        raise SeccompProfileError("derived seccomp profile digest mismatch")
    return st


def write_profile_atomic(run_dir: Path, body: bytes, digest: str) -> Path:
    """Atomically write and fsync a verified seccomp profile inside a pinned 0700 run_dir."""
    if not HEX64_RE.fullmatch(digest):
        raise SeccompProfileError("invalid seccomp digest")
    if not body or len(body) > MAX_PROFILE_BYTES or hashlib.sha256(body).hexdigest() != digest:
        raise SeccompProfileError("derived seccomp profile body/digest mismatch")
    target_name = f"seccomp-{digest[:32]}.json"
    dir_fd = _open_private_dir_fd(run_dir)
    try:
        tmp_name = f".oc-seccomp.{secrets.token_hex(8)}"
        fd = os.open(
            tmp_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=dir_fd,
        )
        try:
            with stream_closed_once(fd, "wb") as out:
                os.fchmod(out.fileno(), 0o600)
                out.write(body)
                out.flush()
                os.fsync(out.fileno())
            os.replace(tmp_name, target_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except BaseException:
            with suppress(FileNotFoundError):
                os.unlink(tmp_name, dir_fd=dir_fd)
            raise
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
    target = run_dir / target_name
    verify_profile_file(target, digest)
    return target


def _validate_host_path(host_path: str, expected_name: str) -> str:
    if (
        not host_path.startswith("/")
        or "," in host_path
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in host_path)
    ):
        raise SeccompProfileError("invalid host seccomp profile path")
    parsed = Path(host_path)
    if ".." in parsed.parts or parsed.name != expected_name:
        raise SeccompProfileError("invalid host seccomp profile path")
    return host_path


def format_file_identity(st: os.stat_result) -> str:
    return f"{st.st_dev}:{st.st_ino}:{st.st_uid}:{st.st_mode:x}:{st.st_nlink}"


def prepare_run_seccomp_profile(
    run_dir: Path,
    *,
    read_host_default_profile: Callable[[], bytes],
    resolve_host_path: Callable[[Path], str] | None = None,
    read_host_file_identity: Callable[[str], str] | None = None,
) -> PreparedSeccompProfile:
    """Derive, store, verify, and optionally host-bind a per-run seccomp profile."""
    raw = read_host_default_profile()
    body, digest = derive_seccomp_profile(raw)
    local_path = write_profile_atomic(run_dir, body, digest)
    local_st = verify_profile_file(local_path, digest)
    raw_host = resolve_host_path(local_path) if resolve_host_path is not None else str(local_path)
    host_path = _validate_host_path(raw_host, local_path.name)
    if read_host_file_identity is not None:
        if read_host_file_identity(host_path) != format_file_identity(local_st):
            raise SeccompProfileError("host and guest seccomp profile file identities differ")
    return PreparedSeccompProfile(
        path=local_path,
        host_path=host_path,
        digest=digest,
        hardening=f"seccomp-{digest[:32]}-core0",
    )


def container_hardening_args(profile: PreparedSeccompProfile) -> list[str]:
    verify_profile_file(profile.path, profile.digest)
    return [
        "--security-opt", f"seccomp={profile.host_path}",
        "--ulimit", "core=0",
        "--label", f"{HARDENING_LABEL_KEY}={profile.hardening}",
    ]


def _verify_core_limit(limits: object) -> None:
    if not isinstance(limits, list):
        raise SeccompProfileError("invalid container Ulimits")
    cores = [u for u in limits if isinstance(u, Mapping) and u.get("Name") == "RLIMIT_CORE"]
    if (
        len(cores) != 1
        or type(cores[0].get("Soft")) is not int
        or cores[0]["Soft"] != 0
        or type(cores[0].get("Hard")) is not int
        or cores[0]["Hard"] != 0
    ):
        raise SeccompProfileError("container RLIMIT_CORE is not 0")


def verify_container_hardening(
    data: Mapping[str, Any],
    profile: PreparedSeccompProfile,
    *,
    expected_selinux_level: str | None = None,
) -> None:
    """Re-verify on-disk profile and inspect metadata for exact seccomp, core=0, and hardening label."""
    verify_profile_file(profile.path, profile.digest)
    hc = data.get("HostConfig")
    cfg = data.get("Config")
    if not isinstance(hc, Mapping) or not isinstance(cfg, Mapping):
        raise SeccompProfileError("missing container hardening metadata")
    labels = cfg.get("Labels")
    if not isinstance(labels, Mapping) or labels.get(HARDENING_LABEL_KEY) != profile.hardening:
        raise SeccompProfileError("container hardening label mismatch")
    options = hc.get("SecurityOpt")
    if not isinstance(options, list) or not all(isinstance(o, str) for o in options):
        raise SeccompProfileError("invalid container SecurityOpt")
    expected_opts = ["no-new-privileges", f"seccomp={profile.host_path}"]
    if expected_selinux_level is not None:
        expected_opts.append(f"label=level:{expected_selinux_level}")
    if sorted(options) != sorted(expected_opts):
        raise SeccompProfileError("container SecurityOpt does not match exact expected hardening")
    _verify_core_limit(hc.get("Ulimits"))
