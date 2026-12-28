"""A workstation reference to the isolated relay's existing delivery fence."""

from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass
import fcntl
import hashlib
import os
import re
import secrets
import stat
import subprocess

from oc_orchestrator.runtime import get_host_mode

from .connection_state import ConnectionError, _lock
from .managed.relay import grant_record
from .managed.runtime import JobRuntimeError, check_devbox, host_output


_TEMP = "/tmp"  # NOSONAR(S5443) — validated with O_DIRECTORY|O_NOFOLLOW and exact inode pinning
_LEAF = re.compile(r"oc-(?:i4a|chat)-[a-z0-9_]{8}")
_INCARNATION = re.compile(r"inc_[0-9a-f]{32}")
_BOOT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_MACHINE_ID = re.compile(rb"[0-9a-f]{32}\n")
_MACHINE_HASH = re.compile(r"[0-9a-f]{64}")
_MACHINE_PATH = "/etc/machine-id"
_BOOT_PATH = "/proc/sys/kernel/random/boot_id"
_SELINUX_CONTEXT = "/proc/self/attr/current"
_UID_MAP = "/proc/self/uid_map"
_CONTAINER_MARKERS = ("/run/.containerenv", "/.dockerenv", "/run/systemd/container")
_HOST_CONTEXT = re.compile(rb"[^:\s]+:[^:\s]+:unconfined_t:s0-s0:c0\.c1023")
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
_RETRY = "managed_retirement_incomplete"
_HOST_ID_READER = """\
import os, stat, sys
machine, boot = sys.argv[1:]
flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
with os.fdopen(os.open(machine, flags), "rb") as fd:
    info = os.fstat(fd.fileno())
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise SystemExit(1)
    raw = fd.read(34)
with open(boot, "rb") as fd:
    sys.stdout.buffer.write(raw + fd.read(38))
"""


@dataclass(frozen=True)
class PhysicalHost:
    machine: str
    boot: str

    @classmethod
    def observe(cls, host_mode=None):
        """Read physical host evidence outside all connection state locks."""
        try:
            mode = get_host_mode() if host_mode is None else host_mode
            if mode == "local":
                _check_direct_host()
                boot = _boot()
                machine = _read_native_machine_id()
            elif mode == "distrobox":
                check_devbox()
                boot = _boot()
                raw = host_output("python3", "-IBS", "-c", _HOST_ID_READER, _MACHINE_PATH, _BOOT_PATH)
                machine, physical_boot = raw[:33], raw[33:]
                if _parse_boot(physical_boot) != boot:
                    return None
            else:
                return None
            if _boot() != boot:
                return None
            return cls(_machine_pin(machine), boot)
        except (OSError, ValueError, JobRuntimeError, ConnectionError, subprocess.SubprocessError):
            return None


def _direct_host_command(program, *args):
    return subprocess.run(
        [f"/usr/bin/{program}", *args], stdin=subprocess.DEVNULL, capture_output=True,
        timeout=4, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, check=False,
    )


def _check_direct_host():
    uid = os.getuid()
    if uid == 0 or uid != os.geteuid():
        raise ConnectionError(_RETRY)
    with open(_SELINUX_CONTEXT, "rb") as stream:
        context = stream.read(256).removesuffix(b"\x00").removesuffix(b"\n")
    with open(_UID_MAP, "rb") as stream:
        mapping = stream.read(256).split()
    if _HOST_CONTEXT.fullmatch(context) is None or mapping != [b"0", b"0", b"4294967295"]:
        raise ConnectionError(_RETRY)
    for marker in _CONTAINER_MARKERS:
        try:
            os.lstat(marker)
        except FileNotFoundError:
            continue
        raise ConnectionError(_RETRY)
    result = _direct_host_command("systemd-detect-virt", "--container")
    if result.returncode != 1 or result.stdout != b"none\n" or result.stderr:
        raise ConnectionError(_RETRY)
    _check_direct_tmp()


def _check_direct_tmp():
    info = os.lstat(_TEMP)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or not info.st_mode & stat.S_ISVTX:
        raise ConnectionError(_RETRY)
    result = _direct_host_command("findmnt", "-nro", "FSTYPE,FSROOT", "--mountpoint", _TEMP)
    if result.returncode or result.stdout.split() != [b"tmpfs", b"/"] or result.stderr:
        raise ConnectionError(_RETRY)


def _read_native_machine_id():
    with os.fdopen(os.open(_MACHINE_PATH, _FILE_FLAGS), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ConnectionError(_RETRY)
        return stream.read(34)


def _machine_pin(machine):
    if _MACHINE_ID.fullmatch(machine) is None or machine == b"0" * 32 + b"\n":
        raise ConnectionError(_RETRY)
    return hashlib.sha256(b"oc-sandbox:physical-podman-host:v1\x00" + machine[:-1]).hexdigest()


@dataclass(frozen=True)
class WorkerLease:
    root: str
    incarnation: str
    generation: int
    grant_dev: int
    grant_ino: int
    lock_dev: int
    lock_ino: int
    lifetime_dev: int
    lifetime_ino: int
    boot: str
    machine: str | None = None

    @classmethod
    def parse(cls, value):
        try:
            lease = cls(**value)
            if (not _LEAF.fullmatch(lease.root) or not _INCARNATION.fullmatch(lease.incarnation)
                    or not _BOOT_ID.fullmatch(lease.boot) or not _positive(lease.generation) or lease.generation >= 2**63
                    or (lease.machine is not None and not _MACHINE_HASH.fullmatch(lease.machine))
                    or not all(_positive(n) for n in (
                        lease.grant_dev, lease.grant_ino, lease.lock_dev, lease.lock_ino,
                        lease.lifetime_dev, lease.lifetime_ino,
                    ))):
                raise ValueError
            return lease
        except (TypeError, ValueError):
            raise ConnectionError(_RETRY) from None

    @classmethod
    def capture(cls, job, host):
        root = job.root.name
        if type(host) is not PhysicalHost or job.root.parent.as_posix() != _TEMP or not _LEAF.fullmatch(root):
            raise ConnectionError(_RETRY)
        with _grant(root) as (grant, lock, lifetime):
            lease = cls(root, job.incarnation, job.generation, *_identity(grant),
                        *_identity(lock), *_identity(lifetime), host.boot, host.machine)
        return cls.parse(lease.record())

    def record(self):
        return asdict(self)

    def terminal(self, host):
        """Publish terminal under the same inode fence used for each relay send."""
        try:
            if (type(host) is not PhysicalHost or self.machine is None
                    or host.machine != self.machine or not _BOOT_ID.fullmatch(host.boot)):
                raise ConnectionError(_RETRY)
            if host.boot != self.boot:
                return
            with _grant(self.root) as (grant, lock, lifetime):
                self._verify(grant, lock, lifetime)
                _lock(lock)
                current = _read_state(grant)
                terminal = grant_record(self.incarnation, self.generation, False)
                if current == terminal:
                    return
                active = grant_record(self.incarnation, self.generation, True)
                if current not in (b"pending\n", active) and not _owner_gone(lifetime):
                    raise ConnectionError(_RETRY)
                _publish(grant, terminal)
                if _read_state(grant) != terminal:
                    raise ConnectionError(_RETRY)
        except (OSError, ConnectionError):
            raise ConnectionError(_RETRY) from None

    def confirm_terminal(self):
        try:
            with _grant(self.root) as (grant, lock, lifetime):
                self._verify(grant, lock, lifetime)
                _lock(lock)
                if (_read_state(grant) != grant_record(self.incarnation, self.generation, False)
                        and not _owner_gone(lifetime)):
                    raise ConnectionError(_RETRY)
        except (OSError, ConnectionError):
            raise ConnectionError(_RETRY) from None

    def _verify(self, grant, lock, lifetime):
        if (*_identity(grant), *_identity(lock), *_identity(lifetime)) != (
            self.grant_dev, self.grant_ino, self.lock_dev, self.lock_ino, self.lifetime_dev, self.lifetime_ino,
        ):
            raise ConnectionError(_RETRY)


@dataclass(frozen=True)
class LeaseHostProof:
    lease: WorkerLease
    host: PhysicalHost


@dataclass(frozen=True)
class LeaseSetHostProof:
    leases: tuple[WorkerLease, ...]
    host: PhysicalHost


def _identity(fd):
    info = os.fstat(fd)
    return info.st_dev, info.st_ino


def _owner_gone(lifetime):
    try:
        fcntl.flock(lifetime, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return False
    return True


def _boot():
    with open(_BOOT_PATH, "rb") as stream:
        return _parse_boot(stream.read(38))


def _parse_boot(raw):
    value = raw[:-1].decode("ascii")
    if not raw.endswith(b"\n") or not _BOOT_ID.fullmatch(value):
        raise ConnectionError(_RETRY)
    return value


def _positive(value):
    return type(value) is int and value > 0


def _open(stack, name, flags, *, parent=None, exact_mode=None):
    fd = os.open(name, flags, dir_fd=parent)
    stack.callback(os.close, fd)
    if exact_mode is not None:
        info = os.fstat(fd)
        file_ok = bool(flags & os.O_DIRECTORY) or (stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
        if not file_ok or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != exact_mode:
            raise ConnectionError(_RETRY)
    return fd


@contextmanager
def _grant(root):
    with ExitStack() as stack:
        shared = _open(stack, _TEMP, _DIR_FLAGS)
        # This directory is checked against the physical host at provisioning.
        info = os.fstat(shared)
        owners = (0,) if get_host_mode() == "local" else (0, 65534)
        if not info.st_mode & stat.S_ISVTX or info.st_uid not in owners:
            raise ConnectionError(_RETRY)
        job = _open(stack, root, _DIR_FLAGS, parent=shared, exact_mode=0o700)
        grant = _open(stack, "grant", _DIR_FLAGS, parent=job, exact_mode=0o700)
        lock = _open(stack, "lock", _FILE_FLAGS, parent=grant, exact_mode=0o600)
        lifetime = _open(stack, "lifetime", _FILE_FLAGS, parent=grant, exact_mode=0o600)
        yield grant, lock, lifetime


def _read_state(grant):
    try:
        with ExitStack() as stack:
            state = _open(stack, "state", _FILE_FLAGS, parent=grant, exact_mode=0o600)
            with os.fdopen(os.dup(state), "rb") as stream:
                return stream.read(192)
    except FileNotFoundError:
        return None


def _publish(grant, contents):
    filename = ".retire-" + secrets.token_hex(16)
    fd = os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=grant)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(contents)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(filename, "state", src_dir_fd=grant, dst_dir_fd=grant)
        os.fsync(grant)
    finally:
        try:
            os.unlink(filename, dir_fd=grant)
        except FileNotFoundError:
            pass
