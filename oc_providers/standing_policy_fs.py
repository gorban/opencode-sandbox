"""Protected filesystem operations for the inactive standing policy store."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import os
from pathlib import Path
import stat
import time

from .config import (
    CONFIG_FILENAME, MAX_CONFIG_BYTES, _check_dir_stat, _open_trusted_dir, hash_providers_config_bytes,
)
from .standing_approval import (
    _LOCK, _LOCK_WAIT_SECONDS, _OPEN_FLAGS, _FileSnapshot,
    _identity, _read, _regular, _verify_name, _version, _write_all,
)
from .standing_policy_records import ConfigEvidence, MAX_POLICY_BYTES, PolicyError, canonical, digest, require


PAYLOAD = "standing-v2-payload.json"
CONTROL = "standing-v2-control.json"
INTENT = "standing-v2-intent.json"
STAGING = {
    INTENT: ".standing-v2-intent.prepare",
    PAYLOAD: ".standing-v2-payload.prepare",
    CONTROL: ".standing-v2-control.prepare",
}
REPAIR_STAGING = {
    PAYLOAD: ".standing-v2-repair-payload.prepare",
    CONTROL: ".standing-v2-repair-control.prepare",
}
PREPARATIONS = tuple((*STAGING.values(), *REPAIR_STAGING.values()))
MAX_RECORD_BYTES = 2 * MAX_POLICY_BYTES + 4096


@dataclass(frozen=True)
class ObjectIdentity:
    """Trusted mount and incarnation evidence must be stronger than device/inode alone."""

    mount: str
    device: int
    inode: int
    incarnation: str

    def __post_init__(self) -> None:
        require(type(self.mount) is str and self.mount.isascii() and 0 < len(self.mount) <= 128
                and type(self.incarnation) is str and self.incarnation.isascii() and 0 < len(self.incarnation) <= 128
                and type(self.device) is int and 0 <= self.device < (1 << 64)
                and type(self.inode) is int and 0 < self.inode < (1 << 64),
                "policy_unverified_identity")


Measure = Callable[[int], ObjectIdentity]


@dataclass(frozen=True)
class StoreIdentity:
    root: ObjectIdentity
    lock: ObjectIdentity


@dataclass(frozen=True)
class Preparation:
    name: str
    identity: ObjectIdentity
    data_digest: str


def _measured(fd: int, measure: Measure) -> ObjectIdentity:
    identity = measure(fd)
    info = os.fstat(fd)
    require(type(identity) is ObjectIdentity and (identity.device, identity.inode) == (info.st_dev, info.st_ino),
            "policy_unverified_identity")
    return identity


def _flock(fd: int) -> None:
    deadline = time.monotonic() + _LOCK_WAIT_SECONDS
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            remaining = deadline - time.monotonic()
            require(remaining > 0, "policy_storage_busy")
            time.sleep(min(0.025, remaining))


class PinnedStore:
    def __init__(self, root: Path, sandbox: Path, directory: int, lock: int, measure: Measure):
        self.root = root
        self.sandbox = sandbox
        self.directory = directory
        self.lock = lock
        self.measure = measure
        self.binding = self._binding(directory, lock)

    def _binding(self, directory: int, lock: int) -> StoreIdentity:
        require(stat.S_IMODE(os.fstat(directory).st_mode) == 0o700, "policy_untrusted_root")
        _regular(os.fstat(lock), private=True)
        return StoreIdentity(_measured(directory, self.measure), _measured(lock, self.measure))

    @classmethod
    @contextmanager
    def open(
        cls, root: Path, sandbox: Path, measure: Measure, *, provision_root: ObjectIdentity | None = None,
    ) -> Iterator["PinnedStore"]:
        require(bool(root.name), "policy_untrusted_root")
        directory = _open_trusted_dir(root, sandbox=sandbox)
        require(directory is not None, "policy_root_missing")
        try:
            require(stat.S_IMODE(os.fstat(directory).st_mode) == 0o700, "policy_untrusted_root")
            if provision_root is not None:
                require(_measured(directory, measure) == provision_root, "policy_unverified_provision_root")
                # Even a caller with a provisioning grant cannot initialize over v2 records.
                for name in (PAYLOAD, CONTROL, INTENT, *PREPARATIONS):
                    _verify_name(directory, name, None, private=True)
            try:
                lock = os.open(_LOCK, os.O_RDWR | _OPEN_FLAGS, dir_fd=directory)
            except FileNotFoundError:
                if provision_root is None:
                    raise PolicyError("policy_lock_missing") from None
                lock = os.open(_LOCK, os.O_RDWR | os.O_CREAT | os.O_EXCL | _OPEN_FLAGS, 0o600, dir_fd=directory)
            try:
                _regular(os.fstat(lock), private=True)
                _flock(lock)
                pinned = cls(root, sandbox, directory, lock, measure)
                pinned.verify()
                if provision_root is not None:
                    require(pinned.binding.root == provision_root, "policy_unverified_provision_root")
                    os.fsync(lock)
                    os.fsync(directory)
                    pinned.verify()
                yield pinned
            finally:
                os.close(lock)
        finally:
            os.close(directory)

    def verify(self) -> None:
        require(self._binding(self.directory, self.lock) == self.binding, "policy_store_identity_changed")
        current = _open_trusted_dir(self.root, sandbox=self.sandbox)
        require(current is not None, "policy_store_identity_changed")
        try:
            name_fd = os.open(_LOCK, os.O_RDONLY | _OPEN_FLAGS, dir_fd=current)
            try:
                require(self._binding(current, name_fd) == self.binding, "policy_store_identity_changed")
                lock_version = _regular(os.fstat(name_fd), private=True)
                _verify_name(current, _LOCK, lock_version, private=True)
            finally:
                os.close(name_fd)
        finally:
            os.close(current)

    def read(self, name: str, *, sync: bool = False) -> _FileSnapshot | None:
        return _read(self.directory, name, MAX_RECORD_BYTES, private=True, sync=sync)

    def absent(self, names: tuple[str, ...]) -> None:
        for name in names:
            _verify_name(self.directory, name, None, private=True)

    def _verify_open_record(self, fd: int, name: str, raw: _FileSnapshot) -> None:
        require(_regular(os.fstat(fd), private=True) == raw.version, "policy_record_changed")
        _verify_name(self.directory, name, raw.version, private=True)

    @contextmanager
    def _open_record(self, name: str, raw: _FileSnapshot) -> Iterator[int]:
        fd = os.open(name, os.O_RDONLY | _OPEN_FLAGS, dir_fd=self.directory)
        try:
            self._verify_open_record(fd, name, raw)
            yield fd
        finally:
            os.close(fd)

    def identify(self, name: str, raw: _FileSnapshot) -> ObjectIdentity:
        with self._open_record(name, raw) as fd:
            identity = _measured(fd, self.measure)
            self._verify_open_record(fd, name, raw)
            return identity

    @contextmanager
    def _open_preparation(self, name: str, expected: Preparation, data: bytes) -> Iterator[tuple[int, _FileSnapshot]]:
        raw = self.read(name)
        require(raw is not None and raw.data == data and digest(raw.data) == expected.data_digest,
                "policy_unverified_preparation")
        with self._open_record(name, raw) as fd:
            require(_measured(fd, self.measure) == expected.identity, "policy_unverified_preparation")
            self._verify_open_record(fd, name, raw)
            yield fd, raw

    def _check_preparation(self, name: str, expected: Preparation, data: bytes) -> _FileSnapshot:
        with self._open_preparation(name, expected, data) as (_, raw):
            return raw

    def replace(
        self, name: str, prep: Preparation, data: bytes,
        expected_old: _FileSnapshot | None, check: Callable[[], None],
    ) -> _FileSnapshot:
        check()
        with self._open_preparation(prep.name, prep, data) as (fd, staged):
            # A recovered stage can contain every expected byte despite a failed fsync.
            os.fsync(fd)
            check()
            self._verify_open_record(fd, prep.name, staged)
            _verify_name(self.directory, name, expected_old.version if expected_old else None, private=True)
            os.replace(prep.name, name, src_dir_fd=self.directory, dst_dir_fd=self.directory)
        check()
        os.fsync(self.directory)
        synced = self._check_preparation(name, prep, data)
        check()
        return synced

    def install(
        self, name: str, staging: str, data: bytes, *,
        check: Callable[[], None], bind: Callable[[Preparation], None],
        expected_old: _FileSnapshot | None,
    ) -> _FileSnapshot:
        require(len(data) <= MAX_RECORD_BYTES, "policy_record_too_large")
        check()
        fd = os.open(staging, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _OPEN_FLAGS, 0o600, dir_fd=self.directory)
        try:
            _regular(os.fstat(fd), private=True)
            prep = Preparation(staging, _measured(fd, self.measure), digest(data))
            check()
            bind(prep)
            check()
            _write_all(fd, data)
            return self.replace(name, prep, data, expected_old, check)
        finally:
            os.close(fd)

    def inspect_preparation(self, name: str, allowed: Preparation | None) -> _FileSnapshot | None:
        raw = self.read(name)
        if raw is None:
            return None
        require(allowed is not None and name == allowed.name, "policy_unverified_preparation")
        return self._check_preparation(name, allowed, raw.data)

    def remove(self, name: str, raw: _FileSnapshot, check: Callable[[], None]) -> None:
        check()
        _verify_name(self.directory, name, raw.version, private=True)
        os.unlink(name, dir_fd=self.directory)
        check()
        os.fsync(self.directory)
        self.absent((name,))


@dataclass(frozen=True)
class ConfigSample:
    raw: _FileSnapshot
    ancestry: str

    @property
    def evidence(self) -> ConfigEvidence:
        return ConfigEvidence(hash_providers_config_bytes(self.raw.data), self.ancestry)


class ProtectedConfig:
    """Measure each protected component from a caller-defined trusted config root."""

    def __init__(self, root: Path, directory: Path, sandbox: Path):
        require(root.is_absolute() and bool(root.name) and directory.is_relative_to(root),
                "policy_invalid_config_root")
        self.root = root
        self.directory = directory
        self.sandbox = sandbox
        self.parts = directory.relative_to(root).parts
        require(not any(part in (".", "..") for part in self.parts), "policy_invalid_config_root")

    @contextmanager
    def _ancestry(self) -> Iterator[tuple[int, tuple]]:
        fd = _open_trusted_dir(self.root, sandbox=self.sandbox)
        require(fd is not None, "policy_config_missing")
        try:
            current = self.root
            versions = [_version(os.fstat(fd))]
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            for index, part in enumerate(self.parts):
                current = current / part
                next_fd = os.open(part, flags, dir_fd=fd)
                os.close(fd)
                fd = next_fd
                info = os.fstat(fd)
                _check_dir_stat(info, current=current, is_target=index == len(self.parts) - 1, uid=os.geteuid())
                versions.append(_version(info))
            yield fd, tuple(versions)
        finally:
            os.close(fd)

    def read(self) -> ConfigSample:
        with self._ancestry() as (directory, versions):
            raw = _read(directory, CONFIG_FILENAME, MAX_CONFIG_BYTES, private=False)
            require(raw is not None, "policy_config_missing")
        ancestry = digest(canonical([versions, raw.version]))
        sample = ConfigSample(raw, ancestry)
        self.recheck(sample)
        return sample

    def recheck(self, sample: ConfigSample) -> ConfigEvidence:
        with self._ancestry() as (directory, versions):
            _verify_name(directory, CONFIG_FILENAME, sample.raw.version, private=False)
            require(digest(canonical([versions, sample.raw.version])) == sample.ancestry,
                    "policy_config_changed")
        return sample.evidence
