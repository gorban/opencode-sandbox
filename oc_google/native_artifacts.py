"""Stage the exact qualified standalone Antigravity editor ACP artifacts."""

from dataclasses import dataclass
import errno
import fcntl
import hashlib
import os
from pathlib import Path
import re
import secrets
import stat


_PINNED = {
    "agy_acp_server.par": (714384320, "f472860b79c4816a32817e589afdb01cec0ca731e5fa428eae873b14be12387f"),
    "localharness_external": (139194456, "072fc497e7814b0e25a7d80109bceddacd815eb351d2e48ce579a05510e0cfdf"),
}
_ENTRY = "agy_acp_server.par"
_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_DIGEST_RE = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_STAGING_PREFIX = ".staging-"
_MIN_VERIFIED_STORE_FREE_MIB = 1024


@dataclass(frozen=True, slots=True)
class VerifiedBuildScan:
    """Summary of stale staging or obsolete verified-build directories."""

    obsolete_digests: tuple[str, ...]
    stale_staging: tuple[str, ...]


class NativeArtifactError(RuntimeError):
    """The launcher must refuse to start an unverified native build."""


@dataclass(frozen=True, slots=True)
class StagedNativeBuild:
    entrypoint: Path
    digest: str


def _fingerprint(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def pinned_build_digest() -> str:
    """Return the stable SHA-256 build identity for the pinned standalone ACP pair."""
    identity = hashlib.sha256(b"oc-sandbox/google-standalone-acp/v1\0")
    for name, (size, digest) in sorted(_PINNED.items()):
        identity.update(f"{name}\0{size}\0{digest}\n".encode("ascii"))
    return identity.hexdigest()


def _open_member_fd(source: int, name: str) -> int:
    try:
        return os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=source)
    except FileNotFoundError:
        raise NativeArtifactError(
            f"Standalone Google ACP artifact '{name}' is unavailable (missing) in "
            "~/.local/share/oc-sandbox/google/standalone-1.5.2."
        ) from None
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise NativeArtifactError(
                f"Unrecognized standalone Google ACP artifact '{name}' (unsafe permissions)."
            ) from None
        raise


def _open_member(source, name, size):
    fd = _open_member_fd(source, name)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, os.geteuid()} or info.st_mode & 0o022:
            raise NativeArtifactError(
                f"Unrecognized standalone Google ACP artifact '{name}' (unsafe permissions)."
            )
        if info.st_size != size:
            raise NativeArtifactError(
                f"Unrecognized standalone Google ACP artifact '{name}' "
                f"(size mismatch: expected {size} bytes, got {info.st_size})."
            )
    except BaseException:
        os.close(fd)
        raise
    return fd, info


def verify_standalone_source(source_fd: int):
    """Check the two pinned members before consent without reading their contents."""
    try:
        for name, (size, _) in _PINNED.items():
            fd, _ = _open_member(source_fd, name, size)
            os.close(fd)
    except OSError:
        raise NativeArtifactError("Standalone Google ACP artifacts are unavailable") from None


def _copy_member(source, destination, name, size, digest):
    fd, before = _open_member(source, name, size)
    with os.fdopen(fd, "rb") as reader:
        created = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                          0o600, dir_fd=destination)
        with os.fdopen(created, "wb") as out:
            remaining = size
            checksum = hashlib.sha256()
            while remaining:
                chunk = reader.read(min(1024 * 1024, remaining))
                if not chunk:
                    raise NativeArtifactError("Standalone Google ACP artifact changed during staging")
                checksum.update(chunk)
                out.write(chunk)
                remaining -= len(chunk)
            if (checksum.hexdigest() != digest or reader.read(1)
                    or _fingerprint(before) != _fingerprint(os.fstat(reader.fileno()))):
                raise NativeArtifactError(
                    f"Standalone Google ACP artifact '{name}' did not match its pin (SHA-256 mismatch)."
                )
            out.flush()
            os.fchmod(out.fileno(), 0o500)
            os.fsync(out.fileno())


def stage_standalone(source: Path | int, destination: Path) -> StagedNativeBuild:
    """Copy the fixed pair into a launcher-owned empty private directory.

    The private staging tree belongs to the supervisor. It may contain an
    incomplete file after refusal and may be mounted only after success.
    """
    try:
        if not destination.is_absolute() or destination.resolve(strict=True) != destination:
            raise NativeArtifactError("Standalone Google ACP staging path is not canonical")
        src = os.dup(source) if isinstance(source, int) else os.open(source, _DIRECTORY)
        try:
            dst = os.open(destination, _DIRECTORY)
            try:
                info = os.fstat(dst)
                if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700 or os.listdir(dst):
                    raise NativeArtifactError("Standalone Google ACP staging is not private and empty")
                for name, (size, digest) in _PINNED.items():
                    _copy_member(src, dst, name, size, digest)
                if not os.path.samestat(info, destination.lstat()):
                    raise NativeArtifactError("Standalone Google ACP staging directory changed")
                os.fsync(dst)
            finally:
                os.close(dst)
        finally:
            os.close(src)
    except OSError:
        raise NativeArtifactError("Standalone Google ACP staging is unavailable") from None
    return StagedNativeBuild(destination / _ENTRY, pinned_build_digest())


def _rmtree_owned_fd(parent_fd: int, name: str) -> None:
    fd = os.open(name, _DIRECTORY, dir_fd=parent_fd)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid():
            raise NativeArtifactError("Refusing to clean non-owned verified build directory")
        if stat.S_IMODE(info.st_mode) != 0o700:
            os.fchmod(fd, 0o700)
        for entry in sorted(os.listdir(fd)):
            child = os.stat(entry, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISDIR(child.st_mode):
                _rmtree_owned_fd(fd, entry)
            else:
                os.unlink(entry, dir_fd=fd)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.rmdir(name, dir_fd=parent_fd)
    os.fsync(parent_fd)


def _verify_stored_member(dir_fd: int, name: str, size: int, digest: str) -> bool:
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
    except OSError:
        return False
    with os.fdopen(fd, "rb") as reader:
        info = os.fstat(reader.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o500
            or info.st_nlink != 1
            or info.st_size != size
        ):
            return False
        checksum = hashlib.sha256()
        while True:
            chunk = reader.read(1024 * 1024)
            if not chunk:
                break
            checksum.update(chunk)
        return checksum.hexdigest() == digest


def _verify_existing_build(store_fd: int, digest: str) -> bool:
    try:
        build_fd = os.open(digest, _DIRECTORY, dir_fd=store_fd)
    except FileNotFoundError:
        return False
    try:
        info = os.fstat(build_fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o500:
            return False
        if set(os.listdir(build_fd)) != set(_PINNED):
            return False
        return all(_verify_stored_member(build_fd, name, size, expected) for name, (size, expected) in _PINNED.items())
    finally:
        os.close(build_fd)


def _listdir_fresh(dir_fd: int) -> list[str]:
    # Btrfs can omit entries created after open. A dup shares that view.
    scan_fd = os.open(".", _DIRECTORY, dir_fd=dir_fd)
    try:
        if not os.path.samestat(os.fstat(dir_fd), os.fstat(scan_fd)):
            raise OSError(errno.ESTALE, "Directory changed during enumeration")
        return os.listdir(scan_fd)
    finally:
        os.close(scan_fd)


def _prune_store_entries(store_fd: int, current_digest: str) -> None:
    for entry in sorted(_listdir_fresh(store_fd)):
        if entry == current_digest or entry == ".verified-builds.lock":
            continue
        if entry.startswith(_STAGING_PREFIX) or _DIGEST_RE.fullmatch(entry) is not None:
            info = os.stat(entry, dir_fd=store_fd, follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                _rmtree_owned_fd(store_fd, entry)


def _check_store_free_space(store_fd: int, store_root: Path, min_free_mib: int) -> None:
    vfs = os.fstatvfs(store_fd)
    avail_mib = (vfs.f_bavail * vfs.f_frsize) // (1024 * 1024)
    if avail_mib < min_free_mib:
        raise NativeArtifactError(
            f"Insufficient free space in {store_root}: {avail_mib} MiB available, {min_free_mib} MiB required."
        )


def _stage_verified_pair(src_fd: int, store_fd: int, digest: str) -> None:
    staging_name = _STAGING_PREFIX + secrets.token_hex(8)
    os.mkdir(staging_name, 0o700, dir_fd=store_fd)
    succeeded = False
    try:
        stage_fd = os.open(staging_name, _DIRECTORY, dir_fd=store_fd)
        try:
            for name, (size, expected) in _PINNED.items():
                _copy_member(src_fd, stage_fd, name, size, expected)
            os.fchmod(stage_fd, 0o500)
            os.fsync(stage_fd)
        finally:
            os.close(stage_fd)
        os.rename(staging_name, digest, src_dir_fd=store_fd, dst_dir_fd=store_fd)
        os.fsync(store_fd)
        succeeded = True
    finally:
        if not succeeded:
            try:
                _rmtree_owned_fd(store_fd, staging_name)
            except OSError:
                pass


def ensure_verified_build(
    source: Path | int,
    store_root: Path,
    *,
    min_free_mib: int = _MIN_VERIFIED_STORE_FREE_MIB,
) -> StagedNativeBuild:
    """Verify or stage the pinned vendor pair into ~/.local/state/oc-sandbox/google/verified-builds/<digest>/."""
    digest = pinned_build_digest()
    try:
        if not store_root.is_absolute() or store_root.resolve(strict=True) != store_root:
            raise NativeArtifactError("Verified Google build store path is not canonical")
        store_fd = os.open(store_root, _DIRECTORY)
        try:
            info = os.fstat(store_fd)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise NativeArtifactError("Verified Google build store is not private")
            lock_fd = os.open(
                ".verified-builds.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=store_fd
            )
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX)
                _prune_store_entries(store_fd, digest)
                if _verify_existing_build(store_fd, digest):
                    return StagedNativeBuild(store_root / digest / _ENTRY, digest)
                try:
                    _rmtree_owned_fd(store_fd, digest)
                except FileNotFoundError:
                    pass
                _check_store_free_space(store_fd, store_root, min_free_mib)
                src_fd = os.dup(source) if isinstance(source, int) else os.open(source, _DIRECTORY)
                try:
                    _stage_verified_pair(src_fd, store_fd, digest)
                finally:
                    os.close(src_fd)
            finally:
                os.close(lock_fd)
        finally:
            os.close(store_fd)
    except OSError:
        raise NativeArtifactError("Verified Google build store is unavailable") from None
    return StagedNativeBuild(store_root / digest / _ENTRY, digest)


def scan_verified_builds(store_root: Path) -> VerifiedBuildScan:
    """Report obsolete build digests or stale .staging-* directories without mutating disk."""
    current = pinned_build_digest()
    try:
        entries = sorted(os.listdir(store_root))
    except OSError:
        return VerifiedBuildScan((), ())
    obsolete = tuple(name for name in entries if _DIGEST_RE.fullmatch(name) is not None and name != current)
    stale = tuple(name for name in entries if name.startswith(_STAGING_PREFIX))
    return VerifiedBuildScan(obsolete, stale)
