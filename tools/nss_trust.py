#!/usr/bin/env python3
"""Direct pinned-certutil NSS trust installation and removal with ownership proof (PRD F)."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
from typing import Any, Iterator, Mapping, Sequence, cast

from tools import host_tools as ht

ALLOWED_FLATPAK_CHROMIUM_IDS: tuple[str, ...] = (
    "com.google.Chrome",
    "com.google.ChromeDev",
    "org.chromium.Chromium",
    "io.github.ungoogled_software.ungoogled_chromium",
    "com.microsoft.Edge",
)
CERT_NOT_FOUND_RE = re.compile(r"could not find cert|sec_error_unknown_cert", re.IGNORECASE)
TRUST_ROW_RE = re.compile(r"^(.*\S)\s{2,}(\S+)$")
FP_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_STATE_PENDING = "pending"
_STATE_INSTALLED = "installed"
VALID_RECORD_STATES: frozenset[str] = frozenset({_STATE_PENDING, _STATE_INSTALLED})
RECORD_VERSION = 1
RECORD_FILENAME = "trust-record.json"
LOCK_FILENAME = "trust-record.lock"
_BEGIN_CERT = "-----BEGIN CERTIFICATE-----"
_END_CERT = "-----END CERTIFICATE-----"
_COMPANION_FILES: tuple[str, ...] = ("key4.db", "pkcs11.txt")
_KEY_NICKNAME = "nickname"
_KEY_FINGERPRINT = "fingerprint"
_KEY_STATE = "state"
_KEY_VERSION = "version"
_KEY_ENTRIES = "entries"
_ENTRY_KEYS: frozenset[str] = frozenset({"db", _KEY_NICKNAME, _KEY_FINGERPRINT, _KEY_STATE})
_CERTUTIL = "certutil"
_ETC_PKI = Path("/etc/pki")
_STATUS_ABSENT = "absent"
_OUTCOME_FAILED_PENDING = "failed_pending_recovery"
_OUTCOME_FAILED_REMOVE = "failed_remove"
_UTF8 = "utf-8"
_REPLACE = "replace"
_CA_PEM_SEALS = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SEAL


class NssTrustError(RuntimeError):
    """Base error for NSS trust operations."""


class UnsafeDbError(NssTrustError):
    """Raised when an NSS database target violates allowlist, ownership, or symlink rules."""


class NssQueryError(NssTrustError):
    """Raised when a `certutil` or `openssl` query fails or returns malformed output."""


class HostStateError(NssTrustError):
    """Raised when host-owned trust-record state is corrupt or fails persistence."""


@dataclass(frozen=True)
class PinnedPem:
    """Validated, open-FD-pinned single-certificate CA PEM."""

    path: Path
    proc_path: str
    data: bytes


@dataclass(frozen=True)
class PinnedDb:
    """Validated, open-FD-pinned NSS SQL database directory."""

    status: str
    path: Path
    dir_fd: int | None = None
    sql_spec: str = ""
    dev_ino: tuple[int, int] | None = None
    writable: bool = False


@dataclass(frozen=True)
class TargetResult:
    """Outcome for a single NSS database target."""

    db: str
    outcome: str
    detail: str = ""


@dataclass(frozen=True)
class TrustContext:
    """Shared validated host context for NSS trust mutations."""

    runner: ht.HostToolsRunner
    sb_roots: tuple[Path, ...]
    home_real: Path
    xdg_data_real: Path | None
    extra_env: Mapping[str, str] | None


@dataclass(frozen=True)
class _InstallOp:
    ctx: TrustContext
    ca_dir: Path
    pinned_ca: PinnedPem
    nick: str
    want_fp: str


def _consume_pem_line(
    line: str,
    current: list[str] | None,
    blocks: list[bytes],
) -> list[str] | None:
    if current is None:
        if not line:
            return None
        if line != _BEGIN_CERT:
            raise NssQueryError("unexpected non-PEM content outside certificate block")
        return [line]
    current.append(line)
    if line != _END_CERT:
        return current
    if len(current) < 3:
        raise NssQueryError("empty PEM certificate block")
    blocks.append(("\n".join(current) + "\n").encode("ascii"))
    return None


def extract_strict_pem_blocks(text: str, *, require_single: bool = False) -> list[bytes]:
    """Extract strict CERTIFICATE PEM blocks, failing closed on empty/malformed/trailing data."""
    blocks: list[bytes] = []
    current: list[str] | None = None
    for raw_line in text.splitlines():
        current = _consume_pem_line(raw_line.strip(), current, blocks)
    if current is not None:
        raise NssQueryError("unclosed PEM certificate block")
    if not blocks:
        raise NssQueryError("no PEM certificate blocks found")
    if require_single and len(blocks) != 1:
        raise NssQueryError(f"expected exactly 1 certificate block, found {len(blocks)}")
    return blocks


def _firefox_profile_roots(home_real: Path) -> tuple[Path, ...]:
    return (
        home_real / ".var/app/org.mozilla.firefox/config/mozilla/firefox",
        home_real / ".var/app/org.mozilla.firefox/.mozilla/firefox",
        home_real / ".mozilla/firefox",
        home_real / ".config/mozilla/firefox",
    )


def _exact_allowlisted_targets(home_real: Path, xdg_data_real: Path | None) -> tuple[Path, ...]:
    xdg_base = xdg_data_real if xdg_data_real is not None else (home_real / ".local/share")
    return (
        home_real / ".pki/nssdb",
        xdg_base / "pki/nssdb",
        *(home_real / ".var/app" / app_id / "data/pki/nssdb" for app_id in ALLOWED_FLATPAK_CHROMIUM_IDS),
    )


def is_allowlisted_nss_db(physical_db: Path, home_real: Path, xdg_data_real: Path | None) -> bool:
    """Return True iff `physical_db` matches one of the allowlisted host NSS DB targets."""
    if physical_db in _exact_allowlisted_targets(home_real, xdg_data_real):
        return True
    name = physical_db.name
    return physical_db.parent in _firefox_profile_roots(home_real) and bool(name) and name not in (".", "..")


def _create_sealed_pem_memfd(pem_bytes: bytes) -> int:
    """Create a private, read-only, kernel-sealed in-memory snapshot of `pem_bytes`."""
    mem_fd = os.memfd_create("oc-ca-pem", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        with os.fdopen(mem_fd, "wb", closefd=False) as stream:
            stream.write(pem_bytes)
            stream.flush()
        os.lseek(mem_fd, 0, os.SEEK_SET)
        os.fchmod(mem_fd, 0o400)
        fcntl.fcntl(mem_fd, fcntl.F_ADD_SEALS, _CA_PEM_SEALS)
        seals = fcntl.fcntl(mem_fd, fcntl.F_GET_SEALS)
        if (seals & _CA_PEM_SEALS) != _CA_PEM_SEALS:
            raise HostStateError("failed to seal private CA PEM snapshot")
        return mem_fd
    except BaseException:
        os.close(mem_fd)
        raise


@contextmanager
def open_pinned_ca_pem(ca_pem: Path, sb_roots: Sequence[Path]) -> Iterator[PinnedPem]:
    """Validate a single-certificate CA PEM and pin an immutable sealed snapshot."""
    walk = ht.trusted_walk(
        ca_pem,
        sb_roots,
        follow_final=False,
        allow_missing_tail=False,
        check_ancestor_modes=True,
    )
    leaf = cast(Path, walk.leaf)
    fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid()) or info.st_size > ht.MAX_FILE_BYTES:
            raise ht.UnsafePathError(f"invalid CA PEM regular file: {leaf}")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(ht.MAX_FILE_BYTES + 1)
        if len(data) > ht.MAX_FILE_BYTES:
            raise ht.UnsafePathError(f"CA PEM exceeds size limit: {leaf}")
        try:
            text = data.decode(_UTF8)
        except UnicodeDecodeError as exc:
            raise NssQueryError(f"CA PEM is not valid UTF-8: {exc}") from exc
        pem_bytes = extract_strict_pem_blocks(text, require_single=True)[0]
    finally:
        os.close(fd)
    mem_fd = _create_sealed_pem_memfd(pem_bytes)
    try:
        yield PinnedPem(path=leaf, proc_path=f"/proc/{os.getpid()}/fd/{mem_fd}", data=pem_bytes)
    finally:
        os.close(mem_fd)


def verify_db_files_in_dir_fd(dir_fd: int, *, allow_absent: bool) -> bool:
    """Verify `cert9.db` and companion files inside `dir_fd` without following symlinks."""
    euid = os.geteuid()
    try:
        cert_fd = os.open(
            "cert9.db",
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            dir_fd=dir_fd,
        )
    except FileNotFoundError:
        if allow_absent:
            return False
        raise UnsafeDbError("cert9.db missing inside NSS DB") from None
    try:
        cinfo = os.fstat(cert_fd)
        if not stat.S_ISREG(cinfo.st_mode) or cinfo.st_uid != euid:
            raise UnsafeDbError("cert9.db is not a user-owned regular file")
    finally:
        os.close(cert_fd)
    for companion in _COMPANION_FILES:
        try:
            minfo = os.lstat(companion, dir_fd=dir_fd)
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(minfo.st_mode) or minfo.st_uid != euid:
            raise UnsafeDbError(f"{companion} is not a user-owned regular file")
    return True


@contextmanager
def open_pinned_nss_db(
    raw_db: Path,
    ctx: TrustContext,
    *,
    allow_absent: bool = False,
) -> Iterator[PinnedDb]:
    """Validate, allowlist-check, and pin an NSS SQL DB directory by open `dir_fd`."""
    forbidden = (*ctx.sb_roots, _ETC_PKI)
    walk = ht.trusted_walk(
        raw_db,
        forbidden,
        follow_final=False,
        allow_missing_tail=allow_absent,
        check_ancestor_modes=False,
    )
    if walk.missing_tail:
        candidate = walk.existing_dir.joinpath(*walk.missing_tail)
        if not is_allowlisted_nss_db(candidate, ctx.home_real, ctx.xdg_data_real):
            raise UnsafeDbError(f"non-allowlisted NSS DB target: {candidate}")
        yield PinnedDb(status=_STATUS_ABSENT, path=candidate)
        return
    physical = cast(Path, walk.leaf)
    if not is_allowlisted_nss_db(physical, ctx.home_real, ctx.xdg_data_real):
        raise UnsafeDbError(f"non-allowlisted NSS DB target: {physical}")
    parent_fd = os.open(physical.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        try:
            dir_fd = os.open(
                physical.name,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=parent_fd,
            )
        except FileNotFoundError:
            if allow_absent:
                yield PinnedDb(status=_STATUS_ABSENT, path=physical)
                return
            raise
    finally:
        os.close(parent_fd)
    try:
        info = os.fstat(dir_fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
            raise UnsafeDbError(f"NSS DB directory not owned by current user: {physical}")
        if not verify_db_files_in_dir_fd(dir_fd, allow_absent=allow_absent):
            yield PinnedDb(status=_STATUS_ABSENT, path=physical)
            return
        writable = os.access(".", os.W_OK, dir_fd=dir_fd) and os.access("cert9.db", os.W_OK, dir_fd=dir_fd)
        yield PinnedDb(
            status="present",
            path=physical,
            dir_fd=dir_fd,
            sql_spec=f"sql:/proc/{os.getpid()}/fd/{dir_fd}",
            dev_ino=(info.st_dev, info.st_ino),
            writable=writable,
        )
    finally:
        os.close(dir_fd)


def verify_pinned_db_unchanged(pinned: PinnedDb, raw_db: Path, ctx: TrustContext) -> None:
    """Re-verify `dir_fd` identity, DB files, and live allowlisted path resolution."""
    dir_fd = cast(int, pinned.dir_fd)
    info = os.fstat(dir_fd)
    if (info.st_dev, info.st_ino) != pinned.dev_ino:
        raise UnsafeDbError(f"pinned directory identity changed: {pinned.path}")
    verify_db_files_in_dir_fd(dir_fd, allow_absent=False)
    with open_pinned_nss_db(raw_db, ctx, allow_absent=False) as live:
        if live.dev_ino != pinned.dev_ino:
            raise UnsafeDbError(f"live NSS DB path moved away from pinned inode: {raw_db}")


def _scan_firefox_root(root: Path, forbidden: Sequence[Path]) -> list[Path]:
    try:
        walk = ht.trusted_walk(
            root,
            forbidden,
            follow_final=False,
            allow_missing_tail=True,
            check_ancestor_modes=False,
        )
    except (ht.UnsafePathError, OSError):
        return []
    if walk.missing_tail or walk.leaf is None:
        return []
    candidates: list[Path] = []
    try:
        dir_fd = os.open(walk.leaf, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return []
    try:
        for entry in sorted(os.listdir(dir_fd)):
            if ht.has_control_chars(entry):
                continue
            try:
                info = os.lstat(entry, dir_fd=dir_fd)
            except OSError:
                continue
            if stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid():
                candidates.append(walk.leaf / entry)
    finally:
        os.close(dir_fd)
    return candidates


def discover_nss_dbs(
    home: Path,
    sandbox_home: Path,
    *,
    xdg_data_home: Path | None = None,
    base_env: Mapping[str, str] | None = None,
) -> list[tuple[Path, bool]]:
    """Discover existing allowlisted NSS DBs, deduplicated by `(st_dev, st_ino)`."""
    env = dict(os.environ if base_env is None else base_env)
    sb_roots = ht.sandbox_roots(sandbox_home, env, extra_homes=(home,))
    home_real = ht.validate_forwarded_host_dir(str(home), sb_roots, allow_missing_tail=False)
    xdg_real = (
        ht.validate_forwarded_host_dir(str(xdg_data_home), sb_roots, allow_missing_tail=True)
        if xdg_data_home is not None
        else None
    )
    forbidden = (*sb_roots, _ETC_PKI)
    candidates = list(_exact_allowlisted_targets(home_real, xdg_real))
    for ff_root in _firefox_profile_roots(home_real):
        candidates.extend(_scan_firefox_root(ff_root, forbidden))
    dummy_ctx = TrustContext(
        runner=ht.HostToolsRunner(tools_dir=Path("/nonexistent"), mise_root=Path("/nonexistent"), sandbox_home=sandbox_home, base_env=env),
        sb_roots=sb_roots,
        home_real=home_real,
        xdg_data_real=xdg_real,
        extra_env=None,
    )
    found: list[tuple[Path, bool]] = []
    seen_ids: set[tuple[int, int]] = set()
    for candidate in candidates:
        try:
            with open_pinned_nss_db(candidate, dummy_ctx, allow_absent=True) as pinned:
                if pinned.status == "present" and pinned.dev_ino is not None and pinned.dev_ino not in seen_ids:
                    seen_ids.add(pinned.dev_ino)
                    found.append((pinned.path, pinned.writable))
        except (ht.UnsafePathError, UnsafeDbError, OSError):
            continue
    return found


def fp_of_pem_bytes(
    runner: ht.HostToolsRunner,
    pem_bytes: bytes,
    *,
    extra_env: Mapping[str, str] | None = None,
) -> str:
    """Compute lowercase 64-hex DER SHA-256 fingerprint via pinned OpenSSL."""
    res = runner.exec_tool(
        "openssl",
        ["x509", "-noout", "-fingerprint", "-sha256"],
        extra_env=extra_env,
        stdin_bytes=pem_bytes,
    )
    if res.returncode != 0:
        raise NssQueryError(f"openssl x509 fingerprint failed (rc={res.returncode})")
    text = res.stdout.decode(_UTF8, _REPLACE).strip()
    if "=" not in text:
        raise NssQueryError("malformed openssl fingerprint output")
    hex_fp = text.split("=", 1)[1].replace(":", "").strip().lower()
    if not FP_HEX_RE.fullmatch(hex_fp):
        raise NssQueryError(f"invalid SHA-256 fingerprint: {hex_fp!r}")
    return hex_fp


def nick_fps(
    runner: ht.HostToolsRunner,
    sql_spec: str,
    nick: str,
    *,
    extra_env: Mapping[str, str] | None = None,
) -> list[str]:
    """Return DER SHA-256 fingerprints of every cert under `nick`, or `[]` only if absent."""
    res = runner.exec_tool(
        _CERTUTIL,
        ["-L", "-d", sql_spec, "-n", nick, "-a"],
        extra_env=extra_env,
    )
    if res.returncode != 0:
        combined = res.stderr.decode(_UTF8, _REPLACE) + "\n" + res.stdout.decode(_UTF8, _REPLACE)
        if CERT_NOT_FOUND_RE.search(combined):
            return []
        raise NssQueryError(f"certutil -L failed (rc={res.returncode})")
    blocks = extract_strict_pem_blocks(res.stdout.decode(_UTF8, _REPLACE))
    return [fp_of_pem_bytes(runner, blk, extra_env=extra_env) for blk in blocks]


def has_ca_trust_flag(
    runner: ht.HostToolsRunner,
    sql_spec: str,
    nick: str,
    *,
    extra_env: Mapping[str, str] | None = None,
) -> bool:
    """Return True iff `certutil -L` lists exactly one row for `nick` with trust `C,,`."""
    res = runner.exec_tool(_CERTUTIL, ["-L", "-d", sql_spec], extra_env=extra_env)
    if res.returncode != 0:
        raise NssQueryError(f"certutil -L listing failed (rc={res.returncode})")
    matches: list[str] = []
    for line in res.stdout.decode(_UTF8, _REPLACE).splitlines():
        match = TRUST_ROW_RE.fullmatch(line.rstrip())
        if match and match.group(1) == nick:
            matches.append(match.group(2))
    return matches == ["C,,"]


def _unique_record_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise HostStateError("duplicate key in trust-record.json")
    return result


def _validate_record_entry(entry: Any, sb_roots: Sequence[Path]) -> dict[str, str]:
    if not isinstance(entry, dict) or set(entry) != _ENTRY_KEYS:
        raise HostStateError("invalid entry schema in trust-record.json")
    db = entry["db"]
    nick = entry[_KEY_NICKNAME]
    fp = entry[_KEY_FINGERPRINT]
    state = entry[_KEY_STATE]
    if not all(isinstance(v, str) for v in (db, nick, fp, state)):
        raise HostStateError("non-string field in trust-record.json")
    if not db.startswith("/") or db.startswith("//") or ht.has_control_chars(db) or ".." in Path(db).parts:
        raise HostStateError(f"unsafe db path in trust-record.json: {db!r}")
    if ht.is_within_any(Path(db), (*sb_roots, _ETC_PKI)):
        raise HostStateError(f"forbidden db path in trust-record.json: {db!r}")
    if not nick or ht.has_control_chars(nick):
        raise HostStateError("invalid nickname in trust-record.json")
    if not FP_HEX_RE.fullmatch(fp):
        raise HostStateError("invalid fingerprint in trust-record.json")
    if state not in VALID_RECORD_STATES:
        raise HostStateError(f"invalid state in trust-record.json: {state!r}")
    return {"db": db, _KEY_NICKNAME: nick, _KEY_FINGERPRINT: fp, _KEY_STATE: state}


def load_and_validate_records(ca_dir: Path, sb_roots: Sequence[Path]) -> list[dict[str, str]]:
    """Read and strictly validate `trust-record.json` without mutating malformed bytes."""
    dir_fd = os.open(ca_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        try:
            raw = ht.read_dir_bounded_regular(
                dir_fd,
                RECORD_FILENAME,
                limit=ht.MAX_FILE_BYTES,
                allowed_uids=(os.geteuid(),),
                forbidden_mode_mask=0o077,
            )
        except FileNotFoundError:
            return []
        except (ht.UnsafePathError, OSError) as exc:
            raise HostStateError(f"cannot read trust-record.json: {exc}") from exc
    finally:
        os.close(dir_fd)
    try:
        doc = json.loads(raw.decode(_UTF8), object_pairs_hook=_unique_record_object)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HostStateError(f"corrupt trust-record.json: {exc}") from exc
    if not isinstance(doc, dict) or set(doc) != {_KEY_VERSION, _KEY_ENTRIES}:
        raise HostStateError("invalid root schema in trust-record.json")
    if type(doc[_KEY_VERSION]) is not int or doc[_KEY_VERSION] != RECORD_VERSION:
        raise HostStateError("unsupported trust-record.json version")
    raw_entries = doc[_KEY_ENTRIES]
    if not isinstance(raw_entries, list):
        raise HostStateError("entries must be a list in trust-record.json")
    validated: list[dict[str, str]] = []
    seen_pairs: set[tuple[str, str]] = set()
    for item in raw_entries:
        rec = _validate_record_entry(item, sb_roots)
        pair = (rec["db"], rec[_KEY_NICKNAME])
        if pair in seen_pairs:
            raise HostStateError(f"duplicate (db, nickname) entry in trust-record.json: {pair}")
        seen_pairs.add(pair)
        validated.append(rec)
    return validated


def atomic_write_records(ca_dir: Path, records: list[dict[str, str]]) -> None:
    """Atomically persist `trust-record.json` (0o600 + fsync + replace + dir fsync)."""
    payload = (json.dumps({_KEY_VERSION: RECORD_VERSION, _KEY_ENTRIES: records}, indent=2, sort_keys=True) + "\n").encode(_UTF8)
    tmp_path: str | None = None
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=".trust-record.", dir=ca_dir)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb", closefd=False) as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, ca_dir / RECORD_FILENAME)
        tmp_path = None
        dir_fd = os.open(ca_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError as exc:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise HostStateError(f"failed to persist trust-record.json: {exc}") from exc


def _find_record(records: list[dict[str, str]], db: str, nick: str) -> dict[str, str] | None:
    for entry in records:
        if entry["db"] == db and entry[_KEY_NICKNAME] == nick:
            return entry
    return None


def _commit_record_state(
    ca_dir: Path,
    records: list[dict[str, str]],
    db: str,
    nick: str,
    fp: str,
    state: str,
) -> list[dict[str, str]]:
    updated = [e for e in records if not (e["db"] == db and e[_KEY_NICKNAME] == nick)]
    updated.append({"db": db, _KEY_NICKNAME: nick, _KEY_FINGERPRINT: fp, _KEY_STATE: state})
    atomic_write_records(ca_dir, updated)
    return updated


def _remove_record(
    ca_dir: Path,
    records: list[dict[str, str]],
    db: str,
    nick: str,
) -> list[dict[str, str]]:
    updated = [e for e in records if not (e["db"] == db and e[_KEY_NICKNAME] == nick)]
    atomic_write_records(ca_dir, updated)
    return updated


def verified_rollback(ctx: TrustContext, pinned: PinnedDb, nick: str, want_fp: str) -> bool:
    """Re-verify `dir_fd` DB files and roll back only our fingerprint-matched CA."""
    dir_fd = cast(int, pinned.dir_fd)
    try:
        verify_db_files_in_dir_fd(dir_fd, allow_absent=False)
        cur = nick_fps(ctx.runner, pinned.sql_spec, nick, extra_env=ctx.extra_env)
        if not cur:
            verify_db_files_in_dir_fd(dir_fd, allow_absent=False)
            return True
        if cur != [want_fp]:
            return False
        res = ctx.runner.exec_tool(
            _CERTUTIL,
            ["-D", "-d", pinned.sql_spec, "-n", nick],
            extra_env=ctx.extra_env,
        )
        if res.returncode != 0:
            return False
        verify_db_files_in_dir_fd(dir_fd, allow_absent=False)
        return nick_fps(ctx.runner, pinned.sql_spec, nick, extra_env=ctx.extra_env) == []
    except (ht.UnsafePathError, UnsafeDbError, NssQueryError, subprocess.TimeoutExpired, OSError):
        return False


def _build_trust_context(
    runner: ht.HostToolsRunner,
    home: Path,
    xdg_data_home: Path | None,
    extra_env: Mapping[str, str] | None,
) -> TrustContext:
    sb_roots = ht.sandbox_roots(runner.sandbox_home, runner.base_env, extra_env, extra_homes=(home,))
    home_real = ht.validate_forwarded_host_dir(str(home), sb_roots, allow_missing_tail=False)
    xdg_real = (
        ht.validate_forwarded_host_dir(str(xdg_data_home), sb_roots, allow_missing_tail=True)
        if xdg_data_home is not None
        else None
    )
    return TrustContext(
        runner=runner,
        sb_roots=sb_roots,
        home_real=home_real,
        xdg_data_real=xdg_real,
        extra_env=extra_env,
    )


def _handle_existing_cert(
    op: _InstallOp,
    records: list[dict[str, str]],
    pinned: PinnedDb,
    raw_db: Path,
    fps: list[str],
    existing: dict[str, str] | None,
) -> tuple[list[dict[str, str]], TargetResult]:
    db_str = str(pinned.path)
    if fps != [op.want_fp]:
        return records, TargetResult(db_str, "collision", f"foreign certificate already uses {op.nick}")
    if has_ca_trust_flag(op.ctx.runner, pinned.sql_spec, op.nick, extra_env=op.ctx.extra_env):
        if existing and existing[_KEY_STATE] == _STATE_PENDING:
            records = _commit_record_state(op.ca_dir, records, db_str, op.nick, op.want_fp, _STATE_INSTALLED)
            return records, TargetResult(db_str, "recovered_installed")
        return records, TargetResult(db_str, "already_present")
    if existing and existing[_KEY_STATE] == _STATE_PENDING:
        try:
            verify_pinned_db_unchanged(pinned, raw_db, op.ctx)
        except (ht.UnsafePathError, UnsafeDbError, OSError):
            return records, TargetResult(db_str, _OUTCOME_FAILED_PENDING, "path drifted before rollback")
        if verified_rollback(op.ctx, pinned, op.nick, op.want_fp):
            records = _remove_record(op.ca_dir, records, db_str, op.nick)
            return records, TargetResult(db_str, "failed_rolled_back", "rolled back pending trust mismatch")
        return records, TargetResult(db_str, _OUTCOME_FAILED_PENDING, "rollback unverified")
    return records, TargetResult(db_str, "trust_mismatch", "existing certificate lacks C,, trust")


def _handle_pre_mutation_move(
    op: _InstallOp,
    records: list[dict[str, str]],
    pinned: PinnedDb,
) -> tuple[list[dict[str, str]], TargetResult]:
    dir_fd = cast(int, pinned.dir_fd)
    db_str = str(pinned.path)
    can_clear = False
    try:
        verify_db_files_in_dir_fd(dir_fd, allow_absent=False)
        can_clear = nick_fps(op.ctx.runner, pinned.sql_spec, op.nick, extra_env=op.ctx.extra_env) == []
    except (ht.UnsafePathError, UnsafeDbError, NssQueryError, subprocess.TimeoutExpired, OSError):
        can_clear = False
    if can_clear:
        records = _remove_record(op.ca_dir, records, db_str, op.nick)
        return records, TargetResult(db_str, "failed_pre_mutation_moved", "live path moved before certutil -A")
    return records, TargetResult(db_str, _OUTCOME_FAILED_PENDING, "pinned DB tampered before certutil -A")


def _mutate_and_verify_add(op: _InstallOp, pinned: PinnedDb, raw_db: Path) -> bool:
    try:
        res = op.ctx.runner.exec_tool(
            _CERTUTIL,
            ["-A", "-d", pinned.sql_spec, "-t", "C,,", "-n", op.nick, "-i", op.pinned_ca.proc_path],
            extra_env=op.ctx.extra_env,
        )
        if res.returncode != 0:
            return False
        if nick_fps(op.ctx.runner, pinned.sql_spec, op.nick, extra_env=op.ctx.extra_env) != [op.want_fp]:
            return False
        if not has_ca_trust_flag(op.ctx.runner, pinned.sql_spec, op.nick, extra_env=op.ctx.extra_env):
            return False
        verify_pinned_db_unchanged(pinned, raw_db, op.ctx)
        return True
    except (ht.UnsafePathError, UnsafeDbError, NssQueryError, subprocess.TimeoutExpired, OSError):
        return False


def _install_one_target(
    op: _InstallOp,
    records: list[dict[str, str]],
    raw_db: Path,
) -> tuple[list[dict[str, str]], TargetResult]:
    try:
        with open_pinned_nss_db(raw_db, op.ctx, allow_absent=True) as pinned:
            if pinned.status == _STATUS_ABSENT:
                return records, TargetResult(str(pinned.path), "skipped_missing")
            if not pinned.writable:
                return records, TargetResult(str(pinned.path), "skipped_unwritable")
            db_str = str(pinned.path)
            existing = _find_record(records, db_str, op.nick)
            if existing and existing[_KEY_FINGERPRINT] != op.want_fp:
                return records, TargetResult(db_str, "record_conflict")
            fps = nick_fps(op.ctx.runner, pinned.sql_spec, op.nick, extra_env=op.ctx.extra_env)
            if fps:
                return _handle_existing_cert(op, records, pinned, raw_db, fps, existing)
            records = _commit_record_state(op.ca_dir, records, db_str, op.nick, op.want_fp, _STATE_PENDING)
            try:
                verify_pinned_db_unchanged(pinned, raw_db, op.ctx)
            except (ht.UnsafePathError, UnsafeDbError, OSError):
                return _handle_pre_mutation_move(op, records, pinned)
            if not _mutate_and_verify_add(op, pinned, raw_db):
                if verified_rollback(op.ctx, pinned, op.nick, op.want_fp):
                    records = _remove_record(op.ca_dir, records, db_str, op.nick)
                    return records, TargetResult(db_str, "failed_rolled_back")
                return records, TargetResult(db_str, _OUTCOME_FAILED_PENDING)
            try:
                records = _commit_record_state(op.ca_dir, records, db_str, op.nick, op.want_fp, _STATE_INSTALLED)
            except HostStateError:
                verified_rollback(op.ctx, pinned, op.nick, op.want_fp)
                raise
            return records, TargetResult(db_str, _STATE_INSTALLED)
    except (ht.UnsafePathError, UnsafeDbError, NssQueryError, subprocess.TimeoutExpired, OSError) as exc:
        return records, TargetResult(str(raw_db), "failed_target", str(exc))


def install_ca(
    runner: ht.HostToolsRunner,
    ca_pem: Path,
    ca_state_dir: Path,
    targets: Sequence[Path],
    *,
    home: Path,
    xdg_data_home: Path | None = None,
    extra_env: Mapping[str, str] | None = None,
) -> list[TargetResult]:
    """Install `ca_pem` into allowlisted NSS DB targets with write-ahead ownership records."""
    ctx = _build_trust_context(runner, home, xdg_data_home, extra_env)
    ca_dir = ht.validate_private_dir(ca_state_dir, ctx.sb_roots, create=True)
    results: list[TargetResult] = []
    with open_pinned_ca_pem(ca_pem, ctx.sb_roots) as pinned_ca, ht.persistent_flock(ca_dir / LOCK_FILENAME):
        records = load_and_validate_records(ca_dir, ctx.sb_roots)
        want_fp = fp_of_pem_bytes(runner, pinned_ca.data, extra_env=extra_env)
        op = _InstallOp(
            ctx=ctx,
            ca_dir=ca_dir,
            pinned_ca=pinned_ca,
            nick=f"oc-sandbox-CA-{want_fp[:12]}",
            want_fp=want_fp,
        )
        for raw_db in targets:
            records, outcome = _install_one_target(op, records, raw_db)
            results.append(outcome)
    return results


def _uninstall_one_entry(
    ctx: TrustContext,
    entry: dict[str, str],
) -> tuple[bool, TargetResult]:
    """Attempt removal of one recorded entry; returns `(keep_entry, TargetResult)`."""
    db_str = entry["db"]
    nick = entry[_KEY_NICKNAME]
    fp = entry[_KEY_FINGERPRINT]
    db_path = Path(db_str)
    try:
        with open_pinned_nss_db(db_path, ctx, allow_absent=True) as pinned:
            if pinned.status == _STATUS_ABSENT:
                return False, TargetResult(db_str, "already_gone")
            fps = nick_fps(ctx.runner, pinned.sql_spec, nick, extra_env=ctx.extra_env)
            if not fps:
                return False, TargetResult(db_str, "already_gone")
            if fps != [fp]:
                return False, TargetResult(db_str, "left_untouched", "certificate is no longer ours")
            verify_pinned_db_unchanged(pinned, db_path, ctx)
            res = ctx.runner.exec_tool(
                _CERTUTIL,
                ["-D", "-d", pinned.sql_spec, "-n", nick],
                extra_env=ctx.extra_env,
            )
            if res.returncode != 0:
                return True, TargetResult(db_str, _OUTCOME_FAILED_REMOVE, f"certutil -D rc={res.returncode}")
            if nick_fps(ctx.runner, pinned.sql_spec, nick, extra_env=ctx.extra_env):
                return True, TargetResult(db_str, _OUTCOME_FAILED_REMOVE, "certificate still present after -D")
            verify_pinned_db_unchanged(pinned, db_path, ctx)
            return False, TargetResult(db_str, "removed")
    except (ht.UnsafePathError, UnsafeDbError, NssQueryError, subprocess.TimeoutExpired, OSError) as exc:
        return True, TargetResult(db_str, _OUTCOME_FAILED_REMOVE, str(exc))


def uninstall_all(
    runner: ht.HostToolsRunner,
    ca_state_dir: Path,
    *,
    home: Path,
    xdg_data_home: Path | None = None,
    extra_env: Mapping[str, str] | None = None,
) -> list[TargetResult]:
    """Remove only recorded certificates whose SHA-256 fingerprint still matches."""
    ctx = _build_trust_context(runner, home, xdg_data_home, extra_env)
    walk = ht.trusted_walk(
        ca_state_dir,
        ctx.sb_roots,
        follow_final=False,
        allow_missing_tail=True,
        check_ancestor_modes=True,
    )
    if walk.missing_tail:
        return []
    ca_dir = ht.validate_private_dir(ca_state_dir, ctx.sb_roots, create=False)
    results: list[TargetResult] = []
    with ht.persistent_flock(ca_dir / LOCK_FILENAME):
        records = load_and_validate_records(ca_dir, ctx.sb_roots)
        kept: list[dict[str, str]] = []
        for entry in records:
            keep, outcome = _uninstall_one_entry(ctx, entry)
            if keep:
                kept.append(entry)
            results.append(outcome)
        atomic_write_records(ca_dir, kept)
    return results
