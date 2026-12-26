"""Owner-only 0600 remote image ledger shared by workstation preflight and remote worker."""

from collections.abc import Callable, Mapping
from contextlib import suppress
import json
import os
from pathlib import Path
import re
import secrets
import stat
import time

ALLOWED_ROLES = frozenset({"agent", "relay"})
MAX_LEDGER_BYTES = 65_536
MAX_IMAGE_AGE_SECONDS = 7 * 86_400

IMAGE_STATUS_OK = "ok"
IMAGE_STATUS_MISSING = "missing"
IMAGE_STATUS_EXPIRED = "expired"
IMAGE_STATUS_OUTDATED = "outdated"
IMAGE_STATUS_CLOCK_SKEW = "clock_skew"

_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_REG_OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_WRITE_OPEN_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC

_ERR_INVALID_DIGEST = "invalid_digest"
_ERR_INVALID_ROLE = "invalid_role"
_ERR_LEDGER_CORRUPT = "ledger_corrupt"
_KEY_IMAGE_ID = "image_id"
_KEY_BUILT_AT = "built_at_epoch"
_KEY_CTX_HASH = "build_context_hash"
_MSG_LEDGER_CAP = "ledger exceeds size cap"
_ENC_UTF8 = "utf-8"


class PreflightError(RuntimeError):
    """Fail-closed remote preflight or trusted image-ledger error."""

    def __init__(self, code: str, message: str, *, remediation: str = "") -> None:
        self.code = code
        self.message = message
        self.remediation = remediation
        full = f"{code}: {message}" if not remediation else f"{code}: {message} ({remediation})"
        super().__init__(full)


ImageLedgerError = PreflightError


def _require(condition: bool, code: str, message: str, *, remediation: str = "") -> None:
    if not condition:
        raise PreflightError(code, message, remediation=remediation)


def validate_hex64(value: object, label: str) -> str:
    """Validate that value is a 64-character lowercase hexadecimal digest."""
    if not isinstance(value, str) or not _HEX64_RE.fullmatch(value):
        raise PreflightError(_ERR_INVALID_DIGEST, f"invalid {label}")
    return value


def _open_private_dir(path: Path) -> int:
    fd = -1
    try:
        fd = os.open(path, _DIR_OPEN_FLAGS)
        info = os.fstat(fd)
        _require(stat.S_ISDIR(info.st_mode), _ERR_LEDGER_CORRUPT, f"expected directory: {path}")
        _require(info.st_uid == os.geteuid(), _ERR_LEDGER_CORRUPT, f"directory owner mismatch: {path}")
        _require((stat.S_IMODE(info.st_mode) & 0o077) == 0, _ERR_LEDGER_CORRUPT, f"non-private dir: {path}")
        out = fd
        fd = -1
        return out
    except OSError as exc:
        raise PreflightError(_ERR_LEDGER_CORRUPT, f"unsafe ledger dir {path}: {exc}") from None
    finally:
        if fd >= 0:
            os.close(fd)


def validate_ledger_entries(raw: object) -> dict[str, dict[str, object]]:
    """Validate and normalize a decoded image-ledger.json mapping."""
    if not isinstance(raw, dict):
        raise PreflightError(_ERR_LEDGER_CORRUPT, "image ledger root must be a JSON object")
    cleaned: dict[str, dict[str, object]] = {}
    for key, entry in raw.items():
        _require(isinstance(key, str) and ":" in key, _ERR_LEDGER_CORRUPT, "malformed ledger key")
        role, ctx_hash = key.split(":", 1)
        _require(role in ALLOWED_ROLES, _ERR_LEDGER_CORRUPT, f"invalid ledger role: {role}")
        validate_hex64(ctx_hash, _KEY_CTX_HASH)
        if not isinstance(entry, dict):
            raise PreflightError(_ERR_LEDGER_CORRUPT, f"malformed ledger entry: {key}")
        img_id = validate_hex64(entry.get(_KEY_IMAGE_ID), _KEY_IMAGE_ID)
        built = entry.get(_KEY_BUILT_AT)
        _require(type(built) is int and built >= 0, _ERR_LEDGER_CORRUPT, f"invalid built_at_epoch: {key}")
        cleaned[key] = {_KEY_IMAGE_ID: img_id, _KEY_BUILT_AT: built}
    return cleaned


def _classify_one_role(
    role: str,
    cleaned: Mapping[str, Mapping[str, object]],
    *,
    ctx_hash: str | None,
    inspected_ids: Mapping[str, str],
    now: int,
) -> tuple[str | None, str]:
    if ctx_hash is not None:
        validate_hex64(ctx_hash, _KEY_CTX_HASH)
        entry = cleaned.get(f"{role}:{ctx_hash}")
        if entry is not None:
            built = int(entry[_KEY_BUILT_AT])  # type: ignore[arg-type]
            img_id = str(entry[_KEY_IMAGE_ID])
            if built > now:
                return None, IMAGE_STATUS_CLOCK_SKEW
            if now - built > MAX_IMAGE_AGE_SECONDS:
                return None, IMAGE_STATUS_EXPIRED
            if inspected_ids.get(img_id) == img_id:
                return img_id, IMAGE_STATUS_OK
            return None, IMAGE_STATUS_MISSING
    prefix = f"{role}:"
    if any(key.startswith(prefix) for key in cleaned):
        return None, IMAGE_STATUS_OUTDATED
    return None, IMAGE_STATUS_MISSING


class RemoteImageLedger:
    """Owner-only 0600 ledger mapping (role, build_context_hash) -> verified 64-hex image_id."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def load(self) -> dict[str, dict[str, object]]:
        """Read and validate the 0600 ledger file; returns {} if absent, raises on corruption."""
        parent_fd = _open_private_dir(self.path.parent)
        fd = -1
        try:
            try:
                fd = os.open(self.path.name, _REG_OPEN_FLAGS, dir_fd=parent_fd)
            except FileNotFoundError:
                return {}
            info = os.fstat(fd)
            _require(stat.S_ISREG(info.st_mode), _ERR_LEDGER_CORRUPT, "ledger is not a regular file")
            _require(info.st_uid == os.geteuid(), _ERR_LEDGER_CORRUPT, "ledger owner mismatch")
            _require(info.st_nlink == 1, _ERR_LEDGER_CORRUPT, "hardlinked ledger refused")
            _require(stat.S_IMODE(info.st_mode) == 0o600, _ERR_LEDGER_CORRUPT, "ledger must be mode 0600")
            _require(info.st_size <= MAX_LEDGER_BYTES, _ERR_LEDGER_CORRUPT, _MSG_LEDGER_CAP)
            with os.fdopen(fd, "rb") as handle:
                fd = -1
                data = handle.read(MAX_LEDGER_BYTES + 1)
            _require(len(data) <= MAX_LEDGER_BYTES, _ERR_LEDGER_CORRUPT, _MSG_LEDGER_CAP)
        except OSError as exc:
            raise PreflightError(_ERR_LEDGER_CORRUPT, f"cannot read ledger: {exc}") from None
        finally:
            if fd >= 0:
                os.close(fd)
            os.close(parent_fd)
        try:
            parsed = json.loads(data.decode(_ENC_UTF8))
        except ValueError as exc:
            raise PreflightError(_ERR_LEDGER_CORRUPT, f"invalid ledger JSON: {exc}") from None
        return validate_ledger_entries(parsed)

    @classmethod
    def classify_entries(
        cls,
        raw_entries: object,
        *,
        build_context_hashes: Mapping[str, str],
        inspected_ids: Mapping[str, str],
        now: int,
    ) -> tuple[dict[str, str], dict[str, str]]:
        """Classify each role into ok/missing/expired/outdated/clock_skew from raw ledger + inspect facts."""
        cleaned = validate_ledger_entries(raw_entries)
        _require(type(now) is int and now >= 0, _ERR_LEDGER_CORRUPT, "invalid remote_now_epoch")
        image_ids: dict[str, str] = {}
        image_status: dict[str, str] = {}
        for role in sorted(ALLOWED_ROLES):
            img_id, status = _classify_one_role(
                role,
                cleaned,
                ctx_hash=build_context_hashes.get(role),
                inspected_ids=inspected_ids,
                now=now,
            )
            image_status[role] = status
            if img_id is not None:
                image_ids[role] = img_id
        return image_ids, image_status

    def lookup(
        self,
        role: str,
        build_context_hash: str,
        *,
        inspect_image: Callable[[str], str | None],
        now: float | None = None,
    ) -> str | None:
        """Return verified 64-hex image_id for (role, build_context_hash) if fresh and present."""
        _require(role in ALLOWED_ROLES, _ERR_INVALID_ROLE, f"unsupported image role: {role}")
        validate_hex64(build_context_hash, _KEY_CTX_HASH)
        entries = self.load()
        entry = entries.get(f"{role}:{build_context_hash}")
        inspected_ids: dict[str, str] = {}
        if entry is not None:
            candidate_id = str(entry[_KEY_IMAGE_ID])
            got = inspect_image(candidate_id)
            inspected_ids[candidate_id] = got if isinstance(got, str) else ""
        current = int(time.time()) if now is None else int(now)
        image_ids, _ = self.classify_entries(
            entries,
            build_context_hashes={role: build_context_hash},
            inspected_ids=inspected_ids,
            now=current,
        )
        return image_ids.get(role)

    def _write_entries(self, entries: Mapping[str, Mapping[str, object]]) -> None:
        encoded = (json.dumps(entries, indent=2, sort_keys=True) + "\n").encode(_ENC_UTF8)
        _require(len(encoded) <= MAX_LEDGER_BYTES, _ERR_LEDGER_CORRUPT, _MSG_LEDGER_CAP)

        parent_fd = _open_private_dir(self.path.parent)
        tmp_name = f".ledger-{secrets.token_hex(6)}.tmp"
        try:
            fd = os.open(tmp_name, _WRITE_OPEN_FLAGS, 0o600, dir_fd=parent_fd)
            with os.fdopen(fd, "wb") as handle:
                handle.write(encoded)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self.path.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            os.fsync(parent_fd)
        except OSError as exc:
            with suppress(OSError):
                os.unlink(tmp_name, dir_fd=parent_fd)
            raise PreflightError(_ERR_LEDGER_CORRUPT, f"cannot write ledger: {exc}") from None
        finally:
            os.close(parent_fd)

    def record(
        self,
        role: str,
        build_context_hash: str,
        image_id: str,
        *,
        now: float | None = None,
    ) -> None:
        """Atomically record (role, build_context_hash) -> image_id in 0600 ledger."""
        _require(role in ALLOWED_ROLES, _ERR_INVALID_ROLE, f"unsupported image role: {role}")
        validate_hex64(build_context_hash, _KEY_CTX_HASH)
        validate_hex64(image_id, _KEY_IMAGE_ID)
        entries = self.load()
        entries[f"{role}:{build_context_hash}"] = {
            _KEY_IMAGE_ID: image_id,
            _KEY_BUILT_AT: int(time.time()) if now is None else int(now),
        }
        self._write_entries(entries)

    def record_and_prune_role(
        self,
        role: str,
        build_context_hash: str,
        image_id: str,
        *,
        now: float | None = None,
    ) -> list[str]:
        """Atomically record the new role image, prune older same-role entries, and return unreferenced old IDs."""
        _require(role in ALLOWED_ROLES, _ERR_INVALID_ROLE, f"unsupported image role: {role}")
        validate_hex64(build_context_hash, _KEY_CTX_HASH)
        validate_hex64(image_id, _KEY_IMAGE_ID)
        entries = self.load()
        prefix = f"{role}:"
        prior_ids: set[str] = set()
        for key in list(entries):
            if key.startswith(prefix):
                prior_ids.add(str(entries[key][_KEY_IMAGE_ID]))
                del entries[key]
        entries[f"{role}:{build_context_hash}"] = {
            _KEY_IMAGE_ID: image_id,
            _KEY_BUILT_AT: int(time.time()) if now is None else int(now),
        }
        self._write_entries(entries)
        still_referenced = {str(ent[_KEY_IMAGE_ID]) for ent in entries.values()}
        return sorted(prior_ids - still_referenced - {image_id})
