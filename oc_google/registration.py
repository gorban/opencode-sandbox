"""Durable local Google enrollment observations and launch records."""

from collections.abc import Callable
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass, field, replace
import errno
from enum import StrEnum
import fcntl
from hashlib import sha256
from hmac import compare_digest
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import threading
import time

from oc_providers.config import ProviderConfigError, _account_home, _check_dir_stat, _inside_sandbox
from oc_providers.contracts import is_valid_instance_label, is_valid_model_slug
from oc_providers.ordinary_holds import OrdinaryHoldError, OrdinaryHoldStore

from .account_binding import AccountBindingError, SubjectProof, bind_subject, derive_shared_account_hold_key, rebind_subject
from .cold_catalog import CatalogModelSpec
from .metadata_destination import MetadataRoute
from .oauth_exchange import OAuthExchangeError, RefreshTokenBuffer, _credential_fields, validate_refresh_form


_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_ACP_TOKEN = "acp_token.json"
_RECORD = "registration.json"
_LOCK = "registration.lock"
_LOCK_HOLD = b"!"
_LOCK_READY = b"R"
_CUSTODY = "cold-custody.json"
_INVOCATION = "cold-invocation.json"
_REFRESH_CUSTODY = "refresh-custody.json"
_REFRESH_INVOCATION = "refresh-invocation.json"
_UNSET = object()
_LIMIT = 16384
_CREDENTIAL_LIMIT = 65536
_LOCK_TIME = .5
_RUNTIME_PARENT = Path("/run/user")
_CATALOG_MODEL = "gemini-2.5-flash"
_CATALOG_FIELD = "historical_catalog_models"
_CATALOG_META_FIELD = "historical_catalog_meta"
_HOLD_KEY_FIELD = "account_hold_key"
_MAX_PICKER_MODELS = 64
_MAX_OUTPUT_TOKENS = 65_535
_SESSIONS_DIR = "sessions"


_STORAGE_UNAVAILABLE = "Google registration storage is unavailable"
_RUNTIME_PARENT_NOT_PRIVATE = "Google runtime parent directory is not private"
_HISTORICAL_CATALOG_UNAVAILABLE = "Google historical catalog is unavailable"
_TEMP_CLEANUP_INSPECTION = "Google registration temporary cleanup requires inspection"
_COLD_STAGE_CLEANUP_INSPECTION = "Google cold replica staging cleanup requires inspection"


class RegistrationUnavailable(RuntimeError):
    """The local enrollment authority cannot advance or be verified."""


class RegistrationBusy(RegistrationUnavailable):
    """The registration lock is currently held by another operation."""


class AccountSessionBusy(RegistrationUnavailable):
    """The per-account Google session lock is currently held by an active session or refresh."""


def _retain_cleanup_uncertainty(primary, cleanup, message):
    uncertainty = RegistrationUnavailable(message)
    uncertainty.__cause__ = cleanup
    primary.cleanup_uncertainties = getattr(primary, "cleanup_uncertainties", ()) + (uncertainty,)
    primary.add_note(message)


def _storage_refusal(error, message):
    refusal = RegistrationUnavailable(message)
    uncertainties = getattr(error, "cleanup_uncertainties", ())
    if uncertainties:
        refusal.cleanup_uncertainties = uncertainties
    return refusal


@contextmanager
def _metadata_storage_errors():
    try:
        yield
    except (OSError, ProviderConfigError) as error:
        raise _storage_refusal(error, "Google metadata settlement storage is unavailable") from None


class Phase(StrEnum):
    PENDING = "pending"
    ENROLLING = "enrolling"
    ENROLLMENT_RETIRED = "enrollment-retired"
    COLD_PENDING = "cold-pending"
    COLD_CHECKING = "cold-checking"
    COLD_RETIREMENT_OBSERVED = "cold-retirement-observed"


_ENROLLMENT_ROUTES = (MetadataRoute.TOKEN, MetadataRoute.USERINFO, MetadataRoute.LOAD_CODE_ASSIST)
_COLD_ROUTES = (*_ENROLLMENT_ROUTES, MetadataRoute.FETCH_AVAILABLE_MODELS)


@dataclass(frozen=True)
class FileIdentity:
    device: int
    inode: int

    @classmethod
    def of(cls, info):
        return cls(info.st_dev, info.st_ino)


@dataclass(frozen=True)
class Enrollment:
    label: str
    registration_id: str
    generation: str
    attempt: str
    build_digest: str
    profile_identity: FileIdentity
    subject_key_identity: FileIdentity


@dataclass(frozen=True)
class ColdCheck:
    enrollment: Enrollment
    nonce: str
    credential_identity: FileIdentity
    is_refresh: bool = False
    prior_refresh_count: int = 0


@dataclass(frozen=True)
class ColdObservation:
    """Caller-reported metadata and retirement for one local cold check."""

    check: ColdCheck
    authenticated_metadata: bool
    prompt_count: int
    native_retired: bool


@dataclass(frozen=True)
class RegistrationStatus:
    label: str
    registration_id: str
    generation: str
    phase: Phase
    build_digest: str = field(default="", compare=False)
    account_hold_key: str | None = field(default=None, compare=False)
    record_mtime_ns: int | None = field(default=None, compare=False)


@dataclass(frozen=True)
class LabelInventory:
    valid: tuple[str, ...]
    unsafe_positions: tuple[int, ...]
    resumable_disconnects: tuple[str, ...] = ()


@dataclass(frozen=True)
class OrphanProfileReport:
    orphan_ages: tuple[float, ...]
    unsafe_positions: tuple[int, ...]


@dataclass(frozen=True)
class RuntimeTarget:
    parent: Path
    leaf: str
    device: int
    inode: int
    uid: int | None


@dataclass(frozen=True)
class DisconnectSummary:
    label: str
    phase_label: str
    generation: str | None
    generation_from_subject_key: bool
    profile_path: Path | None
    profile_present: bool
    profile_has_token: bool
    label_path: Path
    runtime_targets: tuple[RuntimeTarget, ...]
    is_empty_begin_stub: bool
    resuming_moved_label: bool
    account_hold_key: str | None = None


@dataclass(frozen=True, slots=True)
class HistoricalGoogleCatalog:
    """Model projection at native cold retirement for one published registration."""

    models: tuple[str, ...]
    model_specs: tuple[CatalogModelSpec, ...] = ()
    version: int = 2
    truncated: bool = False
    acp_intersected: bool = False
    observed_at_unix: int | None = None
    refresh_count: int = 0

    def resolved_specs(self) -> tuple[CatalogModelSpec, ...]:
        if self.model_specs:
            return self.model_specs
        return tuple(CatalogModelSpec(id=m) for m in self.models)


@dataclass(frozen=True)
class PinnedProfile:
    path: Path
    fd: int
    reserve_enrollment_spawn: Callable[..., None] | None
    bind_subject: Callable[..., SubjectProof]
    spend_metadata: Callable[..., None]
    refresh_form: Callable[[bytes], bytes]
    verify_cold_source: Callable[[], None]
    stage_cold_source: Callable[..., "ColdReplica"]
    bind_native_invocation: Callable[..., None]
    verify_native_invocation: Callable[..., None]
    complete_cold_custody: Callable[..., RegistrationStatus]
    complete_enrollment: Callable[..., RegistrationStatus]
    phase_scope: object
    record_native_custody: Callable[..., None]


@dataclass(frozen=True)
class _Record:
    version: int
    enrollment: Enrollment
    lock_identity: FileIdentity
    phase: Phase
    check_nonce: str | None = None
    credential_identity: FileIdentity | None = None
    subject_digest: str | None = None
    cold_subject_observed: bool = False
    enrollment_metadata_spent: int = 0
    cold_metadata_spent: int = 0
    metadata_pending: bool = False
    historical_catalog_models: tuple[str, ...] | None = None
    historical_catalog_meta: dict[str, object] | None = None
    account_hold_key: str | None = None

    def status(self):
        return RegistrationStatus(self.enrollment.label, self.enrollment.registration_id,
                                  self.enrollment.generation, self.phase, self.enrollment.build_digest,
                                  self.account_hold_key)

    def check(self):
        return ColdCheck(self.enrollment, self.check_nonce, self.credential_identity)


class ColdReplica:
    """An attempt-owned mount and cleanup capability, pinned until settlement."""

    def __init__(self, root, runtime_fd, root_fd, profile_fd, unit, reserve_spawn, abandon):
        self.root = root
        self.unit = unit
        self._reserve_spawn = reserve_spawn
        self._abandon = abandon
        self._runtime_fd = self._root_fd = self._profile_fd = None
        self._service = None
        self._invocation = None
        self._cleanup_confirmed = False
        self._definite_no_spawn = None
        try:
            self._runtime_fd = os.dup(runtime_fd)
            self._root_fd = os.dup(root_fd)
            self._profile_fd = os.dup(profile_fd)
        except OSError:
            self.close()
            raise RegistrationUnavailable("Google cold replica descriptors are unavailable") from None

    def _require_open(self):
        if self._runtime_fd is None or self._root_fd is None or self._profile_fd is None:
            raise RegistrationUnavailable("Google cold replica has retired")

    def mount_path(self):
        self._require_open()
        profile = self.root / "profile"
        try:
            entry = os.stat(self.root.name, dir_fd=self._runtime_fd, follow_symlinks=False)
            if (not os.path.samestat(os.fstat(self._runtime_fd), self.root.parent.lstat())
                    or not os.path.samestat(os.fstat(self._root_fd), entry)
                    or not os.path.samestat(os.fstat(self._profile_fd), profile.lstat())):
                raise RegistrationUnavailable("Google cold replica mount changed")
        except OSError:
            raise RegistrationUnavailable("Google cold replica mount changed") from None
        return profile

    def remove(self):
        if self._service is None or self._service.retired != self._invocation:
            raise RegistrationUnavailable("Google cold replica still belongs to a live or uncertain service")
        self._remove_files()

    def _remove_files(self):
        self.mount_path()
        quarantine = self._quarantine
        try:
            os.mkdir(quarantine, 0o700, dir_fd=self._runtime_fd)
            quarantine_fd = os.open(quarantine, _DIRECTORY, dir_fd=self._runtime_fd)
            try:
                os.rename(self.root.name, "replica", src_dir_fd=self._runtime_fd, dst_dir_fd=quarantine_fd)
                entry = os.stat("replica", dir_fd=quarantine_fd, follow_symlinks=False)
                if not os.path.samestat(os.fstat(self._root_fd), entry):
                    raise RegistrationUnavailable("Google cold cleanup could not identify the recovered tree")
                shutil.rmtree("replica", dir_fd=quarantine_fd)
            finally:
                os.close(quarantine_fd)
            os.rmdir(quarantine, dir_fd=self._runtime_fd)
        except OSError:
            raise RegistrationUnavailable("Google cold replica cleanup is unavailable") from None
        if not self._deletion_absent():
            raise RegistrationUnavailable("Google cold replica removal is incomplete")
        self._cleanup_confirmed = True

    def _bind(self, service, invocation):
        if self._service is not None and (self._service is not service or self._invocation != invocation):
            raise RegistrationUnavailable("Google cold replica invocation already bound")
        self._service = service
        self._invocation = invocation

    def mount_source(self):
        self.mount_path()
        info = os.fstat(self._profile_fd)
        return Path(f"/proc/{os.getpid()}/fd/{self._profile_fd}"), info.st_dev, info.st_ino

    def reserve_spawn(self, authorized):
        self._reserve_spawn(self, authorized)

    def _failed_to_spawn(self, confirmed=lambda: True):
        self._definite_no_spawn = confirmed

    def _confirmed_no_spawn(self):
        return self._definite_no_spawn is not None and self._definite_no_spawn()

    def abandon_unlaunched(self):
        self._abandon(self)

    def removed(self):
        return self._cleanup_confirmed and self._deletion_absent()

    @property
    def _quarantine(self):
        return "." + self.root.name + "-retire"

    def _deletion_absent(self):
        self._require_open()
        try:
            return (os.path.samestat(os.fstat(self._runtime_fd), self.root.parent.lstat())
                    and os.fstat(self._root_fd).st_nlink == 0 and os.fstat(self._profile_fd).st_nlink == 0
                    and _absent(self.root.name, directory=self._runtime_fd)
                    and _absent(self._quarantine, directory=self._runtime_fd))
        except OSError:
            raise RegistrationUnavailable("Google cold replica removal cannot be verified") from None

    def close(self):
        for name in ("_profile_fd", "_root_fd", "_runtime_fd"):
            fd = getattr(self, name)
            if fd is not None:
                setattr(self, name, None)
                os.close(fd)


def _hex(value, width):
    return type(value) is str and re.fullmatch(rf"[0-9a-f]{{{width}}}", value) is not None


def _unique(pairs):
    values = dict(pairs)
    if len(values) != len(pairs):
        raise ValueError("duplicate registration record entry")
    return values


def _reject_json_constant(_):
    raise ValueError


def _file_identity(values):
    identity = FileIdentity(**values)
    if (type(identity.device) is not int or identity.device < 0
            or type(identity.inode) is not int or identity.inode <= 0):
        raise ValueError
    return identity


def _validate_stored_credential(values, phase, nonce, credential):
    cold = phase in (Phase.COLD_PENDING, Phase.COLD_CHECKING)
    if (cold and not _hex(nonce, 32)) or (not cold and nonce is not None):
        raise ValueError
    has_cold_profile = cold or phase == Phase.COLD_RETIREMENT_OBSERVED
    digest = values["subject_digest"]
    observed = values["cold_subject_observed"]
    hold_key = values.get(_HOLD_KEY_FIELD)
    has_credential = phase == Phase.ENROLLMENT_RETIRED or has_cold_profile
    if ((credential is not None) != has_credential
            or (digest is not None and not _hex(digest, 64))
            or (digest is None and has_cold_profile)
            or (digest is not None and phase == Phase.PENDING)
            or (_HOLD_KEY_FIELD in values and (not _hex(hold_key, 64) or digest is None or phase == Phase.PENDING))
            or type(observed) is not bool or (observed and phase != Phase.COLD_CHECKING)):
        raise ValueError
    return digest, observed, hold_key


def _validate_stored_admission(values, phase):
    enroll_spent, cold_spent = values["enrollment_metadata_spent"], values["cold_metadata_spent"]
    pending = values["metadata_pending"]
    if (type(enroll_spent) is not int or not 0 <= enroll_spent <= len(_ENROLLMENT_ROUTES)
            or type(cold_spent) is not int or not 0 <= cold_spent <= len(_COLD_ROUTES)
            or (enroll_spent and phase == Phase.PENDING)
            or (cold_spent and phase not in (Phase.COLD_CHECKING, Phase.COLD_RETIREMENT_OBSERVED))
            or type(pending) is not bool
            or (pending and not ((phase == Phase.ENROLLING and enroll_spent)
                                 or (phase == Phase.COLD_CHECKING and cold_spent)))):
        raise ValueError
    return enroll_spent, cold_spent, pending


def _record_version(values):
    if type(values) is not dict or type(values.get("version")) is not int:
        raise ValueError
    version = values["version"]
    fields = _Record.__dataclass_fields__.keys() - {_HOLD_KEY_FIELD}
    keys = values.keys() - {_HOLD_KEY_FIELD}
    if version == 1 and keys == fields - {_CATALOG_FIELD, _CATALOG_META_FIELD}:
        return version
    if version == 2 and keys == fields - {_CATALOG_META_FIELD}:
        return version
    if version == 3 and keys == fields and _HOLD_KEY_FIELD in values:
        return version
    raise ValueError


def _terminal_catalog_v2(values, phase, enroll_spent, cold_spent, pending):
    models = values[_CATALOG_FIELD]
    if (phase is not Phase.COLD_RETIREMENT_OBSERVED or enroll_spent != len(_ENROLLMENT_ROUTES)
            or cold_spent != len(_COLD_ROUTES) or pending
            or type(models) is not list or models not in ([], [_CATALOG_MODEL])):
        raise ValueError
    return tuple(models)


def _validate_catalog_meta_entry(entry) -> dict[str, object]:
    if (
        type(entry) is not dict
        or set(entry) != {"id", "tools", "context_limit", "output_limit"}
        or type(entry["id"]) is not str
        or not is_valid_model_slug(entry["id"])
        or type(entry["tools"]) is not bool
        or type(entry["context_limit"]) is not int
        or not 1 <= entry["context_limit"] < (1 << 31)
        or type(entry["output_limit"]) is not int
        or not 1 <= entry["output_limit"] <= _MAX_OUTPUT_TOKENS
    ):
        raise ValueError
    return {
        "context_limit": entry["context_limit"],
        "id": entry["id"],
        "output_limit": entry["output_limit"],
        "tools": entry["tools"],
    }


def _terminal_catalog_v3(values, phase, enroll_spent, cold_spent, pending, hold_key):
    models = values[_CATALOG_FIELD]
    meta = values[_CATALOG_META_FIELD]
    if (
        phase is not Phase.COLD_RETIREMENT_OBSERVED
        or enroll_spent != len(_ENROLLMENT_ROUTES)
        or cold_spent != len(_COLD_ROUTES)
        or pending
        or not _hex(hold_key, 64)
        or type(models) is not list
        or len(models) > _MAX_PICKER_MODELS
        or any(type(m) is not str or not is_valid_model_slug(m) for m in models)
        or len(set(models)) != len(models)
        or type(meta) is not dict
        or set(meta) != {"models", "truncated", "acp_intersected", "observed_at_unix", "refresh_count"}
        or type(meta["models"]) is not list
        or type(meta["truncated"]) is not bool
        or type(meta["acp_intersected"]) is not bool
        or type(meta["observed_at_unix"]) is not int
        or meta["observed_at_unix"] < 0
        or type(meta["refresh_count"]) is not int
        or not 0 <= meta["refresh_count"] < (1 << 31)
    ):
        raise ValueError
    cleaned_entries = [_validate_catalog_meta_entry(entry) for entry in meta["models"]]
    if [entry["id"] for entry in cleaned_entries] != models:
        raise ValueError
    cleaned_meta: dict[str, object] = {
        "acp_intersected": meta["acp_intersected"],
        "models": cleaned_entries,
        "observed_at_unix": meta["observed_at_unix"],
        "refresh_count": meta["refresh_count"],
        "truncated": meta["truncated"],
    }
    return tuple(models), cleaned_meta


def _encode(record):
    values = asdict(record)
    if record.version == 1:
        del values[_CATALOG_FIELD]
        del values[_CATALOG_META_FIELD]
    elif record.version == 2:
        del values[_CATALOG_META_FIELD]
    if record.account_hold_key is None:
        del values[_HOLD_KEY_FIELD]
    return values


def _decode(raw):
    try:
        values = json.loads(raw, object_pairs_hook=_unique, parse_constant=_reject_json_constant)
        version = _record_version(values)
        stored = values["enrollment"]
        enrollment = Enrollment(**(stored | {
            "profile_identity": _file_identity(stored["profile_identity"]),
            "subject_key_identity": _file_identity(stored["subject_key_identity"]),
        }))
        phase = Phase(values["phase"])
        nonce = values["check_nonce"]
        credential = values["credential_identity"]
        if (not is_valid_instance_label(enrollment.label) or not _hex(enrollment.build_digest, 64)
                or not all(_hex(field, 32) for field in (enrollment.registration_id, enrollment.generation, enrollment.attempt))):
            raise ValueError
        digest, observed, hold_key = _validate_stored_credential(values, phase, nonce, credential)
        enroll_spent, cold_spent, pending = _validate_stored_admission(values, phase)
        models = None
        meta = None
        if version == 2:
            if not raw.isascii() or b"\0" in raw:
                raise ValueError
            models = _terminal_catalog_v2(values, phase, enroll_spent, cold_spent, pending)
        elif version == 3:
            if not raw.isascii() or b"\0" in raw:
                raise ValueError
            models, meta = _terminal_catalog_v3(values, phase, enroll_spent, cold_spent, pending, hold_key)
        return _Record(version, enrollment, _file_identity(values["lock_identity"]), phase, nonce,
                       None if credential is None else _file_identity(credential), digest, observed,
                       enroll_spent, cold_spent, pending, models, meta, hold_key)
    except (KeyError, TypeError, ValueError, RecursionError):
        raise RegistrationUnavailable("invalid Google registration receipt") from None


def _private_file(info):
    return (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1)


def _same_private_sample(before, after):
    return (_private_file(after) and os.path.samestat(before, after)
            and (before.st_size, before.st_mtime_ns, before.st_ctime_ns)
            == (after.st_size, after.st_mtime_ns, after.st_ctime_ns))


@dataclass(frozen=True)
class _Directory:
    path: Path
    fd: int
    parent: "_Directory | None" = None
    private: bool = False
    owned: bool = False

    def verify(self):
        if self.parent is None:
            return
        self.parent.verify()
        info = os.stat(self.path.name, dir_fd=self.parent.fd, follow_symlinks=False)
        if not os.path.samestat(info, os.fstat(self.fd)):
            raise RegistrationUnavailable("Google registration directory changed")
        _check_dir_stat(info, current=self.path, is_target=self.owned or self.private, uid=os.geteuid())
        if self.private and stat.S_IMODE(info.st_mode) != 0o700:
            raise RegistrationUnavailable("Google registration directory is not private")


def _child(pins, parent, name, *, create=False, private=False, owned=False, exclusive=False):
    created = False
    if create:
        try:
            os.mkdir(name, 0o700, dir_fd=parent.fd)
            created = True
        except FileExistsError:
            if exclusive:
                raise
    fd = os.open(name, _DIRECTORY, dir_fd=parent.fd)
    pins.callback(os.close, fd)
    path = parent.path / name
    info = os.fstat(fd)
    _check_dir_stat(info, current=path, is_target=owned or private, uid=os.geteuid())
    if private and stat.S_IMODE(info.st_mode) != 0o700:
        raise RegistrationUnavailable("Google registration directory is not private")
    if created:
        os.fsync(parent.fd)
    return _Directory(path, fd, parent, private, owned), created


def _open_anchor_dir(pins, anchor: Path, *, create: bool, owned_ancestor: Path | None, create_under: Path | None = None):
    if not os.geteuid() or os.getuid() != os.geteuid():
        raise RegistrationUnavailable("Google registration requires the workstation account")
    if not anchor.is_absolute():
        raise RegistrationUnavailable(_STORAGE_UNAVAILABLE)
    home = _account_home()
    sandbox = (home / "opencode-sandbox").resolve()
    create_root = create_under if create_under is not None else owned_ancestor
    fd = os.open("/", _DIRECTORY)
    pins.callback(os.close, fd)
    directory = _Directory(Path("/"), fd)
    for name in anchor.parts[1:]:
        component = directory.path / name
        if _inside_sandbox(component, sandbox, check_contains=component == anchor):
            raise RegistrationUnavailable("Google registration state overlaps the sandbox")
        may_create = create and (create_root is None or directory.path.is_relative_to(create_root))
        directory, _ = _child(pins, directory, name, create=may_create,
                              private=component == anchor, owned=component == owned_ancestor)
    directory.verify()
    return directory


def _state_root(pins, create, *, state_dir: Path | None = None):
    home = _account_home()
    if state_dir is not None:
        if not state_dir.is_absolute():
            raise RegistrationUnavailable("Google registration state path must be absolute")
        return _open_anchor_dir(pins, state_dir, create=create, owned_ancestor=home, create_under=state_dir.parent)
    anchor = home / ".local" / "state" / "oc-sandbox" / "google"
    return _open_anchor_dir(pins, anchor, create=create, owned_ancestor=home)


@dataclass(frozen=True)
class _Slot:
    root: _Directory
    directory: _Directory
    lock: int
    new: bool

    def verify(self):
        self.directory.verify()
        info = os.fstat(self.lock)
        entry = os.stat(_LOCK, dir_fd=self.directory.fd, follow_symlinks=False)
        if not _private_file(info) or not os.path.samestat(entry, info):
            raise RegistrationUnavailable("Google registration lock changed")
        return info

    def fetch(self):
        self.verify()
        fd = os.open(_RECORD, os.O_RDONLY | _FILE, dir_fd=self.directory.fd)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            entry = os.stat(_RECORD, dir_fd=self.directory.fd, follow_symlinks=False)
            if not _private_file(info) or not os.path.samestat(info, entry):
                raise RegistrationUnavailable("unsafe Google registration receipt")
            raw = stream.read(_LIMIT + 1)
        if len(raw) > _LIMIT:
            raise RegistrationUnavailable("oversized Google registration receipt")
        return self._decode_record(raw)

    def _decode_record(self, raw):
        record = _decode(raw)
        if (record.enrollment.label != self.directory.path.name
                or record.lock_identity != FileIdentity.of(os.fstat(self.lock))):
            raise RegistrationUnavailable("Google registration identity changed")
        return record

    def fetch_historical(self, pins):
        lock_before = self.verify()
        if os.pread(self.lock, 2, 0) != _LOCK_READY:
            raise RegistrationUnavailable(_HISTORICAL_CATALOG_UNAVAILABLE)
        fd = os.open(_RECORD, os.O_RDONLY | _FILE, dir_fd=self.directory.fd)
        pins.callback(os.close, fd)
        before = os.fstat(fd)
        entry = os.stat(_RECORD, dir_fd=self.directory.fd, follow_symlinks=False)
        if not 0 < before.st_size <= _LIMIT or not _same_private_sample(before, entry):
            raise RegistrationUnavailable(_HISTORICAL_CATALOG_UNAVAILABLE)
        raw = os.pread(fd, _LIMIT + 1, 0)
        if len(raw) != before.st_size:
            raise RegistrationUnavailable(_HISTORICAL_CATALOG_UNAVAILABLE)
        record = self._decode_record(raw)
        entry = os.stat(_RECORD, dir_fd=self.directory.fd, follow_symlinks=False)
        if not all(_same_private_sample(before, current) for current in (entry, os.fstat(fd))):
            raise RegistrationUnavailable(_HISTORICAL_CATALOG_UNAVAILABLE)
        if os.pread(self.lock, 2, 0) != _LOCK_READY or not _same_private_sample(lock_before, self.verify()):
            raise RegistrationUnavailable(_HISTORICAL_CATALOG_UNAVAILABLE)
        if record.phase is Phase.COLD_RETIREMENT_OBSERVED:
            _assert_no_lingering_cold_custody(self, version=record.version)
        return record

    def latch(self):
        if os.pwrite(self.lock, _LOCK_HOLD, 0) != len(_LOCK_HOLD):
            raise RegistrationUnavailable("Google registration writes are unavailable")
        os.fsync(self.lock)

    def _park_lock(self, primary):
        try:
            # The expected name must stay closed if restoring the latch failed.
            self.verify()
            parked = ".registration-held-" + secrets.token_hex(16)
            os.rename(_LOCK, parked, src_dir_fd=self.directory.fd, dst_dir_fd=self.directory.fd)
            os.fsync(self.directory.fd)
        except (KeyboardInterrupt, SystemExit) as park:
            _retain_cleanup_uncertainty(park, park, "Google registration lock parking requires inspection")
            raise
        except Exception as park:
            _retain_cleanup_uncertainty(primary, park, "Google registration lock parking requires inspection")

    def clear_latch(self, recheck):
        try:
            if recheck is not None:
                recheck()
            # The lock was opened with O_DSYNC. A successful full write is
            # the final publication step; no rejecting check can follow it.
            if os.pwrite(self.lock, _LOCK_READY, 0) != len(_LOCK_READY):
                raise RegistrationUnavailable("Google registration ready marker is unavailable")
        except BaseException as primary:
            # Closing the acquisition lock must not expose a failed transition.
            try:
                self.latch()
            except (KeyboardInterrupt, SystemExit) as cleanup:
                self._park_lock(cleanup)
                _retain_cleanup_uncertainty(cleanup, cleanup, "Google registration lock relatch requires inspection")
                raise
            except Exception as cleanup:
                self._park_lock(primary)
                _retain_cleanup_uncertainty(
                    primary, cleanup, "Google registration lock relatch requires inspection")
            raise

    def store(self, value, *, recheck=None):
        self.verify()
        if recheck is not None:
            recheck()
        # Preserve a blocking indicator in the stable lock file if a write
        # reaches the directory but publication sync cannot be confirmed.
        self.latch()
        temporary = ".registration-" + secrets.token_hex(16)
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _FILE, 0o600, dir_fd=self.directory.fd)
        primary = None
        replaced = False
        try:
            with os.fdopen(fd, "w", encoding="ascii") as out:
                os.fchmod(fd, 0o600)
                json.dump(_encode(value), out, sort_keys=True, separators=(",", ":"))
                out.write("\n")
                out.flush()
                os.fsync(out.fileno())
            self.verify()
            if recheck is not None:
                recheck()
            os.replace(temporary, _RECORD, src_dir_fd=self.directory.fd, dst_dir_fd=self.directory.fd)
            replaced = True
            os.fsync(self.directory.fd)
            self.verify()
            if recheck is not None:
                recheck()
            self.clear_latch(recheck)
        except BaseException as error:
            primary = error
            raise
        finally:
            if not replaced:
                try:
                    os.unlink(temporary, dir_fd=self.directory.fd)
                except FileNotFoundError:
                    pass
                except (KeyboardInterrupt, SystemExit) as cleanup:
                    _retain_cleanup_uncertainty(
                        cleanup, cleanup, _TEMP_CLEANUP_INSPECTION)
                    raise
                except Exception as cleanup:
                    # The temporary is still in place only after a failure, so a primary exists.
                    assert primary is not None, 'temporary-record cleanup ran without a failure'
                    _retain_cleanup_uncertainty(
                        primary, cleanup, _TEMP_CLEANUP_INSPECTION)


def _acquire(fd, *, authorized=None, shared_deadline=None):
    deadline = time.monotonic() + _LOCK_TIME
    operation = fcntl.LOCK_EX
    if shared_deadline is not None:
        deadline = min(deadline, shared_deadline)
        operation = fcntl.LOCK_SH
    while True:
        if authorized is not None and authorized() is not True:
            raise RegistrationUnavailable("Google registration owner is unavailable")
        if time.monotonic() >= deadline:
            raise RegistrationBusy("Google registration is busy")
        try:
            fcntl.flock(fd, operation | fcntl.LOCK_NB)
            return
        except OSError as error:
            if error.errno not in (errno.EAGAIN, errno.EWOULDBLOCK):
                raise
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RegistrationBusy("Google registration is busy") from None
            time.sleep(min(.025, remaining))


def _profile(pins, slot, generation, *, create=False):
    profiles, _ = _child(pins, slot.root, "profiles", create=create, private=True)
    directory, _ = _child(pins, profiles, generation, create=create, private=True, exclusive=True)
    directory.verify()
    return directory


def _open_credential(pins, profile):
    profile.verify()
    native, _ = _child(pins, profile, "antigravity-acp", private=True)
    leaf = _ACP_TOKEN
    fd = os.open(leaf, os.O_RDONLY | _FILE, dir_fd=native.fd)
    pins.callback(os.close, fd)
    info = os.fstat(fd)
    entry = os.stat(leaf, dir_fd=native.fd, follow_symlinks=False)
    native.verify()
    if not _private_file(info) or not os.path.samestat(info, entry) or not 0 < info.st_size <= _CREDENTIAL_LIMIT:
        raise RegistrationUnavailable("unsafe Google profile credential file")
    return fd, info


def _credential(pins, profile):
    _, info = _open_credential(pins, profile)
    return FileIdentity.of(info)


def _key_name(generation):
    return f"subject-{generation}.key"


def _create_subject_key(slot, generation):
    name = _key_name(generation)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _FILE
    slot.verify()
    with os.fdopen(os.open(name, flags, 0o600, dir_fd=slot.directory.fd), "wb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(secrets.token_bytes(32))
        stream.flush()
        os.fsync(stream.fileno())
        identity = FileIdentity.of(os.fstat(stream.fileno()))
        _verify_subject_key(slot, stream.fileno(), generation, identity)
    os.fsync(slot.directory.fd)
    return identity


def _verify_subject_key(slot, fd, generation, expected):
    slot.verify()
    info = os.fstat(fd)
    entry = os.stat(_key_name(generation), dir_fd=slot.directory.fd, follow_symlinks=False)
    if (not _private_file(info) or info.st_size != 32 or FileIdentity.of(info) != expected
            or not os.path.samestat(info, entry)):
        raise RegistrationUnavailable("the exact Google subject key changed")


def _open_subject_key(pins, slot, enrollment):
    fd = os.open(_key_name(enrollment.generation), os.O_RDONLY | _FILE, dir_fd=slot.directory.fd)
    pins.callback(os.close, fd)
    _verify_subject_key(slot, fd, enrollment.generation, enrollment.subject_key_identity)
    return fd


def _check_credential(pins, profile, record):
    if _credential(pins, profile) != record.credential_identity:
        raise RegistrationUnavailable("the exact Google credential file changed")


def _credential_bytes(profile, record):
    with ExitStack() as pins:
        fd, before = _open_credential(pins, profile)
        body = os.pread(fd, _CREDENTIAL_LIMIT + 1, 0)
        after = os.fstat(fd)
        if (FileIdentity.of(before) != record.credential_identity
                or (before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                != (len(body), after.st_mtime_ns, after.st_ctime_ns)):
            raise RegistrationUnavailable("the exact Google profile credential changed")
        _check_credential(pins, profile, record)
        return body


def _verify_binding(slot, record, profile, key_fd):
    profile.verify()
    enrollment = record.enrollment
    _verify_subject_key(slot, key_fd, enrollment.generation, enrollment.subject_key_identity)
    if record.credential_identity is not None:
        with ExitStack() as pins:
            _check_credential(pins, profile, record)


def _historical_catalog_models(models):
    from .enrollment import _valid_identifier

    if (type(models) is not tuple or len(models) > 128 or not all(map(_valid_identifier, models))
            or len(set(models)) != len(models)):
        raise RegistrationUnavailable("invalid Google cold catalog observation")
    return tuple(m for m in models if is_valid_model_slug(m))[:_MAX_PICKER_MODELS]


def _build_v3_catalog_meta(observed, acp, *, refresh_count: int) -> tuple[tuple[str, ...], dict[str, object]]:
    from .enrollment import _valid_identifier

    raw_models = observed.gemini_models
    if (
        type(raw_models) is not tuple
        or len(raw_models) > 128
        or not all(map(_valid_identifier, raw_models))
        or len(set(raw_models)) != len(raw_models)
    ):
        raise RegistrationUnavailable("invalid Google cold catalog observation")
    raw_specs = getattr(observed, "model_specs", ())
    if raw_specs:
        if (
            type(raw_specs) is not tuple
            or any(type(spec) is not CatalogModelSpec for spec in raw_specs)
            or tuple(spec.id for spec in raw_specs) != raw_models
        ):
            raise RegistrationUnavailable("invalid Google cold catalog model specs")
        specs = tuple(spec for spec in raw_specs if is_valid_model_slug(spec.id))
    else:
        specs = tuple(CatalogModelSpec(id=m) for m in raw_models if is_valid_model_slug(m))
    acp_selectable = getattr(acp, "acp_selectable_models", None)
    acp_intersected = False
    if type(acp_selectable) is tuple:
        allowed = set(acp_selectable)
        specs = tuple(spec for spec in specs if spec.id in allowed)
        acp_intersected = True
    truncated = bool(getattr(observed, "truncated", False)) or len(specs) > _MAX_PICKER_MODELS
    specs = specs[:_MAX_PICKER_MODELS]
    models = tuple(spec.id for spec in specs)
    meta: dict[str, object] = {
        "acp_intersected": acp_intersected,
        "models": [spec.to_record_dict() for spec in specs],
        "observed_at_unix": max(0, int(time.time())),
        "refresh_count": refresh_count,
        "truncated": truncated,
    }
    return models, meta


def _assert_no_lingering_cold_custody(slot, *, version: int) -> None:
    label = slot.directory.path.name
    if not (
        _absent(_REFRESH_CUSTODY, directory=slot.directory.fd)
        and _absent(_REFRESH_INVOCATION, directory=slot.directory.fd)
    ):
        raise RegistrationUnavailable(
            f"Google catalog refresh did not finish cleanly for '{label}'; "
            f"inspect custody receipts or run `oc-sandbox google disconnect {label}`."
        )
    if version >= 3 and not (
        _absent(_CUSTODY, directory=slot.directory.fd)
        and _absent(_INVOCATION, directory=slot.directory.fd)
    ):
        raise RegistrationUnavailable(
            f"Google cold custody receipts require inspection for '{label}'; "
            f"run `oc-sandbox google disconnect {label}`."
        )


def _unlink_cold_custody_receipts(slot, *, include_enrollment: bool = True) -> None:
    names = (
        (_REFRESH_INVOCATION, _REFRESH_CUSTODY, _INVOCATION, _CUSTODY)
        if include_enrollment
        else (_REFRESH_INVOCATION, _REFRESH_CUSTODY)
    )
    for name in names:
        try:
            os.unlink(name, dir_fd=slot.directory.fd)
        except FileNotFoundError:
            pass
    os.fsync(slot.directory.fd)


class _HeldProfile:
    """Serialize metadata spending and subject binding under the held registration lock."""

    def __init__(self, slot, record, profile, key_fd, *, refresh_nonce: str | None = None, prior_refresh_count: int = 0):
        self._slot = slot
        self._record = record
        self._profile = profile
        self._key_fd = key_fd
        self._lock = threading.RLock()
        self._active = True
        self._subject_available = True
        self._spending = False
        self._replica = None
        self._native = None
        self._invocation = None
        self._phase_scope = object()
        self._spawn_consumed = False
        self._refresh_nonce = refresh_nonce
        self._prior_refresh_count = prior_refresh_count
        self._refresh_cold_spent = 0
        self._refresh_subject_observed = False
        self._refresh_committed = False
        self._last_custody_event: str | None = None
        self._cold_digest = (
            sha256(_credential_bytes(profile, record)).digest()
            if (record.phase is Phase.COLD_CHECKING or refresh_nonce is not None)
            else None
        )

    @property
    def _is_cold_like(self) -> bool:
        return self._record.phase is Phase.COLD_CHECKING or self._refresh_nonce is not None

    @property
    def _effective_check_nonce(self) -> str | None:
        return self._refresh_nonce if self._refresh_nonce is not None else self._record.check_nonce

    @property
    def _custody_name(self) -> str:
        return _REFRESH_CUSTODY if self._refresh_nonce is not None else _CUSTODY

    @property
    def _invocation_name(self) -> str:
        return _REFRESH_INVOCATION if self._refresh_nonce is not None else _INVOCATION

    def close(self):
        with self._lock:
            self._active = False
            try:
                if self._replica is not None:
                    self.abandon_cold_replica(self._replica)
                if self._refresh_nonce is not None and not self._refresh_committed:
                    self._cleanup_aborted_refresh_custody()
            finally:
                if self._replica is not None:
                    self._replica.close()

    def _cleanup_aborted_refresh_custody(self) -> None:
        replica_clear = self._replica is None or self._replica.removed()
        if self._last_custody_event in ("launch", "attested"):
            native_clear = False
        elif self._last_custody_event == "retired":
            native_clear = self._native is not None and self._native.retired == self._invocation
        else:
            native_clear = (
                not self._spawn_consumed
                or (self._replica is not None and self._replica._confirmed_no_spawn())
            )
        if replica_clear and native_clear:
            _unlink_cold_custody_receipts(self._slot, include_enrollment=False)

    def _verify(self):
        _verify_binding(self._slot, self._record, self._profile, self._key_fd)
        if self._cold_digest is not None:
            self._verify_cold_bytes()

    def _verify_cold_bytes(self):
        body = _credential_bytes(self._profile, self._record)
        if self._cold_digest is None or not compare_digest(self._cold_digest, sha256(body).digest()):
            raise RegistrationUnavailable("the exact Google profile credential content changed")
        return body

    def verify_cold_source(self):
        with self._lock:
            if not self._active or self._cold_digest is None:
                raise RegistrationUnavailable("the exact Google cold credential is unavailable")
            try:
                self._check_current()
            except (OSError, ProviderConfigError) as error:
                raise _storage_refusal(error, "Google cold credential verification is unavailable") from None

    def stage_cold_source(self, root: Path, unit: str, *, authorized):
        """Journal a disposable profile before writing bytes into its private root."""
        if (not callable(authorized) or type(unit) is not str
                or re.fullmatch(r"oc-google-acp-[a-f0-9]{24}\.service", unit) is None):
            raise RegistrationUnavailable("Invalid Google cold replica authority")
        with self._lock, ExitStack() as pins:
            self.verify_cold_source()
            self._check_authority(authorized)
            try:
                if (root.parent != _RUNTIME_PARENT / str(os.geteuid()) or not root.name.startswith("oc-g-")
                        or not _hex(root.name[5:], 24)):
                    raise RegistrationUnavailable("Unrecognized Google cold replica root")
                runtime_fd = os.open(root.parent, _DIRECTORY)
                pins.callback(os.close, runtime_fd)
                parent = os.fstat(runtime_fd)
                if (not os.path.samestat(parent, root.parent.lstat()) or parent.st_uid != os.geteuid()
                        or stat.S_IMODE(parent.st_mode) != 0o700):
                    raise RegistrationUnavailable("Google cold runtime parent is not private")
                root_fd = os.open(root.name, _DIRECTORY, dir_fd=runtime_fd)
                pins.callback(os.close, root_fd)
                info = os.fstat(root_fd)
                if (not os.path.samestat(info, root.lstat()) or info.st_uid != os.geteuid()
                        or stat.S_IMODE(info.st_mode) != 0o700
                        or not _absent("profile", directory=root_fd)):
                    raise RegistrationUnavailable("Google cold replica root is not private and fresh")
                enrolled = self._record.enrollment
                custody = {"registration": enrolled.registration_id, "generation": enrolled.generation,
                           "check": self._effective_check_nonce, "root": str(root), "device": info.st_dev,
                           "inode": info.st_ino, "uid": info.st_uid, "unit": unit}
                _write_private(self._slot.directory.fd, self._custody_name,
                               json.dumps(custody, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n")
                self._check_current()
                self._check_authority(authorized)
                body = self._verify_cold_bytes()
                os.mkdir("profile", 0o700, dir_fd=root_fd)
                profile_fd = os.open("profile", _DIRECTORY, dir_fd=root_fd)
                pins.callback(os.close, profile_fd)
                os.mkdir("antigravity-acp", 0o700, dir_fd=profile_fd)
                native = os.open("antigravity-acp", _DIRECTORY, dir_fd=profile_fd)
                pins.callback(os.close, native)
                self._replica = ColdReplica(root, runtime_fd, root_fd, profile_fd, unit,
                                            self.reserve_cold_spawn, self.abandon_cold_replica)
                try:
                    _write_private(native, "settings.json", b'{"telemetry":{"enabled":false},"auth":{"type":"oauth-personal"}}')
                    _write_private(native, _ACP_TOKEN, body)
                    self.verify_cold_source()
                    self._check_authority(authorized)
                    self._replica.mount_path()
                except BaseException as primary:
                    try:
                        self._replica.abandon_unlaunched()
                    except (KeyboardInterrupt, SystemExit) as cleanup:
                        _retain_cleanup_uncertainty(
                            cleanup, cleanup, _COLD_STAGE_CLEANUP_INSPECTION)
                        raise
                    except Exception as cleanup:
                        _retain_cleanup_uncertainty(
                            primary, cleanup, _COLD_STAGE_CLEANUP_INSPECTION)
                    raise
                return self._replica
            except OSError as error:
                raise _storage_refusal(error, "Google cold replica could not be staged") from None

    def _reserve_spawn(self, phase, authorized):
        self._check_authority(authorized)
        self._check_current()
        phase_ok = (self._record.phase is phase) or (
            phase is Phase.COLD_CHECKING and self._refresh_nonce is not None
            and self._record.phase is Phase.COLD_RETIREMENT_OBSERVED
        )
        if self._spawn_consumed or not phase_ok:
            raise RegistrationUnavailable("Google native launch authority is spent or unavailable")
        self._spawn_consumed = True

    def reserve_enrollment_spawn(self, authorized):
        with self._lock, _metadata_storage_errors():
            self._reserve_spawn(Phase.ENROLLING, authorized)

    def reserve_cold_spawn(self, replica, authorized):
        with self._lock, _metadata_storage_errors():
            if self._replica is not replica:
                raise RegistrationUnavailable("Google cold launch does not own its replica")
            replica.mount_path()
            self.verify_cold_source()
            self._reserve_spawn(Phase.COLD_CHECKING, authorized)

    def abandon_cold_replica(self, replica):
        with self._lock, _metadata_storage_errors():
            if (replica is self._replica and not replica._cleanup_confirmed
                    and (not self._spawn_consumed or replica._confirmed_no_spawn())):
                replica._remove_files()

    def bind_native_invocation(self, service, *, authorized):
        from .native_service import NativeService

        if type(service) is not NativeService:
            raise RegistrationUnavailable("Google native service identity is invalid")
        with self._lock, _metadata_storage_errors():
            self._check_current()
            self._check_authority(authorized)
            if self._native is not None or not self._spawn_consumed:
                raise RegistrationUnavailable("Google native invocation is already bound or was not authorized")
            identity = service.attested
            if identity is None or service.invocation() != identity:
                raise RegistrationUnavailable("Google native invocation does not match the original attestation")
            if self._is_cold_like:
                custody = _custody_record(
                    self._slot,
                    self._record,
                    expected_check=self._effective_check_nonce,
                    custody_name=self._custody_name,
                )
                if self._replica is None or custody["unit"] != identity.unit or self._replica.unit != identity.unit:
                    raise RegistrationUnavailable("Google cold replica belongs to another unit")
                self._replica.mount_path()
                _write_private(self._slot.directory.fd, self._invocation_name, json.dumps({
                    "unit": identity.unit, "invocation": identity.invocation_id,
                }, sort_keys=True).encode("ascii") + b"\n")
                self._replica._bind(service, identity)
            elif self._record.phase is not Phase.ENROLLING or service.enrollment_scope is not self._phase_scope:
                raise RegistrationUnavailable("Google native launch phase is unavailable")
            self._check_current()
            self._check_authority(authorized)
            self._native = service
            self._invocation = identity

    def _native_current(self):
        if self._native is None or self._native.invocation() != self._invocation:
            raise RegistrationUnavailable("Google native metadata invocation is unavailable")
        if self._is_cold_like:
            if self._replica is None:
                raise RegistrationUnavailable("Google cold metadata requires its exact staged replica")
            self._replica.mount_path()
            invocation = _custody_invocation(
                self._slot,
                _custody_record(
                    self._slot,
                    self._record,
                    expected_check=self._effective_check_nonce,
                    custody_name=self._custody_name,
                ),
                invocation_name=self._invocation_name,
            )
            if invocation["invocation"] != self._invocation.invocation_id:
                raise RegistrationUnavailable("Google cold invocation receipt changed")

    def record_native_custody(self, event, receipt):
        """Keep process evidence in the registration slot beyond runtime deletion."""
        with self._lock, _metadata_storage_errors():
            self._verify()
            if event not in ("launch", "attested", "no-spawn", "retired"):
                raise RegistrationUnavailable("Google native custody event is invalid")
            if self._record.phase not in (Phase.ENROLLING, Phase.COLD_CHECKING) and self._refresh_nonce is None:
                raise RegistrationUnavailable("Google native custody phase is unavailable")
            label = "enrollment" if self._record.phase is Phase.ENROLLING else "cold"
            enrollment = self._record.enrollment
            data = {**receipt, "label": enrollment.label, "registration": enrollment.registration_id,
                    "generation": enrollment.generation}
            if self._refresh_nonce is not None:
                # Refresh custody uses atomic replace so repeated refreshes overwrite cleanly.
                name = f"{label}-native-{event}.json"
                tmp = f".{name}.{secrets.token_hex(8)}"
                _write_private(
                    self._slot.directory.fd,
                    tmp,
                    json.dumps(data, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n",
                )
                os.replace(tmp, name, src_dir_fd=self._slot.directory.fd, dst_dir_fd=self._slot.directory.fd)
                os.fsync(self._slot.directory.fd)
            else:
                _write_private(self._slot.directory.fd, f"{label}-native-{event}.json",
                               json.dumps(data, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n")
            self._last_custody_event = event

    def verify_native_invocation(self, *, authorized):
        with self._lock, _metadata_storage_errors():
            self._check_authority(authorized)
            self._native_current()
            self._check_authority(authorized)

    def _phase_retirement(self, completion, service, acp, *, cold):
        from .enrollment_session import MetadataCompletion
        from .native_enrollment_acp import NativeEnrollmentAcp
        from .native_service import NativeService

        if (type(completion) is not MetadataCompletion or completion.scope is not self._phase_scope or completion.cold is not cold
                or type(service) is not NativeService or service is not self._native or service.retired != self._invocation
                or type(acp) is not NativeEnrollmentAcp or not acp.completed_for(service.process, cold=cold)):
            raise RegistrationUnavailable("Google exact phase retirement is incomplete")
        return service.retired

    def complete_enrollment(self, service, acp, *, completion, authorized):
        with self._lock, _metadata_storage_errors(), ExitStack() as pins:
            self._check_current()
            self._check_authority(authorized)
            self._phase_retirement(completion, service, acp, cold=False)
            if (self._record.phase is not Phase.ENROLLING or self._record.subject_digest is None
                    or self._record.enrollment_metadata_spent != len(_ENROLLMENT_ROUTES)):
                raise RegistrationUnavailable("Google enrollment is not active")
            retired = replace(self._record, phase=Phase.ENROLLMENT_RETIRED,
                              credential_identity=_credential(pins, self._profile))

            def recheck():
                _verify_binding(self._slot, retired, self._profile, self._key_fd)
                self._check_authority(authorized)

            self._slot.store(retired, recheck=recheck)
            self._record = retired
            return retired.status()

    def complete_cold_custody(self, observation, *, observed, completion, service, acp, authorized):
        """Publish the exact observation only after the owner confirms retirement."""
        from .enrollment_session import ColdMetadataObservation
        with self._lock, _metadata_storage_errors():
            self.verify_cold_source()
            self._check_authority(authorized)
            is_refresh = self._refresh_nonce is not None
            expected_check = (
                ColdCheck(
                    self._record.enrollment,
                    self._refresh_nonce,
                    self._record.credential_identity,
                    is_refresh=True,
                    prior_refresh_count=self._prior_refresh_count,
                )
                if is_refresh
                else self._record.check()
            )
            subject_ok = self._refresh_subject_observed if is_refresh else self._record.cold_subject_observed
            _require_cold_observation(self._record, observation, expected_check=expected_check, subject_ok=subject_ok)
            retired = self._phase_retirement(completion, service, acp, cold=True)
            if type(observed) is not ColdMetadataObservation or observed.completion is not completion:
                raise RegistrationUnavailable("Google cold catalog completion changed")
            next_refresh_count = self._prior_refresh_count + 1 if is_refresh else 0
            models, meta = _build_v3_catalog_meta(observed, acp, refresh_count=next_refresh_count)
            custody = _custody_record(
                self._slot,
                self._record,
                expected_check=self._effective_check_nonce,
                custody_name=self._custody_name,
            )
            invocation = _custody_invocation(self._slot, custody, invocation_name=self._invocation_name)
            cold_spent = self._refresh_cold_spent if is_refresh else self._record.cold_metadata_spent
            if (retired.unit != invocation["unit"] or retired.invocation_id != invocation["invocation"]
                    or self._replica is None or str(self._replica.root) != custody["root"] or not self._replica.removed()
                    or self._record.enrollment_metadata_spent != len(_ENROLLMENT_ROUTES)
                    or cold_spent != len(_COLD_ROUTES)):
                raise RegistrationUnavailable("Google cold custody retirement is incomplete")
            record = replace(
                self._record,
                version=3,
                phase=Phase.COLD_RETIREMENT_OBSERVED,
                check_nonce=None,
                cold_subject_observed=False,
                cold_metadata_spent=len(_COLD_ROUTES),
                historical_catalog_models=models,
                historical_catalog_meta=meta,
            )
            self._save(record, authorized=authorized)
            _unlink_cold_custody_receipts(self._slot, include_enrollment=True)
            if is_refresh:
                self._refresh_committed = True
            else:
                mark_generation_fresh(record.account_hold_key, record.enrollment.generation)
            return record.status()

    def _check_current(self, *, pending=False):
        self._verify()
        if (os.pread(self._slot.lock, 2, 0) != _LOCK_READY or self._slot.fetch() != self._record
                or self._record.metadata_pending is not pending):
            raise RegistrationUnavailable("the exact Google metadata phase is unavailable")

    def _save(self, record, *, authorized=None):
        def recheck():
            self._verify()
            if authorized is not None:
                self._check_authority(authorized)

        self._slot.store(record, recheck=recheck)
        self._record = record

    def _derive_account_hold_key(self, body: bytes) -> str:
        store = OrdinaryHoldStore(
            self._slot.root.path,
            "google",
            sandbox_root=_account_home() / "opencode-sandbox",
        )
        shared_key = store.load_or_create_scope_key()
        return derive_shared_account_hold_key(shared_key, body)

    def bind(self, bearer, body, *, authorized):
        with self._lock:
            if not self._active or not self._subject_available:
                raise RegistrationUnavailable("the exact Google subject binding is already spent")
            if self._spending:
                raise RegistrationUnavailable("Google metadata dispatch is in progress")
            self._subject_available = False
            try:
                self._check_current()
                self._check_authority(authorized)
                key = os.pread(self._key_fd, 33, 0)
                if self._record.phase == Phase.ENROLLING:
                    proof = bind_subject(key, bearer, body)
                    hold_key = self._derive_account_hold_key(body)
                    updated = replace(
                        self._record,
                        subject_digest=proof.digest.hex(),
                        account_hold_key=hold_key,
                    )
                else:
                    proof = rebind_subject(key, bearer, body, bytes.fromhex(self._record.subject_digest))
                    hold_key = self._derive_account_hold_key(body)
                    if self._record.account_hold_key is not None and not compare_digest(
                        self._record.account_hold_key, hold_key
                    ):
                        raise AccountBindingError("Google shared account hold key does not match enrollment")
                    if self._refresh_nonce is not None:
                        self._refresh_subject_observed = True
                        return proof
                    updated = replace(
                        self._record,
                        cold_subject_observed=True,
                        account_hold_key=hold_key,
                    )
                self._save(updated, authorized=authorized)
                return proof
            except (OSError, ProviderConfigError, OrdinaryHoldError) as error:
                raise _storage_refusal(error, "Google subject binding storage is unavailable") from None

    def _check_authority(self, authorized):
        try:
            valid = self._active and authorized() is True
        except Exception:
            raise RegistrationUnavailable("Google metadata dispatch authority is unavailable") from None
        if not valid:
            raise RegistrationUnavailable("Google metadata dispatch authority is unavailable")

    def refresh(self, form):
        """Match refresh fields against the exact registered credential of a cold check."""
        with self._lock:
            cold_spent = self._refresh_cold_spent if self._refresh_nonce is not None else self._record.cold_metadata_spent
            if not self._active or self._spending or not self._is_cold_like or cold_spent:
                raise RegistrationUnavailable("the exact Google cold refresh is unavailable")
            try:
                self._check_current()
                self._native_current()
                body = self._verify_cold_bytes()
                result = validate_refresh_form(form, pinned_credential=body)
                self._check_current()
                self._native_current()
                return result
            except (OSError, ProviderConfigError) as error:
                raise _storage_refusal(error, "Google cold refresh credential is unavailable") from None

    def _invoke_metadata_send(self, send: Callable[[], None]) -> None:
        unsettled = "Google metadata write is unsettled"
        try:
            result = send()
        except Exception:
            raise RegistrationUnavailable(unsettled) from None
        if result is not None:
            raise RegistrationUnavailable(unsettled)

    def _spend_refresh_locked(self, route: MetadataRoute, send: Callable[[], None], authorized: Callable[[], bool]) -> None:
        index = self._refresh_cold_spent
        if index == len(_COLD_ROUTES) or route is not _COLD_ROUTES[index]:
            raise RegistrationUnavailable("Google metadata route is unavailable in this phase")
        self._check_authority(authorized)
        self._native_current()
        self._refresh_cold_spent = index + 1
        self._invoke_metadata_send(send)
        self._check_current()

    def spend(self, route: MetadataRoute, send: Callable[[], None], *, authorized: Callable[[], bool]) -> None:
        """Persist an ordered spend for the controller's write, with no reply settlement."""
        if type(route) is not MetadataRoute or not callable(send) or not callable(authorized):
            raise RegistrationUnavailable("invalid Google metadata dispatch")
        with self._lock:
            if not self._active or self._spending:
                raise RegistrationUnavailable("the exact Google metadata context is unavailable")
            self._spending = True
            try:
                self._check_current()
                if self._refresh_nonce is not None:
                    self._spend_refresh_locked(route, send, authorized)
                    return
                if self._record.phase == Phase.ENROLLING:
                    routes, counter = _ENROLLMENT_ROUTES, "enrollment_metadata_spent"
                else:
                    routes, counter = _COLD_ROUTES, "cold_metadata_spent"
                index = getattr(self._record, counter)
                if index == len(routes) or route is not routes[index]:
                    raise RegistrationUnavailable("Google metadata route is unavailable in this phase")
                self._check_authority(authorized)
                self._native_current()
                self._save(replace(self._record, metadata_pending=True, **{counter: index + 1}), authorized=authorized)
                self._check_current(pending=True)
                self._check_authority(authorized)
                self._native_current()
                self._check_authority(authorized)
                self._invoke_metadata_send(send)
                self._check_current(pending=True)
                self._save(replace(self._record, metadata_pending=False), authorized=authorized)
            except (OSError, ProviderConfigError) as error:
                raise _storage_refusal(error, "Google metadata enrollment storage is unavailable") from None
            finally:
                self._spending = False


def _pinned_profile(pins, slot, record, profile, key_fd, *, refresh_nonce: str | None = None, prior_refresh_count: int = 0):
    held = _HeldProfile(
        slot, record, profile, key_fd, refresh_nonce=refresh_nonce, prior_refresh_count=prior_refresh_count
    )
    pins.enter_context(_held_profile_lifetime(held))
    launch = held.reserve_enrollment_spawn if record.phase is Phase.ENROLLING else None
    return PinnedProfile(profile.path, profile.fd, launch, held.bind, held.spend, held.refresh,
                         held.verify_cold_source, held.stage_cold_source,
                         held.bind_native_invocation, held.verify_native_invocation, held.complete_cold_custody,
                         held.complete_enrollment, held._phase_scope, held.record_native_custody)


@contextmanager
def _held_profile_lifetime(held):
    try:
        yield
    except BaseException as primary:
        try:
            held.close()
        except (KeyboardInterrupt, SystemExit) as cleanup:
            uncertainty = RegistrationUnavailable("Google held profile cleanup requires inspection")
            uncertainty.__cause__ = cleanup
            cleanup.cleanup_uncertainties = getattr(cleanup, "cleanup_uncertainties", ()) + (uncertainty,)
            cleanup.add_note(str(uncertainty))
            raise
        except Exception as cleanup:
            primary.add_note("Google held profile cleanup remains unresolved")
            if primary.__cause__ is None:
                raise primary from cleanup
        raise
    else:
        held.close()


def _write_private(directory, name, payload):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _FILE, 0o600, dir_fd=directory)
    with os.fdopen(fd, "wb") as output:
        os.fchmod(fd, 0o600)
        output.write(payload)
        output.flush()
        os.fsync(output.fileno())
    os.fsync(directory)


def _read_private_record(directory, leaf):
    fd = os.open(leaf, os.O_RDONLY | _FILE, dir_fd=directory)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        data = source.read(_LIMIT + 1)
        entry = os.stat(leaf, dir_fd=directory, follow_symlinks=False)
    if not _private_file(info) or not os.path.samestat(info, entry) or len(data) != info.st_size or len(data) > _LIMIT:
        raise RegistrationUnavailable("Google custody receipt is unavailable")
    try:
        record = json.loads(data.decode("ascii"), object_pairs_hook=_unique)
        if type(record) is dict:
            return record
    except (ValueError, RecursionError):
        pass
    raise RegistrationUnavailable("Google custody receipt is unavailable")


def _custody_record(slot, current, *, expected_check: str | None = None, custody_name: str = _CUSTODY):
    record = _read_private_record(slot.directory.fd, custody_name)
    expected = current.enrollment
    nonce = current.check_nonce if expected_check is None else expected_check
    expected_root = _RUNTIME_PARENT / str(os.geteuid()) / "oc-g-"
    if (set(record) != {"registration", "generation", "check", "root", "device", "inode", "uid", "unit"}
            or record["registration"] != expected.registration_id or record["generation"] != expected.generation
            or record["check"] != nonce or record["uid"] != os.geteuid()
            or type(record["root"]) is not str or re.fullmatch(re.escape(str(expected_root)) + r"[0-9a-f]{24}", record["root"]) is None
            or type(record["unit"]) is not str or re.fullmatch(r"oc-google-acp-[a-f0-9]{24}\.service", record["unit"]) is None
            or type(record["device"]) is not int or record["device"] < 0 or type(record["inode"]) is not int or record["inode"] <= 0):
        raise RegistrationUnavailable("Google custody receipt does not match the exact check")
    return record


def _custody_invocation(slot, custody, *, invocation_name: str = _INVOCATION):
    invocation = _read_private_record(slot.directory.fd, invocation_name)
    if (set(invocation) != {"unit", "invocation"} or invocation["unit"] != custody["unit"]
            or not _hex(invocation["invocation"], 32)):
        raise RegistrationUnavailable("Google cold invocation receipt is unavailable")
    return invocation


def _require_cold_observation(current, observation, *, expected_check=None, subject_ok: bool | None = None):
    if type(current) is not _Record:
        raise RegistrationUnavailable("Google cold observation is incomplete")
    target_check = current.check() if expected_check is None else expected_check
    observed_subject = current.cold_subject_observed if subject_ok is None else subject_ok
    if (type(observation) is not ColdObservation or observation.check != target_check
            or observation.authenticated_metadata is not True or observation.native_retired is not True
            or type(observation.prompt_count) is not int or observation.prompt_count != 0
            or not observed_subject):
        raise RegistrationUnavailable("Google cold observation is incomplete")


def _absent(path, *, directory=None):
    try:
        os.stat(path, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return True
    return False


class _HistoricalPins(ExitStack):
    """Close every sampled descriptor, giving the first control exception priority."""

    def __init__(self):
        super().__init__()
        self._control = None
        self._close_error = None

    def callback(self, callback, /, *args, **kwargs):
        super().callback(self._close, callback, *args, **kwargs)
        return callback

    def _close(self, callback, *args, **kwargs):
        try:
            callback(*args, **kwargs)
        except (KeyboardInterrupt, SystemExit) as interruption:
            if self._control is None:
                self._control = interruption
            raise
        except OSError as error:
            if self._close_error is None:
                self._close_error = error

    def __exit__(self, exc_type, primary, traceback):
        try:
            super().__exit__(exc_type, primary, traceback)
        except (KeyboardInterrupt, SystemExit) as unwind:
            # ExitStack attempted every close and may have raised a later interruption.
            selected = primary if isinstance(primary, (KeyboardInterrupt, SystemExit)) else self._control
            if selected is None:
                raise
            if self._close_error is not None:
                selected.add_note("Google historical catalog descriptor cleanup is unavailable")
            if selected is primary:
                return False
            if selected is unwind:
                raise
            if primary is not None:
                raise selected from primary
            raise selected
        if self._close_error is None:
            return False
        if primary is None:
            raise self._close_error
        primary.add_note("Google historical catalog descriptor cleanup is unavailable")
        return False


class RegistrationJournal:
    """Serialize one enrollment against a canonical owner-only registration."""

    def __init__(self, label):
        if not is_valid_instance_label(label):
            raise RegistrationUnavailable("invalid Google registration label")
        self.label = label

    def _registration_root(self, pins, create):
        return _state_root(pins, create)

    @contextmanager
    def _locked(self, *, create=False, authorized=None):
        with ExitStack() as pins:
            try:
                root = self._registration_root(pins, create)
                registrations, _ = _child(pins, root, "registrations", create=create, private=True)
                if create and not _absent(f"{_DISCONNECT_PREFIX}{self.label}", directory=registrations.fd):
                    raise RegistrationUnavailable(
                        f"Google registration '{self.label}' has an interrupted disconnect. "
                        f"Finish it first with: oc-sandbox google disconnect {self.label}"
                    )
                directory, new = _child(pins, registrations, self.label, create=create, private=True)
            except FileNotFoundError:
                if create:
                    raise RegistrationUnavailable(_STORAGE_UNAVAILABLE) from None
                yield None
                return
            except (OSError, ProviderConfigError) as error:
                raise _storage_refusal(error, _STORAGE_UNAVAILABLE) from None

            try:
                flags = os.O_RDWR | os.O_DSYNC | _FILE | (os.O_CREAT | os.O_EXCL if new else 0)
                fd = os.open(_LOCK, flags, 0o600, dir_fd=directory.fd)
                pins.callback(os.close, fd)
                if new:
                    os.fchmod(fd, 0o600)
                    os.fsync(fd)
                    os.fsync(directory.fd)
                slot = _Slot(root, directory, fd, new)
                slot.verify()
                _acquire(fd, authorized=authorized)
                slot.verify()
                marker = os.pread(fd, 2, 0)
                if marker != (b"" if new else _LOCK_READY):
                    raise RegistrationUnavailable("Google registration requires inspection after an interrupted write")
                yield slot
            except (OSError, ProviderConfigError) as error:
                raise _storage_refusal(error, _STORAGE_UNAVAILABLE) from None

    def status(self):
        """Return redacted enrollment metadata, or None when the registration is absent."""
        with self._locked() as slot:
            if slot is None:
                return None
            record = slot.fetch()
            if record.phase is Phase.COLD_RETIREMENT_OBSERVED:
                _assert_no_lingering_cold_custody(slot, version=record.version)
            with ExitStack() as pins:
                profile = self._exact_profile(pins, slot, record)
                _open_subject_key(pins, slot, record.enrollment)
                if record.credential_identity is not None:
                    _check_credential(pins, profile, record)
            record_mtime = os.stat(_RECORD, dir_fd=slot.directory.fd, follow_symlinks=False).st_mtime_ns
            return replace(record.status(), record_mtime_ns=record_mtime)

    def read_historical_catalog(self, *, expected_build_digest: str, deadline: float) -> HistoricalGoogleCatalog:
        """Sample the historical receipt under the journal lock using read-only descriptors."""
        label = self.label
        if (not _hex(expected_build_digest, 64) or not is_valid_instance_label(label)
                or type(deadline) not in (int, float)
                or (type(deadline) is float and not math.isfinite(deadline)) or deadline <= time.monotonic()):
            raise RegistrationUnavailable(_HISTORICAL_CATALOG_UNAVAILABLE)
        try:
            record = self._sample_historical_record(label, deadline)
        except (RegistrationUnavailable, OSError, ProviderConfigError):
            raise RegistrationUnavailable(_HISTORICAL_CATALOG_UNAVAILABLE) from None
        if (record.historical_catalog_models is None or record.enrollment.build_digest != expected_build_digest
                or time.monotonic() >= deadline):
            raise RegistrationUnavailable(_HISTORICAL_CATALOG_UNAVAILABLE)
        return _catalog_from_record(record)

    def _sample_historical_record(self, label, deadline):
        with _HistoricalPins() as pins:
            root = self._registration_root(pins, False)
            registrations, _ = _child(pins, root, "registrations", private=True)
            directory, _ = _child(pins, registrations, label, private=True)
            fd = os.open(_LOCK, os.O_RDONLY | _FILE, dir_fd=directory.fd)
            pins.callback(os.close, fd)
            slot = _Slot(root, directory, fd, False)
            slot.verify()
            _acquire(fd, shared_deadline=deadline)
            return slot.fetch_historical(pins)

    def begin(self, build_digest):
        """Persist the exact pending generation before a profile can be opened for launch."""
        if not _hex(build_digest, 64):
            raise RegistrationUnavailable("invalid Google enrollment artifact binding")
        with self._locked(create=True) as slot, ExitStack() as pins:
            if not slot.new:
                raise RegistrationUnavailable(
                    f"Google registration '{self.label}' already exists or requires inspection. "
                    f"Remove it first with: oc-sandbox google disconnect {self.label}"
                )
            registration, generation, attempt = (secrets.token_hex(16) for _ in range(3))
            profile = _profile(pins, slot, generation, create=True)
            enrolled = Enrollment(self.label, registration, generation, attempt, build_digest,
                                  FileIdentity.of(os.fstat(profile.fd)), _create_subject_key(slot, generation))
            slot.store(_Record(1, enrolled, FileIdentity.of(os.fstat(slot.lock)), Phase.PENDING))
            return enrolled

    @contextmanager
    def _exact(self, enrollment, phase, *, authorized=None):
        if type(enrollment) is not Enrollment:
            raise RegistrationUnavailable("invalid Google enrollment")
        with self._locked(authorized=authorized) as slot, ExitStack() as pins:
            if slot is None:
                raise RegistrationUnavailable("Google registration is unavailable")
            record = slot.fetch()
            if record.enrollment != enrollment or record.phase != phase or record.metadata_pending:
                raise RegistrationUnavailable("the exact Google enrollment cannot advance")
            key_fd = _open_subject_key(pins, slot, enrollment)
            yield slot, record, self._exact_profile(pins, slot, record), pins, key_fd

    @staticmethod
    def _exact_profile(pins, slot, record):
        profile = _profile(pins, slot, record.enrollment.generation)
        if record.enrollment.profile_identity != FileIdentity.of(os.fstat(profile.fd)):
            raise RegistrationUnavailable("the exact Google profile changed")
        return profile

    @contextmanager
    def enrollment_profile(self, enrollment):
        """Consume the pending launch once and pin its empty generation directory."""
        with self._exact(enrollment, Phase.PENDING) as (slot, record, profile, pins, key_fd):
            if os.listdir(profile.fd):
                raise RegistrationUnavailable("the new Google profile is not empty")
            enrolling = replace(record, phase=Phase.ENROLLING)
            view = _pinned_profile(pins, slot, enrolling, profile, key_fd)
            slot.store(enrolling, recheck=lambda: _verify_binding(slot, enrolling, profile, key_fd))
            yield view

    def begin_cold_check(self, enrollment):
        """Record one pending, zero-prompt metadata check of the exact profile and file."""
        with self._exact(enrollment, Phase.ENROLLMENT_RETIRED) as (slot, record, profile, pins, key_fd):
            if record.subject_digest is None:
                raise RegistrationUnavailable("the exact Google enrollment has no subject binding")
            _check_credential(pins, profile, record)
            pending = replace(record, phase=Phase.COLD_PENDING, check_nonce=secrets.token_hex(16))
            slot.store(pending, recheck=lambda: _verify_binding(slot, pending, profile, key_fd))
            return pending.check()

    @contextmanager
    def cold_profile(self, check):
        """Consume the exact pending cold start and pin its verified profile."""
        if type(check) is not ColdCheck:
            raise RegistrationUnavailable("invalid Google cold check")
        with self._exact(check.enrollment, Phase.COLD_PENDING) as (slot, record, profile, pins, key_fd):
            if record.check() != check:
                raise RegistrationUnavailable("the exact Google cold check changed")
            _check_credential(pins, profile, record)
            checking = replace(record, phase=Phase.COLD_CHECKING)
            view = _pinned_profile(pins, slot, checking, profile, key_fd)
            slot.store(checking, recheck=lambda: _verify_binding(slot, checking, profile, key_fd))
            yield view

    def begin_catalog_refresh(
        self,
        expected_build_digest: str,
        *,
        expected_account_hold_key: str | None = None,
        expected_generation: str | None = None,
        expected_registration_id: str | None = None,
    ) -> ColdCheck:
        """Verify an existing terminal registration is eligible for metadata-only catalog refresh."""
        if not _hex(expected_build_digest, 64):
            raise RegistrationUnavailable("invalid Google build digest")
        with self._locked() as slot, ExitStack() as pins:
            if slot is None:
                raise RegistrationUnavailable(f"Google registration '{self.label}' is not connected")
            record = slot.fetch()
            if record.phase is not Phase.COLD_RETIREMENT_OBSERVED:
                raise RegistrationUnavailable(
                    f"Google registration '{self.label}' is not ready for refresh (phase: {record.phase.value})"
                )
            _assert_no_lingering_cold_custody(slot, version=record.version)
            if record.enrollment.build_digest != expected_build_digest:
                raise RegistrationUnavailable("Google registration build digest does not match pinned artifacts")
            if not _hex(record.account_hold_key, 64) or record.subject_digest is None or record.credential_identity is None:
                raise RegistrationUnavailable(
                    f"Google registration '{self.label}' requires reconnect (disconnect and connect again)"
                )
            _verify_refresh_identity_binding(
                record,
                expected_account_hold_key=expected_account_hold_key,
                expected_generation=expected_generation,
                expected_registration_id=expected_registration_id,
            )
            profile = self._exact_profile(pins, slot, record)
            _open_subject_key(pins, slot, record.enrollment)
            _check_credential(pins, profile, record)
            prior_count = (
                int(record.historical_catalog_meta["refresh_count"])
                if record.historical_catalog_meta is not None
                else 0
            )
            return ColdCheck(
                record.enrollment,
                secrets.token_hex(16),
                record.credential_identity,
                is_refresh=True,
                prior_refresh_count=prior_count,
            )

    @contextmanager
    def refresh_profile(self, check: ColdCheck):
        """Pin an existing terminal profile for catalog refresh without mutating registration.json early."""
        if type(check) is not ColdCheck or not check.is_refresh or not _hex(check.nonce, 32):
            raise RegistrationUnavailable("invalid Google refresh check")
        with self._exact(check.enrollment, Phase.COLD_RETIREMENT_OBSERVED) as (slot, record, profile, pins, key_fd):
            _assert_no_lingering_cold_custody(slot, version=record.version)
            if record.credential_identity != check.credential_identity:
                raise RegistrationUnavailable("the exact Google credential changed")
            _check_credential(pins, profile, record)
            yield _pinned_profile(
                pins,
                slot,
                record,
                profile,
                key_fd,
                refresh_nonce=check.nonce,
                prior_refresh_count=check.prior_refresh_count,
            )

    @classmethod
    def list_labels(cls) -> LabelInventory:
        """Enumerate valid registration labels and unsafe sorted positions without echoing raw names."""
        with ExitStack() as pins:
            registrations = _open_state_subdir(pins, "registrations")
            if registrations is None:
                return LabelInventory((), (), ())
            return _scan_registrations_dir(registrations.fd)

    @classmethod
    def scan_orphan_profiles(cls, referenced_generations: set[str]) -> OrphanProfileReport:
        """Scan sibling profiles/ for folders not pointed to by any readable registration."""
        with ExitStack() as pins:
            profiles = _open_state_subdir(pins, "profiles")
            if profiles is None:
                return OrphanProfileReport((), ())
            return _scan_profiles_dir(profiles.fd, referenced_generations)

    def peek_disconnect_hold_key(self) -> str | None:
        """Read account_hold_key under the slot lock without tripping on lingering custody receipts."""
        with ExitStack() as pins:
            registrations = _open_state_subdir(pins, "registrations")
            if registrations is None:
                return None
            moved_name = f"{_DISCONNECT_PREFIX}{self.label}"
            if _absent(self.label, directory=registrations.fd) and _absent(moved_name, directory=registrations.fd):
                return None
            directory, resuming_moved = _open_disconnect_label_dir(pins, registrations, self.label)
            entries = sorted(os.listdir(directory.fd))
            lock_state, lock_fd = _acquire_disconnect_locks(pins, directory, entries, resuming_moved)
            record, _ = _read_disconnect_record(directory, lock_fd, lock_state, self.label)
            if record is not None and _hex(record.account_hold_key, 64):
                return record.account_hold_key
            return None

    @contextmanager
    def prepare_disconnect(
        self,
        *,
        check_unit_inactive,
        runtime_parent: Path | None = None,
        expected_account_hold_key=_UNSET,
    ):
        """Acquire lock, verify receipts/units/profile identity, and yield a crash-safe DisconnectPlan."""
        with ExitStack() as pins:
            root, registrations = _open_disconnect_roots(pins, self.label)
            directory, resuming_moved = _open_disconnect_label_dir(pins, registrations, self.label)
            entries = sorted(os.listdir(directory.fd))
            lock_state, lock_fd = _acquire_disconnect_locks(pins, directory, entries, resuming_moved)
            resolved = _resolve_disconnect_identity(directory, entries, lock_fd, lock_state, self.label, resuming_moved)
            if expected_account_hold_key is not _UNSET and resolved.account_hold_key != expected_account_hold_key:
                raise RegistrationUnavailable(
                    f"Google registration '{self.label}' changed before disconnect; retry disconnect."
                )
            profiles_dir = _open_optional_private_dir(pins, root, "profiles")
            profile_path, profile_present, profile_has_token = _inspect_disconnect_profile(
                root, profiles_dir, resolved.generation, resolved.profile_identity
            )
            rt_parent = runtime_parent if runtime_parent is not None else (_RUNTIME_PARENT / str(os.geteuid()))
            units, runtime_targets = _collect_custody_receipts(directory, entries, rt_parent)
            for unit in units:
                check_unit_inactive(unit)
            summary = DisconnectSummary(
                label=self.label,
                phase_label=resolved.phase_label,
                generation=resolved.generation,
                generation_from_subject_key=resolved.from_subject_key,
                profile_path=profile_path,
                profile_present=profile_present,
                profile_has_token=profile_has_token,
                label_path=registrations.path / self.label,
                runtime_targets=runtime_targets,
                is_empty_begin_stub=resolved.is_empty_stub,
                resuming_moved_label=resuming_moved,
                account_hold_key=resolved.account_hold_key,
            )
            yield _DisconnectPlan(
                label=self.label,
                summary=summary,
                registrations=registrations,
                profiles=profiles_dir,
                generation=resolved.generation,
                expected_profile_id=resolved.profile_identity,
                runtime_targets=runtime_targets,
            )


_DISCONNECT_PREFIX = ".disconnect-"
_DISCONNECT_PROFILE_PREFIX = ".disconnect-profile-"
_DISCONNECT_RUNTIME_PREFIX = ".disconnect-runtime-"
_PARKED_LOCK_RE = re.compile(r"\.registration-held-[0-9a-f]{32}\Z")
_SUBJECT_KEY_RE = re.compile(r"subject-([0-9a-f]{32})\.key\Z")
_UNIT_RE = re.compile(r"oc-google-acp-[0-9a-f]{24}\.service\Z")
_RUNTIME_LEAF_RE = re.compile(r"oc-g-[0-9a-f]{24}\Z")
_ALL_CUSTODY_RECEIPTS = (
    _CUSTODY,
    _INVOCATION,
    _REFRESH_CUSTODY,
    _REFRESH_INVOCATION,
    "enrollment-native-launch.json",
    "enrollment-native-attested.json",
    "enrollment-native-no-spawn.json",
    "enrollment-native-retired.json",
    "cold-native-launch.json",
    "cold-native-attested.json",
    "cold-native-no-spawn.json",
    "cold-native-retired.json",
)


@dataclass(frozen=True)
class _ResolvedDisconnect:
    generation: str | None
    profile_identity: FileIdentity | None
    from_subject_key: bool
    is_empty_stub: bool
    phase_label: str
    account_hold_key: str | None = None
def _verify_refresh_identity_binding(
    record: _Record,
    *,
    expected_account_hold_key: str | None,
    expected_generation: str | None,
    expected_registration_id: str | None,
) -> None:
    if (
        (expected_account_hold_key is not None and record.account_hold_key != expected_account_hold_key)
        or (expected_generation is not None and record.enrollment.generation != expected_generation)
        or (expected_registration_id is not None and record.enrollment.registration_id != expected_registration_id)
    ):
        raise RegistrationUnavailable("Google registration changed during refresh; retry refresh.")


def _open_state_subdir(pins, name: str) -> _Directory | None:
    try:
        root = _state_root(pins, False)
        subdir, _ = _child(pins, root, name, create=False, private=True)
        return subdir
    except FileNotFoundError:
        return None
    except (OSError, ProviderConfigError):
        raise RegistrationUnavailable(_STORAGE_UNAVAILABLE) from None


def _is_private_dir_entry(dir_fd: int, name: str, uid: int) -> os.stat_result | None:
    try:
        info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except OSError:
        return None
    if stat.S_ISDIR(info.st_mode) and info.st_uid == uid and stat.S_IMODE(info.st_mode) == 0o700:
        return info
    return None


def _scan_registrations_dir(dir_fd: int) -> LabelInventory:
    uid = os.geteuid()
    valid: list[str] = []
    unsafe: list[int] = []
    resumable: list[str] = []
    for pos, name in enumerate(sorted(os.listdir(dir_fd)), 1):
        info = _is_private_dir_entry(dir_fd, name, uid)
        if info is not None and is_valid_instance_label(name):
            valid.append(name)
        elif info is not None and _is_resumable_label_name(name):
            resumable.append(name.removeprefix(_DISCONNECT_PREFIX))
        else:
            unsafe.append(pos)
    return LabelInventory(tuple(valid), tuple(unsafe), tuple(resumable))


def _is_resumable_label_name(name: str) -> bool:
    return name.startswith(_DISCONNECT_PREFIX) and is_valid_instance_label(name.removeprefix(_DISCONNECT_PREFIX))


def _is_valid_profile_entry_name(name: str) -> bool:
    return _hex(name, 32) or (
        name.startswith(_DISCONNECT_PROFILE_PREFIX)
        and _hex(name.removeprefix(_DISCONNECT_PROFILE_PREFIX), 32)
    )


def _scan_profiles_dir(dir_fd: int, referenced: set[str]) -> OrphanProfileReport:
    uid = os.geteuid()
    now = time.time()
    orphan_ages: list[float] = []
    unsafe: list[int] = []
    for pos, name in enumerate(sorted(os.listdir(dir_fd)), 1):
        if name in referenced:
            continue
        info = _is_private_dir_entry(dir_fd, name, uid)
        if info is not None and _is_valid_profile_entry_name(name):
            orphan_ages.append(max(0.0, now - info.st_mtime))
        else:
            unsafe.append(pos)
    return OrphanProfileReport(tuple(orphan_ages), tuple(unsafe))


def _open_disconnect_roots(pins, label: str):
    try:
        root = _state_root(pins, False)
        registrations, _ = _child(pins, root, "registrations", create=False, private=True)
        return root, registrations
    except FileNotFoundError:
        raise RegistrationUnavailable(f"Google registration '{label}' does not exist.") from None
    except (OSError, ProviderConfigError):
        raise RegistrationUnavailable(_STORAGE_UNAVAILABLE) from None


def _open_disconnect_label_dir(pins, registrations: _Directory, label: str):
    live_exists = not _absent(label, directory=registrations.fd)
    moved_name = f"{_DISCONNECT_PREFIX}{label}"
    moved_exists = not _absent(moved_name, directory=registrations.fd)
    if not live_exists and not moved_exists:
        raise RegistrationUnavailable(f"Google registration '{label}' does not exist.")
    active_name = label if live_exists else moved_name
    try:
        directory, _ = _child(pins, registrations, active_name, create=False, private=True)
    except (OSError, ProviderConfigError):
        raise RegistrationUnavailable(f"Google registration '{label}' directory is unsafe or unavailable.") from None
    return directory, not live_exists


def _open_optional_private_dir(pins, parent: _Directory, name: str) -> _Directory | None:
    try:
        directory, _ = _child(pins, parent, name, create=False, private=True)
        return directory
    except FileNotFoundError:
        return None
    except (OSError, ProviderConfigError):
        raise RegistrationUnavailable(_STORAGE_UNAVAILABLE) from None


def _open_and_lock_file(pins, dir_fd: int, name: str, err_msg: str) -> int:
    try:
        fd = os.open(name, os.O_RDWR | _FILE, dir_fd=dir_fd)
        pins.callback(os.close, fd)
        info = os.fstat(fd)
        entry = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        if not _private_file(info) or not os.path.samestat(info, entry):
            raise RegistrationUnavailable(err_msg)
        _acquire(fd)
        return fd
    except OSError:
        raise RegistrationUnavailable(err_msg) from None


def _classify_lock_marker(marker: bytes) -> str:
    if marker == _LOCK_READY:
        return "ready"
    if marker == _LOCK_HOLD:
        return "latched"
    if marker == b"":
        return "empty-lock"
    return "interrupted"


def _acquire_parked_locks(pins, dir_fd: int, entries: list[str]):
    if any(name.startswith(".registration-held-") and _PARKED_LOCK_RE.fullmatch(name) is None for name in entries):
        raise RegistrationUnavailable("Unexpected Google parked registration lock entry; deleting nothing.")
    parked = [name for name in entries if _PARKED_LOCK_RE.fullmatch(name)]
    if not parked:
        return None
    first_fd = None
    for name in parked:
        fd = _open_and_lock_file(pins, dir_fd, name, "Google parked registration lock is unsafe or unavailable")
        if first_fd is None:
            first_fd = fd
    return first_fd


def _acquire_disconnect_locks(pins, directory: _Directory, entries: list[str], resuming_moved: bool):
    if _LOCK in entries:
        fd = _open_and_lock_file(pins, directory.fd, _LOCK, "Google registration lock is unsafe or unavailable")
        try:
            marker = os.pread(fd, 2, 0)
        except OSError:
            raise RegistrationUnavailable("Google registration lock is unavailable") from None
        return _classify_lock_marker(marker), fd
    parked_fd = _acquire_parked_locks(pins, directory.fd, entries)
    if parked_fd is not None:
        return "parked", parked_fd
    if not entries or resuming_moved:
        return "no-lock", None
    raise RegistrationUnavailable(
        "Google registration lock is missing on a non-empty directory; manual inspection required."
    )


def _read_disconnect_record(directory: _Directory, lock_fd, lock_state: str, label: str):
    if _absent(_RECORD, directory=directory.fd):
        return None, "missing"
    try:
        fd = os.open(_RECORD, os.O_RDONLY | _FILE, dir_fd=directory.fd)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            entry = os.stat(_RECORD, dir_fd=directory.fd, follow_symlinks=False)
            if not _private_file(info) or not os.path.samestat(info, entry):
                return None, "corrupt"
            raw = stream.read(_LIMIT + 1)
        if len(raw) > _LIMIT:
            return None, "corrupt"
        record = _decode(raw)
        if record.enrollment.label != label:
            return None, "corrupt"
        if lock_state == "ready" and lock_fd is not None and record.lock_identity != FileIdentity.of(os.fstat(lock_fd)):
            return None, "corrupt"
        return record, None
    except (OSError, RegistrationUnavailable):
        return None, "corrupt"


def _is_empty_begin_stub(entries: list[str], lock_fd, resuming_moved: bool) -> bool:
    if not entries:
        return True
    if entries == [_LOCK] and lock_fd is not None:
        return os.fstat(lock_fd).st_size == 0
    return resuming_moved and not any(_SUBJECT_KEY_RE.fullmatch(name) for name in entries)


def _verify_subject_key_file(dir_fd: int, name: str) -> None:
    try:
        fd = os.open(name, os.O_RDONLY | _FILE, dir_fd=dir_fd)
        try:
            info = os.fstat(fd)
            entry = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            if not _private_file(info) or not os.path.samestat(info, entry):
                raise RegistrationUnavailable("Unsafe Google subject key; deleting nothing.")
        finally:
            os.close(fd)
    except OSError:
        raise RegistrationUnavailable("Unreadable Google subject key; deleting nothing.") from None


def _find_subject_keys(directory: _Directory, entries: list[str]) -> list[str]:
    found: list[str] = []
    for name in entries:
        match = _SUBJECT_KEY_RE.fullmatch(name)
        if match is not None:
            _verify_subject_key_file(directory.fd, name)
            found.append(match[1])
    return found


def _resolve_disconnect_identity(directory, entries, lock_fd, lock_state, label, resuming_moved) -> _ResolvedDisconnect:
    record, record_error = _read_disconnect_record(directory, lock_fd, lock_state, label)
    if record is not None:
        phase = record.phase.value if lock_state == "ready" else f"{record.phase.value} ({lock_state})"
        hold_key = record.account_hold_key if _hex(record.account_hold_key, 64) else None
        return _ResolvedDisconnect(
            record.enrollment.generation, record.enrollment.profile_identity, False, False, phase, hold_key
        )
    if record_error == "missing" and _is_empty_begin_stub(entries, lock_fd, resuming_moved):
        phase = "resuming interrupted disconnect" if resuming_moved else "uninitialized stub"
        return _ResolvedDisconnect(None, None, False, True, phase)
    keys = _find_subject_keys(directory, entries)
    if len(keys) == 1:
        return _ResolvedDisconnect(keys[0], None, True, False, f"unreadable record ({lock_state})")
    raise RegistrationUnavailable(
        f"Google registration '{label}' cannot match its login profile safely; deleting nothing."
    )


def _verify_owned_dir_fd(parent_fd: int, name: str, *, repair_mode: bool = False) -> tuple[int, os.stat_result]:
    fd = os.open(name, _DIRECTORY, dir_fd=parent_fd)
    try:
        info = os.fstat(fd)
        entry = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or not os.path.samestat(info, entry):
            raise RegistrationUnavailable("Unsafe Google private directory; deleting nothing.")
        mode = stat.S_IMODE(info.st_mode)
        if mode != 0o700:
            if not repair_mode or (mode & 0o077):
                raise RegistrationUnavailable("Unsafe Google private directory; deleting nothing.")
            os.fchmod(fd, 0o700)
            info = os.fstat(fd)
    except BaseException:
        os.close(fd)
        raise
    return fd, info


def _verify_private_dir_fd(parent_fd: int, name: str) -> tuple[int, os.stat_result]:
    return _verify_owned_dir_fd(parent_fd, name, repair_mode=False)


def _profile_has_token(profile_fd: int, *, repair_mode: bool = False) -> bool:
    try:
        acp_fd, _ = _verify_owned_dir_fd(profile_fd, "antigravity-acp", repair_mode=repair_mode)
    except FileNotFoundError:
        return False
    try:
        return not _absent(_ACP_TOKEN, directory=acp_fd)
    finally:
        os.close(acp_fd)


def _check_profile_dir_token(parent_fd: int, name: str, expected_id: FileIdentity | None) -> bool:
    fd, info = _verify_owned_dir_fd(parent_fd, name, repair_mode=True)
    try:
        if expected_id is not None and FileIdentity.of(info) != expected_id:
            raise RegistrationUnavailable("Google profile identity mismatch; deleting nothing.")
        return _profile_has_token(fd, repair_mode=True)
    finally:
        os.close(fd)


def _inspect_disconnect_profile(root: _Directory, profiles: _Directory | None, generation: str | None, expected_id):
    if generation is None:
        return None, False, False
    profile_path = root.path / "profiles" / generation
    if profiles is None:
        return profile_path, False, False
    live_present = not _absent(generation, directory=profiles.fd)
    moved_name = f"{_DISCONNECT_PROFILE_PREFIX}{generation}"
    moved_present = not _absent(moved_name, directory=profiles.fd)
    if not live_present and not moved_present:
        return profile_path, False, False
    has_token = False
    try:
        if live_present:
            has_token = _check_profile_dir_token(profiles.fd, generation, expected_id)
        if moved_present:
            has_token = _check_profile_dir_token(profiles.fd, moved_name, None) or has_token
    except OSError:
        raise RegistrationUnavailable("Google profile directory is unsafe or unavailable; deleting nothing.") from None
    return profile_path, True, has_token


def _parse_receipt_unit(receipt: dict) -> str | None:
    unit = receipt.get("unit")
    if unit is None:
        return None
    if type(unit) is not str or _UNIT_RE.fullmatch(unit) is None:
        raise RegistrationUnavailable("Google custody receipt has invalid unit name; deleting nothing.")
    return unit


def _parse_receipt_runtime(receipt: dict, runtime_parent: Path, uid: int) -> RuntimeTarget | None:
    if "root" not in receipt:
        return None
    raw_root, device, inode, rec_uid = (
        receipt.get("root"), receipt.get("device"), receipt.get("inode"), receipt.get("uid")
    )
    valid_meta = (
        type(raw_root) is str and type(device) is int and device >= 0
        and type(inode) is int and inode > 0
        and (rec_uid is None or (type(rec_uid) is int and rec_uid == uid))
    )
    if not valid_meta:
        raise RegistrationUnavailable("Google custody receipt has invalid runtime descriptor; deleting nothing.")
    root_path = Path(raw_root)
    if root_path.parent != runtime_parent or _RUNTIME_LEAF_RE.fullmatch(root_path.name) is None:
        raise RegistrationUnavailable("Google custody receipt has invalid runtime root path; deleting nothing.")
    return RuntimeTarget(runtime_parent, root_path.name, device, inode, rec_uid)


def _collect_custody_receipts(directory: _Directory, entries: list[str], runtime_parent: Path):
    units: list[str] = []
    targets: list[RuntimeTarget] = []
    seen_units: set[str] = set()
    seen_targets: set[tuple[str, int, int]] = set()
    uid = os.geteuid()
    for name in _ALL_CUSTODY_RECEIPTS:
        if name not in entries:
            continue
        receipt = _read_private_record(directory.fd, name)
        unit = _parse_receipt_unit(receipt)
        if unit is not None and unit not in seen_units:
            seen_units.add(unit)
            units.append(unit)
        target = _parse_receipt_runtime(receipt, runtime_parent, uid)
        if target is not None and (target.leaf, target.device, target.inode) not in seen_targets:
            seen_targets.add((target.leaf, target.device, target.inode))
            targets.append(target)
    return tuple(units), tuple(targets)


def _unlink_if_present(dir_fd: int, name: str) -> None:
    try:
        info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    if stat.S_ISDIR(info.st_mode):
        raise RegistrationUnavailable(f"Unexpected directory in place of {name}")
    os.unlink(name, dir_fd=dir_fd)
    os.fsync(dir_fd)


def _unlink_profile_token(profile_fd: int) -> None:
    try:
        acp_fd, _ = _verify_owned_dir_fd(profile_fd, "antigravity-acp", repair_mode=True)
    except FileNotFoundError:
        return
    try:
        _unlink_if_present(acp_fd, _ACP_TOKEN)
    finally:
        os.close(acp_fd)
    os.fsync(profile_fd)


def _unlink_runtime_secrets(rt_fd: int) -> None:
    _unlink_if_present(rt_fd, "metadata-key.pem")
    _unlink_if_present(rt_fd, _ACP_TOKEN)
    try:
        prof_fd, _ = _verify_private_dir_fd(rt_fd, "profile")
    except FileNotFoundError:
        return
    try:
        _unlink_profile_token(prof_fd)
    finally:
        os.close(prof_fd)


def _drain_dir_fd(fd: int) -> None:
    info = os.fstat(fd)
    if info.st_uid != os.geteuid():
        raise RegistrationUnavailable("Refusing to remove non-owned directory")
    if stat.S_IMODE(info.st_mode) != 0o700:
        os.fchmod(fd, 0o700)
    for entry in sorted(os.listdir(fd)):
        child_info = os.stat(entry, dir_fd=fd, follow_symlinks=False)
        if stat.S_ISDIR(child_info.st_mode):
            _rmtree_dir_fd(fd, entry)
        else:
            os.unlink(entry, dir_fd=fd)
    os.fsync(fd)


def _rmtree_dir_fd(parent_fd: int, name: str) -> None:
    fd = os.open(name, _DIRECTORY, dir_fd=parent_fd)
    try:
        _drain_dir_fd(fd)
    finally:
        os.close(fd)
    os.rmdir(name, dir_fd=parent_fd)
    os.fsync(parent_fd)


def _open_runtime_parent(pins, runtime_parent: Path) -> _Directory:
    if any(part in (".", "..") for part in runtime_parent.parts[1:]):
        raise RegistrationUnavailable(_STORAGE_UNAVAILABLE)
    return _open_anchor_dir(pins, runtime_parent, create=False, owned_ancestor=None)


def _drain_moved_runtime(parent_fd: int, moved_name: str) -> None:
    if _absent(moved_name, directory=parent_fd):
        return
    fd, _ = _verify_private_dir_fd(parent_fd, moved_name)
    try:
        _unlink_runtime_secrets(fd)
    finally:
        os.close(fd)
    _rmtree_dir_fd(parent_fd, moved_name)


def _remove_live_runtime(parent_fd: int, target: RuntimeTarget, moved_name: str, hook) -> None:
    if _absent(target.leaf, directory=parent_fd):
        return
    fd, info = _verify_private_dir_fd(parent_fd, target.leaf)
    try:
        if (info.st_dev, info.st_ino) != (target.device, target.inode):
            raise RegistrationUnavailable("Google runtime directory identity mismatch; aborting.")
        _unlink_runtime_secrets(fd)
    finally:
        os.close(fd)
    if hook is not None:
        hook("after_runtime_token_unlink")
    os.rename(target.leaf, moved_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
    os.fsync(parent_fd)
    if hook is not None:
        hook("after_runtime_rename")
    _drain_moved_runtime(parent_fd, moved_name)


def _remove_quarantined_runtime(parent_fd: int, target: RuntimeTarget, quarantine_name: str, hook) -> None:
    if _absent(quarantine_name, directory=parent_fd):
        return
    q_fd, _ = _verify_private_dir_fd(parent_fd, quarantine_name)
    try:
        child_fd, child_info = _verify_private_dir_fd(q_fd, "runtime")
        try:
            if (child_info.st_dev, child_info.st_ino) != (target.device, target.inode):
                raise RegistrationUnavailable("Google quarantined runtime identity mismatch; aborting.")
            _unlink_runtime_secrets(child_fd)
        finally:
            os.close(child_fd)
    finally:
        os.close(q_fd)
    if hook is not None:
        hook("after_runtime_token_unlink")
    _rmtree_dir_fd(parent_fd, quarantine_name)


def _remove_runtime_target(target: RuntimeTarget, hook) -> None:
    with ExitStack() as pins:
        try:
            parent = _open_runtime_parent(pins, target.parent)
        except FileNotFoundError:
            return
        except (OSError, ProviderConfigError):
            raise RegistrationUnavailable(_RUNTIME_PARENT_NOT_PRIVATE) from None
        parent_fd = parent.fd
        moved_name = f"{_DISCONNECT_RUNTIME_PREFIX}{target.leaf.removeprefix('oc-g-')}"
        quarantine_name = f".{target.leaf}-retire"
        _drain_moved_runtime(parent_fd, moved_name)
        _remove_live_runtime(parent_fd, target, moved_name, hook)
        _remove_quarantined_runtime(parent_fd, target, quarantine_name, hook)
        absent_all = (
            _absent(target.leaf, directory=parent_fd)
            and _absent(moved_name, directory=parent_fd)
            and _absent(quarantine_name, directory=parent_fd)
        )
        if not absent_all:
            raise RegistrationUnavailable("Could not confirm removal of Google runtime directory.")


def _drain_moved_profile(pdir: int, moved_name: str) -> None:
    if _absent(moved_name, directory=pdir):
        return
    fd, _ = _verify_owned_dir_fd(pdir, moved_name, repair_mode=True)
    try:
        _unlink_profile_token(fd)
    finally:
        os.close(fd)
    _rmtree_dir_fd(pdir, moved_name)


def _remove_profile_stage(pdir: int, generation: str, expected_id: FileIdentity | None, hook, token_removed: list[bool]) -> None:
    moved_name = f"{_DISCONNECT_PROFILE_PREFIX}{generation}"
    _drain_moved_profile(pdir, moved_name)
    if not _absent(generation, directory=pdir):
        fd, info = _verify_owned_dir_fd(pdir, generation, repair_mode=True)
        try:
            if expected_id is not None and FileIdentity.of(info) != expected_id:
                raise RegistrationUnavailable("Google profile identity changed; aborting.")
            _unlink_profile_token(fd)
            token_removed.append(True)
        finally:
            os.close(fd)
        if hook is not None:
            hook("after_profile_token_unlink")
        os.rename(generation, moved_name, src_dir_fd=pdir, dst_dir_fd=pdir)
        os.fsync(pdir)
        if hook is not None:
            hook("after_profile_rename")
        _drain_moved_profile(pdir, moved_name)
    if not (_absent(generation, directory=pdir) and _absent(moved_name, directory=pdir)):
        raise RegistrationUnavailable("Could not confirm removal of Google login profile.")
    if hook is not None:
        hook("after_profile_removed")


def _remove_label_stage(rdir: int, label: str, hook) -> None:
    moved_label = f"{_DISCONNECT_PREFIX}{label}"
    if not _absent(moved_label, directory=rdir):
        _rmtree_dir_fd(rdir, moved_label)
    if not _absent(label, directory=rdir):
        os.rename(label, moved_label, src_dir_fd=rdir, dst_dir_fd=rdir)
        os.fsync(rdir)
        if hook is not None:
            hook("after_label_rename")
        _rmtree_dir_fd(rdir, moved_label)
    if not (_absent(label, directory=rdir) and _absent(moved_label, directory=rdir)):
        raise RegistrationUnavailable("Could not confirm removal of Google registration record.")


class _DisconnectPlan:
    def __init__(
        self,
        *,
        label: str,
        summary: DisconnectSummary,
        registrations: _Directory,
        profiles: _Directory | None,
        generation: str | None,
        expected_profile_id: FileIdentity | None,
        runtime_targets: tuple[RuntimeTarget, ...],
    ):
        self.label = label
        self.summary = summary
        self._registrations = registrations
        self._profiles = profiles
        self._generation = generation
        self._expected_profile_id = expected_profile_id
        self._runtime_targets = runtime_targets

    def read_pinned_refresh_token(self) -> RefreshTokenBuffer | None:
        """Read and validate the pinned acp_token.json under held locks without path re-resolution."""
        if self._generation is not None and self._profiles is not None:
            token = _read_profile_dir_token(self._profiles.fd, self._generation, self._expected_profile_id)
            if token is not None:
                return token
            moved_name = f"{_DISCONNECT_PROFILE_PREFIX}{self._generation}"
            token = _read_profile_dir_token(self._profiles.fd, moved_name, None)
            if token is not None:
                return token
        for target in self._runtime_targets:
            token = _read_runtime_target_token(target)
            if token is not None:
                return token
        return None

    def execute(self, *, _hook=None) -> bool:
        completed: list[str] = []
        token_removed: list[bool] = []
        stage = "runtime cleanup"
        try:
            for target in self._runtime_targets:
                _remove_runtime_target(target, _hook)
            if self._runtime_targets:
                completed.append("runtime folders")
            stage = "login profile removal"
            if self._generation is not None and self._profiles is not None:
                _remove_profile_stage(
                    self._profiles.fd, self._generation, self._expected_profile_id, _hook, token_removed
                )
                completed.append("login profile")
            stage = "registration record removal"
            _remove_label_stage(self._registrations.fd, self.label, _hook)
            return True
        except OSError:
            done_text = ", ".join(completed) if completed else "nothing"
            token_note = "; acp_token.json already removed" if token_removed else ""
            raise RegistrationUnavailable(
                f"Google disconnect stopped during {stage} (already removed: {done_text}{token_note}). "
                f"Repeat `oc-sandbox google disconnect {self.label}` after resolving filesystem permissions."
            ) from None


def _catalog_from_record(record: _Record) -> HistoricalGoogleCatalog:
    models = record.historical_catalog_models or ()
    if record.version == 3 and record.historical_catalog_meta is not None:
        meta = record.historical_catalog_meta
        specs = tuple(
            CatalogModelSpec(
                id=str(entry["id"]),
                tools=bool(entry["tools"]),
                context_limit=int(entry["context_limit"]),
                output_limit=int(entry["output_limit"]),
            )
            for entry in meta["models"]
        )
        return HistoricalGoogleCatalog(
            models=models,
            model_specs=specs,
            version=3,
            truncated=bool(meta["truncated"]),
            acp_intersected=bool(meta["acp_intersected"]),
            observed_at_unix=int(meta["observed_at_unix"]),
            refresh_count=int(meta["refresh_count"]),
        )
    return HistoricalGoogleCatalog(
        models=models,
        model_specs=tuple(CatalogModelSpec(id=m) for m in models),
        version=record.version,
    )


def _verify_session_lock_inode(sessions_fd: int, lock_name: str, lock_fd: int) -> None:
    fd_st = os.fstat(lock_fd)
    path_st = os.stat(lock_name, dir_fd=sessions_fd, follow_symlinks=False)
    if not _private_file(fd_st) or not os.path.samestat(fd_st, path_st):
        raise RegistrationUnavailable("Google account session lock failed custody check")


@contextmanager
def google_account_session_lock(account_hold_key: str, *, shared: bool, state_dir: Path | None = None):
    """Acquire non-blocking shared (live slot) or exclusive (refresh/disconnect) per-account lock."""
    if not _hex(account_hold_key, 64):
        raise RegistrationUnavailable("invalid Google account session lock key")
    lock_name = f"{account_hold_key}.lock"
    with ExitStack() as pins:
        try:
            root = _state_root(pins, True, state_dir=state_dir)
            sessions, _ = _child(pins, root, _SESSIONS_DIR, create=True, private=True)
            fd = os.open(lock_name, os.O_RDWR | os.O_CREAT | _FILE, 0o600, dir_fd=sessions.fd)
            pins.callback(os.close, fd)
            os.fchmod(fd, 0o600)
            op = (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB
            try:
                fcntl.flock(fd, op)
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    raise AccountSessionBusy(
                        "Google account is currently in use by an active session or refresh; "
                        "close active sessions before refreshing or disconnecting."
                    ) from None
                raise
            pins.callback(fcntl.flock, fd, fcntl.LOCK_UN)
            _verify_session_lock_inode(sessions.fd, lock_name, fd)
        except AccountSessionBusy:
            raise
        except (OSError, ProviderConfigError):
            raise RegistrationUnavailable("Google account session lock is unavailable") from None
        yield


_REVOKED_DIR = "revoked-accounts"
_REVOKED_LIMIT = 8192
_MAX_TRACKED_GENERATIONS = 64
SESSION_LOCK_NAME = "session.lock"
_SESSION_LOCK_LIMIT = 1024
_SESSION_IN_USE_MSG = "in use by a running oc-sandbox"
_SESSION_UNVERIFIABLE_MSG = "cannot confirm that it is unused"
_CLEANUP_TARGET_CHANGED_MSG = "Google cleanup target changed during confirmation; aborting."
_REVOKED_KEYS = frozenset({
    "version", "state", "trigger_label", "revoked_at_ns", "revoked_generations", "cleared_generations",
})
_TOKEN_UNSAFE_MSG = (
    "Google token file is unsafe or corrupt; revoke access in your Google account settings "
    "and re-run with --local-only."
)
_RUNTIME_RETIRE_LEAF_RE = re.compile(r"\.oc-g-[0-9a-f]{24}-retire\Z")
_DISCONNECT_RUNTIME_LEAF_RE = re.compile(r"\.disconnect-runtime-[0-9a-f]{24}\Z")


def _private_token_file(info, *, allow_readonly: bool = False) -> bool:
    allowed_modes = (0o400, 0o600) if allow_readonly else (0o600,)
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == os.geteuid()
        and stat.S_IMODE(info.st_mode) in allowed_modes
        and info.st_nlink == 1
    )


def _read_pinned_token_from_profile_fd(profile_fd: int) -> RefreshTokenBuffer | None:
    try:
        acp_fd, _ = _verify_private_dir_fd(profile_fd, "antigravity-acp")
    except FileNotFoundError:
        return None
    except OSError:
        raise RegistrationUnavailable(_TOKEN_UNSAFE_MSG) from None
    try:
        return _read_pinned_token_from_acp_fd(acp_fd)
    finally:
        os.close(acp_fd)


def _read_pinned_token_from_acp_fd(acp_fd: int, *, allow_readonly: bool = False) -> RefreshTokenBuffer | None:
    try:
        fd = os.open(_ACP_TOKEN, os.O_RDONLY | _FILE, dir_fd=acp_fd)
    except FileNotFoundError:
        return None
    except OSError:
        raise RegistrationUnavailable(_TOKEN_UNSAFE_MSG) from None
    try:
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            entry = os.stat(_ACP_TOKEN, dir_fd=acp_fd, follow_symlinks=False)
            if not _private_token_file(info, allow_readonly=allow_readonly) or not os.path.samestat(info, entry):
                raise RegistrationUnavailable(_TOKEN_UNSAFE_MSG)
            raw = stream.read(_CREDENTIAL_LIMIT + 1)
    except OSError:
        raise RegistrationUnavailable(_TOKEN_UNSAFE_MSG) from None
    if len(raw) > _CREDENTIAL_LIMIT:
        raise RegistrationUnavailable(_TOKEN_UNSAFE_MSG)
    try:
        _secret, refresh = _credential_fields(raw)
        return RefreshTokenBuffer(refresh.encode("ascii"))
    except OAuthExchangeError:
        raise RegistrationUnavailable(_TOKEN_UNSAFE_MSG) from None


def _read_profile_dir_token(parent_fd: int, name: str, expected_id: FileIdentity | None) -> RefreshTokenBuffer | None:
    if _absent(name, directory=parent_fd):
        return None
    try:
        fd, info = _verify_private_dir_fd(parent_fd, name)
    except OSError:
        raise RegistrationUnavailable(_TOKEN_UNSAFE_MSG) from None
    try:
        if expected_id is not None and FileIdentity.of(info) != expected_id:
            raise RegistrationUnavailable("Google profile identity mismatch; deleting nothing.")
        return _read_pinned_token_from_profile_fd(fd)
    finally:
        os.close(fd)


def _read_runtime_dir_token(rt_fd: int) -> RefreshTokenBuffer | None:
    direct = _read_pinned_token_from_acp_fd(rt_fd, allow_readonly=True)
    if direct is not None:
        return direct
    try:
        prof_fd, _ = _verify_private_dir_fd(rt_fd, "profile")
    except FileNotFoundError:
        return None
    except OSError:
        raise RegistrationUnavailable(_TOKEN_UNSAFE_MSG) from None
    try:
        return _read_pinned_token_from_profile_fd(prof_fd)
    finally:
        os.close(prof_fd)


def _read_runtime_target_token(target: RuntimeTarget) -> RefreshTokenBuffer | None:
    with ExitStack() as pins:
        try:
            parent = _open_runtime_parent(pins, target.parent)
        except FileNotFoundError:
            return None
        except (OSError, ProviderConfigError):
            raise RegistrationUnavailable(_RUNTIME_PARENT_NOT_PRIVATE) from None
        return _probe_runtime_target_variants(parent.fd, target)


def _probe_runtime_target_variants(parent_fd: int, target: RuntimeTarget) -> RefreshTokenBuffer | None:
    expected = (target.device, target.inode)
    if not _absent(target.leaf, directory=parent_fd):
        fd, info = _verify_private_dir_fd(parent_fd, target.leaf)
        try:
            if (info.st_dev, info.st_ino) != expected:
                raise RegistrationUnavailable("Google runtime directory identity mismatch; aborting.")
            token = _read_runtime_dir_token(fd)
            if token is not None:
                return token
        finally:
            os.close(fd)
    quarantine_name = f".{target.leaf}-retire"
    if not _absent(quarantine_name, directory=parent_fd):
        token = _read_quarantined_runtime_token(parent_fd, quarantine_name, expected)
        if token is not None:
            return token
    moved_name = f"{_DISCONNECT_RUNTIME_PREFIX}{target.leaf.removeprefix('oc-g-')}"
    if not _absent(moved_name, directory=parent_fd):
        fd, _ = _verify_private_dir_fd(parent_fd, moved_name)
        try:
            return _read_runtime_dir_token(fd)
        finally:
            os.close(fd)
    return None


def _read_quarantined_runtime_token(
    parent_fd: int, quarantine_name: str, expected: tuple[int, int] | None,
) -> RefreshTokenBuffer | None:
    q_fd, _ = _verify_private_dir_fd(parent_fd, quarantine_name)
    try:
        try:
            child_fd, child_info = _verify_private_dir_fd(q_fd, "runtime")
        except FileNotFoundError:
            return None
        try:
            if expected is not None and (child_info.st_dev, child_info.st_ino) != expected:
                raise RegistrationUnavailable("Google quarantined runtime identity mismatch; aborting.")
            return _read_runtime_dir_token(child_fd)
        finally:
            os.close(child_fd)
    finally:
        os.close(q_fd)


def label_has_token_on_disk(label: str) -> bool:
    """Best-effort fd-pinned check for whether label's profile currently has acp_token.json on disk."""
    if not is_valid_instance_label(label):
        return False
    try:
        with ExitStack() as pins:
            root = _state_root(pins, False)
            registrations, _ = _child(pins, root, "registrations", create=False, private=True)
            directory, _ = _child(pins, registrations, label, create=False, private=True)
            entries = sorted(os.listdir(directory.fd))
            record, _ = _read_disconnect_record(directory, None, "no-lock", label)
            generation = record.enrollment.generation if record is not None else None
            if generation is None:
                keys = _find_subject_keys(directory, entries)
                generation = keys[0] if len(keys) == 1 else None
            if generation is None:
                return False
            profiles = _open_optional_private_dir(pins, root, "profiles")
            if profiles is None or _absent(generation, directory=profiles.fd):
                return False
            prof_fd, _ = _verify_owned_dir_fd(profiles.fd, generation, repair_mode=False)
            try:
                return _profile_has_token(prof_fd, repair_mode=False)
            finally:
                os.close(prof_fd)
    except (OSError, ProviderConfigError, RegistrationUnavailable):
        return False


@dataclass(frozen=True, slots=True)
class AccountRevocationState:
    """Non-secret local record that an account's OAuth access was attempted or revoked."""

    state: str
    trigger_label: str
    revoked_at_ns: int
    revoked_generations: tuple[str, ...]
    cleared_generations: tuple[str, ...] = ()


def _validate_gen_list(value: object) -> tuple[str, ...]:
    if not isinstance(value, list) or type(value) is not list or len(value) > _MAX_TRACKED_GENERATIONS:
        raise ValueError
    if any(not _hex(item, 32) for item in value) or len(set(value)) != len(value):
        raise ValueError
    return tuple(value)


def _decode_revocation_state(raw: bytes) -> AccountRevocationState:
    try:
        if len(raw) > _REVOKED_LIMIT or not raw.isascii() or b"\0" in raw:
            raise ValueError
        data = json.loads(raw, object_pairs_hook=_unique, parse_constant=_reject_json_constant)
        if type(data) is not dict or data.keys() != _REVOKED_KEYS:
            raise ValueError
        if (data["version"] != 1 or data["state"] not in ("attempted", "revoked")
                or not is_valid_instance_label(data["trigger_label"])
                or type(data["revoked_at_ns"]) is not int or data["revoked_at_ns"] <= 0):
            raise ValueError
        revoked_gens = _validate_gen_list(data["revoked_generations"])
        cleared_gens = _validate_gen_list(data["cleared_generations"])
        return AccountRevocationState(
            state=data["state"],
            trigger_label=data["trigger_label"],
            revoked_at_ns=data["revoked_at_ns"],
            revoked_generations=revoked_gens,
            cleared_generations=cleared_gens,
        )
    except (KeyError, TypeError, ValueError, RecursionError):
        raise RegistrationUnavailable("Invalid Google account revocation state") from None


def _open_revoked_root(pins, *, create: bool, state_root: Path | None) -> _Directory:
    if state_root is None:
        return _state_root(pins, create)
    return _open_anchor_dir(pins, state_root, create=create, owned_ancestor=None)


def _open_revocation_lock_fd(dir_fd: int, lock_name: str) -> int:
    try:
        try:
            fd = os.open(lock_name, os.O_RDWR | os.O_CREAT | os.O_EXCL | _FILE, 0o600, dir_fd=dir_fd)
            os.fchmod(fd, 0o600)
        except FileExistsError:
            fd = os.open(lock_name, os.O_RDWR | _FILE, dir_fd=dir_fd)
    except OSError:
        raise RegistrationUnavailable("Google account revocation lock is unsafe or unavailable") from None
    try:
        info = os.fstat(fd)
        entry = os.stat(lock_name, dir_fd=dir_fd, follow_symlinks=False)
        if not _private_file(info) or not os.path.samestat(info, entry):
            raise RegistrationUnavailable("Google account revocation lock is unsafe")
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd
    except OSError:
        os.close(fd)
        raise RegistrationUnavailable("Google account revocation lock is unavailable") from None
    except BaseException:
        os.close(fd)
        raise


@contextmanager
def _account_revocation_lock(account_hold_key: str, *, create: bool, state_root: Path | None):
    with ExitStack() as pins:
        try:
            root = _open_revoked_root(pins, create=create, state_root=state_root)
            if create:
                revoked_dir, _ = _child(pins, root, _REVOKED_DIR, create=True, private=True)
            else:
                revoked_dir = _open_optional_private_dir(pins, root, _REVOKED_DIR)
        except FileNotFoundError:
            yield None
            return
        except (OSError, ProviderConfigError):
            raise RegistrationUnavailable(_STORAGE_UNAVAILABLE) from None
        if revoked_dir is None:
            yield None
            return
        lock_fd = _open_revocation_lock_fd(revoked_dir.fd, f"{account_hold_key}.lock")
        pins.callback(os.close, lock_fd)
        yield revoked_dir


def _read_account_revocation_in_dir(revoked_dir: _Directory, account_hold_key: str) -> AccountRevocationState | None:
    filename = f"{account_hold_key}.json"
    try:
        fd = os.open(filename, os.O_RDONLY | _FILE, dir_fd=revoked_dir.fd)
    except FileNotFoundError:
        return None
    except OSError:
        raise RegistrationUnavailable("Google account revocation state is unsafe or unavailable") from None
    try:
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            entry = os.stat(filename, dir_fd=revoked_dir.fd, follow_symlinks=False)
            if not _private_file(info) or not os.path.samestat(info, entry):
                raise RegistrationUnavailable("Google account revocation state is unsafe")
            raw = stream.read(_REVOKED_LIMIT + 1)
    except OSError:
        raise RegistrationUnavailable("Google account revocation state is unavailable") from None
    return _decode_revocation_state(raw)


def _write_account_revocation_in_dir(
    revoked_dir: _Directory, account_hold_key: str, state: AccountRevocationState,
) -> None:
    if not _hex(account_hold_key, 64) or not is_valid_instance_label(state.trigger_label):
        raise RegistrationUnavailable("Invalid Google account revocation metadata")
    payload = json.dumps({
        "version": 1,
        "state": state.state,
        "trigger_label": state.trigger_label,
        "revoked_at_ns": state.revoked_at_ns,
        "revoked_generations": list(state.revoked_generations[-_MAX_TRACKED_GENERATIONS:]),
        "cleared_generations": list(state.cleared_generations[-_MAX_TRACKED_GENERATIONS:]),
    }, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
    target = f"{account_hold_key}.json"
    temp_name = f".{account_hold_key}.{secrets.token_hex(8)}.tmp"
    try:
        _write_private(revoked_dir.fd, temp_name, payload)
        try:
            os.replace(temp_name, target, src_dir_fd=revoked_dir.fd, dst_dir_fd=revoked_dir.fd)
            os.fsync(revoked_dir.fd)
        except OSError:
            try:
                os.unlink(temp_name, dir_fd=revoked_dir.fd)
            except OSError:
                pass
            raise
    except OSError:
        raise RegistrationUnavailable(_STORAGE_UNAVAILABLE) from None


def read_account_revocation(
    account_hold_key: str, *, state_root: Path | None = None,
) -> AccountRevocationState | None:
    """Read fd-pinned non-secret revocation metadata for one account_hold_key, failing closed on tampering."""
    if not _hex(account_hold_key, 64):
        raise RegistrationUnavailable("Invalid Google account hold key")
    with ExitStack() as pins:
        try:
            root = _open_revoked_root(pins, create=False, state_root=state_root)
        except FileNotFoundError:
            return None
        except (OSError, ProviderConfigError):
            raise RegistrationUnavailable(_STORAGE_UNAVAILABLE) from None
        revoked_dir = _open_optional_private_dir(pins, root, _REVOKED_DIR)
        if revoked_dir is None:
            return None
        return _read_account_revocation_in_dir(revoked_dir, account_hold_key)


def _snapshot_account_generations(account_hold_key: str, *, exclude_label: str | None = None) -> tuple[str, ...]:
    found: list[str] = []
    try:
        inventory = RegistrationJournal.list_labels()
    except (RegistrationUnavailable, OSError):
        return ()
    for label in inventory.valid:
        if label == exclude_label:
            continue
        try:
            st = RegistrationJournal(label).status()
        except (RegistrationUnavailable, OSError):
            continue
        if st is not None and st.account_hold_key == account_hold_key:
            found.append(st.generation)
    return tuple(found)


def _record_account_revocation_with_prior(
    account_hold_key: str,
    *,
    state: str,
    trigger_label: str,
    extra_generations: tuple[str, ...] = (),
    state_root: Path | None = None,
) -> tuple[AccountRevocationState | None, AccountRevocationState]:
    if state not in ("attempted", "revoked"):
        raise RegistrationUnavailable("Invalid Google account revocation state")
    if not _hex(account_hold_key, 64) or not is_valid_instance_label(trigger_label):
        raise RegistrationUnavailable("Invalid Google account revocation metadata")
    live_gens = (
        _snapshot_account_generations(account_hold_key, exclude_label=trigger_label)
        if state_root is None
        else ()
    )
    valid_extra = tuple(g for g in extra_generations if _hex(g, 32))
    with _account_revocation_lock(account_hold_key, create=True, state_root=state_root) as revoked_dir:
        existing = _read_account_revocation_in_dir(revoked_dir, account_hold_key)
        prior_revoked = existing.revoked_generations if existing is not None else ()
        revoked_gens = tuple(dict.fromkeys((*prior_revoked, *live_gens, *valid_extra)))[-_MAX_TRACKED_GENERATIONS:]
        now_ns = time.time_ns()
        if existing is not None and now_ns <= existing.revoked_at_ns:
            now_ns = existing.revoked_at_ns + 1
        updated = AccountRevocationState(
            state=state,
            trigger_label=trigger_label,
            revoked_at_ns=now_ns,
            revoked_generations=revoked_gens,
            cleared_generations=(),
        )
        _write_account_revocation_in_dir(revoked_dir, account_hold_key, updated)
        return existing, updated


def begin_account_revocation_attempt(
    account_hold_key: str,
    *,
    trigger_label: str,
    extra_generations: tuple[str, ...] = (),
    state_root: Path | None = None,
) -> tuple[AccountRevocationState | None, AccountRevocationState]:
    """Atomically read the prior marker and persist 'attempted' under the same per-account lock."""
    return _record_account_revocation_with_prior(
        account_hold_key,
        state="attempted",
        trigger_label=trigger_label,
        extra_generations=extra_generations,
        state_root=state_root,
    )


def record_account_revocation(
    account_hold_key: str,
    *,
    state: str,
    trigger_label: str,
    extra_generations: tuple[str, ...] = (),
    state_root: Path | None = None,
) -> AccountRevocationState:
    """Persist pre-request 'attempted' or post-request 'revoked' state atomically under per-account lock."""
    return _record_account_revocation_with_prior(
        account_hold_key,
        state=state,
        trigger_label=trigger_label,
        extra_generations=extra_generations,
        state_root=state_root,
    )[1]


def restore_account_revocation(
    account_hold_key: str,
    prior: AccountRevocationState | None,
    *,
    expected_attempt: AccountRevocationState,
    state_root: Path | None = None,
) -> bool:
    """Restore pre-attempt revocation state under lock ONLY if the marker still matches expected_attempt."""
    if not _hex(account_hold_key, 64) or expected_attempt.state != "attempted":
        raise RegistrationUnavailable("Invalid Google account revocation restore request")
    with _account_revocation_lock(account_hold_key, create=False, state_root=state_root) as revoked_dir:
        if revoked_dir is None:
            return False
        current = _read_account_revocation_in_dir(revoked_dir, account_hold_key)
        if current != expected_attempt:
            return False
        if prior is not None:
            _write_account_revocation_in_dir(revoked_dir, account_hold_key, prior)
            return True
        try:
            os.unlink(f"{account_hold_key}.json", dir_fd=revoked_dir.fd)
            os.fsync(revoked_dir.fd)
        except FileNotFoundError:
            return False
        except OSError:
            raise RegistrationUnavailable(_STORAGE_UNAVAILABLE) from None
        return True


def mark_generation_fresh(account_hold_key: str, generation: str, *, state_root: Path | None = None) -> None:
    """Record a newly completed generation as fresh under per-account lock without clobbering revocations."""
    if not _hex(account_hold_key, 64) or not _hex(generation, 32):
        return
    with _account_revocation_lock(account_hold_key, create=False, state_root=state_root) as revoked_dir:
        if revoked_dir is None:
            return
        existing = _read_account_revocation_in_dir(revoked_dir, account_hold_key)
        if existing is None or generation in existing.revoked_generations or generation in existing.cleared_generations:
            return
        cleared = (*existing.cleared_generations, generation)[-_MAX_TRACKED_GENERATIONS:]
        updated = AccountRevocationState(
            state=existing.state,
            trigger_label=existing.trigger_label,
            revoked_at_ns=existing.revoked_at_ns,
            revoked_generations=existing.revoked_generations,
            cleared_generations=cleared,
        )
        _write_account_revocation_in_dir(revoked_dir, account_hold_key, updated)


def is_registration_revoked(
    account_hold_key: str | None,
    generation: str,
    record_mtime_ns: int | None = None,
    *,
    state_root: Path | None = None,
) -> AccountRevocationState | None:
    """Return active revocation state if this registration predates or was snapshotted by revocation."""
    if not account_hold_key:
        return None
    marker = read_account_revocation(account_hold_key, state_root=state_root)
    if marker is None:
        return None
    if generation in marker.revoked_generations:
        return marker
    if generation in marker.cleared_generations:
        return None
    if record_mtime_ns is not None and record_mtime_ns <= marker.revoked_at_ns:
        return marker
    return None


def acquire_session_runtime_lock(
    runtime_root: Path,
    *,
    label: str,
    generation: str,
    account_hold_key: str | None,
) -> int:
    """Create and hold an exclusive flock on <runtime_root>/session.lock before staging secrets."""
    payload = json.dumps({
        "label": label,
        "generation": generation,
        "account_hold_key": account_hold_key,
    }, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
    with ExitStack() as pins:
        try:
            root_dir = _open_runtime_parent(pins, runtime_root)
        except (OSError, ProviderConfigError):
            raise RegistrationUnavailable(_RUNTIME_PARENT_NOT_PRIVATE) from None
        fd = os.open(SESSION_LOCK_NAME, os.O_RDWR | os.O_CREAT | os.O_EXCL | _FILE, 0o600, dir_fd=root_dir.fd)
    try:
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        os.pwrite(fd, payload, 0)
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _open_session_lock_nb(rt_fd: int) -> tuple[int | None, str, dict | None]:
    """Probe session.lock inside rt_fd without waiting.

    Returns (locked_fd, state, metadata) where state is one of:
    'missing', 'acquired', 'busy', or 'unsafe'. Caller must close locked_fd when not None.
    """
    try:
        fd = os.open(SESSION_LOCK_NAME, os.O_RDWR | _FILE, dir_fd=rt_fd)
    except FileNotFoundError:
        return None, "missing", None
    except OSError:
        return None, "unsafe", None
    try:
        info = os.fstat(fd)
        entry = os.stat(SESSION_LOCK_NAME, dir_fd=rt_fd, follow_symlinks=False)
        if not _private_file(info) or not os.path.samestat(info, entry):
            os.close(fd)
            return None, "unsafe", None
        meta = _read_session_lock_metadata(fd)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            return None, "busy", meta
        return fd, "acquired", meta
    except OSError:
        os.close(fd)
        return None, "unsafe", None


def _read_session_lock_metadata(fd: int) -> dict | None:
    try:
        raw = os.pread(fd, _SESSION_LOCK_LIMIT + 1, 0)
        if not raw or len(raw) > _SESSION_LOCK_LIMIT:
            return None
        parsed = json.loads(raw.decode("ascii"), object_pairs_hook=_unique, parse_constant=_reject_json_constant)
        return parsed if type(parsed) is dict else None
    except (OSError, ValueError, RecursionError):
        return None


def runtime_dir_lock_status(parent: Path, name: str) -> str:
    """Return 'unused', 'in_use', or 'unverifiable' for <parent>/<name>."""
    if not _RUNTIME_LEAF_RE.fullmatch(name):
        return "unused"
    with ExitStack() as pins:
        try:
            parent_dir = _open_runtime_parent(pins, parent)
        except FileNotFoundError:
            return "unused"
        except (OSError, ProviderConfigError, RegistrationUnavailable):
            return "unverifiable"
        try:
            rt_fd, _ = _verify_private_dir_fd(parent_dir.fd, name)
        except FileNotFoundError:
            return "unused"
        except (OSError, RegistrationUnavailable):
            return "unverifiable"
        try:
            lock_fd, state, _meta = _open_session_lock_nb(rt_fd)
            if lock_fd is not None:
                os.close(lock_fd)
            if state == "busy":
                return "in_use"
            if state == "unsafe":
                return "unverifiable"
            return "unused"
        finally:
            os.close(rt_fd)


def is_runtime_dir_in_use(parent: Path, name: str) -> bool:
    """Return True if <parent>/<name> is actively flock-held or cannot be confirmed unused."""
    return runtime_dir_lock_status(parent, name) != "unused"


def _session_lock_issue_for_disconnect(
    parent_fd: int,
    name: str,
    generation: str | None,
    account_hold_key: str | None,
) -> str | None:
    try:
        rt_fd, _ = _verify_private_dir_fd(parent_fd, name)
    except FileNotFoundError:
        return None
    except (OSError, RegistrationUnavailable):
        return _SESSION_UNVERIFIABLE_MSG
    try:
        lock_fd, state, meta = _open_session_lock_nb(rt_fd)
        if lock_fd is not None:
            os.close(lock_fd)
        if state in ("missing", "acquired"):
            return None
        if state == "unsafe":
            return _SESSION_UNVERIFIABLE_MSG
        if meta is None or (generation is None and account_hold_key is None):
            return _SESSION_IN_USE_MSG
        if generation is not None and meta.get("generation") == generation:
            return _SESSION_IN_USE_MSG
        if account_hold_key is not None and meta.get("account_hold_key") == account_hold_key:
            return _SESSION_IN_USE_MSG
        return None
    finally:
        os.close(rt_fd)


def active_session_for_disconnect(
    runtime_parent: Path,
    *,
    generation: str | None,
    account_hold_key: str | None,
) -> str | None:
    """Return refusal reason if a running session uses this profile/account or cannot be verified unused."""
    with ExitStack() as pins:
        try:
            parent_dir = _open_runtime_parent(pins, runtime_parent)
        except FileNotFoundError:
            return None
        except (OSError, ProviderConfigError, RegistrationUnavailable):
            return _SESSION_UNVERIFIABLE_MSG
        unverifiable: str | None = None
        for name in sorted(os.listdir(parent_dir.fd)):
            if not _RUNTIME_LEAF_RE.fullmatch(name):
                continue
            issue = _session_lock_issue_for_disconnect(parent_dir.fd, name, generation, account_hold_key)
            if issue == _SESSION_IN_USE_MSG:
                return issue
            if issue is not None:
                unverifiable = issue
        return unverifiable


def _token_matches_any_registered_profile(candidate: RefreshTokenBuffer) -> tuple[str, tuple[str, ...]]:
    """Compare candidate token in memory (constant time) against all active registered profiles.

    Returns ('match', ()), ('no_match', ()), or ('unknown', unknown_sources).
    """
    with ExitStack() as pins:
        try:
            root = _state_root(pins, False)
        except FileNotFoundError:
            return "no_match", ()
        except (OSError, ProviderConfigError, RegistrationUnavailable):
            return "unknown", ("google state root",)
        try:
            registrations = _open_optional_private_dir(pins, root, "registrations")
            profiles = _open_optional_private_dir(pins, root, "profiles")
        except (OSError, ProviderConfigError, RegistrationUnavailable):
            return "unknown", ("registrations or profiles",)
        if registrations is None:
            return "no_match", ()
        inventory = _scan_registrations_dir(registrations.fd)
        unknown = _describe_unsafe_registration_entries(registrations, inventory.unsafe_positions)
        for label in inventory.valid:
            result = _label_profile_matches_token(registrations, profiles, label, candidate)
            if result == "match":
                return "match", ()
            if result == "unknown":
                unknown.append(label)
        if unknown:
            return "unknown", tuple(dict.fromkeys(unknown))
        return "no_match", ()


def _profile_token_match(profiles: _Directory, generation: str, candidate: RefreshTokenBuffer) -> str:
    stored = None
    try:
        stored = _read_profile_dir_token(profiles.fd, generation, None)
        matched = stored is not None and candidate.matches(stored)
    except (OSError, ProviderConfigError, RegistrationUnavailable):
        return "unknown"
    finally:
        if stored is not None:
            stored.clear()
    return "match" if matched else "no_match"


def _label_profile_matches_token(
    registrations: _Directory, profiles: _Directory | None, label: str, candidate: RefreshTokenBuffer,
) -> str:
    with ExitStack() as pins:
        try:
            directory, _ = _child(pins, registrations, label, create=False, private=True)
            entries = sorted(os.listdir(directory.fd))
            record, _ = _read_disconnect_record(directory, None, "no-lock", label)
        except (OSError, ProviderConfigError, RegistrationUnavailable):
            return "unknown"
        generation = record.enrollment.generation if record is not None else None
        if generation is None:
            keys = [m[1] for name in entries if (m := _SUBJECT_KEY_RE.fullmatch(name)) is not None]
            generation = keys[0] if len(keys) == 1 else None
        if generation is None or profiles is None:
            return "unknown"
        return _profile_token_match(profiles, generation, candidate)


@dataclass(frozen=True)
class CleanupTarget:
    kind: str
    name: str
    path: Path
    age_seconds: float
    identity: FileIdentity
    has_token: bool
    token_error: str | None
    parent_path: Path
    matches_registered_profile: bool = False


@dataclass(frozen=True)
class CleanupRefusal:
    path: Path
    reason: str


@dataclass(frozen=True)
class CleanupScan:
    busy_labels: tuple[str, ...]
    targets: tuple[CleanupTarget, ...]
    refusals: tuple[CleanupRefusal, ...]
    referenced_generations: frozenset[str]
    referenced_runtimes: frozenset[str]
    unknown_ref_sources: tuple[str, ...] = ()


def _inspect_token_summary(
    reader: Callable[[], RefreshTokenBuffer | None], *, check_registered: bool = False,
) -> tuple[bool, str | None, bool]:
    token = None
    try:
        token = reader()
        if token is None:
            return False, None, False
        if not check_registered:
            return True, None, False
        match_state, unknown = _token_matches_any_registered_profile(token)
        if match_state == "unknown":
            return True, f"cannot verify against active registered profile(s): {', '.join(unknown)}", False
        return True, None, match_state == "match"
    except RegistrationUnavailable:
        return True, "corrupt or unsafe acp_token.json", False
    finally:
        if token is not None:
            token.clear()


def _runtime_name_for_cleanup(name: str) -> str | None:
    if _RUNTIME_LEAF_RE.fullmatch(name):
        return name
    if _RUNTIME_RETIRE_LEAF_RE.fullmatch(name):
        return name[1:-len("-retire")]
    if _DISCONNECT_RUNTIME_LEAF_RE.fullmatch(name):
        return "oc-g-" + name.removeprefix(_DISCONNECT_RUNTIME_PREFIX)
    return None


def _describe_unsafe_registration_entries(registrations: _Directory, unsafe_positions: tuple[int, ...]) -> list[str]:
    names = sorted(os.listdir(registrations.fd))
    described: list[str] = []
    for pos in unsafe_positions:
        raw_name = names[pos - 1] if 1 <= pos <= len(names) else ""
        if is_valid_instance_label(raw_name):
            described.append(str(registrations.path / raw_name))
        else:
            described.append(f"{registrations.path} (entry at sorted position {pos})")
    return described


def _collect_cleanup_registration_refs(
    registrations: _Directory,
    inventory: LabelInventory,
    rt_parent: Path,
    check_unit_inactive,
    targets: list[CleanupTarget],
    refusals: list[CleanupRefusal],
    unknown_refs: list[str],
) -> tuple[list[str], set[str], set[str]]:
    busy: list[str] = []
    ref_gens: set[str] = set()
    ref_rts: set[str] = set()
    now = time.time()
    for name in (*inventory.valid, *(f"{_DISCONNECT_PREFIX}{lbl}" for lbl in inventory.resumable_disconnects)):
        is_moved = name.startswith(_DISCONNECT_PREFIX)
        label = name.removeprefix(_DISCONNECT_PREFIX) if is_moved else name
        _inspect_registration_for_cleanup(
            registrations, name, label, is_moved, rt_parent, now, check_unit_inactive,
            busy, ref_gens, ref_rts, targets, refusals, unknown_refs,
        )
    return busy, ref_gens, ref_rts


def _record_refs_from_entries(
    directory: _Directory,
    entries: list[str],
    rt_parent: Path,
    ref_gens: set[str],
    ref_rts: set[str],
    unknown_refs: list[str],
) -> int:
    key_count = 0
    for entry_name in entries:
        match = _SUBJECT_KEY_RE.fullmatch(entry_name)
        if match is not None:
            ref_gens.add(match[1])
            key_count += 1
    try:
        _units, targets = _collect_custody_receipts(directory, entries, rt_parent)
    except RegistrationUnavailable:
        unknown_refs.append(str(directory.path))
        return key_count
    ref_rts.update(target.leaf for target in targets)
    return key_count


def _check_ambiguous_dir_entries(directory: _Directory, entries: list[str]) -> str | None:
    uid = os.geteuid()
    for entry in entries:
        try:
            info = os.stat(entry, dir_fd=directory.fd, follow_symlinks=False)
        except OSError:
            return "unreadable entry inside ambiguous registration directory"
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) & 0o077:
            return "unsafe or unexpected entry inside ambiguous registration directory"
    return None


def _inspect_registration_for_cleanup(
    registrations: _Directory,
    name: str,
    label: str,
    is_moved: bool,
    rt_parent: Path,
    now: float,
    check_unit_inactive,
    busy: list[str],
    ref_gens: set[str],
    ref_rts: set[str],
    targets: list[CleanupTarget],
    refusals: list[CleanupRefusal],
    unknown_refs: list[str],
) -> None:
    reg_path = registrations.path / name
    with ExitStack() as pins:
        try:
            directory, _ = _child(pins, registrations, name, create=False, private=True)
            entries = sorted(os.listdir(directory.fd))
            lock_state, lock_fd = _acquire_disconnect_locks(pins, directory, entries, is_moved)
        except RegistrationBusy:
            busy.append(label)
            return
        except (OSError, ProviderConfigError, RegistrationUnavailable):
            refusals.append(CleanupRefusal(reg_path, "unsafe or unreadable registration directory"))
            unknown_refs.append(str(reg_path))
            return
        key_count = _record_refs_from_entries(directory, entries, rt_parent, ref_gens, ref_rts, unknown_refs)
        try:
            resolved = _resolve_disconnect_identity(directory, entries, lock_fd, lock_state, label, is_moved)
        except RegistrationUnavailable:
            if key_count == 0:
                unknown_refs.append(str(reg_path))
            _classify_ambiguous_registration(
                directory, name, entries, rt_parent, now, check_unit_inactive, targets, refusals,
            )
            return
        if resolved.generation is not None:
            ref_gens.add(resolved.generation)


def _classify_ambiguous_registration(
    directory: _Directory,
    name: str,
    entries: list[str],
    rt_parent: Path,
    now: float,
    check_unit_inactive,
    targets: list[CleanupTarget],
    refusals: list[CleanupRefusal],
) -> None:
    if name.startswith(_DISCONNECT_PREFIX):
        refusals.append(CleanupRefusal(directory.path, "interrupted disconnect requires manual inspection"))
        return
    entry_problem = _check_ambiguous_dir_entries(directory, entries)
    if entry_problem is not None:
        refusals.append(CleanupRefusal(directory.path, entry_problem))
        return
    try:
        units, _rt = _collect_custody_receipts(directory, entries, rt_parent)
        for unit in units:
            check_unit_inactive(unit)
    except RegistrationUnavailable:
        refusals.append(CleanupRefusal(directory.path, "active unit or invalid custody receipt"))
        return
    info = os.fstat(directory.fd)
    targets.append(CleanupTarget(
        kind="ambiguous_registration",
        name=name,
        path=directory.path,
        age_seconds=max(0.0, now - info.st_mtime),
        identity=FileIdentity.of(info),
        has_token=False,
        token_error=None,
        parent_path=directory.parent.path,
    ))


def _scan_cleanup_profiles(
    profiles: _Directory | None,
    ref_gens: set[str],
    now: float,
    targets: list[CleanupTarget],
    refusals: list[CleanupRefusal],
) -> None:
    if profiles is None:
        return
    uid = os.geteuid()
    for name in sorted(os.listdir(profiles.fd)):
        bare = name.removeprefix(_DISCONNECT_PROFILE_PREFIX)
        if name in ref_gens or bare in ref_gens:
            continue
        path = profiles.path / name
        info = _is_private_dir_entry(profiles.fd, name, uid)
        if info is None or not _is_valid_profile_entry_name(name):
            refusals.append(CleanupRefusal(path, "unsafe or unidentifiable profile entry"))
            continue
        has_token, token_error, _ = _inspect_token_summary(lambda n=name: _read_profile_dir_token(profiles.fd, n, None))
        targets.append(CleanupTarget(
            kind="orphan_profile",
            name=name,
            path=path,
            age_seconds=max(0.0, now - info.st_mtime),
            identity=FileIdentity.of(info),
            has_token=has_token,
            token_error=token_error,
            parent_path=profiles.path,
        ))


def _read_cleanup_runtime_token(parent_fd: int, name: str) -> RefreshTokenBuffer | None:
    if _RUNTIME_RETIRE_LEAF_RE.fullmatch(name):
        return _read_quarantined_runtime_token(parent_fd, name, None)
    fd, _ = _verify_private_dir_fd(parent_fd, name)
    try:
        return _read_runtime_dir_token(fd)
    finally:
        os.close(fd)


def _runtime_entry_lock_refusal(parent_fd: int, name: str) -> str | None:
    if _RUNTIME_RETIRE_LEAF_RE.fullmatch(name):
        return None
    try:
        rt_fd, _ = _verify_private_dir_fd(parent_fd, name)
    except (OSError, RegistrationUnavailable):
        return _SESSION_UNVERIFIABLE_MSG
    try:
        lock_fd, state, _meta = _open_session_lock_nb(rt_fd)
        if lock_fd is not None:
            os.close(lock_fd)
        if state == "busy":
            return _SESSION_IN_USE_MSG
        if state == "unsafe":
            return _SESSION_UNVERIFIABLE_MSG
        return None
    finally:
        os.close(rt_fd)


def _scan_cleanup_runtimes(
    rt_parent: Path,
    ref_rts: set[str],
    now: float,
    targets: list[CleanupTarget],
    refusals: list[CleanupRefusal],
) -> None:
    with ExitStack() as pins:
        try:
            parent_dir = _open_runtime_parent(pins, rt_parent)
        except FileNotFoundError:
            return
        except RegistrationUnavailable as exc:
            refusals.append(CleanupRefusal(rt_parent, str(exc)))
            return
        except (OSError, ProviderConfigError):
            refusals.append(CleanupRefusal(rt_parent, "runtime parent directory is unsafe or unavailable"))
            return
        parent_fd = parent_dir.fd
        uid = os.geteuid()
        for name in sorted(os.listdir(parent_fd)):
            canonical = _runtime_name_for_cleanup(name)
            if canonical is None or canonical in ref_rts:
                continue
            path = rt_parent / name
            info = _is_private_dir_entry(parent_fd, name, uid)
            if info is None:
                refusals.append(CleanupRefusal(path, "unsafe leftover runtime entry"))
                continue
            lock_refusal = _runtime_entry_lock_refusal(parent_fd, name)
            if lock_refusal is not None:
                refusals.append(CleanupRefusal(path, lock_refusal))
                continue
            has_token, token_error, matches_reg = _inspect_token_summary(
                lambda n=name: _read_cleanup_runtime_token(parent_fd, n),
                check_registered=True,
            )
            targets.append(CleanupTarget(
                kind="runtime_leftover",
                name=name,
                path=path,
                age_seconds=max(0.0, now - info.st_mtime),
                identity=FileIdentity.of(info),
                has_token=has_token,
                token_error=token_error,
                parent_path=rt_parent,
                matches_registered_profile=matches_reg,
            ))


def scan_cleanup_targets(*, check_unit_inactive, runtime_parent: Path | None = None) -> CleanupScan:
    """Enumerate verified orphan profiles, leftover runtimes, and ambiguous registrations."""
    rt_parent = runtime_parent if runtime_parent is not None else (_RUNTIME_PARENT / str(os.geteuid()))
    targets: list[CleanupTarget] = []
    refusals: list[CleanupRefusal] = []
    unknown_refs: list[str] = []
    busy: list[str] = []
    ref_gens: set[str] = set()
    ref_rts: set[str] = set()
    now = time.time()
    with ExitStack() as pins:
        try:
            root = _state_root(pins, False)
        except FileNotFoundError:
            _scan_cleanup_runtimes(rt_parent, ref_rts, now, targets, refusals)
            return CleanupScan((), tuple(targets), tuple(refusals), frozenset(), frozenset(), ())
        except (OSError, ProviderConfigError):
            raise RegistrationUnavailable(_STORAGE_UNAVAILABLE) from None
        registrations = _open_optional_private_dir(pins, root, "registrations")
        if registrations is not None:
            inventory = _scan_registrations_dir(registrations.fd)
            for desc in _describe_unsafe_registration_entries(registrations, inventory.unsafe_positions):
                refusals.append(CleanupRefusal(Path(desc), "unsafe registration entry; fix permissions or inspect first"))
                unknown_refs.append(desc)
            busy, ref_gens, ref_rts = _collect_cleanup_registration_refs(
                registrations, inventory, rt_parent, check_unit_inactive, targets, refusals, unknown_refs,
            )
        unknown_dedup = tuple(dict.fromkeys(unknown_refs))
        if unknown_dedup:
            refusals.append(CleanupRefusal(
                root.path,
                "cannot safely remove profiles or runtimes while registration references are unknown "
                f"({', '.join(unknown_dedup)}); fix those registrations first",
            ))
        else:
            profiles = _open_optional_private_dir(pins, root, "profiles")
            _scan_cleanup_profiles(profiles, ref_gens, now, targets, refusals)
    if not unknown_dedup:
        _scan_cleanup_runtimes(rt_parent, ref_rts, now, targets, refusals)
    return CleanupScan(
        busy_labels=tuple(sorted(busy)),
        targets=tuple(targets),
        refusals=tuple(refusals),
        referenced_generations=frozenset(ref_gens),
        referenced_runtimes=frozenset(ref_rts),
        unknown_ref_sources=unknown_dedup,
    )


def _verify_cleanup_not_raced(target: CleanupTarget, *, check_unit_inactive, runtime_parent: Path) -> None:
    fresh = scan_cleanup_targets(check_unit_inactive=check_unit_inactive, runtime_parent=runtime_parent)
    if fresh.busy_labels:
        raise RegistrationBusy(
            f"Google sign-in is active ({', '.join(fresh.busy_labels)}); refusing cleanup."
        )
    if target.kind in ("orphan_profile", "runtime_leftover") and fresh.unknown_ref_sources:
        raise RegistrationUnavailable(
            "Cannot remove profiles or runtimes while registration references are unknown "
            f"({', '.join(fresh.unknown_ref_sources)}); fix those registrations first."
        )
    if target.kind == "orphan_profile":
        bare = target.name.removeprefix(_DISCONNECT_PROFILE_PREFIX)
        if target.name in fresh.referenced_generations or bare in fresh.referenced_generations:
            raise RegistrationUnavailable("Google profile became referenced during confirmation; aborting.")
    elif target.kind == "runtime_leftover":
        canonical = _runtime_name_for_cleanup(target.name)
        if canonical is None or canonical in fresh.referenced_runtimes:
            raise RegistrationUnavailable("Google runtime directory became referenced during confirmation; aborting.")


def _verify_target_name_identity(parent_fd: int, name: str, expected: FileIdentity) -> None:
    try:
        current = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except OSError:
        raise RegistrationUnavailable(_CLEANUP_TARGET_CHANGED_MSG) from None
    if FileIdentity.of(current) != expected:
        raise RegistrationUnavailable(_CLEANUP_TARGET_CHANGED_MSG)


def _cleanup_remove_profile_or_runtime(
    parent_fd: int, target: CleanupTarget, *, local_only: bool, revoke_fn,
) -> str:
    fd, info = _verify_private_dir_fd(parent_fd, target.name)
    session_lock_fd: int | None = None
    try:
        if FileIdentity.of(info) != target.identity:
            raise RegistrationUnavailable(_CLEANUP_TARGET_CHANGED_MSG)
        if target.kind == "runtime_leftover" and not _RUNTIME_RETIRE_LEAF_RE.fullmatch(target.name):
            session_lock_fd, lock_state, _meta = _open_session_lock_nb(fd)
            if lock_state == "busy":
                raise RegistrationBusy(f"Google runtime directory is {_SESSION_IN_USE_MSG}.")
            if lock_state == "unsafe":
                raise RegistrationUnavailable(f"Google runtime directory: {_SESSION_UNVERIFIABLE_MSG}.")
        outcome = _revoke_cleanup_dir(fd, target, local_only=local_only, revoke_fn=revoke_fn)
        _verify_target_name_identity(parent_fd, target.name, target.identity)
        if target.kind == "orphan_profile":
            _unlink_profile_token(fd)
        elif _RUNTIME_RETIRE_LEAF_RE.fullmatch(target.name):
            try:
                child_fd, _ = _verify_private_dir_fd(fd, "runtime")
            except FileNotFoundError:
                child_fd = None
            if child_fd is not None:
                try:
                    _unlink_runtime_secrets(child_fd)
                finally:
                    os.close(child_fd)
        else:
            _unlink_runtime_secrets(fd)
        _drain_dir_fd(fd)
        _verify_target_name_identity(parent_fd, target.name, target.identity)
        os.rmdir(target.name, dir_fd=parent_fd)
        os.fsync(parent_fd)
        return outcome
    finally:
        os.close(fd)
        if session_lock_fd is not None:
            os.close(session_lock_fd)


def _check_runtime_match_promise(target: CleanupTarget, token: RefreshTokenBuffer) -> str | None:
    match_state, unknown = _token_matches_any_registered_profile(token)
    if match_state == "unknown":
        raise RegistrationUnavailable(
            f"Cannot verify runtime token against active registered profile(s) ({', '.join(unknown)}); "
            "refusing revocation and removal (use --local-only to remove locally)."
        )
    if target.matches_registered_profile:
        if match_state == "match":
            return "skipped_registered_copy"
        raise RegistrationUnavailable(
            "Active registered profile changed during confirmation; "
            "refusing to revoke a token promised not to be revoked."
        )
    if match_state == "match":
        raise RegistrationUnavailable(
            "Leftover runtime token now matches an active registered profile; "
            "aborting revocation and removal so you can re-verify."
        )
    return None


def _revoke_cleanup_dir(fd: int, target: CleanupTarget, *, local_only: bool, revoke_fn) -> str:
    if local_only:
        return "local_only"
    if target.token_error is not None:
        raise RegistrationUnavailable(
            f"Google cleanup target could not be verified ({target.token_error}); "
            "re-scan or use --local-only."
        )
    token = None
    try:
        if target.kind == "orphan_profile":
            token = _read_pinned_token_from_profile_fd(fd)
        elif _RUNTIME_RETIRE_LEAF_RE.fullmatch(target.name):
            try:
                child_fd, _ = _verify_private_dir_fd(fd, "runtime")
            except FileNotFoundError:
                child_fd = None
            if child_fd is not None:
                try:
                    token = _read_runtime_dir_token(child_fd)
                finally:
                    os.close(child_fd)
        else:
            token = _read_runtime_dir_token(fd)
        if token is None:
            return "no_token"
        if not target.has_token:
            raise RegistrationUnavailable("Google cleanup target gained a token during confirmation; aborting.")
        if target.kind == "runtime_leftover":
            promised = _check_runtime_match_promise(target, token)
            if promised is not None:
                return promised
        return revoke_fn(token)
    finally:
        if token is not None:
            token.clear()


def _cleanup_remove_ambiguous_reg(registrations: _Directory, target: CleanupTarget, rt_parent: Path, check_unit_inactive) -> str:
    with ExitStack() as pins:
        directory, _ = _child(pins, registrations, target.name, create=False, private=True)
        if FileIdentity.of(os.fstat(directory.fd)) != target.identity:
            raise RegistrationUnavailable("Google ambiguous registration changed during confirmation; aborting.")
        entries = sorted(os.listdir(directory.fd))
        lock_state, lock_fd = _acquire_disconnect_locks(pins, directory, entries, False)
        try:
            _resolve_disconnect_identity(directory, entries, lock_fd, lock_state, target.name, False)
        except RegistrationUnavailable:
            pass
        else:
            raise RegistrationUnavailable("Google registration became valid during confirmation; aborting cleanup.")
        entry_problem = _check_ambiguous_dir_entries(directory, entries)
        if entry_problem is not None:
            raise RegistrationUnavailable(entry_problem)
        units, _rt = _collect_custody_receipts(directory, entries, rt_parent)
        for unit in units:
            check_unit_inactive(unit)
        _remove_label_stage(registrations.fd, target.name, None)
        return "no_token"


def execute_cleanup_target(
    target: CleanupTarget,
    *,
    local_only: bool,
    revoke_fn,
    check_unit_inactive,
    runtime_parent: Path | None = None,
) -> str:
    """Re-verify non-busy/unreferenced/inode identity post-confirmation, revoke first, then remove."""
    rt_parent = runtime_parent if runtime_parent is not None else (_RUNTIME_PARENT / str(os.geteuid()))
    _verify_cleanup_not_raced(target, check_unit_inactive=check_unit_inactive, runtime_parent=rt_parent)
    if target.kind == "runtime_leftover":
        with ExitStack() as pins:
            try:
                parent_dir = _open_runtime_parent(pins, rt_parent)
            except (OSError, ProviderConfigError):
                raise RegistrationUnavailable(_RUNTIME_PARENT_NOT_PRIVATE) from None
            return _cleanup_remove_profile_or_runtime(parent_dir.fd, target, local_only=local_only, revoke_fn=revoke_fn)
    with ExitStack() as pins:
        root = _state_root(pins, False)
        if target.kind == "orphan_profile":
            profiles = _open_optional_private_dir(pins, root, "profiles")
            if profiles is None:
                raise RegistrationUnavailable("Google profiles directory is unavailable")
            return _cleanup_remove_profile_or_runtime(profiles.fd, target, local_only=local_only, revoke_fn=revoke_fn)
        registrations = _open_optional_private_dir(pins, root, "registrations")
        if registrations is None:
            raise RegistrationUnavailable("Google registrations directory is unavailable")
        return _cleanup_remove_ambiguous_reg(registrations, target, rt_parent, check_unit_inactive)
