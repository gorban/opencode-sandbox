"""Bounded, provider-local history from an explicit model verification."""

from contextlib import suppress
from dataclasses import dataclass
import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets

from .cli import MODEL
from .connection_state import (
    CREATE_FLAGS,
    ConnectionError,
    _read_bounded_fd,
    _regular,
    _timestamp,
    _write_all_fd,
    decode_json,
)

_NAME = "historical-catalog.json"
_MAX_BYTES = 256
_VERSION = 1
_DOMAIN = "oc-openai-historical-catalog-v1"
_FIELDS = frozenset({"version", "lineage", "observed_at", "models"})
_LINEAGE_FIELDS = ("generation", "profile", "client", "host_id", "subject")
_LINEAGE_DIGEST = re.compile(r"[a-f0-9]{64}", re.ASCII)
_UNAVAILABLE = "historical_catalog_unavailable"


@dataclass(frozen=True)
class HistoricalCatalog:
    observed_at: float
    models: tuple[str, ...]


def _lineage(record):
    values = tuple(record.get(field) for field in _LINEAGE_FIELDS)
    if any(type(value) is not str or not value for value in values):
        raise ConnectionError(_UNAVAILABLE)
    preimage = json.dumps([_DOMAIN, *values], ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(preimage.encode("ascii")).hexdigest()


def _identity(fd):
    info = os.fstat(fd)
    return info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns, info.st_mtime_ns


def _project_models(models, observed_at):
    # The source-only OpenAI proof does not include the provider catalog.
    from oc_providers.config import MAX_PROFILE_SET_MODELS_PER_MEMBER
    from oc_providers.contracts import is_valid_model_slug

    if (
        type(models) is not tuple
        or not 1 <= len(models) <= MAX_PROFILE_SET_MODELS_PER_MEMBER
        or any(type(model) is not str or not is_valid_model_slug(model) for model in models)
        or len(set(models)) != len(models)
        or not _timestamp(observed_at)
    ):
        return None
    return HistoricalCatalog(observed_at, (MODEL,) if MODEL in models else ())


class CatalogCapture:
    """Own the state inode that supplied one model-list dispatch."""

    def __init__(self):
        self._dispatched = False
        self._wrote = False
        self._fd = None
        self._sample = None
        self._receipt = None

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()

    def close(self):
        fd, self._fd = self._fd, None
        self._sample = self._receipt = None
        if fd is not None:
            with suppress(OSError):
                os.close(fd)

    def begin_dispatch(self):
        if self._dispatched:
            self.close()
            return None
        self._dispatched = True
        return self.sample

    def sample(self, fd, record):
        try:
            self._sample = _identity(fd), _lineage(record)
            self._fd = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 0)
        except (ConnectionError, OSError):
            self.close()

    def wrote(self, result):
        # Native sends return bytes written; fixture transport returns None.
        if self._fd is not None and (result is None or (type(result) is int and result > 0)):
            self._wrote = True
        else:
            self.close()

    def complete(self, models, clock, cancellation):
        if self._fd is None or not self._wrote:
            return
        try:
            cancellation.check()
            self._receipt = _project_models(models, clock())
        except (ConnectionError, OSError):
            self.close()

    @property
    def completed(self):
        return self._receipt is not None

    def publish_observation(self, directory, current_identity, current_lineage):
        if self._fd is None or self._receipt is None:
            return
        dispatch_identity, dispatch_lineage = self._sample
        if (
            dispatch_identity == current_identity == _identity(self._fd)
            and hmac.compare_digest(dispatch_lineage, current_lineage)
        ):
            _write_receipt(directory, current_lineage, self._receipt)


def _decode_receipt(data):
    if len(data) > _MAX_BYTES:
        raise ConnectionError(_UNAVAILABLE)
    try:
        value = decode_json(data)
    except (ValueError, RecursionError):
        raise ConnectionError(_UNAVAILABLE) from None
    if (
        type(value) is not dict
        or value.keys() != _FIELDS
        or type(value["version"]) is not int
        or value["version"] != _VERSION
    ):
        raise ConnectionError(_UNAVAILABLE)
    lineage, observed_at, models = value["lineage"], value["observed_at"], value["models"]
    if (
        type(lineage) is not str or _LINEAGE_DIGEST.fullmatch(lineage) is None
        or not _timestamp(observed_at) or type(models) is not list or models not in ([], [MODEL])
    ):
        raise ConnectionError(_UNAVAILABLE)
    return lineage, HistoricalCatalog(observed_at, tuple(models))


def _read_receipt(directory):
    try:
        fd = os.open(_NAME, os.O_RDONLY | os.O_NONBLOCK | CREATE_FLAGS, dir_fd=directory)
    except FileNotFoundError:
        return None
    try:
        _regular(fd)
        return _decode_receipt(_read_bounded_fd(fd, _MAX_BYTES))
    finally:
        os.close(fd)


def read_receipt(directory, expected_lineage):
    saved = _read_receipt(directory)
    if saved is not None and hmac.compare_digest(saved[0], expected_lineage):
        return saved[1]
    return None


def _write_receipt(directory, lineage, receipt):
    _read_receipt(directory)
    data = json.dumps(
        {"version": _VERSION, "lineage": lineage, "observed_at": receipt.observed_at, "models": receipt.models},
        separators=(",", ":"), allow_nan=False,
    ).encode("ascii")
    if len(data) > _MAX_BYTES:
        raise ConnectionError(_UNAVAILABLE)
    temporary = ".historical-catalog-" + secrets.token_hex(16)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | CREATE_FLAGS, 0o600, dir_fd=directory)
    try:
        try:
            os.fchmod(fd, 0o600)
            _write_all_fd(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temporary, _NAME, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        with suppress(FileNotFoundError):
            os.unlink(temporary, dir_fd=directory)
