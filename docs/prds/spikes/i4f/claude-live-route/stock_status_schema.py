"""Offline validator for a synthetic, logged-out Claude status schema candidate."""

import hashlib
import json
import math
import re
import unicodedata
from dataclasses import dataclass, field
from enum import Enum


VERSION = "2.1.332"
ELF_SHA256 = "a2df1f41bb00250992926420d0063f89b127cb81abdd284dbefb80c50ff1d026"
ELF_BUILD_ID = "24889a915d13b00c65a2ee107976d2fea709352c"
MANIFEST_SHA256 = "4b1e07e7935179dbfc6046e88739c9058897572a2e98e2679ddabe63ff37a570"
MAX_STDOUT = 8192
MAX_STDERR = 4096
MAX_DEPTH = 4
MAX_KEYS = 32
MAX_STRING = 1024
_SHA256 = re.compile(r"[0-9a-f]{64}")
_GENERATION = re.compile(r"[A-Za-z0-9_-]{1,64}")
_REQUIRED = frozenset({"loggedIn", "authMethod", "configDirectory"})
_OPTIONAL = frozenset({"loginExpiresAt"})
_JSON_INTEGER = object()


@dataclass(frozen=True)
class StatusIdentity:
    version: str
    elf_sha256: str
    elf_build_id: str
    loader_closure_sha256: str
    manifest_sha256: str
    executable: str
    profile: str
    generation: str


@dataclass(frozen=True)
class StatusReceipt:
    identity: StatusIdentity
    argv: tuple[str, str, str]
    stdout_sha256: str
    stderr_sha256: str
    stdout_size: int
    stderr_size: int
    exit_status: int
    signal: int | None
    timed_out: bool
    vendor_provenance_verified: bool
    environment_closed: bool
    private_cwd_empty: bool
    private_profile_empty: bool
    effective_profile_verified: bool
    host_profile_denied: bool
    egress_denied: bool
    no_extra_descriptors: bool
    no_helpers: bool
    owned_scope_retired: bool
    cgroup_leaf_absent: bool
    owned_cleanup_verified: bool


class SchemaVerdict(str, Enum):
    RECOGNIZED_LOGGED_OUT_SHAPE = "RECOGNIZED_LOGGED_OUT_SHAPE"
    INCONCLUSIVE = "INCONCLUSIVE"


@dataclass(frozen=True)
class StatusResult:
    schema_verdict: SchemaVerdict
    config_dir_matched: bool
    expiry_present: bool
    live_readiness: str = field(default="UNQUALIFIED", init=False)
    credential_free: bool = field(default=True, init=False)
    positive_readiness_enabled: bool = field(default=False, init=False)
    dispatch_authority: bool = field(default=False, init=False)


class StatusIntegrityRefused(ValueError):
    """The capture cannot be interpreted as bounded, independently verified evidence."""

    def __init__(self):
        super().__init__("Claude stock status evidence refused")


def _require(condition):
    if not condition:
        raise StatusIntegrityRefused()


def _safe_string(value):
    return len(value) <= MAX_STRING and all(
        unicodedata.category(character) not in ("Cc", "Cs") for character in value
    )


def _canonical_path(value):
    return (
        _safe_string(value)
        and value.startswith("/")
        and all(part not in ("", ".", "..") for part in value[1:].split("/"))
    )


def _check_identity(identity):
    _require(type(identity) is StatusIdentity)
    _require(all(type(value) is str for value in (
        identity.version, identity.elf_sha256, identity.elf_build_id,
        identity.loader_closure_sha256, identity.manifest_sha256,
        identity.executable, identity.profile, identity.generation,
    )))
    _require(
        identity.version == VERSION
        and identity.elf_sha256 == ELF_SHA256
        and identity.elf_build_id == ELF_BUILD_ID
        and identity.manifest_sha256 == MANIFEST_SHA256
        and len(identity.loader_closure_sha256) == 64
        and _SHA256.fullmatch(identity.loader_closure_sha256) is not None
        and len(identity.generation) <= 64
        and _GENERATION.fullmatch(identity.generation) is not None
        and _canonical_path(identity.executable)
        and _canonical_path(identity.profile)
    )


def _check_capture(stdout, stderr, expected, observed):
    _require(type(stdout) is bytes and len(stdout) <= MAX_STDOUT)
    _require(type(stderr) is bytes and len(stderr) <= MAX_STDERR)
    _check_identity(expected)
    _require(type(observed) is StatusReceipt)
    _check_identity(observed.identity)
    _require(observed.identity == expected)
    _require(
        type(observed.argv) is tuple
        and len(observed.argv) == 3
        and all(type(argument) is str and _safe_string(argument) for argument in observed.argv)
        and observed.argv == (expected.executable, "auth", "status")
    )
    for data, digest, size in (
        (stdout, observed.stdout_sha256, observed.stdout_size),
        (stderr, observed.stderr_sha256, observed.stderr_size),
    ):
        _require(type(size) is int and size == len(data))
        _require(type(digest) is str and digest == hashlib.sha256(data).hexdigest())
    _require(type(observed.exit_status) is int and 0 <= observed.exit_status <= 255)
    _require(observed.signal is None and observed.timed_out is False)
    _require(all(fact is True for fact in (
        observed.vendor_provenance_verified, observed.environment_closed,
        observed.private_cwd_empty, observed.private_profile_empty,
        observed.effective_profile_verified, observed.host_profile_denied,
        observed.egress_denied, observed.no_extra_descriptors, observed.no_helpers,
        observed.owned_scope_retired, observed.cgroup_leaf_absent,
        observed.owned_cleanup_verified,
    )))


def _check_depth(text):
    depth = 0
    in_string = False
    escaped = False
    for character in text:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
        elif character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            _require(depth <= MAX_DEPTH)
        elif character in "]}":
            depth -= 1
            _require(depth >= 0)


def _reject_number(_value):
    raise StatusIntegrityRefused()


def _integer_token(_value):
    # Candidate fields admit no integers. Keep their type distinct without parsing their value.
    return _JSON_INTEGER


def _check_strings(value):
    if type(value) is str:
        _require(_safe_string(value))
    elif type(value) is list:
        for item in value:
            _check_strings(item)
    elif type(value) is dict:
        for key, item in value.items():
            _require(_safe_string(key))
            _check_strings(item)


def _decode(stdout):
    key_count = 0

    def unique_fields(pairs):
        nonlocal key_count
        key_count += len(pairs)
        fields = dict(pairs)
        _require(key_count <= MAX_KEYS and len(fields) == len(pairs))
        return fields

    try:
        text = stdout.decode("utf-8")
        _check_depth(text)
        # Preserve a finite JSON number's type without permitting infinity on overflow.
        fields = json.loads(text, object_pairs_hook=unique_fields, parse_int=_integer_token,
                            parse_constant=_reject_number, parse_float=_finite_float)
    except (ValueError, RecursionError):
        # The decoder's exception can itself retain the original document.
        fields = None
    _require(type(fields) is dict)
    _check_strings(fields)
    return fields


def _finite_float(value):
    number = float(value)
    _require(math.isfinite(number))
    return number


def validate_status(stdout, stderr, expected, observed):
    """Refuse invalid capture/JSON integrity and classify valid schema discrepancies.

    Bounded nonempty stdout must be a single JSON object even if the exit or
    stderr makes the result inconclusive. Empty stdout has no shape to classify.
    Incorrect outer receipt types are integrity failures. Well-formed JSON
    with incorrect candidate field types is inconclusive.
    No part of the input is included in the result or in the refusal message.
    """
    _check_capture(stdout, stderr, expected, observed)
    fields = _decode(stdout) if stdout else {}
    if (
        observed.exit_status == 1
        and not stderr
        and _REQUIRED <= fields.keys() <= _REQUIRED | _OPTIONAL
        and fields["loggedIn"] is False
        and type(fields["authMethod"]) is str and fields["authMethod"] == "none"
        and type(fields["configDirectory"]) is str and fields["configDirectory"] == expected.profile
        and fields.get("loginExpiresAt") is None
    ):
        return StatusResult(SchemaVerdict.RECOGNIZED_LOGGED_OUT_SHAPE, True, "loginExpiresAt" in fields)
    return StatusResult(SchemaVerdict.INCONCLUSIVE, False, False)
