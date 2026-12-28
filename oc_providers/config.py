"""Trusted operator TOML configuration loader for ~/.config/oc-sandbox/providers.toml."""

from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import pwd
import re
import stat
import tomllib
from typing import cast

from .contracts import (
    MAX_PROVIDER_SLOTS,
    PROVIDER_DESCRIPTORS,
    ProviderId,
    ProviderInstanceSpec,
    ProviderIntegrityError,
    is_valid_instance_label,
    is_valid_model_slug,
)

from .launch_limits import (
    DEFAULT_MAX_CONCURRENT_REQUESTS,
    DEFAULT_MAX_REQUESTS_PER_INSTANCE,
    DEFAULT_MAX_TOTAL_REQUESTS_PER_LAUNCH,
    DEFAULT_MAX_TOTAL_USAGE_TOKENS_PER_LAUNCH,
    DEFAULT_MAX_USAGE_TOKENS_PER_INSTANCE,
    MAX_CONCURRENT_REQUESTS_CEILING,
    MAX_REQUESTS_PER_INSTANCE_CEILING,
    MAX_TOTAL_REQUESTS_PER_LAUNCH_CEILING,
    MAX_TOTAL_USAGE_TOKENS_PER_LAUNCH_CEILING,
    MAX_USAGE_TOKENS_PER_INSTANCE_CEILING,
    MIN_USAGE_TOKENS_LIMIT,
    require_int_range,
)

CONFIG_FILENAME = "providers.toml"
MAX_CONFIG_BYTES = 64 * 1024
MAX_PROFILE_SETS = 16
MAX_PROFILE_SET_MODELS_PER_MEMBER = 64

_TOP_LEVEL_KEYS = frozenset({"provider_defaults", "providers", "launch"})
_INSTANCE_KEYS = frozenset({
    "enabled", "auth_mode", "credential_ref", "cli_path", "default_model",
    "max_requests_per_instance", "max_concurrent_requests", "max_usage_tokens_per_instance",
    "tools", "rolling_5h_tokens", "rolling_7d_tokens",
})
_CLAUDE_TOOLS_MODES = frozenset({"off", "on"})
CLAUDE_ROLLING_5H_DEFAULT = 150_000_000
CLAUDE_ROLLING_7D_DEFAULT = 1_000_000_000
CLAUDE_ROLLING_5H_CEILING = 2_000_000_000
CLAUDE_ROLLING_7D_CEILING = 20_000_000_000
_LAUNCH_KEYS = frozenset({
    "default_provider", "default_model", "mini",
    "max_requests_per_instance", "max_total_requests_per_launch", "max_concurrent_requests",
    "max_usage_tokens_per_instance", "max_total_usage_tokens_per_launch",
})
_PROFILE_SET_KEYS = frozenset({"default_provider", "default_model", "members"})
_CRED_REF_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z", re.ASCII)
_SECRET_PREFIXES = (
    "sk-", "sk_", "pk-", "pk_", "ghp_", "github_pat_", "xox", "aiza", "eyj", "akia", "asia",
)
_ERR_UNTRUSTED = "untrusted_provider_config"
_ERR_INVALID = "invalid_provider_config"
_LAUNCH_SECTION = "[launch]"
_ERR_UNKNOWN_SECTION = "unexpected top-level section in providers.toml"
_ERR_NAMED_SET = "The selected provider profile set is not yet qualified for managed sandbox launches."


class ProviderConfigError(ProviderIntegrityError):
    """Fail-closed configuration error for providers.toml trust or schema violations."""


@dataclass(frozen=True)
class LaunchDefaults:
    """Trusted operator launch defaults from [launch]."""

    default_provider: tuple[ProviderId, str] | None = None
    default_model: str | None = None
    mini: bool = False
    max_requests_per_instance: int = DEFAULT_MAX_REQUESTS_PER_INSTANCE
    max_total_requests_per_launch: int = DEFAULT_MAX_TOTAL_REQUESTS_PER_LAUNCH
    max_concurrent_requests: int = DEFAULT_MAX_CONCURRENT_REQUESTS
    max_usage_tokens_per_instance: int = DEFAULT_MAX_USAGE_TOKENS_PER_INSTANCE
    max_total_usage_tokens_per_launch: int = DEFAULT_MAX_TOTAL_USAGE_TOKENS_PER_LAUNCH


@dataclass(frozen=True)
class ProviderConfig:
    """Validated, immutable operator provider configuration from providers.toml."""

    instances: tuple[ProviderInstanceSpec, ...]
    provider_defaults: dict[ProviderId, str]
    launch: LaunchDefaults

    def get(self, kind: str, label: str) -> ProviderInstanceSpec | None:
        for item in self.instances:
            if item.kind == kind and item.label == label:
                return item
        return None


@dataclass(frozen=True)
class ProfileSetMember:
    """Declared model allowlist and separate operator-enabled metadata."""

    provider: tuple[ProviderId, str]
    models: tuple[str, ...]
    enabled: bool

    @property
    def qualified_name(self) -> str:
        kind, label = self.provider
        return f"{kind}/{label}"


@dataclass(frozen=True)
class ProfileSet:
    """A validated declaration over locally configured subscription instances."""

    name: str
    default_provider: tuple[ProviderId, str]
    default_model: str
    members: tuple[ProfileSetMember, ...]

    def canonical_bytes(self) -> bytes:
        """Serialize the declared delegation without the set name or member enabled state."""
        kind, label = self.default_provider
        declaration = {
            "default_provider": f"{kind}/{label}",
            "default_model": self.default_model,
            "members": {member.qualified_name: member.models for member in self.members},
        }
        return json.dumps(declaration, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")

    @property
    def declaration_digest(self) -> str:
        return sha256(b"oc-sandbox:profile-set:v1\0" + self.canonical_bytes()).hexdigest()


@dataclass(frozen=True)
class ProfileSetConfig:
    """Pure named declaration projection and separate exact TOML digest."""

    selected: ProfileSet | None
    sets: tuple[ProfileSet, ...]
    config_digest: str


def _account_home() -> Path:
    entry = pwd.getpwuid(os.getuid())
    pw_dir = Path(entry.pw_dir)
    if not pw_dir.is_absolute():
        raise ProviderConfigError(_ERR_UNTRUSTED, "operator home directory is not absolute")
    return pw_dir.resolve(strict=True)


def default_config_dir() -> Path:
    """Resolve ~/.config/oc-sandbox strictly from the workstation account home."""
    pw_home = _account_home()
    env_home = os.environ.get("HOME")
    if not env_home or not Path(env_home).is_absolute():
        raise ProviderConfigError(_ERR_UNTRUSTED, "HOME must be set to the workstation account directory")
    try:
        caller_home = Path(env_home).resolve(strict=True)
    except OSError:
        raise ProviderConfigError(_ERR_UNTRUSTED, "untrusted HOME directory") from None
    if caller_home != pw_home:
        raise ProviderConfigError(_ERR_UNTRUSTED, "HOME does not match workstation account")
    return pw_home / ".config" / "oc-sandbox"


def _inside_sandbox(path: Path, sandbox: Path, *, check_contains: bool = True) -> bool:
    if path == sandbox or path.is_relative_to(sandbox):
        return True
    return check_contains and sandbox.is_relative_to(path)


_STICKY_TMP = Path("/tmp")  # NOSONAR(S5443) — checks sticky-bit ancestor during O_NOFOLLOW walk


def _check_dir_stat(info: os.stat_result, *, current: Path, is_target: bool, uid: int) -> None:
    if not stat.S_ISDIR(info.st_mode):
        raise ProviderConfigError(_ERR_UNTRUSTED, "provider config parent is not a directory")
    sticky_tmp = (
        not is_target
        and current == _STICKY_TMP
        and info.st_uid in (0, 65534)
        and bool(info.st_mode & stat.S_ISVTX)
    )
    if sticky_tmp:
        return
    if info.st_uid not in (0, uid) or (info.st_mode & 0o022):
        raise ProviderConfigError(_ERR_UNTRUSTED, "provider config directory is not protected")
    if is_target and info.st_uid != uid:
        raise ProviderConfigError(_ERR_UNTRUSTED, "provider config directory is not owned by user")


def _open_trusted_dir(target: Path, *, sandbox: Path) -> int | None:
    if not target.is_absolute():
        raise ProviderConfigError(_ERR_UNTRUSTED, "provider config directory must be absolute")
    uid = os.geteuid()
    parts = [part for part in target.parts[1:] if part]
    if any(part in (".", "..") for part in parts):
        raise ProviderConfigError(_ERR_UNTRUSTED, "provider config directory is not normalized")
    dir_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    current = Path("/")
    try:
        for index, part in enumerate(parts):
            current = current / part
            is_last = index == len(parts) - 1
            if _inside_sandbox(current, sandbox, check_contains=is_last):
                raise ProviderConfigError(_ERR_UNTRUSTED, "provider config overlaps agent sandbox")
            try:
                next_fd = os.open(
                    part,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                    dir_fd=dir_fd,
                )
            except FileNotFoundError:
                os.close(dir_fd)
                return None
            except OSError:
                raise ProviderConfigError(_ERR_UNTRUSTED, "unsafe provider config directory") from None
            os.close(dir_fd)
            dir_fd = next_fd
            _check_dir_stat(os.fstat(dir_fd), current=current, is_target=is_last, uid=uid)
        return dir_fd
    except BaseException:
        os.close(dir_fd)
        raise


def _read_trusted_toml_bytes(config_dir: Path, *, sandbox: Path) -> bytes | None:
    dir_fd = _open_trusted_dir(config_dir, sandbox=sandbox)
    if dir_fd is None:
        return None
    try:
        try:
            fd = os.open(
                CONFIG_FILENAME,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                dir_fd=dir_fd,
            )
        except FileNotFoundError:
            return None
        except OSError:
            raise ProviderConfigError(_ERR_UNTRUSTED, "unsafe providers.toml file") from None
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or info.st_nlink != 1
                or (info.st_mode & 0o022)
            ):
                raise ProviderConfigError(_ERR_UNTRUSTED, "providers.toml has unsafe permissions or links")
            raw = stream.read(MAX_CONFIG_BYTES + 1)
        if len(raw) > MAX_CONFIG_BYTES:
            raise ProviderConfigError(_ERR_INVALID, "providers.toml exceeds size limit")
        return raw
    finally:
        os.close(dir_fd)


def _validate_credential_ref(auth_mode: str, raw_ref: object) -> str | None:
    if auth_mode == "subscription":
        if raw_ref is not None:
            raise ProviderConfigError(_ERR_INVALID, "credential_ref is forbidden for subscription auth_mode")
        return None
    if type(raw_ref) is not str or not _CRED_REF_RE.fullmatch(raw_ref):
        raise ProviderConfigError(_ERR_INVALID, "api_key instances require a valid credential_ref slug")
    lower = raw_ref.lower()
    if any(lower.startswith(prefix) for prefix in _SECRET_PREFIXES):
        raise ProviderConfigError(_ERR_INVALID, "credential_ref must reference a host secret, not a raw key")
    return raw_ref


def _validate_cli_path(kind: str, raw_path: object, *, sandbox: Path) -> str | None:
    if raw_path is None:
        return None
    if not PROVIDER_DESCRIPTORS[kind].supports_cli_path:
        raise ProviderConfigError(_ERR_INVALID, f"cli_path is not supported for provider '{kind}'")
    if not isinstance(raw_path, str) or type(raw_path) is not str:
        raise ProviderConfigError(_ERR_INVALID, "cli_path must be a clean absolute path")
    if not raw_path.startswith("/") or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_path):
        raise ProviderConfigError(_ERR_INVALID, "cli_path must be a clean absolute path")
    parts = [part for part in raw_path.split("/") if part]
    if not parts or any(part in (".", "..") for part in parts) or raw_path != "/" + "/".join(parts):
        raise ProviderConfigError(_ERR_INVALID, "cli_path must be normalized without '.' or '..' or duplicate slashes")
    candidate = Path(raw_path)
    resolved = Path(os.path.realpath(raw_path))
    if _inside_sandbox(candidate, sandbox) or _inside_sandbox(resolved, sandbox):
        raise ProviderConfigError(_ERR_INVALID, "cli_path must not point inside the agent sandbox")
    return raw_path


def _parse_optional_limit(
    table: dict, key: str, minimum: int, maximum: int, context: str
) -> int | None:
    if key not in table:
        return None
    try:
        return require_int_range(f"{context}.{key}", table[key], minimum, maximum)
    except ValueError as exc:
        raise ProviderConfigError(_ERR_INVALID, str(exc)) from None


def _parse_claude_instance_fields(
    kind: ProviderId, table: dict, ctx: str,
) -> tuple[str, int | None, int | None]:
    has_claude_keys = any(key in table for key in ("tools", "rolling_5h_tokens", "rolling_7d_tokens"))
    if kind != "claude":
        if has_claude_keys:
            raise ProviderConfigError(_ERR_INVALID, f"Claude-only fields are not supported in {ctx}")
        return "off", None, None
    raw_tools = table.get("tools", "off")
    if type(raw_tools) is not str or raw_tools not in _CLAUDE_TOOLS_MODES:
        raise ProviderConfigError(_ERR_INVALID, f"tools must be 'off' or 'on' in {ctx}")
    r5h = _parse_optional_limit(table, "rolling_5h_tokens", MIN_USAGE_TOKENS_LIMIT, CLAUDE_ROLLING_5H_CEILING, ctx)
    r7d = _parse_optional_limit(table, "rolling_7d_tokens", MIN_USAGE_TOKENS_LIMIT, CLAUDE_ROLLING_7D_CEILING, ctx)
    eff_5h = r5h if r5h is not None else CLAUDE_ROLLING_5H_DEFAULT
    eff_7d = r7d if r7d is not None else CLAUDE_ROLLING_7D_DEFAULT
    if eff_7d < eff_5h:
        raise ProviderConfigError(_ERR_INVALID, f"rolling_7d_tokens must be >= rolling_5h_tokens in {ctx}")
    return raw_tools, r5h, r7d


def _parse_single_instance(
    kind: ProviderId, label: str, table: object, *, sandbox: Path
) -> ProviderInstanceSpec:
    if type(table) is not dict or not set(table) <= _INSTANCE_KEYS:
        raise ProviderConfigError(_ERR_INVALID, f"invalid fields in [providers.{kind}.{label}]")
    ctx = f"[providers.{kind}.{label}]"
    enabled = table.get("enabled")
    auth_mode = table.get("auth_mode")
    if type(enabled) is not bool:
        raise ProviderConfigError(_ERR_INVALID, f"enabled must be boolean in {ctx}")
    descriptor = PROVIDER_DESCRIPTORS[kind]
    if type(auth_mode) is not str or auth_mode not in descriptor.supported_auth_modes:
        raise ProviderConfigError(_ERR_INVALID, f"unsupported auth_mode in {ctx}")
    credential_ref = _validate_credential_ref(auth_mode, table.get("credential_ref"))
    cli_path = _validate_cli_path(kind, table.get("cli_path"), sandbox=sandbox)
    default_model = table.get("default_model")
    if default_model is not None and not is_valid_model_slug(default_model):
        raise ProviderConfigError(_ERR_INVALID, f"invalid default_model in {ctx}")
    max_req = _parse_optional_limit(table, "max_requests_per_instance", 1, MAX_REQUESTS_PER_INSTANCE_CEILING, ctx)
    max_conc = _parse_optional_limit(table, "max_concurrent_requests", 1, MAX_CONCURRENT_REQUESTS_CEILING, ctx)
    max_tok = _parse_optional_limit(
        table, "max_usage_tokens_per_instance", MIN_USAGE_TOKENS_LIMIT, MAX_USAGE_TOKENS_PER_INSTANCE_CEILING, ctx,
    )
    tools_mode, rolling_5h, rolling_7d = _parse_claude_instance_fields(kind, table, ctx)
    return ProviderInstanceSpec(
        kind=kind,
        label=label,
        enabled=enabled,
        auth_mode=auth_mode,  # type: ignore[arg-type]
        credential_ref=credential_ref,
        cli_path=cli_path,
        default_model=default_model,
        max_requests_per_instance=max_req,
        max_concurrent_requests=max_conc,
        max_usage_tokens_per_instance=max_tok,
        tools=tools_mode,  # type: ignore[arg-type]
        rolling_5h_tokens=rolling_5h,
        rolling_7d_tokens=rolling_7d,
    )


def _parse_provider_kind(
    kind: str, kind_table: object, *, sandbox: Path
) -> list[ProviderInstanceSpec]:
    if kind not in PROVIDER_DESCRIPTORS or type(kind_table) is not dict:
        raise ProviderConfigError(_ERR_INVALID, f"unsupported provider table '{kind}'")
    parsed: list[ProviderInstanceSpec] = []
    for label, entry in sorted(kind_table.items()):
        # Canonical labels are lowercase with single hyphens, and TOML keys are unique, so two
        # accepted labels can never name the same instance.
        if not is_valid_instance_label(label):
            raise ProviderConfigError(_ERR_INVALID, f"invalid instance label '{label}'")
        parsed.append(_parse_single_instance(kind, label, entry, sandbox=sandbox))  # type: ignore[arg-type]
    return parsed


def _parse_providers(raw_providers: object, *, sandbox: Path) -> tuple[ProviderInstanceSpec, ...]:
    if raw_providers is None:
        return ()
    if type(raw_providers) is not dict:
        raise ProviderConfigError(_ERR_INVALID, "[providers] must be a table")
    instances: list[ProviderInstanceSpec] = []
    for kind, kind_table in sorted(raw_providers.items()):
        instances.extend(_parse_provider_kind(kind, kind_table, sandbox=sandbox))
    enabled_count = sum(1 for item in instances if item.enabled)
    if enabled_count > MAX_PROVIDER_SLOTS:
        raise ProviderConfigError(
            "too_many_provider_instances",
            f"at most {MAX_PROVIDER_SLOTS} enabled provider instances are supported",
        )
    return tuple(instances)


def _parse_provider_defaults(
    raw_defaults: object, known: set[tuple[str, str]]
) -> dict[ProviderId, str]:
    if raw_defaults is None:
        return {}
    if type(raw_defaults) is not dict:
        raise ProviderConfigError(_ERR_INVALID, "[provider_defaults] must be a table")
    defaults: dict[ProviderId, str] = {}
    for kind, label in raw_defaults.items():
        if kind not in PROVIDER_DESCRIPTORS or not is_valid_instance_label(label):
            raise ProviderConfigError(_ERR_INVALID, "invalid [provider_defaults] entry")
        if (kind, label) not in known:
            raise ProviderConfigError(
                _ERR_INVALID, f"provider_defaults.{kind} references undeclared instance '{label}'"
            )
        defaults[kind] = label  # type: ignore[index]
    return defaults


def _parse_provider_reference(raw_value: object, field: str) -> tuple[ProviderId, str]:
    if type(raw_value) is not str or raw_value.count("/") != 1:
        raise ProviderConfigError(_ERR_INVALID, f"{field} must be 'kind/label'")
    kind, label = raw_value.split("/", 1)
    if kind not in PROVIDER_DESCRIPTORS or not is_valid_instance_label(label):
        raise ProviderConfigError(
            _ERR_INVALID, f"{field} must reference a declared provider instance"
        )
    return PROVIDER_DESCRIPTORS[kind].kind, label


def _parse_default_provider(
    raw_value: object, known: set[tuple[str, str]]
) -> tuple[ProviderId, str] | None:
    if raw_value is None:
        return None
    provider = _parse_provider_reference(raw_value, "[launch].default_provider")
    if provider not in known:
        raise ProviderConfigError(
            _ERR_INVALID, "[launch].default_provider must reference a declared provider instance"
        )
    return provider


def _validate_effective_limits(instances: tuple[ProviderInstanceSpec, ...], launch: LaunchDefaults) -> None:
    conc_cap = min(MAX_CONCURRENT_REQUESTS_CEILING, launch.max_requests_per_instance, launch.max_total_requests_per_launch)
    if launch.max_concurrent_requests > conc_cap:
        raise ProviderConfigError(
            _ERR_INVALID, "[launch].max_concurrent_requests exceeds effective request limit",
        )
    for item in instances:
        eff_req = (
            item.max_requests_per_instance
            if item.max_requests_per_instance is not None
            else launch.max_requests_per_instance
        )
        eff_conc = (
            item.max_concurrent_requests
            if item.max_concurrent_requests is not None
            else launch.max_concurrent_requests
        )
        if eff_conc > min(MAX_CONCURRENT_REQUESTS_CEILING, eff_req, launch.max_total_requests_per_launch):
            raise ProviderConfigError(
                _ERR_INVALID,
                f"[providers.{item.kind}.{item.label}].max_concurrent_requests exceeds effective request limit",
            )


def _parse_launch_defaults(raw_launch: object, known: set[tuple[str, str]]) -> LaunchDefaults:
    if raw_launch is None:
        return LaunchDefaults()
    if type(raw_launch) is not dict or not set(raw_launch) <= _LAUNCH_KEYS:
        raise ProviderConfigError(_ERR_INVALID, "invalid fields in [launch]")
    mini = raw_launch.get("mini", False)
    if type(mini) is not bool:
        raise ProviderConfigError(_ERR_INVALID, "[launch].mini must be boolean")
    default_provider = _parse_default_provider(raw_launch.get("default_provider"), known)
    default_model = raw_launch.get("default_model")
    if default_model is not None:
        if default_provider is None:
            raise ProviderConfigError(_ERR_INVALID, "[launch].default_model requires [launch].default_provider")
        if not is_valid_model_slug(default_model):
            raise ProviderConfigError(_ERR_INVALID, "invalid [launch].default_model")
    max_req = _parse_optional_limit(
        raw_launch, "max_requests_per_instance", 1, MAX_REQUESTS_PER_INSTANCE_CEILING, _LAUNCH_SECTION,
    )
    max_total_req = _parse_optional_limit(
        raw_launch, "max_total_requests_per_launch", 1, MAX_TOTAL_REQUESTS_PER_LAUNCH_CEILING, _LAUNCH_SECTION,
    )
    max_conc = _parse_optional_limit(
        raw_launch, "max_concurrent_requests", 1, MAX_CONCURRENT_REQUESTS_CEILING, _LAUNCH_SECTION,
    )
    max_tok = _parse_optional_limit(
        raw_launch, "max_usage_tokens_per_instance", MIN_USAGE_TOKENS_LIMIT, MAX_USAGE_TOKENS_PER_INSTANCE_CEILING, _LAUNCH_SECTION,
    )
    max_total_tok = _parse_optional_limit(
        raw_launch,
        "max_total_usage_tokens_per_launch",
        MIN_USAGE_TOKENS_LIMIT,
        MAX_TOTAL_USAGE_TOKENS_PER_LAUNCH_CEILING,
        _LAUNCH_SECTION,
    )
    return LaunchDefaults(
        default_provider=default_provider,
        default_model=default_model,
        mini=mini,
        max_requests_per_instance=max_req if max_req is not None else DEFAULT_MAX_REQUESTS_PER_INSTANCE,
        max_total_requests_per_launch=(
            max_total_req if max_total_req is not None else DEFAULT_MAX_TOTAL_REQUESTS_PER_LAUNCH
        ),
        max_concurrent_requests=max_conc if max_conc is not None else DEFAULT_MAX_CONCURRENT_REQUESTS,
        max_usage_tokens_per_instance=max_tok if max_tok is not None else DEFAULT_MAX_USAGE_TOKENS_PER_INSTANCE,
        max_total_usage_tokens_per_launch=(
            max_total_tok if max_total_tok is not None else DEFAULT_MAX_TOTAL_USAGE_TOKENS_PER_LAUNCH
        ),
    )


def _decode_provider_config_bytes(raw: bytes) -> dict:
    if len(raw) > MAX_CONFIG_BYTES:
        raise ProviderConfigError(_ERR_INVALID, "providers.toml exceeds size limit")
    try:
        return tomllib.loads(raw.decode("utf-8"))
    except (RecursionError, ValueError):
        raise ProviderConfigError(_ERR_INVALID, "malformed providers.toml") from None


def _parse_provider_config_bytes(raw: bytes, *, sandbox: Path) -> ProviderConfig:
    parsed = _decode_provider_config_bytes(raw)
    if type(parsed) is not dict or not set(parsed) <= _TOP_LEVEL_KEYS:
        raise ProviderConfigError(_ERR_INVALID, _ERR_UNKNOWN_SECTION)
    instances = _parse_providers(parsed.get("providers"), sandbox=sandbox)
    known = {(item.kind, item.label) for item in instances}
    provider_defaults = _parse_provider_defaults(parsed.get("provider_defaults"), known)
    launch = _parse_launch_defaults(parsed.get("launch"), known)
    _validate_effective_limits(instances, launch)
    return ProviderConfig(instances=instances, provider_defaults=provider_defaults, launch=launch)


def hash_providers_config_bytes(raw: bytes) -> str:
    """Return the canonical domain-separated SHA-256 digest of trusted providers.toml bytes."""
    return sha256(b"PRESENT\0" + raw).hexdigest()


def _parse_profile_set_models(raw_models: object) -> tuple[str, ...]:
    count_error = f"profile set member requires 1 to {MAX_PROFILE_SET_MODELS_PER_MEMBER} models"
    if type(raw_models) is not list:
        raise ProviderConfigError(_ERR_INVALID, count_error)
    models = cast(list, raw_models)
    if not 1 <= len(models) <= MAX_PROFILE_SET_MODELS_PER_MEMBER:
        raise ProviderConfigError(_ERR_INVALID, count_error)
    if not all(is_valid_model_slug(model) for model in models):
        raise ProviderConfigError(_ERR_INVALID, "invalid profile set member model ID")
    if len(set(models)) != len(models):
        raise ProviderConfigError(_ERR_INVALID, "duplicate profile set member model ID")
    return tuple(sorted(models))


def _parse_profile_set_member(
    raw_provider: str, raw_models: object, instances: dict[tuple[ProviderId, str], ProviderInstanceSpec]
) -> ProfileSetMember:
    provider = _parse_provider_reference(raw_provider, "profile set member")
    instance = instances.get(provider)
    if instance is None:
        raise ProviderConfigError("unknown_profile_set_member", "profile set member is an undeclared provider instance")
    if instance.auth_mode != "subscription":
        raise ProviderConfigError(_ERR_INVALID, "profile set member must use subscription auth_mode")
    return ProfileSetMember(provider, _parse_profile_set_models(raw_models), instance.enabled)


def _parse_profile_set(
    name: str, raw_table: object, instances: dict[tuple[ProviderId, str], ProviderInstanceSpec]
) -> ProfileSet:
    fields_error = "invalid name or fields in profile set"
    if type(raw_table) is not dict:
        raise ProviderConfigError(_ERR_INVALID, fields_error)
    table = cast(dict, raw_table)
    if not is_valid_instance_label(name) or set(table) != _PROFILE_SET_KEYS:
        raise ProviderConfigError(_ERR_INVALID, fields_error)
    raw_members = table["members"]
    if type(raw_members) is not dict or not 1 <= len(raw_members) <= MAX_PROVIDER_SLOTS:
        raise ProviderConfigError(_ERR_INVALID, f"profile set requires 1 to {MAX_PROVIDER_SLOTS} members")
    members = tuple(
        _parse_profile_set_member(raw_provider, models, instances)
        for raw_provider, models in sorted(raw_members.items())
    )
    default_provider = _parse_provider_reference(table["default_provider"], "profile set default_provider")
    default_model = table["default_model"]
    if not is_valid_model_slug(default_model):
        raise ProviderConfigError(_ERR_INVALID, "invalid profile set default_model")
    allowed_models = {member.provider: member.models for member in members}
    if default_model not in allowed_models.get(default_provider, ()):
        raise ProviderConfigError(_ERR_INVALID, "profile set default must be a declared member and its allowed model")
    return ProfileSet(name, default_provider, default_model, members)


def _parse_profile_set_launch(
    raw_launch: object, known: set[tuple[str, str]]
) -> tuple[LaunchDefaults, str | None]:
    if raw_launch is None:
        return LaunchDefaults(), None
    if type(raw_launch) is not dict:
        raise ProviderConfigError(_ERR_INVALID, "invalid fields in [launch]")
    launch = dict(raw_launch)
    selector = launch.pop("profile_set", None)
    if selector is not None:
        if not is_valid_instance_label(selector):
            raise ProviderConfigError(_ERR_INVALID, "invalid [launch].profile_set")
        if "default_provider" in launch or "default_model" in launch:
            raise ProviderConfigError(_ERR_INVALID, "[launch].profile_set conflicts with launch defaults")
    return _parse_launch_defaults(launch, known), selector


def parse_profile_set_config(
    raw: bytes, *, expected_instances: tuple[ProviderInstanceSpec, ...]
) -> ProfileSetConfig:
    """Project profile sets from bytes and provider instances validated by the caller.

    The caller must supply instances from the same configuration snapshot. This
    helper does not read or trust a file, parse provider instance tables, or
    determine deployment readiness.
    """
    parsed = _decode_provider_config_bytes(raw)
    if not set(parsed) <= _TOP_LEVEL_KEYS | {"profile_sets"}:
        raise ProviderConfigError(_ERR_INVALID, _ERR_UNKNOWN_SECTION)
    _, sets = _provider_and_sets_from_snapshot(parsed, raw, expected_instances)
    return sets


def _provider_and_sets_from_snapshot(
    parsed: dict, raw: bytes, expected_instances: tuple[ProviderInstanceSpec, ...]
) -> tuple[ProviderConfig, ProfileSetConfig]:
    instances = {(item.kind, item.label): item for item in expected_instances}
    known = set(instances)
    defaults = _parse_provider_defaults(parsed.get("provider_defaults"), known)
    launch, selector = _parse_profile_set_launch(parsed.get("launch"), known)
    raw_sets = parsed.get("profile_sets", {})
    if type(raw_sets) is not dict or len(raw_sets) > MAX_PROFILE_SETS:
        raise ProviderConfigError(_ERR_INVALID, f"[profile_sets] must be a table with at most {MAX_PROFILE_SETS} sets")
    sets = {
        name: _parse_profile_set(name, table, instances)
        for name, table in sorted(raw_sets.items())
    }
    selected = sets.get(selector) if selector is not None else None
    if selector is not None and selected is None:
        raise ProviderConfigError(_ERR_INVALID, "[launch].profile_set must reference a declared profile set")
    return ProviderConfig(expected_instances, defaults, launch), ProfileSetConfig(
        selected, tuple(sets.values()), hash_providers_config_bytes(raw)
    )


def _parse_standing_policy_config(
    raw: bytes, *, sandbox: Path
) -> tuple[tuple[ProviderInstanceSpec, ...], ProfileSetConfig]:
    """Validate instances and selected set from a single protected snapshot."""
    parsed = _decode_provider_config_bytes(raw)
    if not set(parsed) <= _TOP_LEVEL_KEYS | {"profile_sets"}:
        raise ProviderConfigError(_ERR_INVALID, _ERR_UNKNOWN_SECTION)
    instances = _parse_providers(parsed.get("providers"), sandbox=sandbox)
    _, sets = _provider_and_sets_from_snapshot(parsed, raw, instances)
    _require_enabled_set_default(sets)
    return instances, sets


def _require_enabled_set_default(sets: ProfileSetConfig) -> None:
    selected = sets.selected
    if selected is not None and not any(
        member.provider == selected.default_provider and member.enabled for member in selected.members
    ):
        raise ProviderConfigError(_ERR_INVALID, "selected profile set default is disabled")


def _read_provider_config_snapshot(
    config_dir: Path | None, sandbox_dir: Path | None
) -> tuple[bytes | None, Path]:
    pw_home = _account_home()
    target_dir = default_config_dir() if config_dir is None else Path(config_dir)
    sandbox = (pw_home / "opencode-sandbox").resolve() if sandbox_dir is None else Path(sandbox_dir).resolve()
    return _read_trusted_toml_bytes(target_dir, sandbox=sandbox), sandbox


def load_provider_config_with_digest(
    *,
    config_dir: Path | None = None,
    sandbox_dir: Path | None = None,
) -> tuple[ProviderConfig | None, str | None]:
    """Atomically read, hash, and strictly validate providers.toml from one captured byte buffer."""
    raw, sandbox = _read_provider_config_snapshot(config_dir, sandbox_dir)
    if raw is None:
        return None, None
    return _parse_provider_config_bytes(raw, sandbox=sandbox), hash_providers_config_bytes(raw)


def _parse_managed_provider_config_bytes(
    raw: bytes, *, sandbox: Path,
) -> tuple[ProviderConfig, ProfileSetConfig]:
    parsed = _decode_provider_config_bytes(raw)
    if not set(parsed) <= _TOP_LEVEL_KEYS | {"profile_sets"}:
        raise ProviderConfigError(_ERR_INVALID, _ERR_UNKNOWN_SECTION)
    instances = _parse_providers(parsed.get("providers"), sandbox=sandbox)
    config, sets = _provider_and_sets_from_snapshot(parsed, raw, instances)
    _require_enabled_set_default(sets)
    return config, sets


def load_managed_provider_config_with_digest(
    *,
    config_dir: Path | None = None,
    sandbox_dir: Path | None = None,
) -> tuple[ProviderConfig | None, str | None]:
    """Permit dormant declarations, but never project a selected set as an ordinary launch."""
    raw, sandbox = _read_provider_config_snapshot(config_dir, sandbox_dir)
    if raw is None:
        return None, None
    config, sets = _parse_managed_provider_config_bytes(raw, sandbox=sandbox)
    if sets.selected is not None:
        raise ProviderConfigError("named_profile_set_unavailable", _ERR_NAMED_SET)

    return config, sets.config_digest


def load_provider_config(
    *,
    config_dir: Path | None = None,
    sandbox_dir: Path | None = None,
) -> ProviderConfig | None:
    """Load and strictly validate providers.toml, returning None iff the file is absent."""
    config, _ = load_provider_config_with_digest(config_dir=config_dir, sandbox_dir=sandbox_dir)
    return config
