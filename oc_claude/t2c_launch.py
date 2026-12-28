"""Closed launch-input validation, host argv/env builders, and I10 workspace derivation for Claude T2c."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import json
import re

from oc_providers.claude_effort import CLAUDE_MODEL_EFFORTS, ORDERED_EFFORT_LEVELS, VALID_EFFORT_LEVELS

PINNED_SDK_VERSION = "0.3.301"
HOST_BWRAP_PATH = "/usr/bin/bwrap"
SANDBOX_ROOT = "/sandbox"
SANDBOX_EMPTY_CLAUDE_CONFIG_DIR = "/run/oc-claude/empty-config"
MAX_WORKSPACE_PATH_BYTES = 256
DEFAULT_RESERVED_OUTPUT_TOKENS = 32_768
_DIR_SANDBOX = "sandbox_to_holder"
_MSG_LAUNCH = "launch"
_REFUSAL_SANDBOX = "sandbox"
_FLAG_SETTINGS = "--settings"
_FLAG_OUTPUT_FORMAT = "--output-format"
_FLAG_INPUT_FORMAT = "--input-format"
_FLAG_STREAM_JSON = "stream-json"
_FLAG_VERBOSE = "--verbose"
_FLAG_THINKING = "--thinking"
_FLAG_THINKING_DISPLAY = "--thinking-display"
_FLAG_ALLOWED_TOOLS = "--allowedTools"
_FLAG_TOOLS = "--tools"
_FLAG_SETTING_SOURCES = "--setting-sources"
_FLAG_STRICT_MCP = "--strict-mcp-config"
_FLAG_DISABLE_SLASH = "--disable-slash-commands"
_FLAG_PERMISSION_MODE = "--permission-mode"
_FLAG_INCLUDE_PARTIAL = "--include-partial-messages"
_FLAG_NO_PERSIST = "--no-session-persistence"
_FLAG_MODEL = "--model"
_FLAG_EFFORT = "--effort"
_FLAG_SESSION_ID = "--session-id"
_ENV_MAX_OUTPUT = "CLAUDE_CODE_MAX_OUTPUT_TOKENS"
_ENV_CONFIG_DIR = "CLAUDE_CONFIG_DIR"
MIN_EXPLICIT_OUTPUT_TOKENS = 1_024

_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z", re.ASCII)
_OPAQUE_MODEL_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}\Z", re.ASCII)
_DECIMAL_INT_RE = re.compile(r"[1-9]\d{0,8}\Z", re.ASCII)

FORBIDDEN_WORKSPACE_PREFIXES: tuple[str, ...] = tuple(
    "/" + name for name in (
        "bin", "boot", "dev", "etc", "etc/claude-code", "home", "lib", "lib64", "opt",
        "proc", "root", "run", "sbin", "srv", "sys", "tmp", "usr", "var",
    )
)
EXPECTED_SDK_ENV_CONSTANTS: dict[str, str] = {
    "CLAUDE_AGENT_SDK_VERSION": PINNED_SDK_VERSION,
    "CLAUDE_CODE_ENTRYPOINT": "sdk-ts",
    "CLAUDE_CODE_DISABLE_ADVISOR_TOOL": "1",
    "CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1",
    "CLAUDE_CODE_DISABLE_CLAUDE_MDS": "1",
    "CLAUDE_CODE_DISABLE_NONSTREAMING_FALLBACK": "1",
    "CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK": "1",
    "CLAUDE_CODE_ENABLE_AWAY_SUMMARY": "0",
    "CLAUDE_CODE_POLISHED_DEWDROP": "drop",
    "CLAUDE_CODE_SDK_READS_SESSION_STATE": "1",
    "DISABLE_AUTO_COMPACT": "1",
    "ENABLE_TOOL_SEARCH": "false",
    "MAX_MCP_OUTPUT_TOKENS": "200000",
}
HOLDER_CUSTOM_HEADERS_ENV = "ANTHROPIC_CUSTOM_HEADERS"
HOLDER_CONNECTION_CLOSE_HEADER = "Connection: close"
CLAUDE_WIRE_COUNT_VERSION = "2.1.355"
INSTALL_ROOT_HELP = (
    "PATH must be the absolute path of a folder that holds only the program file `claude` "
    f"(version {CLAUDE_WIRE_COUNT_VERSION}): the program itself, not a link."
)
_HOLDER_HARDENING_ENV: dict[str, str] = {
    "DISABLE_AUTOUPDATER": "1",
    "DISABLE_UPDATES": "1",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
    "CLAUDE_CODE_DISABLE_MODEL_ACCESS_FALLBACK": "1",
    "DISABLE_TELEMETRY": "1",
    "DISABLE_ERROR_REPORTING": "1",
    "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB": "1",
    "CLAUDE_CODE_SKIP_PROMPT_HISTORY": "1",
    "CLAUDE_CODE_DISABLE_FILE_CHECKPOINTING": "1",
    "CLAUDE_CODE_DISABLE_FILE_MENTIONS": "1",
    "CLAUDE_CODE_DISABLE_GIT_INSTRUCTIONS": "1",
    "DISABLE_LOGIN_COMMAND": "1",
    "DISABLE_LOGOUT_COMMAND": "1",
    "DISABLE_EXTRA_USAGE_COMMAND": "1",
    "DISABLE_INSTALL_GITHUB_APP_COMMAND": "1",
    "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY": "1",
    "CLAUDE_CODE_DISABLE_CRON": "1",
}
IGNORED_PROXY_CA_LOADER_ENV = frozenset({
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "no_proxy",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "NODE_OPTIONS", "LD_LIBRARY_PATH",
})
_REFUSED_SANDBOX_ENV_EXACT = frozenset({
    "CLAUDE_CODE_EXTRA_BODY", "CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST", "CLAUDE_CODE_SIMPLE",
    "CLAUDE_CODE_EFFORT_LEVEL", "MCP_TOOL_TIMEOUT", "API_TIMEOUT_MS",
    "CLAUDE_STREAM_IDLE_TIMEOUT_MS", "LD_PRELOAD",
})
_REFUSED_SANDBOX_ENV_PREFIXES: tuple[str, ...] = (
    "ANTHROPIC_", "CLAUDE_CODE_USE_", "CLAUDE_CODE_OAUTH_",
)
_REFUSED_AMBIENT_ENV_EXACT = frozenset({"MAX_THINKING_TOKENS"})
_REFUSED_AMBIENT_ENV_PREFIXES: tuple[str, ...] = ("CLAUDE_", "MCP_", "DISABLE_", "ENABLE_")
_EXPECTED_VALUE_FLAGS: dict[str, str] = {
    _FLAG_OUTPUT_FORMAT: _FLAG_STREAM_JSON,
    _FLAG_INPUT_FORMAT: _FLAG_STREAM_JSON,
    _FLAG_THINKING: "adaptive",
    _FLAG_THINKING_DISPLAY: "summarized",
    _FLAG_ALLOWED_TOOLS: "mcp__opencode__*",
    _FLAG_TOOLS: "",
    _FLAG_SETTING_SOURCES: "",
    _FLAG_PERMISSION_MODE: "dontAsk",
}
_EXPECTED_BOOL_FLAGS = frozenset({_FLAG_VERBOSE, _FLAG_STRICT_MCP, _FLAG_INCLUDE_PARTIAL, _FLAG_NO_PERSIST})
_VALUE_FLAGS = frozenset(_EXPECTED_VALUE_FLAGS) | frozenset({_FLAG_MODEL, _FLAG_EFFORT, _FLAG_SESSION_ID, _FLAG_SETTINGS})
_MANAGED_SETTINGS: dict[str, object] = {
    "crossSessionInbound": "refuse",
    "permissions": {"deny": ["SendMessage", "ListAgents"]},
    "disableAllHooks": True,
    "disableRemoteControl": True,
    "channelsEnabled": False,
    "forceLoginMethod": "claudeai",
}
_DISABLED_BUILTIN_PLUGINS: tuple[str, ...] = (
    "cc-plugin-agents-md",
    "cc-plugin-flag",
    "cc-plugin-flag-gate",
    "cc-plugin-plugin-authoring",
    "cc-plugin-privacy",
    "cc-plugin-sec-default",
    "cc-plugin-verbs",
)


REFUSAL_NORMAL_STOP = "normal_stop"


class T2cRefusal(ValueError):
    """Redacted protocol or launch refusal carrying only structural metadata, never values."""

    def __init__(
        self, code: str, *, direction: str = _DIR_SANDBOX, message_type: str = _MSG_LAUNCH,
        subtype: str = "", field: str = "", refusal_class: str = _REFUSAL_SANDBOX,
    ):
        self.code = code
        self.direction = direction
        self.message_type = message_type
        self.subtype = subtype
        self.field = field
        self.refusal_class = refusal_class
        msg = (
            f"Unset environment variable {field} before starting Claude."
            if code == "disallowed_ambient_env_var"
            else f"{code} ({direction}:{message_type}:{subtype}:{field})"
        )
        super().__init__(msg)

    def receipt(self) -> dict[str, str]:
        return {
            "code": self.code, "direction": self.direction, "message_type": self.message_type,
            "subtype": self.subtype, "field": self.field, "refusal_class": self.refusal_class,
        }


def format_connect_help(label: str) -> str:
    """Say how to connect an account with the right program."""
    return f"Run `oc-sandbox claude connect {label} --install-root PATH`. {INSTALL_ROOT_HELP}"


class T2cVersionRefusal(T2cRefusal):
    """The pinned binary reports a version outside the counted route."""

    def __init__(self, observed_version: str):
        super().__init__("claude_connection_policy_unmeasured", direction="host", field="claude_version")
        self.user_message = (
            f"This version of oc-sandbox needs Claude Code {CLAUDE_WIRE_COUNT_VERSION}, but found {observed_version}."
            if len(observed_version) <= 64 and re.fullmatch(r"\d+\.\d+\.\d+[\w.-]{0,32}", observed_version, re.ASCII)
            else f"This version of oc-sandbox needs Claude Code {CLAUDE_WIRE_COUNT_VERSION}. Its version could not be verified."
        ) + f" {format_connect_help('LABEL')}"


class T2cEffortLaunchRefusal(T2cRefusal):
    """Launch refusal with the host-resolved model and its advertised levels."""

    def __init__(self, code: str, model_slug: str | None, allowed: tuple[str, ...] | frozenset[str]):
        super().__init__(code, field="effort")
        self.model_slug = model_slug
        self.allowed_efforts = tuple(level for level in ORDERED_EFFORT_LEVELS if level in allowed)


def is_valid_uuid(value: object) -> bool:
    return type(value) is str and _UUID_RE.fullmatch(value) is not None


def _has_forbidden_control_chars(text: str, *, allow_ws: bool) -> bool:
    for ch in text:
        code = ord(ch)
        if code in (0, 127) or (code < 32 and not (allow_ws and ch in ("\n", "\t"))):
            return True
    return False


def _paths_overlap(left: str, right: str) -> bool:
    if left == right or left == "/" or right == "/":
        return True
    return left.startswith(right + "/") or right.startswith(left + "/")


def derive_host_workspace_path(rel_cwd: str, *, holder_mounts: Sequence[str] = ()) -> str:
    """Derive and syntactically validate the I10 workspace path purely on the host."""
    if type(rel_cwd) is not str or _has_forbidden_control_chars(rel_cwd, allow_ws=False):
        raise T2cRefusal("invalid_workspace_cwd", field="cwd")
    if rel_cwd == "":
        derived = SANDBOX_ROOT
    else:
        if rel_cwd.startswith("/") or rel_cwd.endswith("/") or any(s in ("", ".", "..") for s in rel_cwd.split("/")):
            raise T2cRefusal("invalid_workspace_cwd", field="cwd")
        derived = f"{SANDBOX_ROOT}/{rel_cwd}"
    try:
        derived_bytes = derived.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        raise T2cRefusal("invalid_workspace_cwd", field="cwd") from None
    if len(derived_bytes) > MAX_WORKSPACE_PATH_BYTES:
        raise T2cRefusal("workspace_cwd_too_long", field="cwd")
    for prefix in FORBIDDEN_WORKSPACE_PREFIXES:
        if _paths_overlap(derived, prefix):
            raise T2cRefusal("workspace_cwd_forbidden_prefix", field="cwd")
    validate_holder_mount_disjoint(derived, holder_mounts)
    return derived


def validate_holder_mount_disjoint(workspace_path: str, holder_mounts: Sequence[str]) -> None:
    """Ensure workspace_path does not overlap any holder mount in either direction."""
    for mount in holder_mounts:
        if type(mount) is not str or not mount.startswith("/") or _has_forbidden_control_chars(mount, allow_ws=False):
            raise T2cRefusal("invalid_holder_mount", field="holder_mounts")
        if _paths_overlap(workspace_path, mount.rstrip("/") or "/"):
            raise T2cRefusal("workspace_cwd_overlaps_mount", field="cwd")


@dataclass(frozen=True, slots=True)
class LaunchInputs:
    opaque_model_id: str | None
    real_model_slug: str | None
    effort: str | None
    max_output_tokens: int | None
    session_alias: str | None
    derived_cwd: str
    include_partial_messages: bool
    no_session_persistence_requested: bool
    ignored_env_names: tuple[str, ...]


def _parse_argv_flags(argv: Sequence[object]) -> tuple[dict[str, str], set[str]]:
    if not isinstance(argv, (list, tuple)) or not argv or type(argv[0]) is not str or not argv[0]:
        raise T2cRefusal("invalid_spawn_argv", field="argv")
    values: dict[str, str] = {}
    bools: set[str] = set()
    idx = 1
    while idx < len(argv):
        token = argv[idx]
        if type(token) is not str or not token.startswith("--"):
            raise T2cRefusal("unexpected_spawn_arg", field="argv")
        idx = _consume_single_flag(argv, idx, token, values, bools)
    return values, bools


def _consume_single_flag(
    argv: Sequence[object], idx: int, token: str, values: dict[str, str], bools: set[str],
) -> int:
    if "=" in token:
        flag, val = token.split("=", 1)
        if flag not in _VALUE_FLAGS or flag in values:
            raise T2cRefusal("disallowed_or_duplicate_flag", field=flag)
        values[flag] = val
        return idx + 1
    if token in _EXPECTED_BOOL_FLAGS:
        if token in bools:
            raise T2cRefusal("duplicate_flag", field=token)
        bools.add(token)
        return idx + 1
    if token in _VALUE_FLAGS:
        if token in values or idx + 1 >= len(argv) or type(argv[idx + 1]) is not str:
            raise T2cRefusal("invalid_flag_value", field=token)
        values[token] = argv[idx + 1]
        return idx + 2
    raise T2cRefusal("disallowed_flag", field=token)


def _strict_parse_settings_json(raw: str) -> object:
    def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        out = dict(pairs)
        if len(out) != len(pairs):
            raise T2cRefusal("duplicate_settings_key", field=_FLAG_SETTINGS)
        return out

    def _reject_const(_val: str) -> None:
        raise T2cRefusal("invalid_settings_flag", field=_FLAG_SETTINGS)

    try:
        return json.loads(raw, object_pairs_hook=_unique, parse_constant=_reject_const)
    except T2cRefusal:
        raise
    except ValueError:
        raise T2cRefusal("invalid_settings_flag", field=_FLAG_SETTINGS) from None


def _validate_flag_values(values: Mapping[str, str]) -> None:
    for flag, expected in _EXPECTED_VALUE_FLAGS.items():
        if flag in values and values[flag] != expected:
            raise T2cRefusal("tampered_launch_flag", field=flag)
    if _FLAG_SETTINGS in values:
        parsed = _strict_parse_settings_json(values[_FLAG_SETTINGS])
        if not isinstance(parsed, dict) or set(parsed) != {"disableAllHooks"} or parsed["disableAllHooks"] is not True:
            raise T2cRefusal("tampered_settings_flag", field=_FLAG_SETTINGS)


def _validate_model_and_effort(
    values: Mapping[str, str],
    allowed_opaque_models: Mapping[str, str],
    model_supported_efforts: Mapping[str, tuple[str, ...] | frozenset[str]],
) -> tuple[str | None, str | None, str | None]:
    opaque_model = values.get(_FLAG_MODEL)
    real_slug: str | None = None
    if opaque_model is not None:
        if opaque_model == "default" or _OPAQUE_MODEL_RE.fullmatch(opaque_model) is None:
            raise T2cRefusal("invalid_model_id", field="model")
        real_slug = allowed_opaque_models.get(opaque_model)
        if real_slug is None:
            raise T2cRefusal("unlisted_model_id", field="model")
    effort = values.get(_FLAG_EFFORT)
    if effort is not None:
        allowed = model_supported_efforts.get(real_slug, ()) if real_slug is not None else ()
        if effort not in VALID_EFFORT_LEVELS:
            raise T2cEffortLaunchRefusal("invalid_effort_level", real_slug, allowed)
        if effort not in allowed:
            raise T2cEffortLaunchRefusal("unsupported_effort_level", real_slug, allowed)
    return opaque_model, real_slug, effort


def _classify_env_entry(
    key: object, val: object, *, expected_sdk: Mapping[str, str], max_output_cap: int,
) -> tuple[int | None, str | None]:
    if not isinstance(key, str) or type(key) is not str or not isinstance(val, str) or type(val) is not str or not 1 <= len(key) <= 128 or _has_forbidden_control_chars(key, allow_ws=False):
        raise T2cRefusal("invalid_env_entry", field="env")
    if key in expected_sdk:
        if val != expected_sdk[key]:
            raise T2cRefusal("tampered_sdk_env", field=key)
        return None, None
    if key == _ENV_MAX_OUTPUT:
        if _DECIMAL_INT_RE.fullmatch(val) is None or int(val) > max_output_cap:
            raise T2cRefusal("invalid_max_output_tokens", field=_ENV_MAX_OUTPUT)
        if int(val) < MIN_EXPLICIT_OUTPUT_TOKENS:
            raise T2cRefusal("claude_output_cap_too_low", field=_ENV_MAX_OUTPUT)
        return int(val), None
    return None, _classify_non_sdk_env(key, val)


def _classify_non_sdk_env(key: str, val: str) -> str | None:
    if key == _ENV_CONFIG_DIR:
        if val != SANDBOX_EMPTY_CLAUDE_CONFIG_DIR:
            raise T2cRefusal("disallowed_env_var", field=key)
        return None
    if key in IGNORED_PROXY_CA_LOADER_ENV:
        return key
    if key in _REFUSED_SANDBOX_ENV_EXACT or key.startswith(_REFUSED_SANDBOX_ENV_PREFIXES):
        raise T2cRefusal("disallowed_env_var", field=key)
    if key in _REFUSED_AMBIENT_ENV_EXACT or key.startswith(_REFUSED_AMBIENT_ENV_PREFIXES):
        raise T2cRefusal("disallowed_ambient_env_var", field=key, refusal_class="env")
    return None


def _validate_spawn_env(
    env: Mapping[object, object], *, pinned_sdk_version: str, max_output_cap: int,
) -> tuple[int | None, tuple[str, ...]]:
    if type(env) is not dict:
        raise T2cRefusal("invalid_spawn_env", field="env")
    if "CLAUDE_AGENT_SDK_VERSION" not in env:
        raise T2cRefusal("missing_sdk_version_env", field="CLAUDE_AGENT_SDK_VERSION")
    expected_sdk = {**EXPECTED_SDK_ENV_CONSTANTS, "CLAUDE_AGENT_SDK_VERSION": pinned_sdk_version}
    max_output: int | None = None
    ignored: list[str] = []
    for key, val in env.items():
        parsed_max, ignored_key = _classify_env_entry(
            key, val, expected_sdk=expected_sdk, max_output_cap=max_output_cap,
        )
        if parsed_max is not None:
            max_output = parsed_max
        if ignored_key is not None:
            ignored.append(ignored_key)
    return max_output, tuple(sorted(ignored))


def validate_launch_inputs(
    argv: Sequence[object], cwd: object, env: Mapping[object, object], *,
    expected_derived_cwd: str, allowed_opaque_models: Mapping[str, str],
    model_supported_efforts: Mapping[str, tuple[str, ...] | frozenset[str]] = CLAUDE_MODEL_EFFORTS,
    model_max_output_tokens: Mapping[str, int] = (),
    default_max_output_cap: int = 64_000, pinned_sdk_version: str = PINNED_SDK_VERSION,
) -> LaunchInputs:
    """Validate closed 3-group spawn arguments, exact I10 cwd, and environment."""
    if type(cwd) is not str or cwd != expected_derived_cwd:
        raise T2cRefusal("workspace_cwd_mismatch", field="cwd")
    values, bools = _parse_argv_flags(argv)
    _validate_flag_values(values)
    opaque_model, real_slug, effort = _validate_model_and_effort(
        values, allowed_opaque_models, model_supported_efforts,
    )
    session_alias = values.get(_FLAG_SESSION_ID)
    if session_alias is not None and not is_valid_uuid(session_alias):
        raise T2cRefusal("invalid_session_id", field="session_id")
    caps_map = dict(model_max_output_tokens)
    output_cap = caps_map.get(real_slug, default_max_output_cap) if real_slug is not None else default_max_output_cap
    max_output, ignored_env = _validate_spawn_env(env, pinned_sdk_version=pinned_sdk_version, max_output_cap=output_cap)
    return LaunchInputs(
        opaque_model, real_slug, effort, max_output, session_alias, expected_derived_cwd,
        _FLAG_INCLUDE_PARTIAL in bools, _FLAG_NO_PERSIST in bools, ignored_env,
    )


def build_holder_argv(launch: LaunchInputs, *, executable_path: str, holder_session_id: str) -> tuple[str, ...]:
    """Construct child `claude` argv strictly from host constants and validated inputs."""
    if type(executable_path) is not str or not executable_path.startswith("/"):
        raise T2cRefusal("invalid_holder_executable", field="executable_path")
    if not is_valid_uuid(holder_session_id) or (launch.session_alias is not None and holder_session_id == launch.session_alias):
        raise T2cRefusal("invalid_holder_session_id", field="holder_session_id")
    args = [
        executable_path, _FLAG_OUTPUT_FORMAT, _FLAG_STREAM_JSON, _FLAG_VERBOSE,
        _FLAG_INPUT_FORMAT, _FLAG_STREAM_JSON, f"{_FLAG_THINKING}=adaptive", f"{_FLAG_THINKING_DISPLAY}=summarized",
    ]
    if launch.real_model_slug is not None:
        args.append(f"{_FLAG_MODEL}={launch.real_model_slug}")
    if launch.effort is not None:
        args.append(f"{_FLAG_EFFORT}={launch.effort}")
    args.extend([
        f"{_FLAG_ALLOWED_TOOLS}=mcp__opencode__*", f"{_FLAG_TOOLS}=", f"{_FLAG_SETTING_SOURCES}=",
        _FLAG_STRICT_MCP, _FLAG_DISABLE_SLASH, f"{_FLAG_PERMISSION_MODE}=default",
    ])
    # Observe native length-stop and usage before a final result.
    args.append(_FLAG_INCLUDE_PARTIAL)
    args.extend([
        f"{_FLAG_SESSION_ID}={holder_session_id}", _FLAG_NO_PERSIST, _FLAG_SETTINGS,
        json.dumps({"disableAllHooks": True}, separators=(",", ":"), ensure_ascii=True),
    ])
    return tuple(args)


def resolve_effective_output_tokens(
    requested_max_output: int | None, *,
    model_max_output: int = DEFAULT_RESERVED_OUTPUT_TOKENS,
    reserved_cap: int = DEFAULT_RESERVED_OUTPUT_TOKENS,
) -> int:
    """Single authoritative output token cap for both CLAUDE_CODE_MAX_OUTPUT_TOKENS and reservation."""
    if type(model_max_output) is not int or model_max_output <= 0 or type(reserved_cap) is not int or reserved_cap <= 0:
        raise T2cRefusal("invalid_output_cap", field=_ENV_MAX_OUTPUT)
    ceiling = min(model_max_output, reserved_cap)
    if requested_max_output is None:
        return ceiling
    if type(requested_max_output) is not int or requested_max_output <= 0:
        raise T2cRefusal("invalid_max_output_tokens", field=_ENV_MAX_OUTPUT)
    return min(requested_max_output, ceiling)


def build_holder_env(
    *, pinned_bin_dir: str, claude_config_dir: str, home_dir: str, tmp_dir: str, runtime_dir: str,
    max_output_tokens: int | None = None, model_max_output: int = DEFAULT_RESERVED_OUTPUT_TOKENS,
    reserved_cap: int = DEFAULT_RESERVED_OUTPUT_TOKENS,
) -> dict[str, str]:
    """Build the closed I1a holder environment from scratch (ANTHROPIC_* and proxy vars unset)."""
    for name, val in (
        ("pinned_bin_dir", pinned_bin_dir), ("claude_config_dir", claude_config_dir),
        ("home_dir", home_dir), ("tmp_dir", tmp_dir), ("runtime_dir", runtime_dir),
    ):
        if type(val) is not str or not val.startswith("/") or _has_forbidden_control_chars(val, allow_ws=False):
            raise T2cRefusal("invalid_holder_env_path", field=name)
    effective = resolve_effective_output_tokens(max_output_tokens, model_max_output=model_max_output, reserved_cap=reserved_cap)
    return {
        **EXPECTED_SDK_ENV_CONSTANTS, **_HOLDER_HARDENING_ENV,
        _ENV_CONFIG_DIR: claude_config_dir, "HOME": home_dir, "PATH": pinned_bin_dir,
        "TMPDIR": tmp_dir, "XDG_RUNTIME_DIR": runtime_dir, "LANG": "C.UTF-8",
        _ENV_MAX_OUTPUT: str(effective),
    }


def managed_settings_payload() -> dict[str, object]:
    disabled_plugins: dict[str, bool] = {}
    for plugin in _DISABLED_BUILTIN_PLUGINS:
        disabled_plugins[plugin] = False
        disabled_plugins[f"{plugin}@builtin"] = False
    return {
        **_MANAGED_SETTINGS,
        "enabledPlugins": disabled_plugins,
        "extraKnownMarketplaces": {},
        "strictKnownMarketplaces": [],
        "permissions": {"deny": ["SendMessage", "ListAgents"]},
        "sandbox": {"bwrapPath": HOST_BWRAP_PATH},
    }
