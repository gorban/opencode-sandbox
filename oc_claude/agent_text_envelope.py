"""Pure synthetic readback for a stock Claude Agent text-only turn."""

from dataclasses import astuple, dataclass, field
from hashlib import sha256
import json
import re

from oc_providers.contracts import is_valid_model_slug


_SCHEMA = "claude-agent-text-fixture-v1"
_REFUSAL = "claude_agent_text_evidence_refused"
_FRAME_LIMIT = 768 * 1024
_APPEND_LIMIT = 512 * 1024
_DIGEST = re.compile(r"[a-f0-9]{64}")
_ID = re.compile(r"[a-zA-Z0-9._-]{1,64}")
_UUID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}")
_EFFORTS = frozenset(("low", "medium", "high", "xhigh", "max"))
_ENV = frozenset((("DISABLE_AUTOUPDATER", "1"), ("DISABLE_TELEMETRY", "1")))


@dataclass(frozen=True, slots=True)
class AgentTextProfile:
    schema: str
    sdk_digest: str
    native_digest: str
    version: str
    argv: tuple[str, ...]
    env: tuple[tuple[str, str], ...]
    model: str
    efforts: tuple[str, ...]
    output_cap: int | None


@dataclass(frozen=True, slots=True)
class AgentTextPlacement:
    worker: str
    turn: str
    holder: str
    alias: str
    sdk_request_id: str


@dataclass(frozen=True, slots=True)
class AcceptedTextSpawn:
    placement: AgentTextPlacement
    profile_digest: str
    spawn_digest: str
    model: str
    effort: str | None
    max_output_tokens: int | None
    primary_append: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class AgentTextStartupObservation:
    worker: str
    turn: str
    holder: str
    alias: str
    sdk_request_id: str
    native_session: str
    native_request_id: str
    before_user: bool
    initialize_reply: bytes = field(repr=False)
    system_init: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class TextStartupEvidence:
    placement: AgentTextPlacement
    spawn_digest: str
    initialize_digest: str
    system_init_digest: str


class AgentTextRefused(ValueError):
    """Fixed fixture refusal without raw data or provider identifiers."""


def _require(condition):
    if not condition:
        raise AgentTextRefused(_REFUSAL)


def _matches(value, pattern):
    return type(value) is str and pattern.fullmatch(value) is not None


def _text(value, cap):
    _require(type(value) is str)
    _require(len(value) <= cap and "\0" not in value and len(value.encode("utf-8")) <= cap)


def _reject_number(_value):
    _require(False)


def _small_int(value):
    _require(len(value) <= 10)
    return int(value)


def _unique_dict(pairs):
    result = dict(pairs)
    _require(len(result) == len(pairs) <= 24)
    return result


def _bounded_tree(value, depth):
    _require(depth <= 8)
    if type(value) is dict:
        for key, entry in value.items():
            _text(key, 96)
            _bounded_tree(entry, depth + 1)
    elif type(value) is list:
        _require(len(value) <= 32)
        for entry in value:
            _bounded_tree(entry, depth + 1)
    elif type(value) is str:
        _text(value, _APPEND_LIMIT)


def _decode(raw):
    _require(type(raw) is bytes and 0 < len(raw) <= _FRAME_LIMIT)
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_dict, parse_int=_small_int,
                           parse_float=_reject_number, parse_constant=_reject_number)
        _require(type(value) is dict)
        _bounded_tree(value, 1)
    except (ValueError, RecursionError):
        raise AgentTextRefused(_REFUSAL) from None
    return value


def _canonical(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("ascii")


def _fixture_argv(model):
    return ("--output-format", "stream-json", "--input-format", "stream-json", f"--model={model}",
            "--tools=", "--setting-sources=", "--strict-mcp-config", "--permission-mode=dontAsk",
            "--no-session-persistence")


def _require_fixture_env(env):
    _require(type(env) is tuple and len(env) <= len(_ENV))
    for entry in env:
        _require(type(entry) is tuple and len(entry) == 2 and all(type(value) is str for value in entry))
        _require(entry in _ENV)
    _require(len({name for name, _ in env}) == len(env))


def _require_fixture_profile(profile):
    _require(type(profile) is AgentTextProfile)
    _require(type(profile.schema) is str and profile.schema == _SCHEMA and _matches(profile.sdk_digest, _DIGEST)
             and _matches(profile.native_digest, _DIGEST) and _matches(profile.version, _ID)
             and is_valid_model_slug(profile.model))
    _require(type(profile.argv) is tuple and all(type(token) is str for token in profile.argv)
             and profile.argv == _fixture_argv(profile.model))
    _require_fixture_env(profile.env)
    _require(type(profile.efforts) is tuple and len(profile.efforts) <= len(_EFFORTS)
             and all(type(effort) is str and effort in _EFFORTS for effort in profile.efforts))
    _require(len(set(profile.efforts)) == len(profile.efforts))
    _require(profile.output_cap is None or type(profile.output_cap) is int and 1 <= profile.output_cap <= 65536)
    return sha256(_canonical(astuple(profile))).hexdigest()


def _require_placement(placement):
    _require(type(placement) is AgentTextPlacement and _matches(placement.worker, _ID)
             and _matches(placement.turn, _ID) and _matches(placement.holder, _ID)
             and _matches(placement.alias, _UUID) and _matches(placement.sdk_request_id, _ID))


def _require_optional_slot(frame, field_name, check):
    if field_name in frame:
        _require(check(frame[field_name]))


def _valid_effort(value, profile):
    return type(value) is str and value in profile.efforts


def _valid_output(value, profile):
    return type(value) is int and profile.output_cap is not None and 1 <= value <= profile.output_cap


def _prompt_append(prompt):
    _require(type(prompt) is dict and prompt.keys() == {"type", "preset", "snapshot", "append"})
    _require(prompt["type"] == "preset" and prompt["preset"] == "claude_code" and prompt["snapshot"] is False)
    _text(prompt["append"], _APPEND_LIMIT)
    return prompt["append"]


def validate_text_spawn(raw: bytes, *, profile: AgentTextProfile, placement: AgentTextPlacement) -> AcceptedTextSpawn:
    """Return a checked fixture request without releasing or constructing a command."""
    try:
        profile_digest = _require_fixture_profile(profile)
        _require_placement(placement)
    except AttributeError:
        raise AgentTextRefused(_REFUSAL) from None
    frame = _decode(raw)
    expected = {
        "schema": profile.schema, "sdk_digest": profile.sdk_digest, "native_digest": profile.native_digest,
        "worker": placement.worker, "turn": placement.turn, "holder": placement.holder, "alias": placement.alias,
        "argv": list(profile.argv), "env": [list(pair) for pair in profile.env], "model": profile.model,
    }
    _require(frame.keys() - {"system_prompt", "effort", "max_output_tokens"} == expected.keys())
    _require(all(frame[key] == value for key, value in expected.items()))
    _require_optional_slot(frame, "effort", lambda value: _valid_effort(value, profile))
    _require_optional_slot(frame, "max_output_tokens", lambda value: _valid_output(value, profile))
    return AcceptedTextSpawn(
        placement, profile_digest, sha256(raw).hexdigest(), profile.model, frame.get("effort"),
        frame.get("max_output_tokens"), _prompt_append(frame.get("system_prompt")),
    )


def _require_spawn(accepted, profile, placement):
    profile_digest = _require_fixture_profile(profile)
    _require_placement(placement)
    _require(type(accepted) is AcceptedTextSpawn)
    _require_placement(accepted.placement)
    _require(accepted.placement == placement and type(accepted.profile_digest) is str
             and accepted.profile_digest == profile_digest and _matches(accepted.spawn_digest, _DIGEST))
    _require(type(accepted.model) is str and accepted.model == profile.model
             and (accepted.effort is None or _valid_effort(accepted.effort, profile))
             and (accepted.max_output_tokens is None or _valid_output(accepted.max_output_tokens, profile)))
    try:
        _text(accepted.primary_append, _APPEND_LIMIT)
    except UnicodeError:
        raise AgentTextRefused(_REFUSAL) from None


def _require_startup_observation(observation, placement):
    _require(type(observation) is AgentTextStartupObservation and observation.before_user is True)
    observed = (observation.worker, observation.turn, observation.holder, observation.alias, observation.sdk_request_id)
    _require(all(type(value) is str for value in observed) and observed == astuple(placement))
    _require(_matches(observation.native_session, _UUID) and _matches(observation.native_request_id, _ID))


def validate_text_startup(accepted: AcceptedTextSpawn, *, profile: AgentTextProfile, placement: AgentTextPlacement,
                          observation: AgentTextStartupObservation) -> TextStartupEvidence:
    """Check both tool-off startup observations for the independently pinned fixture case."""
    try:
        _require_spawn(accepted, profile, placement)
        _require_startup_observation(observation, placement)
        initialize_reply, system_init = observation.initialize_reply, observation.system_init
    except AttributeError:
        raise AgentTextRefused(_REFUSAL) from None
    expected_reply = {"type": "control_response", "response": {
        "subtype": "success", "request_id": observation.native_request_id, "response": {
            "claude_code_version": profile.version, "models": [{"value": profile.model}], "commands": [], "agents": [],
        },
    }}
    expected_init = {
        "type": "system", "subtype": "init", "session_id": observation.native_session, "model": profile.model,
        "claude_code_version": profile.version, "permissionMode": "dontAsk", "tools": [], "mcp_servers": [], "plugins": [],
    }
    _require(_decode(initialize_reply) == expected_reply)
    _require(_decode(system_init) == expected_init)
    return TextStartupEvidence(placement, accepted.spawn_digest, sha256(initialize_reply).hexdigest(),
                               sha256(system_init).hexdigest())
