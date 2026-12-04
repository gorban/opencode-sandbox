"""Canonical launch intent for the protected ordinary-entry request."""

from collections.abc import Iterator
from dataclasses import dataclass
import json
from typing import NoReturn

from .catalog import LaunchRefusedError, parse_provider_filter
from .contracts import CliUiMode, ProviderIntegrityError


_MAX_WORDS = 3
_MAX_WORD_BYTES = 64
_MAX_RECORD_BYTES = 128
_VERSION = 1
_INTENT = "ordinary"
_FIELDS = ("version", "intent", "ui_mode", "provider_filter")
_UI_OPTIONS = {"--mini": "mini", "--no-mini": "full"}
_PROVIDER_OPTION = "--provider"


class OrdinaryEntryRefused(ProviderIntegrityError):
    def __init__(self):
        super().__init__("ordinary_entry_refused")


def _require(condition: bool) -> None:
    if not condition:
        raise OrdinaryEntryRefused()


def _valid_word(word: object) -> bool:
    return (
        type(word) is str
        and 0 < len(word) <= _MAX_WORD_BYTES
        and word.isascii()
        and word.isprintable()
    )


def _validate_selection(ui_mode: CliUiMode, provider_filter: str | None) -> None:
    _require(type(ui_mode) is str and ui_mode in ("default", "full", "mini"))
    if provider_filter is not None:
        _require(_valid_word(provider_filter))
        try:
            parse_provider_filter(provider_filter)
        except LaunchRefusedError:
            raise OrdinaryEntryRefused() from None


@dataclass(frozen=True, slots=True, repr=False)
class OrdinaryLaunchIntent:
    ui_mode: CliUiMode
    provider_filter: str | None

    def __post_init__(self):
        _validate_selection(self.ui_mode, self.provider_filter)

    def __repr__(self) -> str:
        return "OrdinaryLaunchIntent(<redacted>)"


def _provider_value(word: str, words: Iterator[str]) -> str:
    if word == _PROVIDER_OPTION:
        value = next(words, None)
        if value is None:
            raise OrdinaryEntryRefused()
        return value
    prefix = _PROVIDER_OPTION + "="
    _require(word.startswith(prefix))
    return word[len(prefix):]


def parse_ordinary_launch_args(argv: tuple[str, ...]) -> OrdinaryLaunchIntent:
    """Normalize the closed ordinary option set without resolving the request."""
    _require(type(argv) is tuple and len(argv) <= _MAX_WORDS)
    _require(all(_valid_word(word) for word in argv))
    mode = "default"
    provider = None
    words = iter(argv)
    for word in words:
        if word in _UI_OPTIONS:
            _require(mode == "default")
            mode = _UI_OPTIONS[word]
        else:
            _require(provider is None)
            provider = _provider_value(word, words)
    return OrdinaryLaunchIntent(mode, provider)


def encode_ordinary_launch_intent(intent: OrdinaryLaunchIntent) -> bytes:
    _require(type(intent) is OrdinaryLaunchIntent)
    try:
        mode, provider = intent.ui_mode, intent.provider_filter
    except AttributeError:
        raise OrdinaryEntryRefused() from None
    _validate_selection(mode, provider)
    body = dict(zip(_FIELDS, (_VERSION, _INTENT, mode, provider), strict=True))
    raw = json.dumps(body, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    _require(len(raw) <= _MAX_RECORD_BYTES)
    return raw


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    contents = dict(pairs)
    _require(len(contents) == len(pairs))
    return contents


def _reject_number(_value: str) -> NoReturn:
    raise OrdinaryEntryRefused()


def _decode_record(raw: bytes) -> dict[str, object]:
    _require(type(raw) is bytes and 0 < len(raw) <= _MAX_RECORD_BYTES and raw.isascii())
    try:
        record = json.loads(raw.decode("ascii"), object_pairs_hook=_unique_object,
                            parse_constant=_reject_number, parse_float=_reject_number)
    except ValueError:
        raise OrdinaryEntryRefused() from None
    _require(type(record) is dict and tuple(record) == _FIELDS)
    _require(type(record["version"]) is int and record["version"] == _VERSION)
    _require(type(record["intent"]) is str and record["intent"] == _INTENT)
    return record


def decode_ordinary_launch_intent(raw: bytes) -> OrdinaryLaunchIntent:
    """Decode bytes from one record already bounded by the owning transport."""
    record = _decode_record(raw)
    intent = OrdinaryLaunchIntent(record["ui_mode"], record["provider_filter"])
    _require(encode_ordinary_launch_intent(intent) == raw)
    return intent
