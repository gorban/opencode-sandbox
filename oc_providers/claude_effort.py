"""Ordered effort choices for exact Claude model IDs."""

from collections.abc import Mapping
from types import MappingProxyType


# https://code.claude.com/docs/en/model-config#adjust-effort-level
ORDERED_EFFORT_LEVELS = ("low", "medium", "high", "xhigh", "max")
_EFFORTS_4_6 = ("low", "medium", "high", "max")
VALID_EFFORT_LEVELS = frozenset(ORDERED_EFFORT_LEVELS)

CLAUDE_MODEL_EFFORTS: Mapping[str, tuple[str, ...]] = MappingProxyType({
    "claude-fable-5-2": ORDERED_EFFORT_LEVELS,
    "claude-fable-5-1": ORDERED_EFFORT_LEVELS,
    "claude-fable-5": ORDERED_EFFORT_LEVELS,
    "claude-opus-5-6": ORDERED_EFFORT_LEVELS,
    "claude-opus-5-5": ORDERED_EFFORT_LEVELS,
    "claude-opus-5": ORDERED_EFFORT_LEVELS,
    "claude-opus-4-8": ORDERED_EFFORT_LEVELS,
    "claude-opus-4-7": ORDERED_EFFORT_LEVELS,
    "claude-opus-4-6": _EFFORTS_4_6,
    "claude-sonnet-5-6": ORDERED_EFFORT_LEVELS,
    "claude-sonnet-5-5": ORDERED_EFFORT_LEVELS,
    "claude-sonnet-5": ORDERED_EFFORT_LEVELS,
    "claude-sonnet-4-6": _EFFORTS_4_6,
    "claude-haiku-5-5": ORDERED_EFFORT_LEVELS,
})


def format_effort_refusal(allowed: tuple[str, ...], model_name: str | None = None) -> str:
    if not allowed:
        return "No explicit Claude effort level is available. Choose Default."
    subject = "Claude effort levels" if model_name is None else f"effort levels for {model_name}"
    return f"Allowed {subject} are {', '.join(allowed)}."
