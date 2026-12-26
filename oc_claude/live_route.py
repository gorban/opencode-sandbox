"""Hardcoded closed gate for the live Claude route.

No configuration file, environment variable, or command-line option can open
this gate. Opening the live route requires a dedicated reviewed code change
that flips ``LIVE_ROUTE_OPEN`` to ``True`` only after every item listed in
``REQUIRED_CLOSED_GAPS_BEFORE_OPEN`` is closed and verified.
"""

from __future__ import annotations


LIVE_ROUTE_OPEN: bool = False

CLAUDE_UNAVAILABLE_MESSAGE: str = (
    "Claude is not available yet: sign-in and required protections are still missing."
)

REQUIRED_CLOSED_GAPS_BEFORE_OPEN: tuple[str, ...] = (
    "Interactive Claude sign-in/enrollment wiring for the host-held subscription route.",
    "Observed OpenCode 2.3.0 Claude Agent launch flags, environment constants, and initial NDJSON "
    "frames aligned with oc_claude/t2c_launch.py and oc_claude/t2c_protocol.py.",
    "Production wiring and review of all remaining Claude runtime protections (egress, accounting, "
    "holds, preflight, and session guards).",
)


class ClaudeLiveRouteClosedError(RuntimeError):
    """Fail-closed error raised whenever any live Claude path is entered while closed."""

    code: str = "claude_live_route_closed"


def is_live_route_open(*, allow_closed_live_route_for_testing: bool = False) -> bool:
    """Return True only when LIVE_ROUTE_OPEN is True with zero remaining open gaps, or in offline tests."""
    if allow_closed_live_route_for_testing is True:
        return True
    return LIVE_ROUTE_OPEN is True and not REQUIRED_CLOSED_GAPS_BEFORE_OPEN


def require_live_route_open(*, allow_closed_live_route_for_testing: bool = False) -> None:
    """Raise ClaudeLiveRouteClosedError unless the live Claude route is open."""
    if not is_live_route_open(allow_closed_live_route_for_testing=allow_closed_live_route_for_testing):
        raise ClaudeLiveRouteClosedError(CLAUDE_UNAVAILABLE_MESSAGE)
