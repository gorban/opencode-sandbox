"""Entry inside the owned PID namespace. Results stay inside the fixture."""

import os
import sys

sys.path[:0] = [
    "/fixture/source/docs/prds/spikes/i4f/ordinary-dual-provider/entry-discovery",
    "/fixture/source",
]

from fixture_case import FixtureRefused, ScenarioRefused
from fixture_client import BOOTSTRAP
from fixture_controller import run_case
from fixture_peer import fd_layout, remaining
from fixture_protocol import CASE_FAILED, EXPECTED_REFUSAL, MAX_RELEASE, PASS, SETUP_FAILED, decode_release
from fixture_scope import require_command_scope
from oc_providers.ordinary_discovery_config import StockDiscoveryConfig

_GATE = 3


def _read_release():
    raw = bytearray()
    while len(raw) <= MAX_RELEASE:
        chunk = os.read(_GATE, MAX_RELEASE + 1 - len(raw))
        if not chunk:
            return decode_release(bytes(raw))
        raw.extend(chunk)
    raise FixtureRefused()


def main():
    if os.getpid() != 1 or fd_layout() != {0, 1, 2, _GATE}:
        return SETUP_FAILED
    try:
        try:
            inputs, scope, bootstrap, expected_exit = _read_release()
        finally:
            os.close(_GATE)
        remaining(inputs.expected.cutoff_ns)
        with BOOTSTRAP.open("rb") as source:
            if source.read(len(bootstrap) + 1) != bootstrap:
                raise FixtureRefused()
        require_command_scope(scope)
    except Exception:
        return SETUP_FAILED

    try:
        result = run_case(inputs, scope)
    except ScenarioRefused:
        return EXPECTED_REFUSAL if expected_exit == EXPECTED_REFUSAL else CASE_FAILED
    except Exception:
        return CASE_FAILED
    return PASS if expected_exit == PASS and type(result) is StockDiscoveryConfig else CASE_FAILED


if __name__ == "__main__":
    sys.exit(main())
