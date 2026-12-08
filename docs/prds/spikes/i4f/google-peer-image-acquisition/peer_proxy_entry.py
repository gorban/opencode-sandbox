"""Dedicated guest CONNECT process for the reviewed acquisition supervisor.

Invoke once with PLAN_SHA256 GENERATION deny|pull and supply the original
plan bytes through a private, blocking stdin pipe followed by EOF. Stdout is
a private pipe for canonical readiness and terminal outcome records. The
supervisor owns pipe/process identity, startup and hard-stop deadlines,
account and cgroup custody, and firewall enforcement. A receipt requires both
complete records and process exit zero.

The reviewed launcher pins absolute Python and script paths, uses -EBsS, and
verifies a closed root-owned source directory without pyc files before launch.
"""

import json
import re
import sys
from typing import BinaryIO

from peer_acquisition_plan import _MAX_PLAN_SIZE, _SHA256, load_plan
from peer_guest_identity import require_unprivileged_uid
from peer_origin_server import LOOPBACK_ADDRESS, ServeOutcome, serve_loopback


_SCHEMA = "google-peer-proxy-process-v1"
_GENERATION = re.compile(r"[a-zA-Z0-9_-]{1,64}")
_PURPOSE_LIMITS = {"deny": (1, 1), "pull": (4, 64)}
_MAX_RECORD_BYTES = 512
_OUTCOME_FIELDS = (
    "accepted", "authorized_clean", "policy_denied", "operational_failure",
    "endpoint_rejected", "parent_stopped",
)


def _write_record(sink: BinaryIO, record: dict) -> None:
    raw = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
    if len(raw) > _MAX_RECORD_BYTES or sink.write(raw) != len(raw):
        raise ValueError("Proxy process could not write its bounded record")
    sink.flush()


def _outcome_record(outcome: ServeOutcome, maximum: int) -> dict:
    if type(outcome) is not ServeOutcome:
        raise ValueError("Missing closed proxy outcome")
    counts = {field: getattr(outcome, field) for field in _OUTCOME_FIELDS}
    if (any(type(count) is not int or not 0 <= count <= maximum for count in counts.values())
            or counts["accepted"] != sum(counts[field] for field in _OUTCOME_FIELDS[1:])):
        raise ValueError("Proxy outcome counts did not reconcile")
    return counts


def _serve_once(argv: list[str], source: BinaryIO, sink: BinaryIO) -> None:
    if len(argv) != 3:
        raise ValueError("Expected exact proxy process arguments")
    plan_sha256, generation, purpose = argv
    if (_SHA256.fullmatch(plan_sha256) is None
            or _GENERATION.fullmatch(generation) is None or purpose not in _PURPOSE_LIMITS):
        raise ValueError("Invalid proxy process arguments")
    raw = source.read(_MAX_PLAN_SIZE + 1)
    if type(raw) is not bytes or not 1 <= len(raw) <= _MAX_PLAN_SIZE or source.read(1) != b"":
        raise ValueError("Expected one bounded plan payload followed by EOF")
    plan = load_plan(raw, plan_sha256)
    require_unprivileged_uid(plan.proxy_uid)
    if plan.proxy_address != LOOPBACK_ADDRESS:
        raise ValueError("Proxy runtime endpoint differs from its plan")

    envelope = {
        "schema": _SCHEMA, "generation": generation,
        "plan_sha256": plan.sha256, "purpose": purpose,
    }
    ready_sent = False

    def ready():
        nonlocal ready_sent
        if ready_sent:
            raise ValueError("Repeated proxy readiness")
        _write_record(sink, {
            **envelope, "event": "ready", "address": plan.proxy_address,
            "port": plan.proxy_port, "proxy_uid": plan.proxy_uid,
        })
        ready_sent = True

    workers, maximum = _PURPOSE_LIMITS[purpose]
    outcome = serve_loopback(plan.proxy_address, plan.proxy_port, plan.origins,
                             max_workers=workers, max_accepted=maximum, on_ready=ready)
    if not ready_sent:
        raise ValueError("Proxy retired without completing listener readiness")
    _write_record(sink, {
        **envelope, "event": "outcome", "outcome": _outcome_record(outcome, maximum),
    })


def main(argv: list[str], source: BinaryIO, sink: BinaryIO) -> int:
    """Return a process exit status and keep private diagnostics off stdio."""
    try:
        _serve_once(argv, source, sink)
    except KeyboardInterrupt:
        return 130
    except (Exception, SystemExit):
        return 1
    return 0


if __name__ == "__main__":
    stdout = sys.stdout.buffer
    # Leave no buffered record for the interpreter to retry after a pipe error.
    raise SystemExit(main(sys.argv[1:], sys.stdin.buffer, getattr(stdout, "raw", stdout)))
