"""The bounded private envelope for releasing the exact fixture PID 1."""

import json
from dataclasses import replace
import time

from fixture_case import CaseInputs, FixtureRefused, LaunchAttestation, _validate_attestation
from fixture_scope import ScopePins, _NAMES
from oc_providers.ordinary_entry_codec import encode_ordinary_launch_intent, parse_ordinary_launch_args

MAX_RELEASE = 2048
MAX_CASE_NS = 20_000_000_000
PASS = 0
EXPECTED_REFUSAL = 76
CASE_FAILED = 78
SETUP_FAILED = 125

_GOOD_CASES = {"full": (), "mini": ("--mini",), "scoped": ("--provider", "google/personal")}
_BAD_CASES = ("crossed", "mismatched", "unattended", "no-continuity", "cancel")


def require_case_budget(cutoff_ns):
    now = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    if type(cutoff_ns) is not int or not 0 < now < cutoff_ns <= now + MAX_CASE_NS:
        raise FixtureRefused()


def _canonical(record):
    return json.dumps(record, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def make_case(name, attempt, cutoff_ns):
    if type(name) is not str or name not in (*_GOOD_CASES, *_BAD_CASES):
        raise FixtureRefused()
    approved = _GOOD_CASES.get(name, ())
    invoked = ("--mini",) if name == "mismatched" else approved
    intent = parse_ordinary_launch_args(approved)
    mode = "mini" if name == "mini" else "full"
    expected = LaunchAttestation(
        attempt, "fixture-ingress", "fixture-seat", "fixture-workspace", "fixture-continuity",
        mode, intent, cutoff_ns,
    )
    _validate_attestation(expected)
    witness = replace(expected, attempt="fixture-crossed") if name == "crossed" else expected
    _validate_attestation(witness)
    lease = CaseInputs(expected, witness, approved, invoked, name != "unattended",
                       name != "no-continuity", name == "cancel")
    bootstrap = _canonical({
        "attempt": attempt,
        "cutoff_ns": cutoff_ns,
        "intent": encode_ordinary_launch_intent(intent).decode("ascii"),
    })
    expected_exit = PASS if name in _GOOD_CASES else EXPECTED_REFUSAL
    return lease, bootstrap, expected_exit


def encode_release(case, attempt, cutoff_ns, scope):
    make_case(case, attempt, cutoff_ns)
    return _canonical((case, attempt, cutoff_ns, scope.outside_namespaces,
                       scope.controller_namespaces, scope.libexec_device, scope.libexec_inode))


def _namespace_pairs(fields):
    if type(fields) is not list:
        raise FixtureRefused()
    pairs = tuple((name, inode) for name, inode in fields)
    if tuple(name for name, _ in pairs) != _NAMES or any(type(inode) is not int or inode <= 0 for _, inode in pairs):
        raise FixtureRefused()
    return pairs


def decode_release(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_RELEASE or not raw.isascii():
        raise FixtureRefused()
    try:
        case, attempt, cutoff, outside, inside, device, inode = json.loads(raw)
        inputs, bootstrap, expected_exit = make_case(case, attempt, cutoff)
        if type(device) is not int or device < 0 or type(inode) is not int or inode <= 0:
            raise FixtureRefused()
        scope = ScopePins(_namespace_pairs(outside), _namespace_pairs(inside), device, inode)
        if encode_release(case, attempt, cutoff, scope) != raw:
            raise FixtureRefused()
    except Exception:
        raise FixtureRefused() from None
    return inputs, scope, bootstrap, expected_exit
