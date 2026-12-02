"""Reconcile already attested held-musl timestamps on the guest MONOTONIC axis."""

from dataclasses import dataclass
import re
from typing import Literal

from held_musl_records import Backing, Interval, RecordError, _Clock


_MAX_SAMPLE_NS = 500_000  # R8 rejected windows this wide or wider.
_MAX_ERROR_NS = 1_000_000
_ROLES = frozenset(("sampler", "packet", "destination"))


@dataclass(frozen=True, slots=True)
class ClockScope:
    boot: str
    generation: str
    initial_time_ns: Backing


@dataclass(frozen=True, slots=True)
class ClockPins:
    scope: ClockScope
    max_span_ns: int
    packet_error_ns: int
    fast_mono_error_ns: int


@dataclass(frozen=True, slots=True)
class Participant:
    role: Literal["sampler", "packet", "destination"]
    time_ns: Backing
    monotonic_offset_ns: int
    boottime_offset_ns: int


@dataclass(frozen=True, slots=True)
class PairedSample:
    scope: ClockScope
    method: Literal["clock_gettime"]
    realtime_ns: int
    monotonic: Interval
    boottime: Interval
    participants: tuple[Participant, ...]


@dataclass(frozen=True, slots=True)
class CancelOnSet:
    scope: ClockScope
    method: Literal["realtime-abstime-cancel-on-set"]
    armed: Interval
    checked: Interval
    status: Literal["continuously-armed-and-clear"]


@dataclass(frozen=True, slots=True)
class OutsideElapsed:
    scope: ClockScope
    method: Literal["outside-boottime"]
    guest_before: Interval
    guest_after: Interval
    elapsed: Interval
    pause_detected: bool


@dataclass(frozen=True, slots=True)
class Timestamp:
    scope: ClockScope
    method: Literal["packet-software-realtime", "bpf-ktime-get-ns"]
    ns: int


def _require(condition: bool, reason: str) -> None:
    if not condition:
        raise RecordError(reason)


def _uint(value: object) -> bool:
    return type(value) is int and 0 <= value < 2**64


def _interval(value: object) -> bool:
    return (type(value) is Interval and _uint(value.lo_ns) and _uint(value.hi_ns)
            and value.lo_ns <= value.hi_ns)


def _bounded_interval(value: object) -> bool:
    return _interval(value) and value.hi_ns - value.lo_ns <= _MAX_ERROR_NS


def _label(value: object, expected: str) -> bool:
    return type(value) is str and value == expected


def _backing(value: object) -> bool:
    return (type(value) is Backing and _uint(value.dev) and _uint(value.ino)
            and value.ino > 0)


def _token(value: object) -> bool:
    return (type(value) is str and re.fullmatch(r"[0-9a-f]{32}", value) is not None
            and value != "0" * 32)


def _scope(actual: object, expected: ClockScope) -> None:
    _require(type(actual) is ClockScope and _token(actual.boot) and _token(actual.generation)
             and _backing(actual.initial_time_ns) and actual == expected, "CLOCK_SCOPE")


def _sample(sample: PairedSample, scope: ClockScope) -> None:
    _require(type(sample) is PairedSample, "CLOCK_SAMPLE")
    _scope(sample.scope, scope)
    _require(_label(sample.method, "clock_gettime") and _uint(sample.realtime_ns)
             and _interval(sample.monotonic) and _interval(sample.boottime), "CLOCK_SAMPLE")
    _require(sample.monotonic.hi_ns - sample.monotonic.lo_ns < _MAX_SAMPLE_NS
             and sample.boottime.hi_ns - sample.boottime.lo_ns < _MAX_SAMPLE_NS, "CLOCK_SAMPLE")
    _require(type(sample.participants) is tuple and len(sample.participants) == len(_ROLES),
             "CLOCK_SCOPE")
    for participant in sample.participants:
        _require(type(participant) is Participant and type(participant.role) is str
                 and _backing(participant.time_ns) and participant.time_ns == scope.initial_time_ns
                 and _uint(participant.monotonic_offset_ns) and participant.monotonic_offset_ns == 0
                 and _uint(participant.boottime_offset_ns) and participant.boottime_offset_ns == 0,
                 "CLOCK_SCOPE")
    _require({item.role for item in sample.participants} == _ROLES, "CLOCK_SCOPE")


def _witnesses(before: PairedSample, after: PairedSample, cancel: CancelOnSet,
               outside: OutsideElapsed, pins: ClockPins) -> None:
    _require(type(cancel) is CancelOnSet, "CLOCK_WATCHER")
    _scope(cancel.scope, pins.scope)
    _require(_label(cancel.method, "realtime-abstime-cancel-on-set")
             and _label(cancel.status, "continuously-armed-and-clear")
             and _bounded_interval(cancel.armed) and _bounded_interval(cancel.checked)
             and cancel.armed.before(before.monotonic) and after.monotonic.before(cancel.checked),
             "CLOCK_WATCHER")
    _require(type(outside) is OutsideElapsed, "CLOCK_OUTSIDE")
    _scope(outside.scope, pins.scope)
    _require(_label(outside.method, "outside-boottime") and outside.pause_detected is False
             and _interval(outside.guest_before) and outside.guest_before == before.monotonic
             and _interval(outside.guest_after) and outside.guest_after == after.monotonic
             and _bounded_interval(outside.elapsed) and outside.elapsed.lo_ns > 0, "CLOCK_OUTSIDE")
    guest_min = after.monotonic.lo_ns - before.monotonic.hi_ns
    guest_max = after.monotonic.hi_ns - before.monotonic.lo_ns
    # Compare the entire intervals, including the outside witness's own uncertainty.
    _require(max(outside.elapsed.hi_ns - guest_min, guest_max - outside.elapsed.lo_ns)
             <= _MAX_ERROR_NS, "CLOCK_OUTSIDE")


def _offset_bounds(before: Interval, after: Interval, first: Interval, last: Interval,
                   *, nonnegative: bool = False) -> tuple[int, int]:
    first_lo, first_hi = first.lo_ns - before.hi_ns, first.hi_ns - before.lo_ns
    last_lo, last_hi = last.lo_ns - after.hi_ns, last.hi_ns - after.lo_ns
    if nonnegative:
        first_lo, last_lo = max(0, first_lo), max(0, last_lo)
    _require(max(first_lo, last_lo) <= min(first_hi, last_hi), "CLOCK_DRIFT")
    lo, hi = min(first_lo, last_lo), max(first_hi, last_hi)
    _require(hi - lo <= _MAX_ERROR_NS, "CLOCK_DRIFT")
    return lo, hi


def reconcile(pins: ClockPins, before: PairedSample, after: PairedSample,
              cancel: CancelOnSet, outside: OutsideElapsed,
              ordered: tuple[Timestamp, ...]) -> tuple[Interval, ...]:
    """Bound timestamps in asserted order without deriving phase or attempt identity."""
    _require(type(pins) is ClockPins, "CLOCK_PINS")
    _scope(pins.scope, pins.scope)
    _require(_uint(pins.max_span_ns) and pins.max_span_ns > 0
             and _uint(pins.packet_error_ns) and _uint(pins.fast_mono_error_ns)
             and max(pins.packet_error_ns, pins.fast_mono_error_ns) <= _MAX_ERROR_NS // 2, "CLOCK_PINS")
    _sample(before, pins.scope)
    _sample(after, pins.scope)
    _require(before.monotonic.before(after.monotonic) and before.boottime.before(after.boottime)
             and before.realtime_ns < after.realtime_ns
             and after.monotonic.hi_ns - before.monotonic.lo_ns <= pins.max_span_ns, "CLOCK_WINDOW")
    _witnesses(before, after, cancel, outside, pins)
    offset_lo, offset_hi = _offset_bounds(
        before.monotonic, after.monotonic,
        Interval(before.realtime_ns, before.realtime_ns), Interval(after.realtime_ns, after.realtime_ns),
    )
    _offset_bounds(before.monotonic, after.monotonic, before.boottime, after.boottime, nonnegative=True)

    _require(type(ordered) is tuple and bool(ordered), "CLOCK_TIMESTAMP")
    clock = _Clock(before.monotonic.hi_ns + 1, after.monotonic.lo_ns)
    result = []
    for event in ordered:
        _require(type(event) is Timestamp and _uint(event.ns), "CLOCK_TIMESTAMP")
        _scope(event.scope, pins.scope)
        if _label(event.method, "packet-software-realtime"):
            error = pins.packet_error_ns
            _require(before.realtime_ns < event.ns - error <= event.ns + error < after.realtime_ns,
                     "CLOCK_WINDOW")
            at = Interval(event.ns - error - offset_hi, event.ns + error - offset_lo)
        else:
            _require(_label(event.method, "bpf-ktime-get-ns"), "CLOCK_TIMESTAMP")
            error = pins.fast_mono_error_ns
            at = Interval(event.ns - error, event.ns + error)
        clock.interval(at)
        _require(not result or result[-1].before(at), "ORDER")
        result.append(at)
    return tuple(result)
