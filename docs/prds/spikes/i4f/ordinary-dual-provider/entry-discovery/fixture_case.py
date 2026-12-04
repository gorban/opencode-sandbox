"""Fixture-only ownership and publication for one inert discovery result."""

from dataclasses import dataclass
from enum import Enum, auto
from threading import Lock, current_thread
import time

from oc_providers.catalog import DiscoveryCatalog
from oc_providers.ordinary_discovery_config import StockDiscoveryConfig
from oc_providers.ordinary_entry_codec import OrdinaryLaunchIntent, parse_ordinary_launch_args
from oc_providers.prepared_route import _opaque_id


class FixtureRefused(RuntimeError):
    def __init__(self):
        super().__init__("ordinary discovery rehearsal refused")


class ScenarioRefused(FixtureRefused):
    """The exact negative control reached the intended fail-closed boundary."""


@dataclass(frozen=True, slots=True, repr=False)
class LaunchAttestation:
    attempt: str
    connection: str
    seat: str
    workspace: str
    continuity: str
    mode: str
    intent: OrdinaryLaunchIntent
    cutoff_ns: int


@dataclass(frozen=True, slots=True, repr=False)
class CaseInputs:
    expected: LaunchAttestation
    witness: LaunchAttestation
    approved_argv: tuple[str, ...]
    invoked_argv: tuple[str, ...]
    attended: bool
    continuous: bool
    cancel_before_publication: bool


@dataclass(frozen=True, slots=True, repr=False)
class RetirementObservation:
    attestation: LaunchAttestation
    read_closed: bool
    admission_reaped: bool
    channel_closed: bool
    peer_reaped: bool
    endpoint_retired: bool


class _Phase(Enum):
    WAITING = auto()
    READING = auto()
    RETIRING = auto()
    RETIRED = auto()
    CLOSED = auto()


def _require(condition):
    if not condition:
        raise FixtureRefused()


def _validate_attestation(attestation):
    _require(type(attestation) is LaunchAttestation and type(attestation.intent) is OrdinaryLaunchIntent)
    OrdinaryLaunchIntent.__post_init__(attestation.intent)
    _require(all(_opaque_id(value) for value in (
        attestation.attempt, attestation.connection, attestation.seat, attestation.workspace,
        attestation.continuity,
    )))
    _require(type(attestation.mode) is str and attestation.mode in ("full", "mini"))
    _require(attestation.intent.ui_mode in ("default", attestation.mode))
    _require(type(attestation.cutoff_ns) is int and attestation.cutoff_ns > 0)


class DiscoveryCase:
    """A fixture controller's one-shot state. The actual issuer has its own authority."""

    def __init__(self, expected: LaunchAttestation):
        _validate_attestation(expected)
        self._expected = expected
        self._owner = current_thread()
        self._fence = Lock()
        self._phase = _Phase.WAITING
        self._publication_attempted = False
        self._private_result = None

    def _require_owner(self):
        _require(current_thread() is self._owner)

    def _require_current(self):
        now = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        _require(type(now) is int and 0 < now < self._expected.cutoff_ns)

    def claim(
        self,
        received: OrdinaryLaunchIntent,
        witnessed: LaunchAttestation,
        *,
        attended: bool,
        continuous: bool,
    ):
        """Consume the independent synthetic attestation before any loan exists."""
        self._require_owner()
        with self._fence:
            try:
                _require(self._phase is _Phase.WAITING and type(attended) is bool and type(continuous) is bool)
                _validate_attestation(witnessed)
                _require(type(received) is OrdinaryLaunchIntent)
                OrdinaryLaunchIntent.__post_init__(received)
                _require(received == self._expected.intent)
                self._require_current()
                if not attended or not continuous or witnessed != self._expected:
                    raise ScenarioRefused()
            except BaseException:
                self._phase = _Phase.CLOSED
                raise
            self._phase = _Phase.READING

    def invalidate(self):
        """Record cancellation, observed peer loss, or continuity failure at the same fence."""
        with self._fence:
            self._phase = _Phase.CLOSED

    def begin_retirement(self, *, last_peer_check: bool):
        self._require_owner()
        with self._fence:
            if self._phase is not _Phase.READING or last_peer_check is not True:
                self._phase = _Phase.CLOSED
                raise FixtureRefused()
            self._phase = _Phase.RETIRING

    def record_retirement(self, observation: RetirementObservation):
        self._require_owner()
        with self._fence:
            try:
                _require(self._phase is _Phase.RETIRING and type(observation) is RetirementObservation)
                _validate_attestation(observation.attestation)
                _require(observation.attestation == self._expected and all(value is True for value in (
                    observation.read_closed, observation.admission_reaped, observation.channel_closed,
                    observation.peer_reaped, observation.endpoint_retired,
                )))
            except BaseException:
                self._phase = _Phase.CLOSED
                raise
            self._phase = _Phase.RETIRED

    def publish(self, result: StockDiscoveryConfig, witnessed: LaunchAttestation):
        """Publish once to the private in-memory sink after all retirement boundaries."""
        self._require_owner()
        _require(not self._publication_attempted)
        self._publication_attempted = True
        # Keep anything but the final comparisons out of the short owner fence.
        _validate_attestation(witnessed)
        _require(type(result) is StockDiscoveryConfig and type(result.config_bytes) is bytes
                 and bool(result.config_bytes) and type(result.catalog) is DiscoveryCatalog)
        acquired = False
        try:
            acquired = self._fence.acquire(blocking=False)
            _require(acquired and self._phase is _Phase.RETIRED and witnessed == self._expected)
            self._require_current()
            self._private_result = result
        finally:
            if acquired:
                self._phase = _Phase.CLOSED
                self._fence.release()

    @property
    def private_result(self):
        self._require_owner()
        return self._private_result


def approved_intent(argv, *, mode, directory):
    """Prepare the exact internal intent from the fixture's independent prior inputs."""
    intent = parse_ordinary_launch_args(argv)
    _require(type(mode) is str and mode in ("full", "mini") and intent.ui_mode in ("default", mode))
    raw = {
        "instance": "default",
        "cwd": "construct",
        "provider_filter": intent.provider_filter or "",
        "cli_ui_mode": intent.ui_mode,
        "workspace_mode": "automatic",
        "caller_cwd": str(directory),
        "lifecycle_dir": str(directory / "lifecycle"),
        "sandbox": str(directory / "sandbox"),
        "worktree_repo": "",
        "worktree_branch": "",
    }
    return intent, raw
