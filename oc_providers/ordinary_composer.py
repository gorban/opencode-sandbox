"""Host-private prompt custody after a protected ordinary selection."""

from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum, auto
from hashlib import sha256
from os import getpid
import re
from threading import current_thread

from .catalog import DiscoveryRow
from .contracts import ProviderIntegrityError
from .ordinary_discovery_config import StockDiscoveryConfig, _check_row
from .ordinary_selected_route import HeldOrdinaryDiscovery, OrdinarySelection, _resolve_ordinary_row
from .prepared_route import _digest, _opaque_id


_MAX_PROMPT_BYTES = 512
_CLOCK_BOOTTIME = "CLOCK_BOOTTIME"
_BIDI_CONTROLS = frozenset((0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A)))
_FORBIDDEN = _BIDI_CONTROLS.union(range(0x20), range(0x7F, 0xA0), (0x2028, 0x2029))
_ROUTE_SEPARATOR = b" | "
_ROUTE_LINE = re.compile(rb"[\x20-\x7e]{1,200}\Z")


class _ComposerRefused(ProviderIntegrityError):
    def __init__(self):
        super().__init__("ordinary_composer_refused")


class _EditRefused(ProviderIntegrityError):
    def __init__(self):
        super().__init__("ordinary_composer_edit_refused")


def _require(condition: bool) -> None:
    if not condition:
        raise _ComposerRefused() from None


@dataclass(frozen=True, slots=True, repr=False)
class _BootMoment:
    nanoseconds: int
    boot_id: str
    resume_epoch: str
    domain: str = _CLOCK_BOOTTIME


@dataclass(frozen=True, slots=True, repr=False)
class _Pins:
    proposal_epoch: str
    seat: str
    input_epoch: str
    endpoint: str
    initial_render_generation: int
    cutoff: _BootMoment


@dataclass(frozen=True, slots=True, repr=False)
class _Observation:
    selection: OrdinarySelection
    pins: _Pins
    moment: _BootMoment


@dataclass(frozen=True, slots=True, repr=False)
class _Opening:
    observation: _Observation


@dataclass(frozen=True, slots=True, repr=False)
class _DisplayAck:
    observation: _Observation
    render_generation: int
    digest: str
    route_sha256: str


@dataclass(frozen=True, slots=True, repr=False)
class _DraftAck:
    observation: _Observation
    render_generation: int
    revision: int
    digest: str
    route_sha256: str


@dataclass(frozen=True, slots=True, repr=False)
class _Replace:
    observation: _Observation
    revision: int
    data: bytes


@dataclass(frozen=True, slots=True, repr=False)
class _Paste:
    observation: _Observation
    revision: int
    index: int
    data: bytes


@dataclass(frozen=True, slots=True, repr=False)
class _Enter:
    observation: _Observation
    render_generation: int
    revision: int
    digest: str
    route_sha256: str


@dataclass(frozen=True, slots=True, repr=False)
class _DraftRender:
    prompt: bytes
    revision: int
    digest: str


@dataclass(frozen=True, slots=True, repr=False)
class _Display:
    selection: OrdinarySelection
    row: DiscoveryRow
    render_generation: int
    draft: _DraftRender
    route_line: bytes


@dataclass(frozen=True, slots=True, repr=False)
class _Submission:
    selection: OrdinarySelection
    row: DiscoveryRow
    route_sha256: str
    pins: _Pins
    draft: _DraftRender
    displayed_at: _BootMoment
    draft_displayed_at: _BootMoment
    render_generation: int
    submitted_at: _BootMoment


def _route_line(row: DiscoveryRow) -> bytes:
    """Return the exact first composer line that names the route the user confirms."""
    _check_row(row)
    target = row.target
    parts = (target.kind, target.label, target.model, f"credit={row.credit.value}", f"overage={row.overage.value}")
    line = _ROUTE_SEPARATOR.join(part.encode("ascii") for part in parts)
    _require(_ROUTE_LINE.fullmatch(line) is not None)
    return line


def _route_digest(row: DiscoveryRow) -> str:
    return sha256(_route_line(row)).hexdigest()


def _check_submission_route(submission: _Submission) -> None:
    """Require that a submission confirms the route the composer displayed for its row."""
    _require(type(submission.route_sha256) is str and _digest(submission.route_sha256)
             and submission.route_sha256 == _route_digest(submission.row))


def _valid_moment(moment: object) -> bool:
    return (
        type(moment) is _BootMoment
        and type(moment.nanoseconds) is int
        and moment.nanoseconds >= 0
        and type(moment.domain) is str
        and moment.domain == _CLOCK_BOOTTIME
        and _opaque_id(moment.boot_id)
        and _opaque_id(moment.resume_epoch)
    )


def _time_in_scope(moment: _BootMoment, cutoff: _BootMoment) -> int:
    _require(_valid_moment(moment))
    _require((moment.boot_id, moment.resume_epoch) == (cutoff.boot_id, cutoff.resume_epoch))
    _require(moment.nanoseconds < cutoff.nanoseconds)
    return moment.nanoseconds


def _observed_time(observation: _Observation, selection: OrdinarySelection, pins: _Pins) -> int:
    _require(type(observation) is _Observation)
    _require(observation.selection is selection and observation.pins is pins)
    return _time_in_scope(observation.moment, pins.cutoff)


def _check_pins(pins: _Pins) -> None:
    _require(type(pins) is _Pins)
    _require(
        all(_opaque_id(value) for value in (pins.proposal_epoch, pins.seat, pins.input_epoch, pins.endpoint))
        and type(pins.initial_render_generation) is int
        and pins.initial_render_generation >= 0
        and _valid_moment(pins.cutoff)
    )


def _literal(data: bytes) -> str:
    if type(data) is not bytes or len(data) > _MAX_PROMPT_BYTES:
        raise _EditRefused()
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise _EditRefused() from None
    if any(ord(char) in _FORBIDDEN for char in text):
        raise _EditRefused()
    return text


def _new_draft(previous: _DraftRender, event: _Replace | _Paste) -> _DraftRender:
    _require(type(event.revision) is int and event.revision == previous.revision)
    text = _literal(event.data)
    if type(event) is _Paste:
        draft = previous.prompt.decode("utf-8")
        if type(event.index) is not int or not 0 <= event.index <= len(draft):
            raise _EditRefused()
        text = draft[:event.index] + text + draft[event.index:]
    prompt = text.encode("utf-8")
    if len(prompt) > _MAX_PROMPT_BYTES:
        raise _EditRefused()
    return _DraftRender(prompt, previous.revision + 1, sha256(prompt).hexdigest())


_OpeningCheck = Callable[[_Opening, OrdinarySelection, _Pins], _BootMoment]
_CurrentCheck = Callable[[OrdinarySelection, _Pins], _BootMoment]


class _Owner:
    """One opening attempt, with callbacks under the trusted parent's lifecycle fence."""

    def __init__(self, *, consume_opening: _OpeningCheck, require_current: _CurrentCheck):
        _require(callable(consume_opening) and callable(require_current))
        self._consume_opening = consume_opening
        self._require_current = require_current
        self._pid = getpid()
        self._thread = current_thread()
        self._opening_attempted = False
        self._active = False
        self._reentered = False

    def _same_owner(self) -> bool:
        return getpid() == self._pid and current_thread() is self._thread

    def _require_owner(self) -> None:
        _require(self._same_owner())

    @contextmanager
    def _operation(self):
        self._require_owner()
        if self._active:
            self._reentered = True
            raise _ComposerRefused()
        self._active = True
        self._reentered = False
        try:
            yield
        except _EditRefused:
            self._require_owner()
            _require(not self._reentered)
            raise
        else:
            self._require_owner()
            _require(not self._reentered)
        finally:
            if self._same_owner():
                self._active = False  # A forked child cannot release the creator's operation.

    def _call(self, callback, *values) -> _BootMoment:
        self._require_owner()
        try:
            moment = callback(*values)
        except Exception:
            raise _ComposerRefused() from None
        self._require_owner()
        _require(not self._reentered)
        return moment

    def consume_opening(self, opening: _Opening, *, selection: OrdinarySelection, pins: _Pins) -> _BootMoment:
        self._require_owner()
        _require(not self._opening_attempted)
        self._opening_attempted = True
        return self._call(self._consume_opening, opening, selection, pins)

    def require_current(self, selection: OrdinarySelection, pins: _Pins) -> _BootMoment:
        self._require_owner()
        return self._call(self._require_current, selection, pins)


class _State(Enum):
    PENDING_DISPLAY = auto()
    ARMED = auto()
    PENDING_DRAFT_RENDER = auto()
    SUBMITTED = auto()
    CLOSED = auto()


class _Composer:
    def __init__(self, owner, pins, selection, row, route_line: bytes, opened: int, current: int):
        self._owner = owner
        self._pins = pins
        self._selection = selection
        self._row = row
        self._route_line = route_line
        self._route_sha256 = sha256(self._route_line).hexdigest()
        self._state = _State.PENDING_DISPLAY
        self._display_offered = False
        self._render_generation = pins.initial_render_generation
        self._draft = _DraftRender(b"", 0, sha256(b"").hexdigest())
        self._event_floor = opened
        self._last_current = current
        self._displayed_at = None
        self._draft_displayed_at = None
        self._submission = None

    def _discard(self) -> None:
        self._state = _State.CLOSED
        self._draft = None
        self._submission = None

    @contextmanager
    def _operation(self, owner: _Owner):
        self._owner._require_owner()
        try:
            with self._owner._operation():
                _require(owner is self._owner and self._state is not _State.CLOSED)
                yield
                self._owner._require_owner()
        except _EditRefused:
            self._owner._require_owner()
            raise
        except Exception:
            if self._owner._same_owner():
                self._discard()  # Only the creator may retire this edit.
            raise _ComposerRefused() from None
        except BaseException:
            if self._owner._same_owner():
                self._discard()  # Preserve the creator's state in a forked child.
            raise

    def _current(self) -> int:
        now = self._owner.require_current(self._selection, self._pins)
        timestamp = _time_in_scope(now, self._pins.cutoff)
        _require(timestamp >= self._last_current)
        self._last_current = timestamp
        return timestamp

    def _observe(self, observation: _Observation, *, after: int = -1) -> None:
        timestamp = _observed_time(observation, self._selection, self._pins)
        _require(timestamp > max(self._event_floor, after))
        _require(timestamp <= self._current())
        self._event_floor = timestamp

    def _arm_visible_draft(self, moment: _BootMoment, generation: int) -> None:
        # Input must follow the owner's currentness check that reopens delivery.
        self._event_floor = self._last_current
        self._draft_displayed_at = moment
        self._render_generation = generation
        self._state = _State.ARMED

    def display(self, owner: _Owner) -> _Display:
        with self._operation(owner):
            _require(self._state is _State.PENDING_DISPLAY and not self._display_offered)
            self._current()
            self._display_offered = True
            return _Display(self._selection, self._row, self._render_generation, self._draft, self._route_line)

    def arm(self, owner: _Owner, ack: _DisplayAck) -> None:
        with self._operation(owner):
            _require(self._state is _State.PENDING_DISPLAY and self._display_offered)
            _require(type(ack) is _DisplayAck and type(ack.render_generation) is int and type(ack.digest) is str)
            self._match_route(ack.route_sha256)
            _require((ack.render_generation, ack.digest) == (self._render_generation, self._draft.digest))
            self._observe(ack.observation, after=self._last_current)
            self._displayed_at = ack.observation.moment
            self._arm_visible_draft(self._displayed_at, ack.render_generation)

    def edit(self, owner: _Owner, event: _Replace | _Paste) -> _DraftRender:
        with self._operation(owner):
            _require(self._state is _State.ARMED and type(event) in (_Replace, _Paste))
            self._observe(event.observation)
            self._draft = _new_draft(self._draft, event)
            self._state = _State.PENDING_DRAFT_RENDER
            return self._draft

    def _match_route(self, route_sha256: str) -> None:
        _require(type(route_sha256) is str and route_sha256 == self._route_sha256)

    def _match_draft(self, revision: int, digest: str) -> None:
        _require(type(revision) is int and type(digest) is str)
        _require((revision, digest) == (self._draft.revision, self._draft.digest))

    def ack_draft(self, owner: _Owner, ack: _DraftAck) -> None:
        with self._operation(owner):
            _require(self._state is _State.PENDING_DRAFT_RENDER and type(ack) is _DraftAck)
            self._match_route(ack.route_sha256)
            _require(type(ack.render_generation) is int and ack.render_generation > self._render_generation)
            self._match_draft(ack.revision, ack.digest)
            self._observe(ack.observation, after=self._last_current)
            self._arm_visible_draft(ack.observation.moment, ack.render_generation)

    def enter(self, owner: _Owner, event: _Enter) -> None:
        with self._operation(owner):
            _require(self._state is _State.ARMED and type(event) is _Enter)
            self._match_route(event.route_sha256)
            _require(type(event.render_generation) is int and event.render_generation == self._render_generation)
            self._match_draft(event.revision, event.digest)
            self._observe(event.observation)
            if not self._draft.prompt:
                raise _EditRefused()
            self._submission = _Submission(
                self._selection, self._row, self._route_sha256, self._pins, self._draft,
                self._displayed_at, self._draft_displayed_at, self._render_generation, event.observation.moment,
            )
            self._draft = None
            self._state = _State.SUBMITTED

    def take_submission(self, owner: _Owner) -> _Submission:
        with self._operation(owner):
            _require(self._state is _State.SUBMITTED)
            self._current()
            submission = self._submission
            self._discard()
            return submission

    def close(self, owner: _Owner) -> None:
        self._owner._require_owner()
        if self._state is _State.CLOSED:
            _require(owner is self._owner)
            return
        with self._operation(owner):
            self._discard()


def _open_composer(
    collected: StockDiscoveryConfig,
    *,
    held: HeldOrdinaryDiscovery,
    selection: OrdinarySelection,
    owner: _Owner,
    pins: _Pins,
    opening: _Opening,
) -> _Composer:
    try:
        _require(type(owner) is _Owner and type(opening) is _Opening)
        with owner._operation():
            _check_pins(pins)
            row = _resolve_ordinary_row(collected, held=held, selection=selection)
            route_line = _route_line(row)
            opened = _observed_time(opening.observation, selection, pins)
            now = owner.consume_opening(opening, selection=selection, pins=pins)
            current = _time_in_scope(now, pins.cutoff)
            _require(opened <= current)
            return _Composer(owner, pins, selection, row, route_line, opened, current)
    except Exception:
        raise _ComposerRefused() from None
