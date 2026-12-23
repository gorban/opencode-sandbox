"""Offline config and picker observations for the synthetic fake pair."""

from dataclasses import dataclass, replace
from hashlib import sha256
import json
import re
from typing import TYPE_CHECKING
import unicodedata

if TYPE_CHECKING:
    from oc_providers.catalog import DiscoveryBilling
    from oc_providers.worker_handoff import WorkerHandoffBinding
    from submit_witness import ClockSample, ClockScope, FlowObservation, RealtimeInterval, SubmitWrite


COLUMNS, LINES = 155, 46
MINI_END = 153
DISCOVERY_PORT, CAPTURE_PORT = 8421, 8401
CAPTURE_SENTINEL = "stock-fake-pair-only"
MODEL = "gpt-fixture"
_HEADER = re.compile(r"(?P<indent> +)Select model(?: (?P<count>[1-9]\d*(?:/[1-9]\d*)?))? {2,}esc", re.ASCII)
_FULL_FOOTER = "View all integrations ctrl+a  Favorite ctrl+f"


class PickerRefused(ValueError):
    """The recorded screen does not establish a scoped picker observation."""


@dataclass(frozen=True)
class Route:
    provider_id: str
    model_id: str
    label: str
    provider_name: str

    @property
    def scoped_model(self):
        return f"{self.provider_id}/{self.model_id}"


CATALOG = tuple(
    Route(f"{kind}--{instance}", MODEL, f"{MODEL} - {kind}/{instance} [synthetic subscription]",
          f"{kind}/{instance}")
    for kind, instance in (("openai", "personal"), ("google", "personal"), ("google", "work"))
)


def discovery_config(case="ordinary"):
    """Return exact keyless config bytes and the catalog represented by them."""
    routes = CATALOG
    default = routes[0].scoped_model
    if case == "collision":
        routes = (*routes[:2], replace(routes[2], label=routes[1].label))
    elif case == "unavailable-default":
        default = f"openai--offline/{MODEL}"
    elif case == "stale-selection":
        routes = routes[:2]
    elif case == "three-provider":
        model = "shared-fixture"
        routes = tuple(
            Route(f"{kind}--{instance}", model,
                  f"{model} - {kind}/{instance} [synthetic subscription]", f"{kind}/{instance}")
            for kind, instance in (
                ("openai", "personal"), ("google", "personal"), ("google", "work"), ("claude", "personal"),
            )
        )
        default = routes[0].scoped_model
    elif case != "ordinary":
        raise ValueError("Unknown synthetic discovery case")
    return _config(routes, default, prepared=False), routes


def capture_config(route):
    """Project one fixture scope to the local no-forward capture listener."""
    if route not in CATALOG:
        raise ValueError("Unexpected synthetic capture route")
    return _config((route,), route.scoped_model, prepared=True)


def _config(routes, default, *, prepared):
    # The model-picker spike uses this stock package and ordinary config shape.
    # The managed-worker validator requires apiKey, so it cannot validate discovery.
    deny = [{"action": "*", "resource": "*", "effect": "deny"}]
    policies = [
        {"action": action, "resource": "*", "effect": "deny"}
        for action in ("provider.use", "integration.connect", "mcp.use", "skill.use", "websearch.use")
    ]
    providers = {}
    for route in routes:
        port = CAPTURE_PORT if prepared else DISCOVERY_PORT
        settings = {"baseURL": f"http://127.0.0.1:{port}/v1"}
        if prepared:
            settings["apiKey"] = CAPTURE_SENTINEL
        providers[route.provider_id] = {
            "name": route.provider_name,
            "package": "@opencode/ai/providers/openai-compatible",
            "settings": settings,
            "models": {
                route.model_id: {
                    "name": route.label,
                    "capabilities": {"tools": False, "input": ["text"], "output": ["text"]},
                    "limit": {"context": 65536, "output": 2048},
                },
            },
        }
        policies.append({"action": "provider.use", "resource": route.provider_id, "effect": "allow"})
    payload = {
        "model": default,
        "update": "disable",
        "share": "disabled",
        "snapshots": False,
        "defaultAgent": "fixture",
        "permissions": deny,
        "plugins": ["-opencode.tool.*"],
        "agents": {
            "fixture": {"mode": "primary", "permissions": deny},
            **{agent: {"disabled": True} for agent in
               ("build", "plan", "general", "explore", "title", "summary", "compaction")},
        },
        "policies": policies,
        "providers": providers,
    }
    return (json.dumps(payload, ensure_ascii=True, sort_keys=True, indent=2) + "\n").encode("ascii")


@dataclass(frozen=True)
class Frame:
    """A plain tmux pane and the controller's verified stock process/epoch binding."""

    pid: int
    epoch: int
    screen: str


@dataclass(frozen=True)
class Viewport:
    query: str
    rows: tuple[Route, ...]
    current: Route | None


def parse_viewport(mode, routes, frame):
    """Parse only the previously observed stock picker layout at the pinned size."""
    by_label = {route.label: route for route in routes}
    if len(by_label) != len(routes) or len({route.scoped_model for route in routes}) != len(routes):
        raise PickerRefused("Configured picker labels or scopes are ambiguous")
    lines = _pane_lines(frame.screen)
    indent, query, result_count, panel = _picker_input(mode, lines, by_label)
    if mode == "full":
        entries = _full_rows(panel, indent, by_label)
    else:
        entries = _mini_rows(panel, indent, query, by_label)
    rows = tuple(route for route, _ in entries)
    marked = [route for route, current in entries if current]
    if not rows or len(marked) > 1:
        raise PickerRefused("Empty viewport or ambiguous current marker")
    if len(rows) != len(set(rows)):
        raise PickerRefused("Duplicate stock picker row")
    if mode == "mini" and query and len(rows) != int(result_count):
        raise PickerRefused("Incomplete searched Mini viewport")
    return Viewport(query, rows, marked[0] if marked else None)


def _pane_lines(screen):
    if len(screen) > (COLUMNS + 1) * LINES:
        raise PickerRefused("Pane exceeds pinned dimensions")
    lines = screen.split("\n")
    if len(lines) == LINES + 1 and not lines[-1]:
        lines.pop()
    if len(lines) != LINES or lines[-1].strip(" ") or any(len(line) > COLUMNS for line in lines):
        raise PickerRefused("Pane differs from pinned dimensions")
    if any(unicodedata.category(char).startswith("C") for line in lines for char in line):
        raise PickerRefused("Pane contains unrendered controls")
    return lines


def _picker_input(mode, lines, by_label):
    headers = [(index, _HEADER.fullmatch(line.rstrip(" "))) for index, line in enumerate(lines)]
    headers = [(index, match) for index, match in headers if match]
    if len(headers) != 1:
        raise PickerRefused("Expected one stock picker header")
    index, header = headers[0]
    indent = header["indent"]
    count = header["count"]
    geometry = (mode, len(indent), header.end(), count is not None)
    if geometry not in {("full", 52, 104, False), ("mini", 2, MINI_END, True)}:
        raise PickerRefused("Unmeasured stock picker layout")
    after_header = lines[index + 1:]
    if len(after_header) < 4 or after_header[0].strip(" ") or after_header[2].strip(" "):
        raise PickerRefused("Unmeasured stock picker input boundaries")
    query_line = after_header[1].rstrip(" ")
    if not query_line.startswith(indent):
        raise PickerRefused("Stock picker input is missing")
    query_label = query_line[len(indent):]
    if query_label != "Search" and query_label not in by_label:
        raise PickerRefused("Unexpected or truncated stock picker query")
    query = "" if query_label == "Search" else query_label
    result_count = None
    if count is not None:
        result_count, _, total_count = count.partition("/")
        if int(total_count or result_count) != len(by_label) or bool(total_count) != bool(query):
            raise PickerRefused("Unexpected Mini picker result count")
    return indent, query, result_count, after_header[3:]


def _lookup_row(by_label, label):
    route = by_label.get(label)
    if route is None:
        raise PickerRefused("Unknown or clipped stock picker row")
    return route


def _full_rows(panel, indent, by_label):
    wall = " " * 40 + "┃"
    floor = " " * 40 + "╹" + "▀" * 74
    lines = [line.rstrip(" ") for line in panel]
    if lines.count(wall) < 1 or lines.count(floor) != 1:
        raise PickerRefused("Missing measured Full picker borders")
    border = lines.index(wall)
    floor_index = lines.index(floor)
    if floor_index <= border or any(line and not line.startswith(wall) for line in lines[border:floor_index]):
        raise PickerRefused("Contradictory Full picker borders")
    rows = []
    footer_seen = False
    for line in lines[:border]:
        if not line:
            continue
        if line == indent + _FULL_FOOTER and not footer_seen:
            footer_seen = True
            continue
        if footer_seen:
            raise PickerRefused("Unexpected row after the Full picker footer")
        label, current = _full_row(line, indent)
        rows.append((_lookup_row(by_label, label), current))
    return rows


def _mini_rows(panel, indent, query, by_label):
    provider_ids = _mini_provider_ids(by_label)
    rows = []
    groups = set()
    group = None
    missing_first_row = False
    for line, parts in _mini_panel_parts(panel, indent):
        if len(parts) == 1 and not query and parts[0] in provider_ids:
            group = provider_ids[parts[0]]
            if missing_first_row or group in groups:
                raise PickerRefused("Contradictory Mini provider headings")
            groups.add(group)
            missing_first_row = True
            continue
        route, current = _mini_scoped_row(line, parts, query, by_label)
        rows.append((route, current))
        if query:
            continue
        if group is None:
            # A scrolled viewport can begin inside its first provider group.
            group = route.provider_id
            groups.add(group)
        if route.provider_id != group:
            raise PickerRefused("Mini provider heading does not match the scoped row")
        missing_first_row = False
    if missing_first_row:
        raise PickerRefused("Mini provider heading has no visible scoped row")
    return rows


def _mini_provider_ids(by_label):
    headings = {(route.provider_name, route.provider_id) for route in by_label.values()}
    provider_ids = dict(headings)
    if len(headings) != len(provider_ids) or len(headings) != len(set(provider_ids.values())):
        raise PickerRefused("Ambiguous Mini provider headings")
    return provider_ids


def _mini_panel_parts(panel, indent):
    for line in panel:
        line = line.rstrip(" ")
        if not line:
            continue
        if not line.startswith(indent) or line.startswith(indent + " "):
            raise PickerRefused("Mini pane row is outside the picker region")
        yield line, re.split(r" {2,}", line[len(indent):], maxsplit=1)


def _mini_scoped_row(line, parts, query, by_label):
    if len(parts) != 2 or len(line) != MINI_END:
        raise PickerRefused("Missing or clipped Mini picker footer")
    label, footer = parts
    route = _lookup_row(by_label, label)
    current = not query and footer == "current"
    expected = route.provider_name if query else route.model_id
    if not current and footer != expected:
        raise PickerRefused("Mini picker footer does not match the scoped row")
    return route, current


def _full_row(line, indent):
    for marker in ("● ", "▪ "):
        prefix = indent[:-2] + marker
        if line.startswith(prefix):
            return line[len(prefix):], True
    if line.startswith(indent):
        return line[len(indent):], False
    raise PickerRefused("Full pane row is outside the picker region")


def _current(mode, routes, frames):
    states = {}
    for frame in frames:
        viewport = parse_viewport(mode, routes, frame)
        if viewport.query:
            raise PickerRefused("Current model must be observed in the unfiltered picker")
        for row in viewport.rows:
            current = viewport.current == row
            if row in states and states[row] != current:
                raise PickerRefused("Viewport current markers disagree")
            states[row] = current
    marked = [row for row, current in states.items() if current]
    if set(states) != set(routes) or len(marked) != 1:
        raise PickerRefused("Browse evidence lacks complete rows or one unique current model")
    return marked[0]


def picker_proposal(mode, routes, baseline, search_before, search_after, browse_after, *, canceled=False):
    """Resolve an honest-stock suggestion from stable scoped screen observations."""
    if canceled:
        return None
    if not baseline or not browse_after or search_before is None or search_after is None:
        raise PickerRefused("Picker transition evidence is incomplete")
    frames = (*baseline, search_before, search_after, *browse_after)
    if (any(type(value) is not int or value < 1 for frame in frames for value in (frame.pid, frame.epoch))
            or len({(frame.pid, frame.epoch) for frame in frames}) != 1):
        raise PickerRefused("Picker evidence crosses stock process or discovery epochs")
    old = _current(mode, routes, baseline)
    current = _current(mode, routes, browse_after)
    if current == old:
        raise PickerRefused("Stock current model did not change after selection")
    for before_selection, frame in ((True, search_before), (False, search_after)):
        view = parse_viewport(mode, routes, frame)
        if view.query != current.label or view.rows != (current,):
            raise PickerRefused("Search does not isolate the exact observed current row")
        if before_selection and view.current is not None:
            raise PickerRefused("Proposed row was marked current before selection")
    return current


# The following composition consumes scripted, independently attributed records.
# Its caller supplies the pinned sibling submit_witness on the import path.
_OWNER_WINDOW_NS = 30_000_000_000
_MAX_OWNER_FRAME = 1024
_MAX_LITERAL = 512
_MAX_SCRIPTED_HEAD = 16 * 1024
_MAX_SCRIPTED_BODY = 64 * 1024
_FULL_ID = re.compile(r"[0-9a-f]{64}")
_OWNER_SEQUENCE = (b"DISPLAY_ACK", b"INPUT", b"ENTER")
_UNSAFE_LITERAL = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]")


class CaptureInconclusive(PickerRefused):
    """The scripted records cannot support a capture result."""


@dataclass(frozen=True)
class OwnerDisplay:
    route: Route
    epoch: bytes
    credit: "DiscoveryBilling"
    overage: "DiscoveryBilling"


@dataclass(frozen=True)
class OwnerSubmission:
    route: Route
    discovery_pid: int
    discovery_epoch: int
    discovery_scope: "ClockScope"
    display_epoch: bytes
    literal: bytes
    submitted_ns: int
    displayed_ns: int


def _require_capture(condition, reason):
    if not condition:
        raise PickerRefused(reason)


class ScriptedOwnerInput:
    """One displayed route, scoped to an independently selected input endpoint."""

    def __init__(self, display, discovery_pid, discovery_epoch, scope, endpoint, displayed_ns):
        _require_capture(type(display.epoch) is bytes and re.fullmatch(rb"[0-9a-f]{32}", display.epoch)
                         and endpoint is not None and type(displayed_ns) is int and displayed_ns >= 0,
                         "Invalid owner display identity")
        self._display = display
        self._discovery_pid = discovery_pid
        self._discovery_epoch = discovery_epoch
        self._scope = scope
        self._endpoint = endpoint
        self._displayed = displayed_ns
        self._last = displayed_ns
        self._step = 0
        self._closed = False
        self._literal = b""
        self._submission = None

    @property
    def display(self):
        return self._display

    def cancel(self):
        self._closed = True
        self._literal = b""
        self._submission = None

    def frame(self, endpoint, received_ns, frame):
        try:
            self._consume(endpoint, received_ns, frame)
        except PickerRefused:
            self.cancel()
            raise
        return self._submission

    def _consume(self, endpoint, received_ns, frame):
        _require_capture(not self._closed and endpoint is self._endpoint
                         and type(received_ns) is int and self._last < received_ns
                         < self._displayed + _OWNER_WINDOW_NS,
                         "Owner input is closed, stale or on the wrong endpoint")
        _require_capture(type(frame) is bytes and 0 < len(frame) <= _MAX_OWNER_FRAME,
                         "Owner frame exceeds its bound")
        command, delimiter, literal = frame.partition(b"\n")
        expected = _OWNER_SEQUENCE[self._step] + b" " + self._display.epoch
        _require_capture(delimiter == b"\n" and command == expected, "Unexpected owner frame")
        if self._step == 1:
            self._literal = _literal_bytes(literal)
        else:
            _require_capture(not literal, "Control frame contains text")
        self._last = received_ns
        self._step += 1
        if self._step == len(_OWNER_SEQUENCE):
            self._submission = OwnerSubmission(
                self._display.route, self._discovery_pid, self._discovery_epoch, self._scope,
                self._display.epoch, self._literal, received_ns, self._displayed,
            )
            self._closed = True

    def take_submission(self, submission):
        _require_capture(submission is not None and submission is self._submission, "Missing current owner submit")
        self._submission = None


def _literal_bytes(literal):
    _require_capture(0 < len(literal) <= _MAX_LITERAL, "Owner literal exceeds its bound")
    try:
        decoded = literal.decode("utf-8")
    except UnicodeError:
        raise PickerRefused("Owner literal is not complete UTF-8") from None
    _require_capture(_UNSAFE_LITERAL.search(decoded) is None, "Owner literal contains forbidden controls")
    return literal


def open_scripted_owner(catalog, frames, *, pid, epoch, scope, display_epoch, endpoint, displayed_ns):
    """Project a proposal only; frames and catalog are supplied out of band."""
    from oc_providers.catalog import DiscoveryBilling, DiscoveryCatalog, DiscoveryRow, DiscoveryTarget
    from submit_witness import ClockScope

    _require_capture(type(pid) is int and type(epoch) is int and type(scope) is ClockScope,
                     "Missing independently pinned discovery identity")
    _require_capture(type(catalog) is DiscoveryCatalog and len(catalog.rows) == len(CATALOG)
                     and all(type(row) is DiscoveryRow and type(row.target) is DiscoveryTarget
                             for row in catalog.rows),
                     "Unexpected synthetic discovery catalog")
    expected = {(route.provider_name, route.model_id, route.provider_id) for route in CATALOG}
    actual = {(f"{row.target.kind}/{row.target.label}", row.target.model, row.scoped_provider_id)
              for row in catalog.rows}
    _require_capture(actual == expected, "Synthetic discovery catalog differs from the fixed picker")
    route = picker_proposal("full", CATALOG, *frames)
    baseline = frames[0][0]
    _require_capture(route is not None and (baseline.pid, baseline.epoch) == (pid, epoch),
                     "Picker proposal is outside the pinned discovery process")
    row = next(row for row in catalog.rows if row.scoped_provider_id == route.provider_id)
    _require_capture(type(row.credit) is DiscoveryBilling and type(row.overage) is DiscoveryBilling,
                     "Unverified billing display")
    display = OwnerDisplay(route, display_epoch, row.credit, row.overage)
    return ScriptedOwnerInput(display, pid, epoch, scope, endpoint, displayed_ns)


@dataclass(frozen=True)
class TransportIdentity:
    namespace: str
    local: tuple[str, int]
    remote: tuple[str, int]


@dataclass(frozen=True)
class StockIdentity:
    pid: int
    start: int
    epoch: int
    scope: "ClockScope"
    terminal: str
    namespace: str


@dataclass(frozen=True)
class GuardPin:
    role: str
    inode: str
    holder: str


@dataclass(frozen=True)
class GenerationPins:
    stock: StockIdentity
    resource_ids: tuple[str, ...]
    custody_sha256: str
    guards: tuple[GuardPin, GuardPin]
    observer: str
    worker_incarnation: str
    relay_incarnation: str | None


@dataclass(frozen=True)
class RunPins:
    discovery: GenerationPins
    prepared: GenerationPins


@dataclass(frozen=True)
class GuardReadback:
    identity: GuardPin
    released_ns: int


@dataclass(frozen=True)
class DestinationAttempt:
    stock: StockIdentity
    transport: TransportIdentity
    connect: "RealtimeInterval"
    first_syn: "RealtimeInterval | None"
    flow_token: str | None


@dataclass(frozen=True)
class CustodyReadback:
    pins: GenerationPins
    acquired_ns: int
    custody_read_ns: int
    guard_releases: tuple[GuardReadback, GuardReadback]
    stock_started_ns: int
    stock_closed_ns: int
    observer_closed_ns: int
    retirement_read_ns: int
    remaining_resource_ids: tuple[str, ...]


@dataclass(frozen=True)
class PreparedCapture:
    stock: StockIdentity
    worker_incarnation: str
    relay_incarnation: str
    config_sha256: str
    current_frame: Frame
    discovery_retired: tuple[int, int, "ClockScope"]
    discovery_custody_released: bool
    both_guards_released: bool
    empty_stock_state: bool


@dataclass(frozen=True)
class UserStream:
    body_start: int
    body_end: int
    body_sha256: str
    stream_sha256: str


@dataclass(frozen=True)
class StockFlow:
    timing: "FlowObservation"
    stock: StockIdentity
    transport: TransportIdentity
    last_stock_event: "RealtimeInterval"
    first_user: UserStream | None


@dataclass(frozen=True)
class StockExit:
    stock: StockIdentity
    clock: "ClockSample"


@dataclass(frozen=True)
class SubmitEvidence:
    observer: str
    arm: "ClockSample"
    write: "SubmitWrite"
    receipt: "ClockSample"
    exit: StockExit
    export: "ClockSample"
    continuous: bool
    pending: tuple[StockFlow, ...]
    later: tuple[StockFlow, ...]


@dataclass(frozen=True)
class ScriptedIngress:
    pins: GenerationPins
    binding: "WorkerHandoffBinding"
    transport: TransportIdentity
    flow_token: str
    authenticated: bool
    relay_closed: bool
    head: bytes
    body: bytes


@dataclass(frozen=True)
class ScopedLedger:
    pins: GenerationPins
    attempts: tuple[DestinationAttempt, ...]
    peer_attempts: int
    peer_bytes: int
    other_destinations: int
    no_forward_inventory: bool


@dataclass(frozen=True)
class NoForwardEvidence:
    discovery: CustodyReadback
    prepared: CustodyReadback
    discovery_ledger: ScopedLedger
    prepared_ledger: ScopedLedger


@dataclass(frozen=True)
class CaptureReceipt:
    """Redacted result of offline composition, never authorization to forward."""

    route: Route
    prepared_epoch: int
    clock_scope: "ClockScope"
    config_sha256: str
    flow_token: str
    body_sha256: str
    custody_digests: tuple[str, str]


def _full_id(value):
    return type(value) is str and _FULL_ID.fullmatch(value) is not None


def _strictly_ascending(*samples):
    return (all(type(value) is int and value >= 0 for value in samples)
            and all(before < after for before, after in zip(samples, samples[1:])))


def _verify_custody(pins, evidence, *, resources):
    _require_capture(type(pins) is GenerationPins and type(evidence) is CustodyReadback
                     and type(evidence.pins) is GenerationPins and evidence.pins == pins,
                     "Custody or observer scope differs from the independently pinned generation")
    _require_capture(type(pins.resource_ids) is tuple and len(pins.resource_ids) == resources
                     and all(_full_id(item) for item in pins.resource_ids)
                     and len(set(pins.resource_ids)) == resources and _full_id(pins.custody_sha256)
                     and bool(pins.observer), "Incomplete independently pinned custody")
    guards = pins.guards
    _require_capture(type(guards) is tuple and len(guards) == 2 and all(type(item) is GuardPin for item in guards)
                     and {guard.role for guard in guards} == {"lifecycle", "worktree"}
                     and len({guard.inode for guard in guards}) == 2
                     and all(guard.inode and guard.holder for guard in guards), "Incomplete pinned guards")
    releases = evidence.guard_releases
    _require_capture(type(releases) is tuple and len(releases) == len(guards)
                     and all(type(item) is GuardReadback for item in releases)
                     and tuple(item.identity for item in releases) == guards, "Guard readback differs from the pins")
    _require_capture(_strictly_ascending(evidence.acquired_ns, evidence.custody_read_ns,
                                        *(item.released_ns for item in releases), evidence.stock_started_ns,
                                        evidence.stock_closed_ns, evidence.observer_closed_ns,
                                        evidence.retirement_read_ns),
                     "Custody acquisition, guard, close and retirement readbacks are out of order")
    _require_capture(evidence.remaining_resource_ids == (), "Retirement readback still lists owned resources")


def _verify_ledger(pins, ledger):
    _require_capture(type(ledger) is ScopedLedger and type(ledger.pins) is GenerationPins and ledger.pins == pins,
                     "No-forward ledger differs from the independently pinned generation")
    _require_capture(all(type(count) is int and count == 0 for count in
                         (ledger.peer_attempts, ledger.peer_bytes, ledger.other_destinations)),
                     "Nonzero peer activity or other destination")
    _require_capture(ledger.no_forward_inventory is True, "No-forward role inventory is unverified")


def _verify_case(pins, observed, submission, prepared, timing):
    _require_capture(type(pins) is RunPins, "Missing independently expected generation pins")
    discovery, capture = observed.discovery, observed.prepared
    _verify_custody(pins.discovery, discovery, resources=2)
    _verify_custody(pins.prepared, capture, resources=3)
    _verify_ledger(pins.discovery, observed.discovery_ledger)
    _verify_ledger(pins.prepared, observed.prepared_ledger)
    _require_capture(timing.observer == pins.prepared.observer,
                     "Timing and body observer differs from the pinned observer")
    stock = pins.discovery.stock
    _require_capture((stock.pid, stock.epoch, stock.scope)
                     == (submission.discovery_pid, submission.discovery_epoch, submission.discovery_scope)
                     and pins.prepared.stock == prepared.stock
                     and pins.discovery.custody_sha256 != pins.prepared.custody_sha256
                     and not set(pins.discovery.resource_ids).intersection(pins.prepared.resource_ids),
                     "Retired discovery or fresh capture differs from the expected generation")
    _require_capture(_strictly_ascending(discovery.stock_started_ns, submission.displayed_ns,
                                        submission.submitted_ns, discovery.stock_closed_ns,
                                        discovery.retirement_read_ns, capture.acquired_ns)
                     and _strictly_ascending(capture.stock_started_ns, timing.arm.monotonic_ns,
                                            capture.stock_closed_ns, timing.export.monotonic_ns,
                                            capture.observer_closed_ns),
                     "Discovery retirement, capture start, stock exit or observer close is out of order")
    _require_capture(observed.discovery_ledger.attempts == (), "Discovery attempted a destination")


def _verify_prepared(submission, prepared, pins):
    from oc_providers.worker_handoff import WorkerHandoffBinding
    from submit_witness import ClockScope

    stock = prepared.stock
    old_scope = submission.discovery_scope
    old = (submission.discovery_pid, submission.discovery_epoch, old_scope)
    _require_capture(prepared.discovery_retired == old
                     and prepared.discovery_custody_released is True
                     and prepared.both_guards_released is True and prepared.empty_stock_state is True
                     and type(stock.epoch) is int and stock.epoch > submission.discovery_epoch
                     and type(stock.pid) is int and stock.pid > 0 and stock.pid != submission.discovery_pid
                     and type(stock.start) is int and stock.start > 0, "Fresh guarded placement is unverified")
    _require_capture(type(stock.scope) is ClockScope and stock.scope.generation != old_scope.generation
                     and (stock.scope.boot_id, stock.scope.time_namespace)
                     == (old_scope.boot_id, old_scope.time_namespace),
                     "Prepared generation or owner clock continuity is unverified")
    route = submission.route
    expected_digest = sha256(capture_config(route)).hexdigest()
    _require_capture(prepared.config_sha256 == expected_digest, "Mounted singleton does not match the chosen scope")
    frame = prepared.current_frame
    _require_capture((frame.pid, frame.epoch) == (stock.pid, stock.epoch),
                     "Singleton observation is outside the pinned stock process")
    observed = parse_viewport("full", (route,), frame)
    _require_capture(observed == Viewport("", (route,), route), "Wrong prepared current stock label")
    expected = pins.prepared
    _require_capture(_full_id(expected.worker_incarnation) and _full_id(expected.relay_incarnation)
                     and expected.worker_incarnation != expected.relay_incarnation
                     and _full_id(pins.discovery.worker_incarnation)
                     and expected.worker_incarnation != pins.discovery.worker_incarnation
                     and pins.discovery.relay_incarnation is None and bool(stock.namespace)
                     and (prepared.worker_incarnation, prepared.relay_incarnation)
                     == (expected.worker_incarnation, expected.relay_incarnation),
                     "Capture incarnations differ from independently pinned custody")
    return WorkerHandoffBinding(route.provider_id, expected.worker_incarnation,
                                expected.relay_incarnation, CAPTURE_PORT)


def _check_timing(submission, stock, evidence):
    from submit_witness import EXPECTED_FLOWS, SubmitBarrier, WitnessError

    if len(evidence.pending) + len(evidence.later) != EXPECTED_FLOWS:
        raise CaptureInconclusive("Independent stock flow count differs from the pinned witness")
    _require_capture(submission.submitted_ns < evidence.arm.monotonic_ns,
                     "Stock arm preceded the verified owner submission")
    flows = (*evidence.pending, *evidence.later)
    _require_capture(all(flow.stock == stock and flow.transport.namespace == stock.namespace
                         and flow.transport.local == ("127.0.0.1", CAPTURE_PORT) for flow in flows),
                     "Independent flow is outside the pinned stock process or listener")
    _require_capture(len({flow.transport for flow in flows}) == EXPECTED_FLOWS,
                     "Stock flows reuse a transport identity")
    _require_capture(all(flow.timing.connect.latest_ns < flow.timing.first_syn.earliest_ns for flow in flows),
                     "Independent connect does not precede the first SYN")
    barrier = SubmitBarrier(stock.scope, stock.terminal, b"\r")
    try:
        barrier.arm(evidence.arm)
        for flow in evidence.pending:
            barrier.observe(flow.timing)
        barrier.commit(evidence.write, evidence.receipt, clock_continuous=evidence.continuous)
        for flow in evidence.later:
            barrier.observe(flow.timing)
        barrier.finish(evidence.export, clock_continuous=evidence.continuous)
    except WitnessError as error:
        raise CaptureInconclusive(str(error)) from None
    return flows


def _verify_stock_exit(stock, timing, flows, closed_ns):
    from submit_witness import ClockSample, RealtimeInterval

    exit_proof = timing.exit
    _require_capture(type(exit_proof) is StockExit and exit_proof.stock == stock
                     and type(exit_proof.clock) is ClockSample and exit_proof.clock.monotonic_ns == closed_ns,
                     "Stock exit proof differs from the pinned custody close")
    closed = exit_proof.clock
    _require_capture(timing.write.after.precedes(closed) and closed.precedes(timing.export),
                     "Stock exit must follow witnessed Enter and precede export")
    _require_capture(all(type(flow.last_stock_event) is RealtimeInterval
                         and flow.timing.first_syn.latest_ns < flow.last_stock_event.earliest_ns
                         and flow.last_stock_event.latest_ns < closed.realtime_before_ns for flow in flows),
                     "Stock exit must follow the last attributed stock event")


def _verify_attempts(flows, attempts):
    expected = tuple(DestinationAttempt(flow.stock, flow.transport, flow.timing.connect,
                                        flow.timing.first_syn, flow.timing.token) for flow in flows)
    _require_capture(attempts == expected, "Unmatched independent destination attempt, including attempts without SYN")


def _verify_stream(flows, ingress):
    attributed = tuple(flow for flow in flows if flow.first_user is not None)
    _require_capture(len(attributed) == 1, "Missing unique independently observed first-user body")
    flow = attributed[0]
    _require_capture(flow.timing.token == ingress.flow_token and flow.transport == ingress.transport,
                     "Original descriptor differs from the independently observed flow")
    head, body = ingress.head, ingress.body
    _require_capture(type(head) is bytes and 0 < len(head) <= _MAX_SCRIPTED_HEAD and head.endswith(b"\r\n\r\n"),
                     "Scripted stream header is missing or exceeds its bound")
    _require_capture(type(body) is bytes and 0 < len(body) <= _MAX_SCRIPTED_BODY, "Scripted body exceeds its bound")
    body_digest = sha256(body).hexdigest()
    measured = UserStream(len(head), len(head) + len(body), body_digest, sha256(head + body).hexdigest())
    _require_capture(type(flow.first_user) is UserStream and flow.first_user == measured,
                     "Observed body range or digest differs from the original stream")
    return body_digest


def _unique_object(pairs):
    obj = dict(pairs)
    _require_capture(len(obj) == len(pairs), "Duplicate scripted body field")
    return obj


def _verify_scripted_body(raw, submission):
    # Fixture-only body shape. An actual stock envelope needs independent measurement.
    _require_capture(type(raw) is bytes and 0 < len(raw) <= _MAX_SCRIPTED_BODY, "Scripted body exceeds its bound")
    try:
        decoded = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise PickerRefused("Malformed scripted first-user body") from None
    expected = {"model": submission.route.model_id,
                "messages": [{"role": "user", "content": submission.literal.decode("utf-8")}]}
    _require_capture(decoded == expected, "Scripted body differs from the one fresh user turn")


def complete_scripted_capture(owner, submission, prepared, timing, ingress, observed, *, pins):
    """Compose no-forward evidence from the direct fixture's scripted roles."""
    owner.take_submission(submission)
    _require_capture(type(prepared) is PreparedCapture and type(timing) is SubmitEvidence
                     and type(ingress) is ScriptedIngress and type(observed) is NoForwardEvidence,
                     "Missing independently supplied capture records")
    _verify_case(pins, observed, submission, prepared, timing)
    expected = _verify_prepared(submission, prepared, pins)
    _require_capture(type(ingress.pins) is GenerationPins and ingress.pins == pins.prepared,
                     "Original ingress differs from the freshly pinned custody generation")
    _require_capture(type(ingress.binding) is type(expected) and ingress.binding == expected
                     and ingress.authenticated is True and ingress.relay_closed is True,
                     "Original descriptor handoff does not match the chosen scope")
    flows = _check_timing(submission, prepared.stock, timing)
    _verify_stock_exit(prepared.stock, timing, flows, observed.prepared.stock_closed_ns)
    _verify_attempts(flows, observed.prepared_ledger.attempts)
    body_digest = _verify_stream(flows, ingress)
    _verify_scripted_body(ingress.body, submission)
    return CaptureReceipt(submission.route, prepared.stock.epoch, prepared.stock.scope,
                          prepared.config_sha256, ingress.flow_token, body_digest,
                          (pins.discovery.custody_sha256, pins.prepared.custody_sha256))
