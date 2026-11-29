"""Offline config and picker observations for the synthetic fake pair."""

from dataclasses import dataclass, replace
import json
import re
import unicodedata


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
