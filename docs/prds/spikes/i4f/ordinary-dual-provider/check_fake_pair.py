"""Evidence parser checks. Modeled frames are separate from retained stock panes."""

from collections import deque
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import socket
import sys
import unittest
from uuid import UUID

# The scripted driver consumes the exact sibling witness and repository records.
# Keep direct execution of this checker from its own directory reproducible.
_HERE = Path(__file__).resolve()
sys.path[:0] = [str(_HERE.parents[5]), str(_HERE.parents[5] / "tests"),
              str(_HERE.parents[1] / "stock-text-envelope")]

from capture import CaptureError
from oc_providers.catalog import DiscoveryBilling, DiscoveryCatalog, DiscoveryRow, DiscoverySuggestionStatus
from oc_providers.catalog import DiscoveryTarget, project_ordinary_discovery
from oc_providers.worker_handoff import WorkerHandoffBinding
from submit_witness import ClockSample, ClockScope, FlowObservation, RealtimeInterval, SubmitWrite
from check_submit_witness import ARM, EXPORT, RECEIPT, sample
import test_provider_catalog as catalog_checks

from fake_pair_probe import (
    CAPTURE_PORT, CAPTURE_SENTINEL, CATALOG, COLUMNS, DISCOVERY_PORT, LINES, MINI_END, Frame, PickerRefused, Route,
    CaptureInconclusive, CustodyReadback, DestinationAttempt, GenerationPins, GuardPin, GuardReadback,
    NoForwardEvidence, OwnerSubmission, PreparedCapture, RunPins, ScopedLedger, ScriptedIngress, StockFlow,
    StockExit, StockIdentity, SubmitEvidence, TransportIdentity, UserStream, capture_config, complete_scripted_capture,
    discovery_config,
    open_scripted_owner, parse_viewport, picker_proposal,
)
from fake_pair_wire import WireRefused, capture_frame


class _WireEndpoint:
    def __init__(self, chunks=(), *, peek=(), timeout=0):
        self.chunks = deque(chunks)
        self.peek = deque(peek)
        self.timeout = timeout
        self.close_count = 0
        self.read_limits = []
        self.peek_count = 0
        self.writes = 0

    def recv(self, limit, flags=0):
        if flags == socket.MSG_PEEK:
            self.peek_count += 1
            chunk = self.peek.popleft() if self.peek else BlockingIOError()
        else:
            self.read_limits.append(limit)
            chunk = self.chunks.popleft()
        if callable(chunk):
            chunk = chunk()
        if isinstance(chunk, OSError):
            raise chunk
        if len(chunk) > limit:
            self.chunks.appendleft(chunk[limit:])
        return chunk[:limit]

    def gettimeout(self):
        return self.timeout

    def close(self):
        self.close_count += 1

    def send(self, _data):
        self.writes += 1
        raise AssertionError("capture wrote to the worker endpoint")


class _WireClock:
    def __init__(self):
        self.now = 0.0
        self.cancelled = False

    def __call__(self):
        return self.now


class CaptureWireTests(unittest.TestCase):
    _deadline_exceeded = "capture deadline exceeded"
    _head = b"POST /v1/chat/completions HTTP/1.1\r\n"
    _request = _head + b"Content-Length: 3\r\n\r\n"

    def run_capture(self, endpoint, *, clock=None, wait=None):
        clock = clock if clock is not None else _WireClock()
        try:
            return capture_frame(endpoint, cancelled=lambda: clock.cancelled,
                                 clock=clock, wait_readable=wait or self.ready)
        finally:
            self.assertEqual(endpoint.close_count, 1)
            self.assertEqual(endpoint.writes, 0)

    @staticmethod
    def ready(_endpoint, timeout):
        if not 0 < timeout <= 4:
            raise AssertionError("invalid bounded wait")
        return True

    def test_fragmented_exact_cap_keepalive(self):
        body = b"a" * (64 * 1024)
        prefix = self._head + b"Content-Length: 65536\r\nX-Padding: "
        head = prefix + b"b" * (16 * 1024 - len(prefix) - 4) + b"\r\n\r\n"
        endpoint = _WireEndpoint([head[:17], head[17:-1], head[-1:], body[:13], body[13:]])
        frame = self.run_capture(endpoint)
        self.assertEqual(frame.head, head)
        self.assertEqual(frame.body, body)
        self.assertEqual(frame.body_range, (len(head), len(head + body)))
        self.assertEqual(hashlib.sha256(frame.head + frame.body).digest(),
                         hashlib.sha256(head + body).digest())
        self.assertLessEqual(max(endpoint.read_limits), 4096)
        self.assertEqual(endpoint.peek_count, 1)
        self.assertEqual(repr(frame), "CapturedFrame()")

    def test_transient_wait_receive_and_peek_recover(self):
        clock = _WireClock()
        waits = deque([InterruptedError(), False])

        def wait(_endpoint, timeout):
            clock.now += timeout
            result = waits.popleft() if waits else True
            if isinstance(result, OSError):
                raise result
            return result

        endpoint = _WireEndpoint(
            [InterruptedError(), BlockingIOError(), self._request, b"abc"],
            peek=[InterruptedError(), BlockingIOError()],
        )
        self.assertEqual(self.run_capture(endpoint, clock=clock, wait=wait).body, b"abc")
        self.assertEqual(endpoint.peek_count, 2)

    def test_cancelled_read_refuses_ready_bytes(self):
        clock = _WireClock()

        def wait(_endpoint, _timeout):
            clock.cancelled = True
            return True

        endpoint = _WireEndpoint([self._request + b"abc"])
        with self.assertRaisesRegex(WireRefused, "capture cancelled"):
            self.run_capture(endpoint, clock=clock, wait=wait)
        self.assertFalse(endpoint.read_limits)

    def test_read_deadline_refuses_ready_bytes(self):
        clock = _WireClock()

        def wait(_endpoint, _timeout):
            clock.now = 4.0
            return True

        endpoint = _WireEndpoint([self._request + b"abc"])
        with self.assertRaisesRegex(WireRefused, self._deadline_exceeded):
            self.run_capture(endpoint, clock=clock, wait=wait)
        self.assertFalse(endpoint.read_limits)

    def test_cancel_while_waiting_without_ready_bytes(self):
        clock = _WireClock()
        waited = []

        def wait(_endpoint, timeout):
            waited.append(timeout)
            clock.cancelled = True
            return False

        endpoint = _WireEndpoint()
        with self.assertRaisesRegex(WireRefused, "capture cancelled"):
            self.run_capture(endpoint, clock=clock, wait=wait)
        self.assertEqual(len(waited), 1)
        self.assertLessEqual(waited[0], 0.05)
        self.assertFalse(endpoint.read_limits)

    def test_post_receive_and_close_recheck_deadline(self):
        for stage in ("receive", "close"):
            with self.subTest(stage=stage):
                clock = _WireClock()

                def late_receive(clock=clock):
                    clock.now = 4.0
                    return self._request + b"abc"

                endpoint = _WireEndpoint([late_receive if stage == "receive" else self._request + b"abc"])
                close_once = endpoint.close

                def late_close(close_once=close_once, clock=clock):
                    close_once()
                    clock.now = 4.0

                if stage == "close":
                    endpoint.close = late_close
                with self.assertRaisesRegex(WireRefused, self._deadline_exceeded):
                    self.run_capture(endpoint, clock=clock)

    def test_wait_budget_never_resets_after_fragments(self):
        clock = _WireClock()

        def wait(_endpoint, _timeout):
            clock.now += 1.5
            return True

        endpoint = _WireEndpoint([self._request[:20], self._request[20:], b"abc"])
        with self.assertRaisesRegex(WireRefused, self._deadline_exceeded):
            self.run_capture(endpoint, clock=clock, wait=wait)
        self.assertEqual(len(endpoint.read_limits), 2)
        self.assertFalse(endpoint.peek_count)

    def test_peek_expiry_and_cancellation_are_refusals(self):
        for state in ("cancelled", "deadline exceeded"):
            for event in (InterruptedError, BlockingIOError):
                with self.subTest(state=state, event=event):
                    clock = _WireClock()

                    def interrupted_peek(state=state, clock=clock, event=event):
                        if state == "cancelled":
                            clock.cancelled = True
                        else:
                            clock.now = 4.0
                        raise event()

                    endpoint = _WireEndpoint([self._request + b"abc"], peek=[interrupted_peek])
                    with self.assertRaisesRegex(WireRefused, f"capture {state}"):
                        self.run_capture(endpoint, clock=clock)
                    self.assertEqual(endpoint.peek_count, 1)

    def test_short_eof_unexpected_protocol_and_surplus_refuse(self):
        cases = (
            ([self._request, b"ab", b""], ()),
            ([self._request + b"abcd"], ()),
            ([self._request + b"abc"], (b"x",)),
            ([self._head + b"Content-Length: 3\r\ncontent-length: 3\r\n\r\nabc"], ()),
            ([self._head + b"Transfer-Encoding: chunked\r\n\r\n"], ()),
            ([self._head + b"Content-Length: 65537\r\n\r\n"], ()),
            ([self._head + b"X-Long: " + b"x" * 16384 + b"\r\n\r\n"], ()),
        )
        for chunks, peek in cases:
            endpoint = _WireEndpoint(chunks, peek=peek)
            with self.subTest(chunks=len(chunks), peek=bool(peek)), self.assertRaises(CaptureError):
                self.run_capture(endpoint)

    def test_missing_and_zero_content_lengths_refuse(self):
        for header in (b"", b"Content-Length: 0\r\n"):
            with self.subTest(header=header):
                endpoint = _WireEndpoint([self._head + header + b"\r\n"])
                with self.assertRaisesRegex(WireRefused, "positive content length"):
                    self.run_capture(endpoint)

    def test_oserror_in_read_wait_peek_or_close_does_not_reflect_detail(self):
        def fail(*_args):
            raise OSError("private-data")

        read = _WireEndpoint([fail])
        peek = _WireEndpoint([self._request + b"abc"], peek=[fail])
        close = _WireEndpoint([self._request + b"abc"])
        close_once = close.close

        def failed_close():
            close_once()
            fail()

        close.close = failed_close
        for endpoint, wait in ((read, None), (peek, None), (_WireEndpoint(), fail), (close, None)):
            with self.subTest(endpoint=endpoint):
                with self.assertRaisesRegex(WireRefused, "^capture endpoint I/O refused$") as caught:
                    self.run_capture(endpoint, wait=wait)
                self.assertIsNone(caught.exception.__context__)

    def test_blocking_endpoint_refuses_without_io(self):
        endpoint = _WireEndpoint(timeout=None)
        with self.assertRaisesRegex(WireRefused, "endpoint must be nonblocking"):
            self.run_capture(endpoint)
        self.assertFalse(endpoint.read_limits)
        self.assertFalse(endpoint.peek_count)


OPENAI, GOOGLE, GOOGLE_WORK = CATALOG
# Extracts from the synthetic R16 Full and Mini panes retained for the sealed
# terminal-delivery qualification. These preserve labels, markers and layout.
RETAINED_ROUTES = tuple(
    Route(provider_id, model, f"{model} - {label}", provider_name)
    for provider_id, label, provider_name in (
        ("openai--personal", "openai/personal", "ChatGPT Subscription (openai/personal)"),
        ("google--personal", "google/personal", "Google Subscription (google/personal)"),
        ("google--work", "work", "Google Subscription (work)"),
    )
    for model in ("shared-text-model", "shared-text-model-v2")
)
RETAINED_GOOGLE, RETAINED_GOOGLE_V2 = RETAINED_ROUTES[2:4]


def frame(lines):
    return Frame(223, 14, "\n".join([*lines, *("" for _ in range(LINES - len(lines)))]) + "\n")


def full(query, rows):
    return frame([
        " " * 52 + "Select model" + " " * 37 + "esc", "", " " * 52 + (query or "Search"), "",
        *rows, " " * 40 + "┃", " " * 40 + "╹" + "▀" * 74,
    ])


def full_row(label, *, current=False):
    return (" " * 50 + "● " if current else " " * 52) + label


def mini(query, rows, count="3"):
    title = f"  Select model {count}"
    return frame([title + " " * (MINI_END - len(title) - 3) + "esc", "", "  " + (query or "Search"), "", *rows])


def mini_row(label, footer):
    return "  " + label + " " * (MINI_END - 2 - len(label) - len(footer)) + footer


def moment(mode, query, routes, current=None, *, total=3):
    """Modeled current-marker and search panes for the new fixture catalog."""
    if mode == "full":
        return full(query, [full_row(route.label, current=route == current) for route in routes])
    rows = []
    provider = None
    for route in routes:
        if not query and route.provider_id != provider:
            rows.append("  " + route.provider_name)
        provider = route.provider_id
        if query:
            footer = route.provider_name
        else:
            footer = "current" if route == current else route.model_id
        rows.append(mini_row(route.label, footer))
    return mini(query, rows, count=f"{len(routes)}/{total}" if query else str(total))


class FixtureConfigChecks(unittest.TestCase):
    def test_frozen_discovery_has_only_keyless_scoped_routes(self):
        encoded, routes = discovery_config()
        payload = json.loads(encoded)
        self.assertEqual(routes, CATALOG)
        self.assertEqual(discovery_config()[0], encoded)
        self.assertEqual(tuple(payload["providers"]), ("google--personal", "google--work", "openai--personal"))
        self.assertEqual(payload["model"], OPENAI.scoped_model)
        self.assertFalse(payload["snapshots"])
        self.assertEqual(payload["update"], "disable")
        self.assertEqual(payload["plugins"], ["-opencode.tool.*"])
        for role in ("title", "summary", "compaction"):
            with self.subTest(role=role):
                self.assertEqual(payload["agents"][role], {"disabled": True})
        for route in routes:
            with self.subTest(route=route.scoped_model):
                provider = payload["providers"][route.provider_id]
                self.assertEqual(provider["settings"], {"baseURL": f"http://127.0.0.1:{DISCOVERY_PORT}/v1"})
                self.assertEqual(provider["name"], route.provider_name)
                self.assertEqual(provider["package"], "@opencode/ai/providers/openai-compatible")
                self.assertEqual(set(provider["models"]), {route.model_id})
                self.assertEqual(provider["models"][route.model_id]["name"], route.label)
                self.assertFalse(provider["models"][route.model_id]["capabilities"]["tools"])
        self.assertIn({"action": "integration.connect", "resource": "*", "effect": "deny"}, payload["policies"])

    def test_frozen_cases_have_separate_collision_unavailable_and_restore_states(self):
        _, collision = discovery_config("collision")
        self.assertEqual(collision[1].label, collision[2].label)
        self.assertNotEqual(collision[1].provider_id, collision[2].provider_id)
        unavailable_bytes, unavailable = discovery_config("unavailable-default")
        self.assertEqual(unavailable, CATALOG)
        self.assertNotIn(json.loads(unavailable_bytes)["model"], {route.scoped_model for route in unavailable})
        restored_bytes, restored = discovery_config("stale-selection")
        self.assertNotIn(GOOGLE_WORK, restored)
        self.assertEqual(json.loads(restored_bytes)["model"], OPENAI.scoped_model)

    def test_capture_config_has_one_local_fixture_route(self):
        for route in CATALOG:
            with self.subTest(route=route.scoped_model):
                payload = json.loads(capture_config(route))
                self.assertEqual(payload["model"], route.scoped_model)
                self.assertEqual(set(payload["providers"]), {route.provider_id})
                self.assertEqual(payload["providers"][route.provider_id]["settings"], {
                    "baseURL": f"http://127.0.0.1:{CAPTURE_PORT}/v1", "apiKey": CAPTURE_SENTINEL,
                })
        other = replace(GOOGLE, provider_id="google--other")
        with self.assertRaisesRegex(ValueError, "synthetic capture route"):
            capture_config(other)

    def test_three_provider_configs_are_keyless_and_discovery_only(self):
        encoded, routes = discovery_config("three-provider")
        payload = json.loads(encoded)
        model = "shared-fixture"
        names = {
            "openai--personal": "openai/personal",
            "google--personal": "google/personal",
            "google--work": "google/work",
            "claude--personal": "claude/personal",
        }
        self.assertEqual(tuple(route.scoped_model for route in routes),
                         tuple(f"{provider}/{model}" for provider in names))
        self.assertEqual(set(payload["providers"]), set(names))
        self.assertEqual(payload["model"], f"openai--personal/{model}")
        self.assertEqual(payload["plugins"], ["-opencode.tool.*"])
        self.assertEqual(
            {rule["resource"] for rule in payload["policies"]
             if rule["action"] == "provider.use" and rule["effect"] == "allow"},
            set(names),
        )
        for route in routes:
            with self.subTest(route=route.scoped_model):
                name = names[route.provider_id]
                label = f"{model} - {name} [synthetic subscription]"
                provider = payload["providers"][route.provider_id]
                self.assertEqual(route.label, label)
                self.assertEqual(route.provider_name, name)
                self.assertEqual(provider["name"], name)
                self.assertEqual(provider["package"], "@opencode/ai/providers/openai-compatible")
                self.assertEqual(provider["settings"], {"baseURL": f"http://127.0.0.1:{DISCOVERY_PORT}/v1"})
                self.assertEqual(set(provider["models"]), {model})
                self.assertEqual(provider["models"][model]["name"], label)
                self.assertEqual(provider["models"][model]["capabilities"],
                                 {"tools": False, "input": ["text"], "output": ["text"]})
                with self.assertRaisesRegex(ValueError, "synthetic capture route"):
                    capture_config(route)


class RetainedShapeChecks(unittest.TestCase):
    def test_stock_full_search_preserved_both_distinct_rows(self):
        excerpt = full(RETAINED_GOOGLE.label, [
            full_row(RETAINED_GOOGLE.label, current=True), full_row(RETAINED_GOOGLE_V2.label),
        ])
        result = parse_viewport("full", RETAINED_ROUTES, excerpt)
        self.assertEqual(result.rows, (RETAINED_GOOGLE, RETAINED_GOOGLE_V2))
        self.assertEqual(result.current, RETAINED_GOOGLE)

    def test_stock_mini_query_uses_provider_footer_and_unfiltered_uses_current(self):
        searched = mini(RETAINED_GOOGLE.label, [
            mini_row(route.label, route.provider_name) for route in (RETAINED_GOOGLE, RETAINED_GOOGLE_V2)
        ], count="2/6")
        result = parse_viewport("mini", RETAINED_ROUTES, searched)
        self.assertEqual(result.rows, (RETAINED_GOOGLE, RETAINED_GOOGLE_V2))
        self.assertIsNone(result.current)
        unfiltered = mini("", [
            "  ChatGPT Subscription (openai/personal)",
            *(mini_row(route.label, route.model_id) for route in RETAINED_ROUTES[:2]),
            "  Google Subscription (google/personal)",
            mini_row(RETAINED_GOOGLE.label, "current"),
            mini_row(RETAINED_GOOGLE_V2.label, RETAINED_GOOGLE_V2.model_id),
            "  Google Subscription (work)",
            mini_row(RETAINED_ROUTES[4].label, RETAINED_ROUTES[4].model_id),
        ], count="6")
        result = parse_viewport("mini", RETAINED_ROUTES, unfiltered)
        self.assertEqual(result.rows, RETAINED_ROUTES[:5])
        self.assertEqual(result.current, RETAINED_GOOGLE)


class ModeledTransitionChecks(unittest.TestCase):
    def check_example(self, mode):
        before = moment(mode, "", CATALOG, current=OPENAI)
        searched = moment(mode, GOOGLE.label, (GOOGLE,))
        after = moment(mode, "", CATALOG, current=GOOGLE)
        return {"baseline": (before,), "search_before": searched, "search_after": searched, "browse_after": (after,)}

    def test_exact_changed_scope_on_full_and_mini(self):
        for mode in ("full", "mini"):
            with self.subTest(mode=mode):
                self.assertEqual(picker_proposal(mode, CATALOG, **self.check_example(mode)), GOOGLE)

    def test_full_search_before_refuses_the_proposed_current_marker(self):
        evidence = self.check_example("full")
        marked_search = moment("full", GOOGLE.label, (GOOGLE,), current=GOOGLE)
        evidence["search_after"] = marked_search
        self.assertEqual(picker_proposal("full", CATALOG, **evidence), GOOGLE)
        evidence["search_before"] = marked_search
        with self.assertRaisesRegex(PickerRefused, "marked current before selection"):
            picker_proposal("full", CATALOG, **evidence)

    def test_mini_multiple_viewports_keep_one_current_and_complete_coverage(self):
        evidence = self.check_example("mini")
        evidence["browse_after"] = (
            moment("mini", "", CATALOG[:2], current=GOOGLE),
            moment("mini", "", CATALOG[1:], current=GOOGLE),
        )
        self.assertEqual(picker_proposal("mini", CATALOG, **evidence), GOOGLE)
        evidence["browse_after"] = evidence["browse_after"][:1]
        with self.assertRaisesRegex(PickerRefused, "complete rows"):
            picker_proposal("mini", CATALOG, **evidence)

    def test_canceled_transition_produces_no_proposal(self):
        self.assertIsNone(picker_proposal("mini", CATALOG, (), None, None, (), canceled=True))
        with self.assertRaisesRegex(PickerRefused, "incomplete"):
            picker_proposal("mini", CATALOG, (), None, None, ())

    def test_duplicate_labels_are_rejected_before_attribution(self):
        _, collision = discovery_config("collision")
        for mode in ("full", "mini"):
            with self.subTest(mode=mode):
                evidence = self.check_example(mode)
                with self.assertRaisesRegex(PickerRefused, "ambiguous"):
                    picker_proposal(mode, collision, **evidence)

    def test_search_alone_cannot_identify_current_or_choose_between_results(self):
        evidence = self.check_example("mini")
        evidence["browse_after"] = (evidence["search_after"],)
        with self.assertRaisesRegex(PickerRefused, "unfiltered"):
            picker_proposal("mini", CATALOG, **evidence)
        evidence = self.check_example("mini")
        evidence["search_after"] = moment("mini", GOOGLE.label, (GOOGLE, GOOGLE_WORK))
        with self.assertRaisesRegex(PickerRefused, "isolate"):
            picker_proposal("mini", CATALOG, **evidence)
        evidence = self.check_example("mini")
        evidence["search_after"] = mini(GOOGLE.label, [mini_row(GOOGLE.label, "current")], count="1/3")
        with self.assertRaisesRegex(PickerRefused, "footer does not match"):
            picker_proposal("mini", CATALOG, **evidence)

    def test_epochs_processes_wrong_instance_and_unchanged_current(self):
        for mode in ("full", "mini"):
            with self.subTest(mode=mode):
                for changed in ({"epoch": 15}, {"pid": 221}):
                    evidence = self.check_example(mode)
                    evidence["search_after"] = replace(evidence["search_after"], **changed)
                    with self.assertRaisesRegex(PickerRefused, "process or discovery epochs"):
                        picker_proposal(mode, CATALOG, **evidence)
                evidence = self.check_example(mode)
                evidence["search_after"] = moment(mode, GOOGLE.label, (GOOGLE_WORK,))
                with self.assertRaisesRegex(PickerRefused, "isolate"):
                    picker_proposal(mode, CATALOG, **evidence)
                evidence = self.check_example(mode)
                evidence["browse_after"] = evidence["baseline"]
                with self.assertRaisesRegex(PickerRefused, "did not change"):
                    picker_proposal(mode, CATALOG, **evidence)

    def test_unknown_compact_clipped_and_conflicting_viewports(self):
        evidence = self.check_example("mini")
        evidence["browse_after"] = (
            moment("mini", "", CATALOG[:2], current=GOOGLE),
            moment("mini", "", CATALOG[1:], current=GOOGLE_WORK),
        )
        with self.assertRaisesRegex(PickerRefused, "markers disagree"):
            picker_proposal("mini", CATALOG, **evidence)
        for row, error in (
            (mini_row(GOOGLE.label, GOOGLE.provider_name), "footer does not match"),
            (mini_row(GOOGLE.label[:-1], "current"), "clipped"),
        ):
            observed = mini("", [row])
            with self.subTest(error=error), self.assertRaisesRegex(PickerRefused, error):
                parse_viewport("mini", CATALOG, observed)
        observed = full("", [full_row(GOOGLE.label), "", full_row(GOOGLE.label)])
        with self.assertRaisesRegex(PickerRefused, "Duplicate"):
            parse_viewport("full", CATALOG, observed)


class ThreeProviderTransitionChecks(unittest.TestCase):
    def setUp(self):
        _, self.routes = discovery_config("three-provider")
        self.openai, _, self.google_work, self.claude = self.routes
        self.total = len(self.routes)

    def evidence(self, mode):
        baseline = moment(mode, "", self.routes, current=self.openai, total=self.total)
        searched = moment(mode, self.claude.label, (self.claude,), total=self.total)
        after = moment(mode, "", self.routes, current=self.claude, total=self.total)
        return {"baseline": (baseline,), "search_before": searched,
                "search_after": searched, "browse_after": (after,)}

    def test_complete_full_and_mini_panes_propose_exact_claude_scope(self):
        for mode in ("full", "mini"):
            with self.subTest(mode=mode):
                evidence = self.evidence(mode)
                baseline = parse_viewport(mode, self.routes, evidence["baseline"][0])
                after = parse_viewport(mode, self.routes, evidence["browse_after"][0])
                self.assertEqual((baseline.rows, baseline.current), (self.routes, self.openai))
                self.assertEqual((after.rows, after.current), (self.routes, self.claude))
                proposal = picker_proposal(mode, self.routes, **evidence)
                self.assertEqual(proposal.scoped_model, "claude--personal/shared-fixture")
                self.assertIsNone(picker_proposal(mode, self.routes, **evidence, canceled=True))

    def test_search_refuses_cross_kind_results_and_clipped_labels(self):
        clipped = replace(self.claude, label=self.claude.label[:-1])
        for mode in ("full", "mini"):
            for rows, error in (
                ((self.claude, self.openai), "isolate"),
                ((self.claude, self.google_work), "isolate"),
                ((clipped,), "clipped stock picker row"),
            ):
                with self.subTest(mode=mode, rows=rows):
                    evidence = self.evidence(mode)
                    evidence["search_before"] = moment(mode, self.claude.label, rows, total=self.total)
                    with self.assertRaisesRegex(PickerRefused, error):
                        picker_proposal(mode, self.routes, **evidence)

    def test_browse_refuses_a_missing_google_sibling(self):
        for mode in ("full", "mini"):
            with self.subTest(mode=mode):
                evidence = self.evidence(mode)
                visible = tuple(route for route in self.routes if route != self.google_work)
                evidence["browse_after"] = (moment(mode, "", visible, current=self.claude, total=self.total),)
                with self.assertRaisesRegex(PickerRefused, "complete rows"):
                    picker_proposal(mode, self.routes, **evidence)

    def test_refuses_catalog_label_collision_and_duplicate_visible_rows(self):
        collision = (*self.routes[:-1], replace(self.claude, label=self.openai.label))
        for mode in ("full", "mini"):
            with self.subTest(mode=mode):
                evidence = self.evidence(mode)
                with self.assertRaisesRegex(PickerRefused, "ambiguous"):
                    picker_proposal(mode, collision, **evidence)
                evidence["search_before"] = moment(mode, self.claude.label, (self.claude,) * 2, total=self.total)
                with self.assertRaisesRegex(PickerRefused, "Duplicate stock picker row"):
                    picker_proposal(mode, self.routes, **evidence)

    def test_full_refuses_claude_marked_current_before_selection(self):
        evidence = self.evidence("full")
        evidence["search_before"] = moment("full", self.claude.label, (self.claude,), current=self.claude)
        with self.assertRaisesRegex(PickerRefused, "marked current before selection"):
            picker_proposal("full", self.routes, **evidence)


class MeasuredLayoutChecks(unittest.TestCase):
    def test_mini_header_and_row_end_at_measured_column(self):
        source = mini(GOOGLE.label, [mini_row(GOOGLE.label, GOOGLE.provider_name)], count="1/3")
        lines = source.screen.split("\n")
        for line_index in (0, 4):
            for shift in (-1, 1, 2):
                with self.subTest(line=line_index, shift=shift):
                    changed = lines.copy()
                    line = changed[line_index]
                    column = line.index(" " * 3) + 1
                    changed[line_index] = line[:column] + " " * shift + line[column + max(0, -shift):]
                    observed = replace(source, screen="\n".join(changed))
                    with self.assertRaisesRegex(PickerRefused, "layout|footer"):
                        parse_viewport("mini", CATALOG, observed)
        # Spaces in the unused right margin are harmless to measured columns.
        self.assertEqual(parse_viewport("mini", CATALOG, replace(
            source, screen=source.screen.replace("esc\n", "esc  \n")
        )).rows, (GOOGLE,))

    def test_mini_provider_groups_reject_wrong_or_incomplete_headings(self):
        google_row = mini_row(GOOGLE.label, "current")
        work_row = mini_row(GOOGLE_WORK.label, GOOGLE_WORK.model_id)
        google_heading = "  " + GOOGLE.provider_name
        work_heading = "  " + GOOGLE_WORK.provider_name
        clipped_top = mini("", [google_row, work_heading, work_row])
        self.assertEqual(parse_viewport("mini", CATALOG, clipped_top).rows, (GOOGLE, GOOGLE_WORK))
        for rows in (
            [work_heading, google_row],
            [google_row, work_row],
            [google_heading, work_heading, work_row],
            [google_row, work_heading],
            [google_heading, google_row, work_heading, work_row, google_heading, google_row],
        ):
            observed = mini("", rows)
            with self.subTest(rows=rows), self.assertRaisesRegex(PickerRefused, "Mini provider heading"):
                parse_viewport("mini", CATALOG, observed)

    def test_pinned_dimensions_include_a_trailing_blank_line(self):
        source = mini(GOOGLE.label, [mini_row(GOOGLE.label, GOOGLE.provider_name)], count="1/3")
        optional_newline = source.screen.removesuffix("\n")
        self.assertEqual(parse_viewport("mini", CATALOG, replace(source, screen=optional_newline)).rows, (GOOGLE,))
        for screen in (
            source.screen + "\n",
            source.screen.removesuffix("\n\n"),
            source.screen[:-1] + "unexpected",
            " " * (COLUMNS + 1) + "\n" + "\n".join(source.screen.split("\n")[1:]),
        ):
            observed = replace(source, screen=screen)
            with self.subTest(length=len(screen)), self.assertRaisesRegex(PickerRefused, "dimensions"):
                parse_viewport("mini", CATALOG, observed)

    def test_full_picker_requires_measured_border_glyphs_and_order(self):
        source = full("", [full_row(GOOGLE.label, current=True)])
        for exact, substitution in (("┃", "│"), ("╹", "└"), ("▀", "─")):
            with self.subTest(glyph=exact):
                changed = replace(source, screen=source.screen.replace(exact, substitution, 1))
                with self.assertRaisesRegex(PickerRefused, "measured Full picker borders"):
                    parse_viewport("full", CATALOG, changed)
        hidden_row = source.screen.replace("┃\n", "┃\n" + full_row(OPENAI.label) + "\n", 1).removesuffix("\n")
        with self.assertRaisesRegex(PickerRefused, "Contradictory Full picker borders"):
            parse_viewport("full", CATALOG, replace(source, screen=hidden_row))

    def test_query_echo_and_result_label_reject_c0_c1_and_every_bidi_control(self):
        bidi_controls = (0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A))
        self.assertEqual(len(bidi_controls), 12)
        source = moment("mini", GOOGLE.label, (GOOGLE,))
        self.assertEqual(parse_viewport("mini", CATALOG, source).rows, (GOOGLE,))
        lines = source.screen.split("\n")
        for field, index in (("query echo", 2), ("result row", 4)):
            self.assertTrue(lines[index].startswith("  " + GOOGLE.label))
            for codepoint in (*range(0x20), *range(0x7F, 0xA0), *bidi_controls):
                with self.subTest(field=field, codepoint=f"U+{codepoint:04X}"):
                    altered = GOOGLE.label[:10] + chr(codepoint) + GOOGLE.label[11:]
                    changed = lines.copy()
                    changed[index] = changed[index].replace(GOOGLE.label, altered, 1)
                    observed = replace(source, screen="\n".join(changed))
                    with self.assertRaisesRegex(PickerRefused, "unrendered controls|dimensions"):
                        parse_viewport("mini", CATALOG, observed)


_DISPLAY_EPOCH = b"a" * 32
_SECOND_EPOCH = b"b" * 32
_CAPTURE_ADDRESS = ("127.0.0.1", CAPTURE_PORT)
_WIRE_TEXT = "  snow 雪  ".encode("utf-8")
_HEAD = b"POST /v1/chat/completions HTTP/1.1\r\n\r\n"
_OWNER_LITERAL_LIMIT_ERROR = "Owner literal exceeds"
_DISCOVERY_TICKS = (1, 2, 3, 4, 5, 45, 47, 50)
_PREPARED_TICKS = (55, 60, 65, 70, 75, 975, 1050, 1100)


def _catalog(routes=CATALOG):
    rows = []
    for route in routes:
        kind, label = route.provider_name.split("/")
        rows.append(DiscoveryRow(
            DiscoveryTarget(kind, label, route.model_id), route.provider_id, route.label,
            DiscoveryBilling.NO_CHARGE, DiscoveryBilling.NO_CHARGE,
        ))
    return DiscoveryCatalog(tuple(rows), (), None, DiscoverySuggestionStatus.ABSENT)


def _projected_catalog():
    fixture = catalog_checks.OrdinaryDiscoveryTests()
    rules = tuple(fixture.rule(*route.provider_name.split("/"), models=(route.model_id,)) for route in CATALOG)
    return project_ordinary_discovery(**fixture.inputs(*rules))


def _user_stream(body, head=_HEAD):
    return UserStream(len(head), len(head) + len(body), hashlib.sha256(body).hexdigest(),
                      hashlib.sha256(head + body).hexdigest())


def _owner_input(command, literal=b"", epoch=_DISPLAY_EPOCH):
    return command + b" " + epoch + b"\n" + literal


def _scripted_body(model, literal):
    return json.dumps(
        {"model": model, "messages": [{"role": "user", "content": literal.decode("utf-8")}]},
        ensure_ascii=False, separators=(",", ":"),
    ).encode("utf-8")


class ScriptedFullChecks(unittest.TestCase):
    def setUp(self):
        self.endpoint = object()
        self.discovery_scope = ClockScope(UUID(int=99), UUID(int=2), "fixture-clock")
        self.pin_stock(StockIdentity(224, 10001, 15, ClockScope(UUID(int=1), UUID(int=2), "fixture-clock"),
                                     "fixture-terminal", "fixture-loopback"))

    def pin_stock(self, stock):
        self.stock = stock
        self.alpha = TransportIdentity(self.stock.namespace, _CAPTURE_ADDRESS, ("127.0.0.1", 50001))
        self.beta = TransportIdentity(self.stock.namespace, _CAPTURE_ADDRESS, ("127.0.0.1", 50002))
        wire = _scripted_body(GOOGLE.model_id, _WIRE_TEXT)
        self.first = self.flow("fixture-1", self.alpha, 500, user=_user_stream(wire))
        self.second = self.flow("fixture-2", self.beta, 900)

    def flow(self, token, transport, beginning, stock=None, *, first_syn=None, user=None):
        stock = self.stock if stock is None else stock
        syn_time = beginning + 10 if first_syn is None else first_syn
        before, after = sample(beginning), sample(syn_time)
        connect = RealtimeInterval(before.realtime_before_ns, before.realtime_after_ns)
        syn = RealtimeInterval(after.realtime_before_ns, after.realtime_after_ns)
        last = sample(syn_time + 20)
        last_event = RealtimeInterval(last.realtime_before_ns, last.realtime_after_ns)
        return StockFlow(FlowObservation(stock.scope, token, connect, syn), stock, transport, last_event, user)

    def pins(self):
        old = StockIdentity(223, 10000, 14, self.discovery_scope, "discovery-terminal", "discovery-loopback")
        return RunPins(self.pinned(old, 2), self.pinned(self.stock, 3))

    def pinned(self, stock, resources):
        generation = stock.scope.generation.hex

        def pin(role):
            return hashlib.sha256(f"{generation}:{role}".encode()).hexdigest()

        return GenerationPins(stock, tuple(pin(i) for i in range(resources)), pin("custody"),
                              (GuardPin("worktree", "inode-worktree", pin("worktree")),
                               GuardPin("lifecycle", "inode-lifecycle", pin("lifecycle"))),
                              pin("observer"), pin("worker-incarnation"),
                              pin("relay-incarnation") if resources == 3 else None)

    def custody(self, pins, ticks, *, guards=None, remaining=()):
        acquired, read, first, second, started, exited, observed, retired = ticks
        identities = pins.guards if guards is None else guards
        releases = (GuardReadback(identities[0], first), GuardReadback(identities[1], second))
        return CustodyReadback(pins, acquired, read, releases, started, exited, observed, retired, remaining)

    def attempts(self, timing):
        flows = (*timing.pending, *timing.later)
        return tuple(DestinationAttempt(item.stock, item.transport, item.timing.connect,
                                        item.timing.first_syn, item.timing.token) for item in flows)

    def observed(self, pins, timing, *, discovery=None, prepared=None, old_ledger=None, new_ledger=None):
        if discovery is None:
            discovery = self.custody(pins.discovery, _DISCOVERY_TICKS)
        if prepared is None:
            prepared = self.custody(pins.prepared, _PREPARED_TICKS)
        if old_ledger is None:
            old_ledger = ScopedLedger(pins.discovery, (), 0, 0, 0, True)
        if new_ledger is None:
            new_ledger = ScopedLedger(pins.prepared, self.attempts(timing), 0, 0, 0, True)
        return NoForwardEvidence(discovery, prepared, old_ledger, new_ledger)

    def owner(self, route=GOOGLE, catalog=None, *, epoch=14):
        previous = OPENAI if route != OPENAI else GOOGLE
        before = moment("full", "", CATALOG, current=previous)
        search = moment("full", route.label, (route,))
        after = moment("full", "", CATALOG, current=route)
        catalog = _catalog() if catalog is None else catalog
        return open_scripted_owner(
            catalog, ((before,), search, search, (after,)), pid=223, epoch=epoch,
            scope=self.discovery_scope, display_epoch=_DISPLAY_EPOCH, endpoint=self.endpoint, displayed_ns=10,
        )

    def submit(self, route=GOOGLE, literal=_WIRE_TEXT, *, catalog=None):
        owner = self.owner(route, catalog)
        self.assertIsNone(owner.frame(self.endpoint, 20, _owner_input(b"DISPLAY_ACK")))
        self.assertIsNone(owner.frame(self.endpoint, 30, _owner_input(b"INPUT", literal)))
        result = owner.frame(self.endpoint, 40, _owner_input(b"ENTER"))
        self.assertEqual(result.literal, literal)
        return owner, result

    def prepared(self, route, *, config_route=None, label_route=None, custody=True, guards=True, empty=True,
                 worker=None, relay=None):
        config_route = route if config_route is None else config_route
        label_route = route if label_route is None else label_route
        observed = moment("full", "", (label_route,), current=label_route)
        frame = Frame(self.stock.pid, self.stock.epoch, observed.screen)
        pins = self.pins().prepared
        return PreparedCapture(
            self.stock, pins.worker_incarnation if worker is None else worker,
            pins.relay_incarnation if relay is None else relay,
            hashlib.sha256(capture_config(config_route)).hexdigest(),
            frame, (223, 14, self.discovery_scope), custody, guards, empty,
        )

    def timing(self, *, pending=None, later=None, written=1, terminal=None, continuous=True,
               wire=None, observer=None, exit_clock=None):
        terminal = self.stock.terminal if terminal is None else terminal
        write = SubmitWrite(self.stock.scope, terminal, b"\r", written, sample(400), sample(450))
        first = self.first if wire is None else self.flow("fixture-1", self.alpha, 500, user=_user_stream(wire))
        before = (first,) if pending is None else pending
        after = (self.second,) if later is None else later
        authority = self.pins().prepared.observer if observer is None else observer
        exit_proof = StockExit(self.stock, sample(_PREPARED_TICKS[5]) if exit_clock is None else exit_clock)
        return SubmitEvidence(authority, ARM, write, RECEIPT, exit_proof, EXPORT, continuous, before, after)

    def ingress(self, route, wire, *, token="fixture-1", released=True, authenticated=True,
                head=_HEAD, worker=None, relay=None):
        pins = self.pins().prepared
        binding = WorkerHandoffBinding(route.provider_id, pins.worker_incarnation if worker is None else worker,
                                       pins.relay_incarnation if relay is None else relay, CAPTURE_PORT)
        return ScriptedIngress(pins, binding, self.alpha, token, authenticated, released, head, wire)

    def capture(self, route=GOOGLE, *, prepared=None, timing=None, ingress=None, observed=None, pins=None):
        owner, submission = self.submit(route)
        return self.complete(owner, submission, prepared=prepared, timing=timing, ingress=ingress,
                             observed=observed, pins=pins)

    def complete(self, owner, submission, *, prepared=None, timing=None, ingress=None, observed=None, pins=None):
        route = submission.route
        prepared = self.prepared(route) if prepared is None else prepared
        expected_wire = _scripted_body(route.model_id, submission.literal)
        timing = self.timing(wire=expected_wire) if timing is None else timing
        ingress = self.ingress(route, expected_wire) if ingress is None else ingress
        pins = self.pins() if pins is None else pins
        observed = self.observed(pins, timing) if observed is None else observed
        return complete_scripted_capture(owner, submission, prepared, timing, ingress, observed, pins=pins)

    def assert_refused(self, operation, *args, error=PickerRefused, reason="", **kwargs):
        with self.assertRaisesRegex(error, reason):
            operation(*args, **kwargs)

    def test_exact_targets_complete_separate_no_forward_receipts(self):
        for index, (route, literal) in enumerate(((OPENAI, b"first"), (GOOGLE, _WIRE_TEXT)), 1):
            with self.subTest(route=route):
                self.discovery_scope = ClockScope(UUID(int=99 + index), UUID(int=2), "fixture-clock")
                scope = ClockScope(UUID(int=index), self.discovery_scope.boot_id,
                                   self.discovery_scope.time_namespace)
                self.pin_stock(StockIdentity(223 + index, 10000 + index, 14 + index, scope,
                                             "fixture-terminal", "fixture-loopback"))
                catalog = _projected_catalog()
                owner, submission = self.submit(route, literal, catalog=catalog)
                selected = next(row for row in catalog.rows if row.scoped_provider_id == route.provider_id)
                self.assertEqual(owner.display.epoch, submission.display_epoch)
                self.assertEqual(owner.display.route, route)
                self.assertEqual(owner.display.credit, selected.credit)
                result = self.complete(owner, submission)
                wire = _scripted_body(route.model_id, literal)
                self.assertEqual(result.route, route)
                self.assertEqual(result.clock_scope, self.stock.scope)
                pins = self.pins()
                self.assertEqual(result.custody_digests, (pins.discovery.custody_sha256, pins.prepared.custody_sha256))
                self.assertEqual(result.flow_token, self.first.timing.token)
                self.assertEqual(result.body_sha256, hashlib.sha256(wire).hexdigest())
                self.assertFalse(hasattr(result, "literal"))
                self.assert_refused(self.complete, owner, submission, reason="Missing current owner submit")

    def test_identical_wire_and_port_do_not_supply_scope(self):
        wire = _scripted_body(GOOGLE.model_id, _WIRE_TEXT)
        for route in (OPENAI, GOOGLE_WORK):
            with self.subTest(route=route):
                right = self.ingress(GOOGLE, wire)
                wrong = self.ingress(route, wire)
                self.assertEqual(wrong.body, right.body)
                self.assertEqual(wrong.binding.listening_port, right.binding.listening_port)
                self.assert_refused(self.capture, ingress=wrong, reason="chosen scope")
                config = self.prepared(GOOGLE, config_route=route)
                self.assert_refused(self.capture, prepared=config, ingress=right, reason="Mounted singleton")
                other_label = self.prepared(GOOGLE, label_route=route)
                self.assert_refused(self.capture, prepared=other_label, ingress=right)
        other_flow = self.ingress(GOOGLE, wire, token=self.second.timing.token)
        self.assert_refused(self.capture, ingress=other_flow, reason="independently observed flow")

    def test_unverified_handoff_and_stock_flow_identity_refuse(self):
        wire = _scripted_body(GOOGLE.model_id, _WIRE_TEXT)
        for ingress in (self.ingress(GOOGLE, wire, released=False),
                        self.ingress(GOOGLE, wire, authenticated=False)):
            with self.subTest(ingress=ingress):
                self.assert_refused(self.capture, ingress=ingress, reason="Original descriptor handoff")
        stock = StockIdentity(225, 10001, self.stock.epoch, self.stock.scope,
                              self.stock.terminal, self.stock.namespace)
        stranger = self.flow(self.first.timing.token, self.alpha, 500, stock=stock)
        timing = self.timing(pending=(stranger,))
        self.assert_refused(self.capture, timing=timing, reason="Independent flow is outside")

    def test_discovery_catalog_and_pane_epoch_must_match(self):
        incomplete = _catalog((OPENAI, GOOGLE))
        self.assert_refused(self.owner, catalog=incomplete, reason="Unexpected synthetic discovery")
        self.assert_refused(self.owner, epoch=17, reason="pinned discovery process")

    def test_distinct_input_actions_and_sticky_cancel(self):
        for frame in (_owner_input(b"INPUT", b"text"), _owner_input(b"ENTER"),
                      _owner_input(b"DISPLAY_ACK", epoch=_SECOND_EPOCH)):
            with self.subTest(frame=frame):
                owner = self.owner()
                self.assert_refused(owner.frame, self.endpoint, 11, frame)
                valid = _owner_input(b"DISPLAY_ACK")
                self.assert_refused(owner.frame, self.endpoint, 12, valid, reason="closed")
        owner = self.owner()
        self.assertIsNone(owner.frame(self.endpoint, 20, _owner_input(b"DISPLAY_ACK")))
        owner.cancel()
        self.assert_refused(owner.frame, self.endpoint, 30, _owner_input(b"INPUT", b"text"))

    def test_input_from_wrong_endpoint_or_outside_window_refuses(self):
        for endpoint, tick in ((object(), 20), (self.endpoint, 10),
                               (self.endpoint, 30_000_000_010)):
            with self.subTest(tick=tick):
                owner = self.owner()
                self.assert_refused(owner.frame, endpoint, tick, _owner_input(b"DISPLAY_ACK"))

    def test_frame_and_literal_caps_precede_decoding(self):
        for payload, error in ((b"\xff" * 1025, "Owner frame exceeds"),
                               (b"\xff" * 513, _OWNER_LITERAL_LIMIT_ERROR),
                               ("雪".encode() * 171, _OWNER_LITERAL_LIMIT_ERROR),
                               (b"\xff", "not complete UTF-8"),
                               (b"", _OWNER_LITERAL_LIMIT_ERROR)):
            with self.subTest(error=error, size=len(payload)):
                owner = self.owner()
                owner.frame(self.endpoint, 20, _owner_input(b"DISPLAY_ACK"))
                self.assert_refused(owner.frame, self.endpoint, 30, _owner_input(b"INPUT", payload), reason=error)
        for payload in (b"x" * 512, "雪".encode() * 170 + b"xy"):
            self.submit(literal=payload)

    def test_owner_literal_rejects_control_text_and_trailing_bytes_on_enter(self):
        controls = (0, 0x1f, 0x7f, 0x9f, 0x061c, 0x200e, 0x200f, *range(0x2028, 0x202f), *range(0x2066, 0x206a))
        for codepoint in controls:
            with self.subTest(codepoint=codepoint):
                owner = self.owner()
                owner.frame(self.endpoint, 20, _owner_input(b"DISPLAY_ACK"))
                payload = ("a" + chr(codepoint) + "b").encode()
                self.assert_refused(owner.frame, self.endpoint, 30, _owner_input(b"INPUT", payload),
                                    reason="forbidden controls")
        owner = self.owner()
        owner.frame(self.endpoint, 20, _owner_input(b"DISPLAY_ACK"))
        owner.frame(self.endpoint, 30, _owner_input(b"INPUT", b"text"))
        self.assert_refused(owner.frame, self.endpoint, 40, _owner_input(b"ENTER", b"surplus"),
                            reason="contains text")

    def test_only_exact_fresh_user_body_matches_scoped_ingress(self):
        for body in (_scripted_body("wrong-model", _WIRE_TEXT),
                     _scripted_body(GOOGLE.model_id, b"same model, wrong text"),
                     b'{"model":"gpt-fixture","model":"gpt-fixture","messages":[]}',
                     b'{"model":"gpt-fixture","messages":[],"previous_response_id":"old"}'):
            with self.subTest(body=body):
                timing = self.timing(wire=body)
                self.assert_refused(self.capture, ingress=self.ingress(GOOGLE, body), timing=timing)

    def test_exact_non_two_observations_are_inconclusive(self):
        for pending, later in (((), ()), ((self.first,), ()),
                               ((self.first,), (self.second, self.flow("fixture-3", self.beta, 950)))):
            with self.subTest(count=len(pending) + len(later)):
                timing = self.timing(pending=pending, later=later)
                self.assert_refused(self.capture, timing=timing, error=CaptureInconclusive,
                                    reason="flow count differs")

    def test_submit_witness_refuses_early_flow_and_unverified_actual_write(self):
        early = self.flow(self.first.timing.token, self.alpha, 200)
        for timing in (self.timing(pending=(early,)), self.timing(written=0),
                       self.timing(terminal="wrong-terminal"), self.timing(continuous=False)):
            with self.subTest(timing=timing):
                self.assert_refused(self.capture, timing=timing, error=CaptureInconclusive)

    def test_no_new_capture_without_retirement_or_guard_proof(self):
        for prepared in (self.prepared(GOOGLE, custody=False), self.prepared(GOOGLE, guards=False),
                         self.prepared(GOOGLE, empty=False)):
            with self.subTest(prepared=prepared):
                self.assert_refused(self.capture, prepared=prepared, reason="Fresh guarded")

    def test_generation_and_clock_cannot_be_reused_or_substituted(self):
        for scope in (self.discovery_scope, ClockScope(UUID(int=1), UUID(int=3), "fixture-clock"),
                      ClockScope(UUID(int=1), UUID(int=2), "other-clock")):
            with self.subTest(scope=scope):
                self.pin_stock(StockIdentity(224, 10001, 15, scope, "fixture-terminal", "fixture-loopback"))
                self.assert_refused(self.capture, reason="expected generation|clock continuity is unverified")

    def test_peer_activity_and_missing_independent_readback_fail(self):
        pins, timing = self.pins(), self.timing()
        for index in range(3):
            with self.subTest(counter=index):
                counts = tuple(1 if i == index else 0 for i in range(3))
                ledger = ScopedLedger(pins.prepared, self.attempts(timing), *counts, True)
                observed = self.observed(pins, timing, new_ledger=ledger)
                self.assert_refused(self.capture, observed=observed, reason="Nonzero peer activity")
        for phase in ("discovery", "prepared"):
            with self.subTest(phase=phase):
                ledger = ScopedLedger(getattr(pins, phase), (), 0, 0, 0, False)
                option = "old_ledger" if phase == "discovery" else "new_ledger"
                observed = self.observed(pins, timing, **{option: ledger})
                self.assert_refused(self.capture, observed=observed, reason="role inventory")
        remaining = self.custody(pins.prepared, _PREPARED_TICKS, remaining=(pins.prepared.resource_ids[0],))
        observed = self.observed(pins, timing, prepared=remaining)
        self.assert_refused(self.capture, observed=observed, reason="still lists owned resources")

    def test_equal_value_prior_case_observations_do_not_bind_a_fresh_run(self):
        stale = self.observed(self.pins(), self.timing())
        scope = ClockScope(UUID(int=3), UUID(int=2), "fixture-clock")
        self.discovery_scope = ClockScope(UUID(int=98), UUID(int=2), "fixture-clock")
        self.pin_stock(StockIdentity(224, 10001, 15, scope, "fixture-terminal", "fixture-loopback"))
        pins = self.pins()
        timing = self.timing()
        for observed in (self.observed(pins, timing, discovery=stale.discovery),
                         self.observed(pins, timing, prepared=stale.prepared),
                         self.observed(pins, timing, old_ledger=stale.discovery_ledger),
                         self.observed(pins, timing, new_ledger=stale.prepared_ledger)):
            with self.subTest(observed=observed):
                self.assert_refused(self.capture, observed=observed, pins=pins,
                                    reason="independently pinned generation")

    def test_resource_receipt_observer_and_guard_identity_must_all_match(self):
        pins = self.pins()
        expected = pins.prepared
        timing = self.timing()
        changed = (
            GenerationPins(expected.stock, (expected.resource_ids[0], expected.resource_ids[1], "a" * 64),
                           expected.custody_sha256, expected.guards, expected.observer,
                           expected.worker_incarnation, expected.relay_incarnation),
            GenerationPins(expected.stock, expected.resource_ids, "b" * 64, expected.guards, expected.observer,
                           expected.worker_incarnation, expected.relay_incarnation),
            GenerationPins(expected.stock, expected.resource_ids, expected.custody_sha256, expected.guards,
                           "wrong-observer", expected.worker_incarnation, expected.relay_incarnation),
        )
        for stale in changed:
            with self.subTest(stale=stale):
                custody = self.custody(stale, _PREPARED_TICKS)
                observed = self.observed(pins, timing, prepared=custody)
                self.assert_refused(self.capture, observed=observed, pins=pins, reason="pinned generation")
        worktree, lifecycle = expected.guards
        wrong_guard = GuardPin(worktree.role, worktree.inode, "wrong-holder")
        custody = self.custody(expected, _PREPARED_TICKS, guards=(wrong_guard, lifecycle))
        observed = self.observed(pins, timing, prepared=custody)
        self.assert_refused(self.capture, observed=observed, pins=pins, reason="Guard readback differs")
        other_timing = self.timing(observer=pins.discovery.observer)
        self.assert_refused(self.capture, timing=other_timing, pins=pins, reason="differs from the pinned observer")

    def test_custody_acquisition_and_close_require_ordered_readbacks(self):
        pins = self.pins()
        timing = self.timing()
        for sample_index, time_value, reason in (
            (0, 48, "Discovery retirement"),
            (2, 58, "Custody acquisition"),
            (6, 990, "observer close"),
            (7, 1049, "retirement readbacks are out of order"),
        ):
            with self.subTest(sample=sample_index):
                samples = list(_PREPARED_TICKS)
                samples[sample_index] = time_value
                custody = self.custody(pins.prepared, samples)
                observed = self.observed(pins, timing, prepared=custody)
                self.assert_refused(self.capture, observed=observed, pins=pins, reason=reason)

    def test_syn_cannot_precede_connect_even_after_enter(self):
        wire = _scripted_body(GOOGLE.model_id, _WIRE_TEXT)
        reversed_flow = self.flow(self.first.timing.token, self.alpha, 500, first_syn=490,
                                  user=_user_stream(wire))
        timing = self.timing(pending=(reversed_flow,))
        self.assert_refused(self.capture, timing=timing, reason="connect does not precede")

    def test_distinct_tokens_cannot_reuse_one_transport_identity(self):
        duplicate = self.flow(self.second.timing.token, self.alpha, 900)
        timing = self.timing(later=(duplicate,))
        self.assert_refused(self.capture, timing=timing, reason="reuse a transport identity")

    def test_identical_model_text_and_port_cannot_substitute_stream_readback(self):
        wire = _scripted_body(GOOGLE.model_id, _WIRE_TEXT)
        for ingress in (self.ingress(GOOGLE, wire + b" "),
                        self.ingress(GOOGLE, wire, head=b"PUT  /v1/chat/completions HTTP/1.1\r\n\r\n")):
            with self.subTest(ingress=ingress):
                self.assert_refused(self.capture, ingress=ingress, reason="body range or digest")
        exact = _user_stream(wire)
        proofs = (
            UserStream(exact.body_start + 1, exact.body_end, exact.body_sha256, exact.stream_sha256),
            UserStream(exact.body_start, exact.body_end, "a" * 64, exact.stream_sha256),
            UserStream(exact.body_start, exact.body_end, exact.body_sha256, "b" * 64),
        )
        for proof in proofs:
            with self.subTest(proof=proof):
                scoped = self.flow(self.first.timing.token, self.alpha, 500, user=proof)
                timing = self.timing(pending=(scoped,))
                self.assert_refused(self.capture, timing=timing, reason="body range or digest")
        first = self.flow(self.first.timing.token, self.alpha, 500)
        other = self.flow(self.second.timing.token, self.beta, 900, user=exact)
        timing = self.timing(pending=(first,), later=(other,))
        self.assert_refused(self.capture, timing=timing, reason="independently observed flow")

    def test_same_port_failed_connect_without_syn_is_not_a_valid_flow(self):
        pins = self.pins()
        timing = self.timing()
        failed = DestinationAttempt(self.stock, self.alpha, self.flow("ignored", self.alpha, 200).timing.connect,
                                    None, None)
        attempts = (failed, *self.attempts(timing))
        ledger = ScopedLedger(pins.prepared, attempts, 0, 0, 0, True)
        observed = self.observed(pins, timing, new_ledger=ledger)
        self.assert_refused(self.capture, observed=observed, timing=timing, reason="attempts without SYN")

    def test_stock_close_must_follow_enter_and_the_last_attributed_event(self):
        pins = self.pins()
        for closed, reason in ((300, "follow witnessed Enter"), (920, "last attributed stock event")):
            with self.subTest(closed=closed):
                ticks = list(_PREPARED_TICKS)
                ticks[5] = closed
                timing = self.timing(exit_clock=sample(closed))
                custody = self.custody(pins.prepared, ticks)
                observed = self.observed(pins, timing, prepared=custody)
                self.assert_refused(self.capture, timing=timing, observed=observed, pins=pins, reason=reason)

    def test_stock_close_uses_real_clock_bound_and_matches_custody(self):
        after_enter = sample(450)
        overlap = ClockSample(after_enter.realtime_before_ns, _PREPARED_TICKS[5],
                              after_enter.realtime_after_ns)
        self.assert_refused(self.capture, timing=self.timing(exit_clock=overlap), reason="follow witnessed Enter")
        self.assert_refused(self.capture, timing=self.timing(exit_clock=sample(974)), reason="pinned custody close")

    def test_exact_prior_ingress_object_does_not_bind_fresh_stock(self):
        wire = _scripted_body(GOOGLE.model_id, _WIRE_TEXT)
        prior = self.ingress(GOOGLE, wire)
        self.assertEqual(self.capture(ingress=prior).prepared_epoch, 15)

        scope = ClockScope(UUID(int=3), UUID(int=2), "fixture-clock")
        self.pin_stock(StockIdentity(225, 10002, 16, scope, "fixture-terminal", "fixture-loopback"))
        current = self.ingress(GOOGLE, wire)
        self.assertEqual(prior.body, current.body)
        self.assertEqual(prior.transport, current.transport)
        self.assert_refused(self.capture, ingress=prior, reason="freshly pinned custody generation")
        self.assertEqual(self.capture(ingress=current).prepared_epoch, 16)

    def test_matching_source_records_cannot_override_expected_incarnations(self):
        wire = _scripted_body(GOOGLE.model_id, _WIRE_TEXT)
        for field in ("worker", "relay"):
            with self.subTest(field=field):
                wrong_identity = "a" * 64
                identity = {field: wrong_identity}
                changed = self.prepared(GOOGLE, **identity)
                ingress = self.ingress(GOOGLE, wire, **identity)
                self.assert_refused(self.capture, prepared=changed, ingress=ingress,
                                    reason="independently pinned custody")

    def test_typed_but_unattested_submission_cannot_be_used(self):
        owner, submission = self.submit()
        forged = OwnerSubmission(submission.route, submission.discovery_pid, submission.discovery_epoch,
                                 submission.discovery_scope, submission.display_epoch,
                                 submission.literal, submission.submitted_ns, submission.displayed_ns)
        self.assert_refused(self.complete, owner, forged, reason="Missing current owner submit")


def check_retained_panes(root):
    """Optional direct replay of four existing synthetic R16 files by exact hash."""
    for mode, name, digest, is_search in (
        ("full", "picker-current.txt", "6a48163e0c4bd3baf892ba051c920f8cb7045b75e56fea3c1caa76c79d4b3945", False),
        ("full", "picker-search.txt", "0b49dfb99d1f0aa98fb3d2a258f1a695ea4ffb687da299ba53e6a57ede7ec0db", True),
        ("mini", "picker-current.txt", "5607b82470461c5575d6c8b3cab752e2d3e230dfe57ba5cd05e7f1b16b0054c2", False),
        ("mini", "picker-search.txt", "0e02fab409b78d145385d56508359834c6b64098d5b17c1161f66021c4af57c1", True),
    ):
        raw = (root / f"r16-{mode}" / "evidence" / name).read_bytes()
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError(f"Retained {mode} {name} digest mismatch")
        result = parse_viewport(mode, RETAINED_ROUTES, Frame(223, 14, raw.decode("utf-8")))
        if is_search:
            expected_current = None if mode == "mini" else RETAINED_GOOGLE
            if (result.query, result.rows, result.current) != (
                RETAINED_GOOGLE.label, (RETAINED_GOOGLE, RETAINED_GOOGLE_V2), expected_current
            ):
                raise ValueError(f"Retained {mode} search evidence did not match")
        elif result.query or result.current != RETAINED_GOOGLE:
            raise ValueError(f"Retained {mode} current evidence did not match")
        print(f"Retained {mode} {name}: verified")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--retained-r16":
        check_retained_panes(Path(sys.argv[2]))
    else:
        unittest.main()
