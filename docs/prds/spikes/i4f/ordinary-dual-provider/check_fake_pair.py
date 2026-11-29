"""Evidence parser checks. Modeled frames are separate from retained stock panes."""

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sys
import unittest

from fake_pair_probe import (
    CAPTURE_PORT, CAPTURE_SENTINEL, CATALOG, COLUMNS, DISCOVERY_PORT, LINES, MINI_END, Frame, PickerRefused, Route,
    capture_config, discovery_config, parse_viewport, picker_proposal,
)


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


def moment(mode, query, routes, current=None):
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
    return mini(query, rows, count=f"{len(routes)}/3" if query else "3")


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
