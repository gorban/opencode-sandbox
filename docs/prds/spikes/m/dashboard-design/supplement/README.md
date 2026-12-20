# M3a design supplement reference

This is the approved reference for the [design supplement](../../../../prd_m3a1.md#design-supplement):
the workflow, change-review, settings, secret-entry, browser and planning screens that extend
the [locked M3a design](../README.md). Like the locked design, it's a static, clickable prototype
with synthetic data. Treat it as a UX mockup, not production code or an implementation guide, and
don't ship these files.

**Status: approved reference, pending the lock steps.** The operator accepted this design, as design
commit `6a40a74`, for now. It isn't a `design-final` tag, a timed Human acceptance or a full WCAG
2.2 AA sign-off. The [locked M3a design](../README.md) stays authoritative until a replacement is
authorized. Where the two differ, follow the locked design and record the difference for the lock
step. The final accessibility audit is deferred to the implemented build.

`out/` is a [derived copy](#derived-copy) of that commit's files, changed to meet the repository's
code-quality gate. Its own checks and open decisions are listed there.

## What's here

| Path | What |
|---|---|
| [`DESIGN.md`](DESIGN.md) | The design log: direction, decisions, revisions and how each was checked. |
| `out/` | The prototype itself: 41 HTML pages, 4 scripts, 3 stylesheets and 2 SVG assets. There's no build step, no dependencies and no external fixtures. |
| [`out.sha256`](out.sha256) | Checksums for the 50 non-empty files in `out/`. |
| [`out.source.sha256`](out.source.sha256) | Checksums for the same 50 files in the design commit. |
| [`audit/final-6a40a74.wcag-issues.json`](audit/final-6a40a74.wcag-issues.json) | Machine-readable WCAG 2.2 AA findings from the final audit. |

This reference comes from design commit `6a40a744b15e2d5769944f5e9d6641554b53916e` in the design
lab's attempt repository, which isn't published. Each file relates to that commit as follows.

| File | Relation to the design commit |
|---|---|
| `out/` | 37 files are byte-identical. 13 are changed as listed under [Derived copy](#derived-copy). The source Git tree `b25608ac3d1abbaa82e4e77bfe1d6756317ccc3d` also holds an empty `.gitkeep`, which is left out here because the repository refuses dot entries outside its allowed lists. |
| `out.source.sha256` | Computed from the commit's objects. It covers all 50 files as they are in the design commit. |
| `out.sha256` | Computed from the derived files in `out/`. |
| `DESIGN.md` | Blob `dbccac71ccc37a51f210f20d4dfc2e80cc99acc2`, with loopback preview addresses and design-lab work-order paths replaced by plain names. A note at its top says so. |
| `audit/final-6a40a74.wcag-issues.json` | The audit report, SHA-256 `fa34920098ae52e2fef1f5021dccd96374c47432e929cd12b08ae7ee9dd10889`, with its loopback URL and lab evidence paths normalized. Its `portableCopy` field lists what was left out. Verdicts, counts and notes are unchanged. |

Check the prototype from this directory, and list the files that differ from the design commit:

```sh
sha256sum -c out.sha256
diff out.source.sha256 out.sha256
```

## Derived copy

The repository's SonarCloud quality gate allows no new issues. The design commit's `out/` raised
366: one reliability bug and 365 maintainability issues, in `dashboard.js`, `supplement.css` and
ten HTML pages. The operator chose to fix them in place rather than exclude or waive them.
`out.source.sha256` keeps the design commit's checksums; `out.sha256` lists the derived files.

The changes are meant to keep the copy, fixtures and actions the same. They do change one error
path in `dashboard.js` and two accessibility details; see
[What changes for users](#what-changes-for-users). The checks below sample the behaviour rather than
prove it.

| File | Change |
|---|---|
| `dashboard.js` | Nested ternaries, deep nesting and over-complex functions are split into named helpers. Nested template literals, unbraced multi-line blocks, unused variables, a backtracking regular expression and data-attribute access are rewritten. If a local proposal can't be digested, the page now says "Local proposal not recorded. Draft retained." and keeps the draft. That happens when the digest fails, or outside a secure context, where `crypto.subtle` is absent. Before, it left an unhandled rejection. |
| 10 HTML pages | 17 kinds of element change. `role="status"` elements become `<output>`, `role="group"` controls become `<fieldset>`, and the target picker becomes a `<dialog>`. The confirmation's request details become a named `<section>`. The transcript and the request details lose their fixed `tabindex="0"` and are marked `data-scroll-stop`. |
| `app.js` | The target picker keeps its `open` state in step with `hidden`. A `data-scroll-stop` region is a tab stop whenever its content scrolls, and also while it has focus. It is rechecked when it is resized, when its children change and when focus leaves it. |
| `supplement.css` | The 13 duplicate selectors SonarCloud reported, which are 12 selectors with `.reason` used three times, are each merged into one rule, keeping the cascade. It didn't report two selectors that appear again in a later `@container` or `@media` block with the same condition, and those are unchanged. Small rules give the native elements the same boxes as the elements they replace, at the sizes and states checked below. |

### How it was checked

Each check except the focus check compared this copy with the design commit's files. Every copy was
served over loopback with the reference CSP and driven in headless Chromium 160. Firefox and Safari
weren't tested. The behaviour and keyboard checks were run again after the focus fix, on the
corrected copy.

- **Behaviour:**
  - A seeded crawl drove all 41 pages, 4 runs each, with up to 30 actions per run on a frozen
    clock: clicks, typed values, selects and Escape.
  - After each step it compared the page, form values, focus, URL, history, page errors and
    requests.
  - All 5,084 steps match. Every difference is one of the 17 element changes, checked against the
    exact elements and attributes each one was meant to change.
  - The crawl samples interactions. It does not cover every path, timing or error.
- **Keyboard:**
  - Native Tab, Page Down, Page Up, Enter, Arrow and Escape keys were pressed on the six
    transcript pages and the confirmation, at 1280×900, 1280×560 and 390×844.
  - The confirmation was also checked at 1280×500, the first tested size where its details scroll.
  - Where a region scrolls, the tab order is identical, the region is entered in the same number
    of Tab presses, and Page Down and Page Up reach its end and its top.
- **Focus across the scroll threshold:**
  - This check compared the corrected copy with the copy before the focus fix, not with the design
    commit, where the regions were always tab stops.
  - For the request details (1280×500 and 1280×900) and a transcript (1280×900 and 390×844), the
    window was resized while the region had focus, in both directions.
  - The region kept its stop while it had focus. Once Tab moved focus away from a region that no
    longer scrolled, the stop was gone and Shift+Tab didn't return to it. A region that started to
    scroll became a stop, and Tab reached it.
  - Before the fix, the region kept its stop after focus left it.
- **Failed digest:**
  - This check ran on an earlier revision of this copy with the same `dashboard.js`.
  - With `crypto.subtle` absent and with a rejected digest, the page showed the message, kept the
    form and raised no unhandled rejection. A normal local proposal was still recorded.
- **Appearance and accessibility tree:**
  - All 41 pages were captured at 1280×900 and 390×844 after load, plus six clicked states: the
    target picker opened on two transcript pages at both sizes and on the diff page at 1280 pixels,
    and the fleet tree toggled at 1280 pixels.
  - For each of those 88 states, the computed style and box of every element, including `html` and
    `body`, the text, and the accessibility tree match the design commit.
  - Where an element changed type, a few computed values differ only because of that type:
    `unicode-bidi` becomes `normal` on the new `<fieldset>`, `<dialog>` and `<span>` elements, and
    `grid-template-rows` and `grid-template-columns` are reported as `none` on the state cards,
    whose grid is still laid out the same. The request details' role changes as described below.
  - Six actions couldn't be tried, in either copy:
    - the confirmation's replay button, at both sizes, which the open dialog covers;
    - the sign-in retry button, at both sizes, which wasn't visible;
    - the diff page's target picker and the fleet tree toggle, at 390 pixels, which weren't visible.
  - This compares computed values, not pixels, and doesn't assess right-to-left text.

### What changes for users

- **Request details:** screen readers announce them as a named region, not a group, with the same
  name, "Request details".
- **Tab stops:**
  - The transcript and the request details are tab stops while they have content to scroll.
  - One that has focus stays a tab stop until focus leaves it, even if it stops scrolling. Then it
    is rechecked. If only the window lost focus, it stays a tab stop, so focus can return to it.
  - In the design commit they were always tab stops, including when nothing scrolled.
- **Known limitation, same as the design commit:** on the sandbox terminal page, and on the diff
  page at 390 pixels, the keyboard doesn't reach the transcript or the target picker.

### Status of the derived copy

- The [accessibility audit](#accessibility-wcag-22-aa) is of the design commit. This copy has had
  only the automated Chromium comparison above.
- Still open:
  - a WCAG 2.2 AA re-audit of this copy, including other browsers;
  - the design owner's acceptance of the two changes under What changes for users.

## View

Serve `out/` over loopback with the reference CSP below, for example with
`tools/serve-csp.py out 8765` from design-starter-kit, and open `/fleet.html`.

```text
default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
```

In-place navigation fetches HTML from the same origin and needs `connect-src 'self'`.

## How it was chosen

It was designed with [design-starter-kit](https://github.com/gorban/design-starter-kit), following
the process in [prd_m3a1](../../../../prd_m3a1.md#design-supplement) and the
[council brief](../brief/WORKFLOW_DESIGN_COUNCIL.md).

- Four isolated attempts worked from the same brief and synthetic fixtures.
- Two council rounds scored them under neutral labels, and the operator scored each round.

| Round | Candidate | Borda | Council rubric | Operator rubric |
| --- | --- | ---: | ---: | ---: |
| 1 | a1-impeccable | 1.00 | 94.5 | 71 |
| 1 | a2-hallmark | 0.50 | 79.5 | 75 |
| 1 | a4-claude-design | 0.50 | 71.5 | 65 |
| 1 | a3-frontend-design | 0.00 | 47.0 | 51 |
| 2 | a1-impeccable | 1.00 | 94.5 | 77 |
| 2 | a2-hallmark | 0.75 | 78.0 | 66 |
| 2 | a4-claude-design | 0.00 | 68.0 | 52 |

After round two the operator selected a1-impeccable for its attention handling, navigation and
execution view, and recorded decisions for its refinement. A single-design refinement and five
polish passes followed, then the final audit below. The refinement added no new ranking. The
ballots, review logs and decision records stay in the design lab.

## Accessibility (WCAG 2.2 AA)

| Audit | Design commit | Fail | Needs review | Pass | N/A |
|---|---|---|---|---|---|
| Final ([`audit/final-6a40a74.wcag-issues.json`](audit/final-6a40a74.wcag-issues.json)) | 6a40a74 | 0 | 1 | 43 | 11 |

The audit's status is **incomplete**. It is of the design commit, not of the
[derived copy](#derived-copy).

- **Open: 2.2.1 Timing Adjustable.** The fixtures carry approval and lease expiry, and sign-in has
  an expired state, but the prototype never counts down or enforces a limit, so behaviour at expiry
  can't be observed here. The checks for the implemented build are in
  [prd_m3a1](../../../../prd_m3a1.md#accessibility-wcag-22-aa).
- **Optional advisories (3):**
  - **4.1.3:** on the Tier B gate, the run's own state change is announced only after Return to run.
  - **4.1.3:** focused results repeat their whole text as a group name.
  - **1.4.12:** the Planning workflow overlay truncates its value under text spacing at narrow
    widths. The full value stays available.
- **Limits:** the audit covered Chromium and WebKitGTK. Spoken screen-reader output, Safari and
  VoiceOver weren't tested.

## License and attribution

These files are covered by the repository's [LICENSE](../../../../../../LICENSE). It is identical to
the license supplied with the design brief.

The prototype's links and notices are part of the design:
- the shell (`out/shell.js`) and sign-in page (`out/signin.html`) show the project's copyright line
  and link;
- the Licenses page shows synthetic third-party notices from `out/dashboard.js`.
