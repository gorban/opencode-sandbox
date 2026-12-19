# M3a design supplement reference

This is the approved reference for the [design supplement](../../../../prd_m3a1.md#design-supplement):
the workflow, change-review, settings, secret-entry, browser and planning screens that extend
the [locked M3a design](../README.md). Like the locked design, it's a static, clickable prototype
with synthetic data. Treat it as a UX mockup, not production code or an implementation guide, and
don't ship these files.

**Status: approved reference, pending the lock steps.** The operator accepted this design for now.
It isn't a `design-final` tag, a timed Human acceptance or a full WCAG 2.2 AA sign-off. The
[locked M3a design](../README.md) stays authoritative until a replacement is authorized. Where the
two differ, follow the locked design and record the difference for the lock step. The final
accessibility audit is deferred to the implemented build.

## What's here

| Path | What |
|---|---|
| [`DESIGN.md`](DESIGN.md) | The design log: direction, decisions, revisions and how each was checked. |
| `out/` | The prototype itself: 41 HTML pages, 4 scripts, 3 stylesheets and 2 SVG assets, all written by hand. There's no build step, no dependencies and no external fixtures. |
| [`out.sha256`](out.sha256) | Checksums for the 50 non-empty files in `out/`. |
| [`audit/final-6a40a74.wcag-issues.json`](audit/final-6a40a74.wcag-issues.json) | Machine-readable WCAG 2.2 AA findings from the final audit. |

This reference comes from design commit `6a40a744b15e2d5769944f5e9d6641554b53916e` in the design
lab's attempt repository, which isn't published. Each file relates to that commit as follows.

| File | Relation to the design commit |
|---|---|
| `out/` | Byte-identical, file for file. The source Git tree `b25608ac3d1abbaa82e4e77bfe1d6756317ccc3d` also holds an empty `.gitkeep`, which is left out here because the repository refuses dot entries outside its allowed lists. `out.sha256` covers all 50 files. |
| `out.sha256` | Computed from the commit's objects. |
| `DESIGN.md` | Blob `dbccac71ccc37a51f210f20d4dfc2e80cc99acc2`, with loopback preview addresses and design-lab work-order paths replaced by plain names. A note at its top says so. |
| `audit/final-6a40a74.wcag-issues.json` | The audit report, SHA-256 `fa34920098ae52e2fef1f5021dccd96374c47432e929cd12b08ae7ee9dd10889`, with its loopback URL and lab evidence paths normalized. Its `portableCopy` field lists what was left out. Verdicts, counts and notes are unchanged. |

Check the prototype from this directory:

```sh
sha256sum -c out.sha256
```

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

The audit's status is **incomplete**.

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
