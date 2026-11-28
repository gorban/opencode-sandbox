# Shared UI contract and fixture set: Gate 1 walkthrough

- Lane: **Shared UI contract** (reserved in the [PRD index](../../../README.md)). Branch:
  `ui-contract-design`.
- Parent: [Gap M3.6](../../../prd_m3.md#concrete-gaps-and-checkboxes). Workflow fixtures:
  [prd_n Wave 0](../../../prd_n.md#wave-0-prove-and-decide). Code home:
  [prd_m3a3](../../../prd_m3a3.md#code-home).
- State: **Design for review; no code.**
- Reviews needed: security; general, PR-style; and reciprocal review from **PRD M coordination** and
  **PRD N workflows & supervision**, who implement the host side (Python `oc_daemon` and
  `oc_controller`, and the Rust Tauri shell).

## 0. Overview

This is the [Gate 1 pseudocode walkthrough](../../../README.md#implementation-review-gates) for the
dashboard's wire contract and shared fixture set: normal flow, failure and recovery, trust
boundaries, how tests verify each part, and a proposed resolution for every open choice the PRDs
left unreviewed.

**What the lane owns.** `apps/dashboard/src/lib/contract/` and `apps/dashboard/src/lib/fixtures/`,
and nothing else: plain data (JSON Schema, JSON fixtures) and small TypeScript logic modules, each
with a `*.spec.ts` at 100% line and branch coverage.

**What it does not own.** The typed client (`apps/dashboard/src/lib/client/`), the fixture transport
and the fixture server: the Frontend foundation lane builds them in Wave 0 step 5, and this document
says what they must satisfy. The shared files (`package.json`, the lockfile, the vite, eslint,
prettier, playwright and tsconfig files, `app.html`, `app.d.ts`, the root layout, the Storybook
config): the fixture import lint rule is a [request](#5-requests-to-other-lanes). Any `oc_*` Python
module, and the spike directories `dashboard-design/` and `web-ui/` (read-only sources).

**The shape.** One contract, `oc.dashboard@1`: three message families (queries, commands, one event
stream) over three transports (`native`, `loopback`, `fixture`), with `oc-ui@1` carried as data. One
portable JSON Schema subset and parsing profile, enforced by a hand-written Python validator,
generated TypeScript validators and, in Rust, only the profile, envelope and `op` table. One fixture
set, kept out of releases by a build-graph check. One trust rule: no free-text host voice on the
wire.

**Reading guide.** Tier A is the Approval Inbox (`oc_controller`), Tier B the Human Inbox; T7 and T8
are prd_n3 traps. A **Proposed resolution (needs review)** block gives options with pros, cons, a
time estimate and a recommendation. A name marked *working* waits for its owner.

| Reader | Start with |
|---|---|
| Security | [4](#4-provenance-trust-boundaries-failure-and-recovery-and-test-verification), then [1.3](#13-commands-writes), [1.8](#18-sessions-and-transports), [2.4](#24-what-validation-is-and-is-not) to [2.7](#27-failure-and-recovery), [3.6](#36-how-tests-use-fixtures-and-keeping-them-out-of-a-release) |
| PRD M coordination, PRD N (host side) | [1.2](#12-reads-queries) to [1.6](#16-error-codes), [2.6](#26-where-the-host-gets-the-schema-and-the-trust-boundary), [2.7](#27-failure-and-recovery), [3.4](#34-new-synthetic-scenarios-world-crew-origin-m36-new), [4.3](#43-command-binding-to-what-the-operator-saw), then [5](#5-requests-to-other-lanes) |
| Tauri owners | [1.8](#18-sessions-and-transports), [2.3](#23-one-validator-per-language), [2.5](#25-parsing-one-profile-three-implementations), then [5](#5-requests-to-other-lanes) |
| Dashboard design | [3.1](#31-sources-and-merge-rules), [3.2](#32-merge-table), [3.5](#35-hostile-strings), [4.1](#41-field-provenance) |
| Frontend foundation | [1.7](#17-client-shape-for-the-foundation-lane), [1.8](#fixture-transport-and-servers-requirements-on-the-foundation-lane), [2.3](#23-one-validator-per-language), [3.6](#36-how-tests-use-fixtures-and-keeping-them-out-of-a-release), then [5](#5-requests-to-other-lanes) |

## Decisions proposed in this walkthrough

Every row needs review. "Host owners" are PRD M coordination and PRD N workflows & supervision;
"design owner" is Dashboard design.

| Id | Decision | Where | Sign-off from |
|---|---|---|---|
| DP-01 | Digests are bare lower-case 64-hex SHA-256. A field a PRD already names keeps its name; a new one ends `_sha256` | [1.1](#11-envelope) | host owners, foundation lane |
| DP-02 | Exact version match at runtime: closed objects, same major, `minor` and schema digest, no skew tolerance. Unknown fields and values are invalid frames. Adding a value to any enum is a minor change for skew, but a new value in an `x-oc-authority` enum still needs security review | [1.5](#15-versioning), [2.2](#22-the-portable-subset) | security, host owners, Tauri owners |
| DP-03 | Wire limits (request 8 KiB, response 256 KiB, event 64 KiB, cursor 512 bytes) and size budgets: lint L9 proves every request, response, event and bound-view schema fits its cap at 6 bytes per code point, measured on sanitised text. This holds only because the host serialises with `ensure_ascii=False` | [1.1](#11-envelope), [4.1](#41-field-provenance) | host owners, Tauri owners, security |
| DP-04 | Per-position bounds (names, titles, summaries, evidence, step-log lines, thread entries, 16 active runs, 16 KiB artifact pages of at most 256 KiB, `note` 2 KiB) | [1.1](#11-envelope) | host owners (PRD N), design owner |
| DP-05 | `oc-ui@1` surfaces move to their own `run.surfaces` query, one surface per page. The run view keeps a count and owner pills | [1.2](#12-reads-queries) | host owners (PRD N), design owner |
| DP-06 | One monotonic sequence across registry, `oc_controller` and inbox; a per-topic last-changed map and no event ring | [1.2](#12-reads-queries), [1.4](#14-events-one-live-stream) | host owners |
| DP-07 | The error-code table, including the new codes marked `*` (`UNAUTHORIZED`, `SESSION_RETIRED`, `STALE_APPROVAL_REVISION`, `DIGEST_MISMATCH`, `CARD_SUPERSEDED`, `WORKER_UNAVAILABLE`, `CONTRACT_UNAVAILABLE`, `EVIDENCE_NOT_VIEWED`, `STORE_DEGRADED` and others). Unknown records read as `UNAUTHORIZED` | [1.6](#16-error-codes) | host owners |
| DP-08 | Command order: admission, mutex (session, replay, authority pre-check, revision), release, `safe_run`, mutex again (binding, pin compare, evidence viewed), apply. One decision mutex, never held across `safe_run`. One `UNAUTHORIZED` whether or not the record exists | [1.3](#13-commands-writes) | security, host owners |
| DP-09 | A revision pre-compare in step 2, so a stale tab starts no worker container | [1.3](#13-commands-writes), [4.3](#43-command-binding-to-what-the-operator-saw) | host owners, security |
| DP-10 | Pins are required and come from the live row, by `gate_kind` (`code_review`, `decision`). No optional pin fields | [1.3](#13-commands-writes), [4.3](#43-command-binding-to-what-the-operator-saw) | host owners (inbox), security |
| DP-11 | Idempotency keys: 22 to 64 base64url characters, records written only at commit and keyed `(principal, key)`, 10 minutes, 256 per principal, `IDEMPOTENCY_TABLE_FULL`, at most 3 attempts in 60 s | [1.3](#13-commands-writes) | host owners, security |
| DP-12 | A resume-batch run changed after display: `CARD_SUPERSEDED`, resume nothing, fresh card (option A). `daemon_incarnation` equals `epoch` | [1.3](#13-commands-writes) | host owners (PRD N) |
| DP-13 | Inbox actions: `action_id` is a host identifier, `kind` a closed enum, button text and accessible name come from `kind` only. An authored label sits beside the button, never on it | [1.3](#13-commands-writes), [4.1](#41-field-provenance) | security, design owner, host owners (inbox) |
| DP-14 | Spooled evidence is must-display with a host-voice size line. The host accepts an approving action that binds it only after this session fetched every page (`EVIDENCE_NOT_VIEWED`); the client fetches a page only when it is visible, with no prefetch, and the pager is hidden from the UI SDK bridge. **Residual risk:** the host can prove "fetched by this session", not "seen", so seen rests on the client rule | [1.3](#13-commands-writes), [4.3](#43-command-binding-to-what-the-operator-saw) | security, host owners, design owner |
| DP-15 | Events: invalidate plus a `thread.entries` payload coalesced per thread (option C); 15 s heartbeat, 45 s silence is a disconnect; three bad frames end a stream; 64-frame consumer queue | [1.4](#14-events-one-live-stream), [1.7](#17-client-shape-for-the-foundation-lane) | host owners, foundation lane |
| DP-16 | Backpressure never retires a session, on either transport: overflow or a missed write deadline drops that session's queued events and sends `stream.reset {overflow}` (loopback closes the stream only if the reset cannot be written). At most one overflow reset per session per 5 s, then `thread` goes invalidate-only; per-source rate limits (proposed 20 frames per second per thread) limit emission, not storage; the client refetch is bounded and an unchanged re-read keeps an armed approval | [1.4](#14-events-one-live-stream), [1.7](#17-client-shape-for-the-foundation-lane), [1.8](#18-sessions-and-transports) | host owners, Tauri owners, security |
| DP-17 | Native Tauri commands: generic read and stream plus one command per privileged op (option B) | [1.8](#18-sessions-and-transports) | Tauri owners, security |
| DP-18 | WebView reload: every `open()` retires the previous session, and Rust also retires on main-frame load start (option A) | [1.8](#18-sessions-and-transports) | Tauri owners, security |
| DP-19 | Native UDS bridge: one connection and one stream per session, `bridge.hello` outside the contract (a second hello closes the first), retire by closing the connection. Native has no idle TTL | [1.8](#18-sessions-and-transports) | Tauri owners, host owners |
| DP-20 | Automation build: no credential code, fixture daemon declares `host: "fixture"`, private per-run socket. E2E runs the release build with one `EXPECTED_HOST` constant changed, and a positive check asserts that the release output's `EXPECTED_HOST` is `daemon`. `host` guards packaging accidents; it does not authenticate | [1.8](#18-sessions-and-transports) | Tauri owners, security, foundation lane |
| DP-21 | Loopback: contract routes under `/api/dashboard/v1/`, reads need CSRF, `touch=False` for reads and stream, activity throttled to one touch a minute (option A), NDJSON event carrier (option A) | [1.8](#18-sessions-and-transports) | host owners, security, foundation lane |
| DP-22 | JSON Schema draft 2020-12 | [2.1](#21-draft-layout-identifiers-digest) | security, host owners, foundation lane |
| DP-23 | Layout: `$id` under `.invalid`, no retriever, `index.json`, `DIGEST`, `-text`. A schema change lands as one joint change with the pins | [2.1](#21-draft-layout-identifiers-digest) | foundation lane, host owners, Tauri owners |
| DP-24 | Portable subset: allowlist enforced by every loader, no floats, integers inside ±(2^53 − 1), depth 16, code-point lengths plus byte caps, `pattern` only as one bounded class, `oneOf` only with a required `const` discriminator, `GitOid` as a class plus a semantic rule | [2.2](#22-the-portable-subset) | security, host owners, Tauri owners, foundation lane |
| DP-25 | One `unicode-policy.json` that all three languages generate their tables from, with the full replacement set enumerated, a fixed CR and CRLF algorithm, joiners U+200C and U+200D kept in `Authored`, and a corpus test of every G case against it. The `reject` list stays a constant in `oc_address.py` | [2.2](#22-the-portable-subset) | security, host owners, design owner |
| DP-26 | Python: a hand-written stdlib validator plus a required differential CI job against `jsonschema` 4.26.0 | [2.3](#23-one-validator-per-language) | host owners, security, foundation lane |
| DP-27 | Rust validates the profile, envelope and `op` table only (option A) | [2.3](#23-one-validator-per-language) | Tauri owners, security |
| DP-28 | TypeScript: Ajv standalone as a build-time dependency, a vendored `ucs2length`, our own types generator | [2.3](#23-one-validator-per-language) | foundation lane, security |
| DP-29 | One strict parsing profile (BOM, duplicate keys, floats, depth, surrogates) in all three languages | [2.5](#25-parsing-one-profile-three-implementations) | security, host owners, Tauri owners, foundation lane |
| DP-30 | Digests: Tier A `digest` stays `Payload.digest()` unchanged, with fixture digests from synthetic `Payload` records; new digests (`content_digest`, `before_sha256`, `after_sha256`) use one canonical JSON; each digest kind has exactly one host function with test vectors; the self-check proves projected fields are covered; lint L10 ties covered fields to must-display | [2.4](#24-what-validation-is-and-is-not), [4.3](#43-command-binding-to-what-the-operator-saw) | host owners, security |
| DP-31 | Every outbound frame is self-checked in a release (option A, budget to be measured) | [2.4](#24-what-validation-is-and-is-not) | host owners |
| DP-32 | Authored text is sanitised at intake on every write path, so agent text cannot make an outbound frame invalid | [2.4](#24-what-validation-is-and-is-not), [4.1](#41-field-provenance) | security, host owners |
| DP-33 | The schema is installed into `$STATE/contract/<digest>`, loaded by a checking loader and chosen by the daemon's own pin (option A) | [2.6](#26-where-the-host-gets-the-schema-and-the-trust-boundary) | host owners, security |
| DP-34 | Contract unavailable is a daemon state: no dashboard endpoint, every contract-validated write path refuses with `CONTRACT_UNAVAILABLE`, the client shows `host_unavailable` | [2.7](#27-failure-and-recovery) | host owners, security |
| DP-35 | Three fixture worlds, never mixed. Locked design data is compared as rendered text through a typed merge map | [3.1](#31-sources-and-merge-rules), [3.2](#32-merge-table) | design owner |
| DP-36 | The two design rows whose names break the address grammar move to the hostile world (option A). Design `hi-2` is an `-o` advisory, and its options print as an ordinal plus authored text | [3.1](#31-sources-and-merge-rules), [3.2](#32-merge-table) | design owner |
| DP-37 | Both lease launch paths get fixtures, because prd_n1 §5 and the Wave 1 finish line disagree | [3.4](#34-new-synthetic-scenarios-world-crew-origin-m36-new) | PRD N owners |
| DP-38 | Crew pipeline autonomy `nudge_bounded` with every cap 0; the scenario and restart set; inbox `status` from the spike enum, with prd_n3's `open` and `auto_resolved` for PRD N to reconcile. **(decision needed)** whether any `-o` path may raise a lane-pausing `captain_hold` gate | [3.4](#34-new-synthetic-scenarios-world-crew-origin-m36-new), [1.2](#12-reads-queries) | PRD N owners |
| DP-39 | Working names (`kind` values, `approvable`, held-apart reason codes) and the `[Workflow: <workflow_id>]` badge added to the design supplement | [3.2](#32-merge-table), [3.4](#34-new-synthetic-scenarios-world-crew-origin-m36-new) | host owners, design owner |
| DP-40 | Fixture exclusion: the build-graph check is primary; import lint, marker and per-frame canary grep, and a positive control are backstops. Canary is `fx6c1d` plus 26 base32 characters | [3.6](#36-how-tests-use-fixtures-and-keeping-them-out-of-a-release) | foundation lane, Tauri owners, security |
| DP-41 | Provenance: closed `source` enum with no `peer`, order `sandbox < orchestrator < operator < builtin`, lowest input wins, templates never composed | [4.1](#41-field-provenance) | security, host owners, design owner |
| DP-42 | Agent-filled form fields stay outside the bridge's writable registry (option A) | [4.1](#41-field-provenance) | security, design owner |
| DP-43 | Per-field `Withheld` only. Tier A keeps Deny; Tier B keeps its non-approving actions. A withheld field raises a Health Ribbon count | [4.1](#41-field-provenance) | security, host owners, design owner |
| DP-44 | No truncation of anything an operator decides. Oversize at creation is refused, or spooled (host gates), or, for a host gate beyond the 256 KiB artifact bound, a `content_too_large` item with no approving action; an oversize `-o` post is refused. Approve and Resolve exist only in the open card | [1.3](#13-commands-writes), [4.3](#43-command-binding-to-what-the-operator-saw) | security, host owners |
| DP-45 | Re-arm after a change: a trusted (`isTrusted`) activation whose initiating keydown or pointerdown also came after the change and while visible, plus 750 ms of visible dwell, for every Approve and Resolve; the constant has one home, `contract/arming.ts`; change review adds an acknowledged "what changed" view | [4.3](#43-command-binding-to-what-the-operator-saw) | security, design owner |
| DP-46 | Test rows V1 to V11 with owners, and the gate 4 procedure for this lane | [4.5](#45-how-tests-verify-each-item) | all lanes |
| DP-47 | Tier A `Payload` gains a kind-specific bound body (with a `format_version` bump), hashed by the same `Payload.digest()`, for `workflow_run_lease` and `workflow_resume_batch`: the cards display exactly that body. The current `Payload` does not cover it, so both kinds are unsupported until then | [2.4](#24-what-validation-is-and-is-not), [5](#5-requests-to-other-lanes) | host owners (`oc_controller`), security |

## 1. Contract, versioning, client shape and transports

This section fixes `oc.dashboard@1`: envelope, queries, commands and their order, events,
versioning, client shape, transports and the error-code table. The foundation lane builds the
client, fixture transport and fixture server
([Wave 0 step 5](../../../prd_n.md#wave-0-prove-and-decide)); this section says what they must
satisfy. `oc-ui@1`
([prd_n3 §2](../../../prd_n3.md#2-declarative-dashboard-surfaces-oc-ui1--zero-untrusted-js-in-trusted-host-chrome))
travels inside the contract as data, `-o` never speaks it, and the spike ids `oc.m3a.web@1` and
`oc.m3.readonly_projection@1` are evidence only.

### 1.1 Envelope

Every object in every frame is closed (`additionalProperties: false`). UTF-8 JSON, integers only,
parsed under the [section 2 profile](#25-parsing-one-profile-three-implementations).

| Frame | Fields |
|---|---|
| Request | `kind: "request"`, `contract` (`"oc.dashboard@1"`), `minor`, `id`, `op`, `session`, `params`. Commands add `idempotency_key`, `binding`. |
| Response | `kind: "response"`, `contract`, `minor`, `id` (echo), `ok`, `session` (echo), then `snapshot_seq` + `data`, or `error`. |
| Event | `contract`, `minor`, `kind: "event"`, `event`, `delivery`, `epoch`, `seq`, `session` (echo), `cursor` (non-control), `data`. |

| Rule | Detail |
|---|---|
| `id` | Client-minted `[A-Za-z0-9_-]{1,64}`, no authority. A duplicate in-flight `id` is refused (`FRAME_INVALID`). |
| `session` | `{read_session_id, session_generation}`: 32-character noncredential alias, positive safe integer ([web-ui spike](../web-ui/WALKTHROUGH.md#projection-and-transport)). No credential is ever in a frame. |
| Actor | No field names an actor or role. The host derives the principal from the authenticated transport. |
| Strings | No free-text host voice on the wire. A string is a closed enum code (the client supplies its text), an `oc_address`-grammar identifier, a digest, or `Authored = {text, source, truncated}` ([4.1](#41-field-provenance)). Ribbon lines, `security_delta` lines and labels are codes plus typed parameters, or `Authored`. |
| Withholding | Per field, never per entity. A field the host cannot project is `Withheld = {placeholder: "WITHHELD", reason_code}`, `reason_code` in `source_not_allowed`, `unrecorded_write_path`, `self_check_failed`, `too_large`. The entity's host fields and actions stay. An authored field's type is `Authored \| Withheld`. |
| Digests | Bare lower-case 64-hex SHA-256 (`^[0-9a-f]{64}$`), no prefix. A field a PRD already names keeps its name (`digest`, `content_digest`, `displayed_content_digest`, `expected_artifact_digest`, `spec_digest`, `workflow_plan_digest`, `plan_digest`, `blob_sha256`, `skill_sha256`). A new field ends `_sha256`. Host codes in data are lower snake_case enums; only error codes are SCREAMING_SNAKE. |
| `error` | `{code, retry_after_ms?}`, `code` from [1.6](#16-error-codes). |
| Limits (proposed) | Request 8 KiB (the web-host's `BODY_LIMIT` is 256 bytes, so this needs a host change), response 256 KiB (`MAX_RESPONSE_BYTES`), event frame 64 KiB, cursor 512 bytes. Both ends enforce before decode. Lint L9 ([4.1](#41-field-provenance)) proves that every request, response, event and bound-view schema fits its cap at the worst-case wire size: 6 bytes per code point, 3 for U+FFFD, measured on sanitised text. That holds only if the host serialises with `ensure_ascii=False`, as `oc_web_host.py` and the projection spike do; Python's default would escape an astral character as 12 bytes. |
| Page cursors | Projection codec (projection spike §4.2, [codec](../projection/PROJECTION_WALKTHROUGH.md#42-collision-free-canonical-cursor-codec)). `cursor_malformed` and `cursor_scope_mismatch` map to `CURSOR_INVALID`; the client restarts without a cursor. |
| Stream cursor | Opaque `"v1." + base64url({epoch, seq})` on every non-control event. It is unauthenticated. The host answers `stream.reset` to a cursor from another epoch or with `seq` above its own current value, and never waits on it. |

Proposed bounds for `Authored` positions and lists, sized so that L9 passes. L9 proves a bound view
from these per-field maxima alone; no container total is a schema keyword. The PRD limits are inputs
(`inbox_post` 16 KiB in total, which is a host intake check; overlay `state_json` 32 KiB; 8
overlays).

| Position | `maxLength` (code points) / `x-oc-max-bytes` |
|---|---|
| Name, label, branch, instance name, stage name | 120 / 480 |
| Title, thread title | 200 / 800 |
| Action `label` | 80 / 320. `snooze` `minutes` is 1 to 1440 |
| Inbox `summary_md` | 4,000 / 16 KiB |
| Inbox `evidence[]` | at most 8 items of 2,000 / 8 KiB. At most 8 actions |
| Workflow description, template; `rubric` | 500 / 2 KiB; rubric 2,048 bytes |
| Step-log `detail` | 300 / 1.2 KiB; at most 50 lines per page |
| `thread.entries` text | 2,000 / 8 KiB; at most 4 entries per event frame |
| Overlay `state_json` | 32 KiB; one surface per `run.surfaces` page; at most 8 overlays |
| Runs in a resume batch | at most 16 active runs, fixed at creation |
| `inbox.artifact` | 16 KiB pages; an artifact is at most 256 KiB (16 pages) |
| Bound view, whole | at most 128 KiB on the wire, never paged. `note` is 2 KiB |

### 1.2 Reads (queries)

A read is a snapshot with `snapshot_seq`. Assumption for host-owner sign-off: the daemon stamps one
monotonic sequence across registry, `oc_controller` and inbox, so `snapshot_seq` and event `seq`
compare. Each query declares its topics (`x-oc-topics`). Lists are bounded and paged as in the
[projection spike](../projection/PROJECTION_WALKTHROUGH.md), except in bound views
([1.3](#13-commands-writes)). A per-record read of an unknown or forbidden id returns
`UNAUTHORIZED`, never a distinct "not found".

| Query | Params | Result | Topics |
|---|---|---|---|
| `contract.describe` | none | `{contract, minor, schema_sha256, epoch, host, enabled_ops[], limits}`. `host` is `daemon` or `fixture`. | none |
| `workspace.header` | none | Tier A and B counts, Tier C ribbon (codes and parameters), quota, paid-fallback lock, orchestrator summary | `header` |
| `workspace.tree` | `cursor?`, `include_revoked?`, `include_historical?` | Project, Sandbox, Thread summaries, health (`get_workspace_tree`) | `tree` |
| `sandbox.status` | `sandbox_addr` | grants, edges, binding, budget | `sandbox` |
| `thread.events` | `sandbox_addr`, `thread_id`, `incarnation_id?`, `cursor?`, `limit?` | provenance-verified entries | `thread` |
| `sandbox.mailbox` | `sandbox_addr`, `statuses?`, `cursor?`, `limit?` | outbox rows, grant state | `mailbox` |
| `targets.list` | none | composer targets: host-minted id and discriminator | `tree` |
| `approvals.list`, `approval.get` | `status?`, `request_id` | Tier A view | `approvals` |
| `inbox.list`, `inbox.get` | `status?` (`pending\|superseded\|expired\|resolved`, the [inbox spike](../../n/inbox-read/WALKTHROUGH.md) enum; prd_n3 also names `open` and `auto_resolved`, for PRD N to reconcile), `item_id` | Tier B view | `human_inbox` |
| `inbox.artifact` | `item_id`, `blob_sha256`, `cursor?` | pages of a spool artifact, as `Authored` with source `sandbox`, 16 KiB each. The digest must equal the one the item binds. The host records the pages this session fetched ([1.3](#13-commands-writes)). | `human_inbox` |
| `workflows.list` | none | workflows and runs: owner, mode, autonomy, status, lease state | `workflows` |
| `workflow.definition` | `workflow_id`, `workflow_plan_digest?` | compiled graph, effects, limits, `workflow_plan_digest` | `workflows` |
| `workflow.run` | `run_id`, `log_cursor?` | position, lane state, step log page, links, a surface count and owner pills | `workflow_run` |
| `run.surfaces` | `run_id`, `cursor?` | `oc-ui@1` surfaces, one per page, so they cannot crowd out the run view | `workflow_run` |

### 1.3 Commands (writes)

Authority stays host-side. All three Wave 1 commands are operator-channel only; the agent channel is
denied every command ([prd_m3a2](../../../prd_m3a2.md)). The client core refuses to dispatch from an
agent-originated continuation and withholds CSRF there. The daemon classifies the actor itself.

| Command | Binding (echoed from the displayed view) | Effect |
|---|---|---|
| `command.approval.decide` `{decision}` | `{request_id, revision, digest}` | `oc_controller.decide(...)` records the decision; the controller's `invoke()` consumes the effect later. Result: the controller `Status`, `receipt_id`, `snapshot_seq`, `invalidates[]`. `EXPIRED` and `STALE` are statuses, not errors. |
| `command.inbox.resolve` `{action_id, note?}` | the [T7](../../../prd_n3.md#human-inbox-lifecycle-firstmate-verb-parity--display-bound-toctou-protection-trap-t7) tuple: `item_id`, `displayed_item_revision`, `displayed_content_digest`, `expected_workflow_seq`, and the pins for its `gate_kind` (below). Every field is required. | `note` is operator text, at most 2 KiB. |
| `command.workflow.start` `{workflow_id, inputs}` | `{workflow_plan_digest}` | Creates a pending `WorkflowRunLease` approval and returns its `request_id`; it never starts a run. `inputs = {}` in Wave 1. |

Not enabled: `thread.send`, `grants.revoke`, `workflow.signal|pause|resume|stop`, `inbox.snooze`,
input leases, settings writes, secret entry. Resume is the approval kind below, not a command.
Controls enable only for ops in `enabled_ops`.

**Bound views.** A bound view lists `x-oc-digest-covers` (everything hashed) and
`x-oc-must-display`. Lint L10 requires every covered `Authored`, `HostCode` and `HostNum` field to
be in `x-oc-must-display`, except values on an explicit `x-oc-covered-not-shown` list, each with a
recorded reason (for Tier A the controller's `format_version`, `incarnation`, `operator_session`,
`subject`, `alias`, `pin`, `reference` and `capability`). `inbox.get` carries `title`, `summary`,
`evidence`, `evidence_artifact` and `actions[]`, all covered and displayed. Nothing in a bound view
is truncated, capped or paged ([4.3](#43-command-binding-to-what-the-operator-saw)). Approve and
Resolve enable only when every `x-oc-must-display` `Authored` field has `truncated: false`.

**Pins are required, from the live row.** A command frame has no optional pin fields. `inbox.get`
carries a closed `gate_kind` that selects the binding variant: `code_review` requires
`expected_commit_sha` and `expected_tree_oid` (`GitOid`) and `expected_artifact_digest` (the staged
review artifact of prd_n3 T7); `decision` has no pins. The host takes target and pins from the live
row, never from the frame, and compares the displayed pins to them. Variant names are proposed,
owned with section 4.

**Actions.** An inbox action is
`{action_id: HostId, kind, minutes?: HostNum, label: Authored | null}`. `kind` is a closed enum with
one value per distinct effect: `mark_reviewed`, `request_changes`, `hold` (pause the gate for later
without deciding), `choose_option`, `snooze`, `navigate`, `dismiss` (working names). The button text
and accessible name are drawn from `kind` only. An authored `label` sits beside the button as
labelled authored text and never on it; for `choose_option` the host draws the option ordinal and
the authored option text beside it. Per item, `mark_reviewed`, `request_changes`, `hold` and
`snooze` appear at most once and `choose_option` at most 8 times with distinct ordinals. That is a
semantic rule in all three validators and a host check at creation, because the portable subset has
no uniqueness keyword; the schema bounds `actions[]` at 8.

**Evidence.** In-card `evidence` is bounded and shown whole. Anything beyond it is a spool artifact
`evidence_artifact {blob_sha256, size_bytes, media_type}`, covered by `content_digest` for every
`gate_kind`. `media_type` is a closed `HostCode` (`text_plain`, `text_markdown`, `application_json`)
that the host sets by its own sniffing. The artifact is `x-oc-must-display`: the card shows a
host-voice line "N KiB more evidence, not shown here" from `size_bytes`, and `inbox.artifact` reads
the pages. The host keeps a ledger keyed `(session, item_id, blob_sha256, page)`; it does not
survive session retirement, so a native reconnect means fetching again (fail-closed). An approving
action (`mark_reviewed`, `choose_option`) that binds an artifact is accepted only if this session
fetched every page, else `EVIDENCE_NOT_VIEWED`. **The host can only prove "fetched by this session",
not "seen".** So the client fetches a page only when that page is rendered in view
(`IntersectionObserver`, visible time), after a trusted input event and with no prefetch, and keeps
the approving action disabled until then. The evidence pager is `data-agent-hidden` and outside the
UI SDK registry ([prd_m3a2 bridge security](../../../prd_m3a2.md#bridge-security)), so an SDK view
action cannot page through it. `request_changes`, `hold`, `snooze`, `navigate` and `dismiss` never
need it.

**Tier A kinds** (1.0 enum): `sandbox_launch_plan`, `paid_fallback_grant`, `workflow_run_lease`,
`calibration_replay_grant`, `config_propose_revision`, `input_lease` (prd_n3 §1) and
`workflow_resume_batch` (working name for the
[prd_n1 T13](../../../prd_n1.md#concrete-checkboxes-and-open-decisions) "Resume N paused workflows"
card). A kind with no client view shows "unsupported request": Deny stays, Approve is disabled.

**`workflow_resume_batch`.** Closed view: `daemon_incarnation` (the same value as `epoch`) and, for
every run in the batch, with no cap, `run_id`, `workflow_id`, `spec_digest`, `workflow_plan_digest`,
`owner_role`, `autonomy`, `remaining_limits`, fresh `grant_generation`. The list is bounded by the
host's maximum of 16 active runs, or the host refuses to create the card. Runs held apart (changed
digests, unsettled effects) are shown separately. `STORE_DEGRADED` while `.coord_degraded` is set.
`CARD_SUPERSEDED` after another restart, even if the displayed runs are identical.

**Proposed resolution (needs review): a run changed after display.** A (recommended, ~0.5 day):
`CARD_SUPERSEDED`, resume nothing, a fresh card shows the changed run apart. Pro: one digest,
matches "resumes exactly that set". Con: one more approval. B (~1.5 days): resume the unchanged
subset. Pro: matches "stays paused" literally. Con: needs a partial digest and a second card.

**Command order.** The host stops at the first failure. Sections 2 and 4 link here.

| Step | Check | Failure |
|---|---|---|
| 1 | Admission: transport auth (cookie, Origin, CSRF, or the UDS principal), size, strict parse, schema, `contract`, `minor` | `UNAUTHORIZED`, `FRAME_TOO_LARGE`, `FRAME_INVALID`, `CONTRACT_MISMATCH`, `OP_DISABLED` |
| 2 | **Mutex, first section:** session live and same generation (`touch=False`); idempotency replay (lookup by `(principal, key)`; same key and hash returns the stored result with `replayed: true`); target authority, a cheap pre-check that discloses no state; displayed revision equals live. Release. | `SESSION_RETIRED`, `IDEMPOTENCY_CONFLICT`, `IDEMPOTENCY_TABLE_FULL`, `UNAUTHORIZED`, then the revision code |
| 3 | Slow checks, only for commands that have them (T7 `safe_run`), with a bounded deadline, and with target and pins taken from the live row. A stale tab or a replay never reaches this step, so it never starts a worker container. | `WORKER_UNAVAILABLE` |
| 4 | **Mutex, second section:** session, idempotency, target authority (same code whether or not the record exists), binding (revision, digest, position, awakeable), compare the step 3 results with the live pins, and for an approving action that binds an artifact check that this session fetched every page. | `SESSION_RETIRED`, `IDEMPOTENCY_CONFLICT`, `UNAUTHORIZED`, `STALE_APPROVAL_REVISION`, `DIGEST_MISMATCH`, T7 codes, `TARGET_CHANGED`, `CARD_SUPERSEDED`, `APPROVAL_NOT_PENDING`, `EVIDENCE_NOT_VIEWED`, `STORE_DEGRADED` |
| 5 | Apply, commit, release. The idempotency record is written here and only here, so a refused or failed attempt stores nothing | |

The revision pre-compare in step 2 is added here so that a stale tab never starts a container; it is
a decision for review. Replay precedes binding because the revision moved when the first call
applied. The controller raises one `InvalidRequest` for a revision or digest mismatch, so the daemon
compares first and maps to the two codes. **One mutex, never held across `safe_run`:** every command
section, logout, revoke, expiry retirement, `dashboard_open` supersession and UDS connection loss
take the daemon decision mutex, in the order decision mutex, registry `BEGIN IMMEDIATE` (Tier B),
`oc_controller` lock (Tier A). Retirement and decision therefore serialise.

**Proposed resolution (needs review): idempotency.** A (recommended, ~1 day): `idempotency_key` of
22 to 64 base64url characters per user action. A record is written only at step 5 and keyed
`(principal, key)`, so refused attempts store nothing and cannot fill the table. Records live 10
minutes, at most 256 per principal; a full table returns `IDEMPOTENCY_TABLE_FULL` and never evicts a
live key; the client makes at most 3 attempts in 60 s. B (~0.5 day): lifetime tied to the request's
expiry; con: the table is unbounded. C (~0): no store; con: a lost reply looks like
`APPROVAL_NOT_PENDING`.

### 1.4 Events (one live stream)

`epoch` is minted at daemon start. Within an epoch `seq` strictly increases, and gaps are normal
because the host coalesces. Correctness never depends on receiving every frame.

| Delivery | Events and rule |
|---|---|
| `control` | `stream.open {epoch, seq, resumed}` (the reply to an `events.subscribe` request), `stream.reset {reason}`, `stream.heartbeat`, `session.expiring {in_ms}`, `session.retired {reason}`. `stream.reset` reasons: `cursor_expired`, `epoch_changed`, `overflow`, `host_restarted`. `session.retired` reasons: `logout`, `expired`, `superseded`, `revoked`. The client never drops a control frame for its `seq`. |
| `invalidate` | `{topics[{topic, key?}]}` from the 1.2 topic enum. |
| `payload` | Only `thread.entries {sandbox_addr, thread_id, incarnation_id, first_entry_seq, entries[]}`, built by the projection's provenance verifier and decoded by the `thread.events` decoder (parity test). Applied only when `first_entry_seq` continues held entries, else refetch. Coalesced per `(sandbox_addr, thread_id)`; above a per-thread rate cap the host sends `invalidate {thread}` instead. `approvals` and `human_inbox` invalidates have their own lane, so a thread flood never delays them. |

- Resume: the client sends its last `cursor`. The host answers `stream.open` plus one coalesced
  `invalidate` per topic changed since, or `stream.reset`. The host keeps a last-changed map per
  topic and no event ring, so a restart answers `stream.reset {epoch_changed}`
  (`oc_registry.list_events_since` could back a ring). Payloads are never replayed.
- Heartbeat every 15 s. 45 s of silence is a disconnect. A heartbeat never extends a session.
- Overflow never retires a session. If the per-session buffer or the write deadline is exceeded, on
  either transport, the host drops the queued frames for that session and sends
  `stream.reset {overflow}`; the client refetches. **Reset budget:** at most one `overflow` reset
  per session per 5 s (proposed); inside the window the session's `thread` topic goes
  invalidate-only. Beyond that the host rate-limits the noisy source, never the operator's session:
  thread emission is capped per `(sandbox_addr, thread_id)` (proposed 20 frames per second, then
  coalesce, then invalidate). The cap limits event emission only; sandbox output is still stored.
  Retirement is for auth, logout, generation change and connection loss.

**Proposed resolution (needs review): event shape.** A (~0 extra): invalidation only. Pro: one
validation path. Con: a streaming thread refetches per delta. B (+3 to 5 days): full payloads. Pro:
no refetch. Con: a second schema per entity and replay problems. C (+0.5 day, recommended):
invalidate plus `thread.entries`.

### 1.5 Versioning

**Runtime: exact match.** In both shipped shapes the client and host come from one checkout
(loopback: the host serves the SPA build it loaded; native: the Tauri bundle and daemon are
installed together), so skew is a packaging fault, not a mode to tolerate. At session start the
client reads `contract.describe` and requires the same major, `minor` and `schema_sha256`, and the
expected `host` (`fixture` only in fixture, automation and e2e builds). `host` guards against
packaging accidents; it does not authenticate, because any local server can claim `daemon` (the
origin and the session are the authentication). Any mismatch, or a `describe` that fails validation,
shows "version mismatch" and reads nothing else, and the host refuses any frame with another
`contract` or `minor`. So unknown fields, enum values and event kinds are schema-invalid frames;
there is no "drop unknown fields" path. A skew-tolerant mode would be its own reviewed change.
"Installed together" is for the Tauri owners to confirm
([question 2](#6-open-questions-for-reviewers)).

| Change | Class |
|---|---|
| New optional field, query, event kind, `invalidate` topic, error code, or a value in any enum (exact match means no client meets a value it does not know; a new value in an `x-oc-authority` enum still needs security review) | Minor |
| Anything else: removing or renaming, changing type, bound or meaning, a required field, a new `control` event, a change to envelope, cursor, binding or digest canonicalisation | Major (changelog and re-review, no dual serving) |

The annotations this section uses are `x-oc-topics`, `x-oc-digest-covers`, `x-oc-must-display` and
`x-oc-deprecated`; the registry is [2.2](#22-the-portable-subset). The handshake, error codes and
limits live here and nowhere else. `1.0` is draft until the Wave 1 finish line passes Gate 2. A
deprecated item is marked `x-oc-deprecated {since_minor, removal}` and the host keeps emitting it
for the life of the major. Fixtures and schema move together through the
[section 3 wrapper](#33-layout-wrapper-clock-ids-digests) and a contract test.

### 1.6 Error codes

The one error-code table; other sections link here. Closed enum, SCREAMING_SNAKE. A name from prd_n3
T7 is reused verbatim. `*` needs host-owner sign-off. HTTP is for loopback. `OUTCOME_UNKNOWN`,
`PROTOCOL_ERROR`, `stream_failed`, `host_unavailable` and `fixture_in_release` are client states,
not wire codes.

| Code | Class | HTTP | Meaning |
|---|---|---|---|
| `UNAUTHORIZED` * | denied | 403 | Authority, Host, Origin, CSRF or scope denied. Also an unknown record, on reads and on bound targets. |
| `SESSION_RETIRED` * | auth | 401 | Session missing, expired, retired or stale generation. |
| `CONTRACT_MISMATCH` * | invalid | 400 | `contract`, `minor` or digest differs. |
| `FRAME_TOO_LARGE` * | invalid | 413 | Over a 1.1 limit. |
| `FRAME_INVALID` * | invalid | 400 | Malformed, duplicate key or `id`, wrong media type, schema-invalid. |
| `OP_DISABLED` * | denied | 403 | Op not enabled on this host. |
| `CURSOR_INVALID` * | invalid | 400 | Malformed or scoped elsewhere. |
| `STALE_APPROVAL_REVISION` *, `DIGEST_MISMATCH` * | conflict | 409 | Revision moved, or digest differs from live. |
| `IDEMPOTENCY_CONFLICT` *, `APPROVAL_NOT_PENDING` *, `CARD_SUPERSEDED` * | conflict | 409 | Same key other body; controller `Conflict`; card replaced or incarnation changed. |
| `STALE_ITEM_REVISION`, `INVALID_ACTION_FOR_REVISION`, `STEP_SUPERSEDED`, `AWAKEABLE_EXPIRED`, `TARGET_CHANGED` | conflict | 409 | prd_n3 T7, verbatim. |
| `STORE_DEGRADED` * | unavailable | 503 | `.coord_degraded` set. |
| `WORKER_UNAVAILABLE` * | unavailable | 503 | The T7 `safe_run` check could not run. Nothing was consumed. |
| `CONTRACT_UNAVAILABLE` * | unavailable | 503 | The contract is missing or fails its pin ([2.7](#27-failure-and-recovery)). The dashboard has no endpoint then, so only `-o`, MCP and other write paths see this code. |
| `EVIDENCE_NOT_VIEWED` * | conflict | 409 | An approving action binds a spool artifact this session has not fully fetched ([1.3](#13-commands-writes)). |
| `REGISTRY_BUSY`, `READ_DEADLINE_EXCEEDED` | unavailable | 503 | Projection codes. |
| `IDEMPOTENCY_TABLE_FULL` *, `HOST_UNAVAILABLE` * | unavailable | 503 | See 1.3; bridge could not reach the daemon. |
| `INTERNAL` | internal | 500 | Includes projection `response_budget_too_small_*`. |

### 1.7 Client shape (for the foundation lane)

Shape follows [Async Svelte](../../../prd_m3a3.md#async-svelte).

```ts
interface DashboardClient {
  readonly session: SessionState;   // { phase: 'checking'|'signed-out'|'ready'|'retired', fence: {generation, link}, onRetire, onInterrupt }
  query<Q>(q: Q, params): Query<Result<Q>>;          // PromiseLike with refresh(): $derived(await ...)
  live<Q>(q: Q, params): AsyncIterable<Result<Q>>;    // query + invalidate
  command<C>(c: C, input, displayed: View<C>): Promise<Outcome<C>>;
  events(): AsyncIterable<ClientEvent>;               // the one stream, multicast
  signIn?(credential: string): Promise<void>;         // loopback only
  end(): Promise<void>;
}
interface Transport {
  readonly kind: 'native' | 'loopback' | 'fixture';
  open(): Promise<SessionInfo | { needs: 'bootstrap_code' }>;   // each call retires the previous session
  signIn?(code: string): Promise<SessionInfo>; activity?(): Promise<void>;   // loopback only
  request(frame: RequestFrame, signal: AbortSignal): Promise<RawFrame>;
  stream(from: Cursor | null, signal: AbortSignal): AsyncIterable<RawFrame | TransportSignal>;
  end(): Promise<void>;
}
type TransportSignal = { signal: 'disconnected' | 'oversize' | 'closed' };
```

| Concern | Rule |
|---|---|
| Queries | Deduplicated while in use by `op + canonical(params) + generation`, reference counted, evicted on last release, no stale-while-revalidate cache. |
| Stale joins | Each entry tracks `pending_seq`. An invalidate at or below `snapshot_seq` is skipped. A fetch that returns with `snapshot_seq < pending_seq` fetches once more, then waits for the next invalidate. |
| `events()` | Each consumer has a 64-frame queue. An overflow yields `stream.reset` to that consumer. |
| Reset handling | After `stream.reset` the client refetches with at most one request in flight per entry, bound views first, and backs off 250 ms to 8 s on consecutive resets. A bound view whose re-read revision and digest are unchanged keeps its arming and accumulated dwell. |
| Decode | In the client core, shared by all transports: strict parse ([2.5](#25-parsing-one-profile-three-implementations)), envelope, compiled validator, semantic rules, then session echo. A transport moves bytes, caps them before UTF-8 and JSON decode, and keeps credentials private. |
| Invalid frame | Rejected whole. The view shows "data unavailable" (never a partial list or a dropped approval) and commands from it are disabled. A query fails as `PROTOCOL_ERROR` without retry. A bad stream frame closes the stream and it resumes from the last good cursor. The third consecutive bad frame ends it in `stream_failed`. This is the one rule; other sections link to it. |
| `generation` | Bumps on logout, expiry, `session.retired`, echo or generation change, epoch change, any new `open()`. It discards everything. Every await captures it and drops its result if it moved ([`workspace.ts`](../web-ui/src/lib/workspace.ts)). Retire: bump, abort requests, end the stream, clear caches and drafts, reject pending commands as `OUTCOME_UNKNOWN`. |
| Re-arm | After a bound view's revision or target changes, Approve and Resolve re-enable only on a trusted activation (`event.isTrusted === true`) after the change and a visible-time dwell. Rules and dwell are [4.3](#43-command-binding-to-what-the-operator-saw). The UI SDK confirmation modal cancels on a target change. |
| `link` | Bumps on any reconnect. It keeps data, cancels open confirmation modals ([M3 §3](../../../prd_m3.md#3-shared-sveltekit-frontend-loopback-web-auth-and-tauri-v2-uds-bridge)) and disables Approve and Resolve until the record is re-read. A re-read that returns the same revision and digest restores the armed state and the dwell keeps counting; a changed revision disarms. |
| Selection | A compile-time constant, no runtime override. The fixture transport and the automation profile are absent from release builds ([Code home](../../../prd_m3a3.md#code-home); checks in [3.6](#36-how-tests-use-fixtures-and-keeping-them-out-of-a-release)). |

### 1.8 Sessions and transports

The daemon owns session records and `session_generation` for both transports; session check,
idempotency lookup, binding check and authority check all run inside the one decision transaction
(1.3). Loopback sessions come from `UiAuthManager`. Native sessions are minted by the daemon at
`bridge.hello`. Rust relays and retires and never mints a generation.

| | `native` | `loopback` | `fixture` |
|---|---|---|---|
| Ships | Release, if Tauri qualification passes | e2e against the fixture server; real authority only if loopback is selected | Storybook, component tests; never release |
| Network | None. WebView to Rust to a `0o600` UDS | `127.0.0.1`, one origin | None |
| Identity | `SO_PEERCRED` plus a scoped principal held in Rust | One-use bootstrap code, cookie, CSRF, exact Host and Origin | Synthetic |
| Idle TTL | None; absolute lifetime only (needs review) | Idle and absolute | Synthetic |

#### Native ([prd_m3b](../../../prd_m3b.md))

Capability scoping is as [prd_m3b Packaging](../../../prd_m3b.md#packaging-and-qualification) says.
Rust also refuses non-bundled or cross-origin navigation of the dashboard WebView.

| Tauri command | Accepts |
|---|---|
| `dashboard_open`, `dashboard_events_open`, `dashboard_events_close` | Session and stream control only |
| `dashboard_read` | `query.*` only. A command frame is refused before the socket. |
| `dashboard_approval_decide`, `dashboard_inbox_resolve`, `dashboard_workflow_start` | Exactly one op each, each its own permission. Any other frame is refused before the socket. |

**Proposed resolution (needs review): command granularity.** A (~2 days, about 15 functions): one
command per op including reads. Pro: tightest. Con: most code. B (chosen, ~1.5 days): generic read
and stream plus one command per privileged op. Pro: a new write needs a new reviewed permission.
Con: reads share one command. C (~1 day): three generic commands. Con: a new write is a table edit
with no permission review. Recommend B.

**Rust to daemon UDS** (owners: PRD M coordination for the daemon end, Tauri owners for the Rust
end).

| Item | Rule |
|---|---|
| Framing | One connection per dashboard session. 4-byte big-endian length, then UTF-8 JSON, under the 1.1 caps. Requests, responses and events share it and are told apart by `kind` (`request`, `response`, `event`) and `id`. |
| Hello | First frame `bridge.hello {credential, runtime_id}`, a bridge frame outside the contract: the credential is never in a contract frame and is never logged. The daemon checks `SO_PEERCRED` and the scoped principal, mints the session and replies `host: "daemon"`. Rust mints `runtime_id` (128-bit random) per main-frame load. A second hello for the same principal closes the first connection. Credential acquisition is outside this contract. |
| Retirement | Closing the connection is the only retire signal; there is no `bridge.retire`. Rust closes it on `end`, daemon `session.retired`, main-frame load start and every `dashboard_open`. The daemon retires on connection loss, under the mutex. |
| Rust checks | Parse once under the section 2 profile, check size, the per-command op rule and the session echo, refuse a mismatch, then write its own re-serialisation, never the original bytes. Daemon frames get the same envelope checks. Rust does not validate payloads (scope in [2.3](#23-one-validator-per-language)). |
| Backpressure | The daemon has a per-write deadline (5 s) and Rust a bounded buffer per session (1 MiB). Tripping either drops that session's queued events and sends `stream.reset {overflow}`, within the reset budget of [1.4](#14-events-one-live-stream); the connection and the session stay. Retirement is for connection loss. The daemon limits event emission per source before the session queue; sandbox output is still stored. |
| Events | One stream per session. An `events.subscribe` request is answered by `stream.open`, then `kind: "event"` frames are relayed over a Tauri `Channel`. |
| Errors | Contract errors are envelope values. Bridge failures map to `UNAUTHORIZED` or `HOST_UNAVAILABLE`. |

**Automation build (WebDriver, driven by agents) must not reach the real daemon.** Three controls:
(1) **No credential.** It is a separate compile-time profile that enables WebDriver and contains no
credential-acquisition code; the real daemon requires the scoped principal at `bridge.hello` and
refuses it. (2) **The fixture daemon declares itself.** Its hello reply and `contract.describe` say
`host: "fixture"`; the automation build requires that value and a release build refuses it. (3) **A
private per-run socket.** The fixture daemon binds only a socket in a fresh private temporary
directory, refuses the real socket path and a real `$STATE`, and is absent from release artifacts.

The release check asserts the automation profile and the WebDriver feature are absent
([3.6](#36-how-tests-use-fixtures-and-keeping-them-out-of-a-release)); the transport kind is
`native` in both builds, so "release cannot select `fixture`" alone does not cover this. **E2E
build.** E2E runs a build identical to release except one compile-time `EXPECTED_HOST` constant,
with a CI diff of the two outputs that allows only that constant. The diff proves the builds are
alike, not which one is the release, so there is also a positive check that the built bundle's
`EXPECTED_HOST` equals `daemon` in the loopback SPA build and in the Tauri `frontendDist`, and a
release configuration with `EXPECTED_HOST=fixture` fails the build. E2E uses the loopback transport
against the fixture server, which also declares `host: "fixture"`, so no fixture module is in the
bundle.

**Proposed resolution (needs review): WebView reload.** A (recommended, ~0.5 day): every `open()`
retires the previous session and Rust also retires on main-frame load start. Pro: covers a
web-process crash and closes the old channel. B (~0.25 day): load hook only. Con: misses a crash,
leaks the subscription. C (~0): keep the session across reloads. Rejected: the new runtime inherits
continuity it cannot prove. Route changes do not retire.

#### Loopback ([prd_m3a](../../../prd_m3a.md), [web-host](../web-host/WALKTHROUGH.md), [oc_ui_auth](../oc_ui_auth.py))

| Item | Rule |
|---|---|
| Auth plane (outside the contract) | `POST /api/auth/exchange`, `GET /api/auth/session`, `POST /api/auth/logout`, `POST /api/auth/activity`, with `X-OC-UI: 1` and `X-OC-CSRF`. |
| Contract routes | `POST /api/dashboard/v1/query|command|events`, one JSON frame each, no identifier in a URL. Order per request: exact Host, Origin, cookie, CSRF, then read and parse the body. Reads need CSRF too, which is stricter than prd_m3. The spike's `GET /api/v1/workspace` is not carried forward. `no-store`. Status codes follow 1.6. |
| Idle TTL | `verify_http_mutation` ends in `_touch_session_locked`, so refreshes and a stream would keep a session alive. Queries, the stream and heartbeats use a `touch=False` variant (a coordination-lane change to `oc_ui_auth`). Commands touch. |
| Stream | One per session; a new open closes the old. Own count and cap, so one never holds a request worker. Each write has a 5 s deadline. A missed deadline behaves like overflow: the host drops the queued events and writes `stream.reset {overflow}` and keeps the stream. It closes the stream only if the reset itself cannot be written within the deadline; the session stays and the client resumes from its cursor. Session expiry is checked before every write and ends the stream with `session.retired`. A disconnect frees the slot at once. |

**Proposed resolution (needs review): activity.** A (recommended, ~0.5 day): commands touch, plus
`activity` from trusted input events and never agent continuations; the host enforces at most one
touch a minute and never extends the absolute TTL. B (~0): commands only; con: an operator reading
for 30 minutes expires. C: reads touch; rejected.

**Proposed resolution (needs review): event carrier.** A (chosen, ~1 day including WebKitGTK
qualification): streamed NDJSON over `fetch`, one JSON frame per `\n`-terminated line, 64 KiB cap
before decode. Pro: one auth path, no ticket, CSP already `connect-src 'self'`. Con: needs
qualifying. B (~1 day more): WebSocket with ticket. Con: adds `ws://127.0.0.1:<port>` to the CSP,
and `_validate_ws_scope` requires a sandbox `target_addr` and `incarnation_id` even for `events`.
Recommend A. Tickets stay for PTY and browser.

#### Fixture transport and servers (requirements on the foundation lane)

The architecture is theirs. The HTTP fixture server and the in-process fixture transport are the
foundation lane's; the UDS fixture daemon is Tauri packaging's. All of them MUST: serve only the
shared fixtures and enforce the 1.3 order and 1.6 codes; expose the faults the conformance suite
needs (drop, delay, oversize, invalid frame, generation bump, reset, expiry) only in fixture code;
declare `host: "fixture"`; and be absent from release builds. When serving a normal frame they
substitute only the canary values, at the `id` and `session` positions, with the live request `id`
and fixture session; frames under `negative/` and fault-injected frames (session mismatch,
generation bump) are served byte for byte. The HTTP server also binds one ephemeral loopback port,
takes no registry, home or runtime path, refuses a real `$STATE`, bounds `Content-Length` and mints
a random single-use bootstrap code per run. The UDS daemon has the automation controls above.
Storybook and component tests may use an in-process fixture transport; the dev server and e2e use
the loopback fixture server or development-only middleware
([Code home](../../../prd_m3a3.md#code-home)).

### 1.9 Failure and recovery

| Event | `native` | `loopback` |
|---|---|---|
| Stream drop | The shared connection is lost, so the session is retired. `open()` again, refetch. Only a WebView-side `Channel` close with the connection intact is a `link` bump and resume from the cursor. | `link` bumps. Backoff 250 ms to 8 s with jitter. Resume from the cursor, or reset. Also on 45 s silence. |
| Overflow or missed write deadline | `stream.reset {overflow}` in band; connection, session and armed approvals stay | The same; the stream closes only if the reset cannot be written within the deadline, then resumes from the cursor |
| Daemon restart | Connection lost, session retired. | `stream.reset {epoch_changed}`. The session may be gone (`401`): signed out. |
| Expiry | `session.retired`, then close. | `401`, `session.retired`, or the client's own deadline (monotonic and wall clock). Cookie inert. |
| Generation change | In-flight calls return `SESSION_RETIRED`. Late frames fail the echo check. | `401` or echo mismatch. Retire. A late held reply is dropped. |
| Oversize | Rust refuses before the socket, or closes the connection. | `413`. The client byte cap fires before decode. |
| Invalid frame | [1.7](#17-client-shape-for-the-foundation-lane), Invalid frame row | Same |
| Unconfirmed command | `OUTCOME_UNKNOWN` after the retry budget | The same |

### 1.10 Pseudocode

```text
function load(entry, op, params):                                          # query read
    gen = fence.generation
    frame = {kind: "request", contract, minor, id: mint_id(), op: "query." + op, session: session.current, params}
    resp = decode(await transport.request(frame, entry.abort.signal))      # closed schema, whole frame
    if gen != fence.generation: raise Retired                              # nothing published
    if resp.id != frame.id or resp.session != session.current: retire(); raise Retired
    if !resp.ok: raise map(resp.error.code)
    entry.snapshot_seq = resp.snapshot_seq
    if entry.snapshot_seq < entry.pending_seq and !entry.refetched:        # one extra fetch only
        entry.refetched = true; return load(entry, op, params)
    return resp.data

function client.command(name, input, displayed):
    if from_agent_continuation(): raise Denied                             # no dispatch, no CSRF
    frame = {..., idempotency_key: mint_key(), binding: echo(displayed), params: input}   # one key per action
    for attempt in 1..3 within 60 s:
        try:
            resp = decode(await transport.request(frame, signal))
            if gen != fence.generation: raise OutcomeUnknown               # abort on generation change
            if resp.ok: refresh(resp.data.invalidates); return resp.data
            raise map(resp.error.code)                                     # conflicts: re-read, no retry
        except NetworkError, Timeout: await backoff(attempt)               # same key, same body
    raise OutcomeUnknown

function pump():                                                           # one per client generation
    gen = fence.generation; cursor = null; epoch = null; last_seq = 0; delay = 250ms; bad = 0
    while gen == fence.generation:
        try:
            for raw in transport.stream(cursor, signal):
                if raw is TransportSignal: break
                try: f = decode_event(raw)
                except Invalid:
                    bad += 1
                    if bad >= 3: set_state("stream_failed"); return
                    break                                                  # reconnect, last good cursor
                bad = 0
                if f.session != session.current: retire(); return
                if epoch != null and f.epoch != epoch: handle(reset("epoch_changed")); last_seq = 0
                epoch = f.epoch
                if f.delivery == control: handle(f)                        # never skipped; reset clears state
                elif f.seq <= last_seq: continue                           # duplicate or stale
                elif f.delivery == invalidate: on_invalidate(f.seq, f.data.topics)
                else: apply_if_contiguous(f) or on_invalidate(f.seq, [thread])
                last_seq = f.seq; delay = 250ms
                if f.cursor: cursor = f.cursor
        except NetworkError: pass
        fence.link += 1; publish("reconnecting")
        await sleep(jitter(delay)); delay = min(delay * 2, 8s)
```

### 1.11 How tests verify this section

The tests for this section are rows V7, V9 and V11 of [4.5](#45-how-tests-verify-each-item): one
conformance suite over the three transports with injected faults for every 1.9 row, the
command-order cases, the held-reply case and the stream and client cases.

## 2. One schema, three validators

The contract is a set of JSON Schema files under `apps/dashboard/src/lib/contract/schema/`
([code home](../../../prd_m3a3.md#code-home)). The Python host, the Rust shell and the TypeScript
dashboard check bytes against them. This section owns the dialect, layout, digest, portable subset,
validators, parsing profile, conformance corpus, Unicode policy file and the host's load path.
(checked) means verified on 2026-11-28 by local probe (Python 3.14.8, Node 24.18.0, Ajv 8.20.0) or
public registry metadata. Rust was not installed here: unrun Rust behaviour is marked (verify in
corpus).

### 2.1 Draft, layout, identifiers, digest

**Proposed resolution (needs review): draft.** **2020-12 (recommended, ~0 days).** Ajv's `Ajv2020`
class supports `$defs` and applies keywords beside `$ref`, which draft-07 ignores, so the draft is
not freely reversible (the subset forbids siblings of `$ref`). The Rust `jsonschema` crate picks its
draft from `$schema`. Draft-07 (~0 days) has wider tool support and nothing else we need. Every file
declares `"$schema": "https://json-schema.org/draft/2020-12/schema"`.

**Layout.** `schema/` holds `index.json`, `DIGEST`, `common.schema.json` (shared `$defs`:
[4.1](#41-field-provenance)'s `HostCode`, `HostId`, `Addr`, `GitOid`, `HostDigest`, `HostNum`,
`HostTime`, `Authored`, `Withheld`), `envelope.schema.json`, `queries.schema.json`,
`commands.schema.json`, `events.schema.json`, `surface.schema.json` (`oc-ui@1` as data) and
`unicode-policy.json`. Other sections add `$defs` to these files. The directory may hold nothing
else. `HostTime` is integer epoch milliseconds in [0, 2^53 − 1]. `HostDigest` is `^[0-9a-f]{64}$`, a
single character class.

**`$id` and references.** `https://oc-sandbox.invalid/contract/oc.dashboard/1/<file>`; `.invalid`
can never resolve. A `$ref` is a relative path plus a `$defs` fragment. Each validator is built from
a registry filled from the index, with no retriever, so an unknown `$ref` is a load error (checked
in Ajv). The Rust `jsonschema` crate fetches HTTP and file references by default (checked), so use
`default-features = false` and `with_registry`. Metaschemas are the validators' bundled copies,
never fetched. A CI test builds each validator with a retriever that fails the test if called.

**`index.json`** holds `contract`, the dialect, `files` (path, `$id` or null for data files such as
`unicode-policy.json`, SHA-256 of the raw bytes, for every file except `index.json` and `DIGEST`),
`dispatch` (closed maps from wire `op` and event kind to `$ref`), `limits` (the numbers of
[1.1](#11-envelope), copied by the generator) and `annotations` (the registry in 2.2).

**`DIGEST`** is one line: SHA-256 over `<path>`, tab, `<file sha256>`, newline, for every regular
file in `schema/` except `DIGEST`, sorted by path bytes. It covers `index.json`. The `schema_sha256`
in `contract.describe` ([1.5](#15-versioning)) is this value. Bytes are LF and `.gitattributes`
marks `schema/**` and `fixtures/**` `-text` (byte-exact), with a CI check for CR. Because the digest
is the exact-match key, a schema change lands as one joint change that updates the files, `DIGEST`,
the generated TypeScript and the Python and Rust pins, and `contract:check` fails until every pin
matches.

### 2.2 The portable subset

The three validators must return the same verdict, so the schema uses only what they do the same
way. `contract/lint.ts` (with `lint.spec.ts` at full coverage) enforces it. **The Python and Rust
loaders also refuse, at load, any keyword outside the allowlist at any depth, including inside
`$defs` nothing references**, because silently ignoring a keyword is how a small validator fails
open.

**Allowed keywords.** `$schema`, `$id`, `$ref`, `$defs`, `$comment`, `title`, `description`, `type`
(`object`, `array`, `string`, `integer`, `boolean`, `null`), `enum`, `const`, `properties`,
`required`, `additionalProperties`, `items`, `minItems`, `maxItems`, `minLength`, `maxLength`,
`pattern`, `minimum`, `maximum`, `oneOf` and the registered `x-oc-*` annotations. A `$ref` has no
assertion keyword beside it.

**Banned.** Floats (`-0`, `1e400` and `1.0` against `1` differ in all three languages; fractions
travel as integer parts). `format`. `allOf`, `anyOf`, `not`, `if`, `then`, `else`, `dependent*`,
`unevaluated*`. `patternProperties`, `propertyNames`, open maps (use an array of `{key, value}` with
`maxItems`). `prefixItems`, `contains`, `uniqueItems` (Python's `1 == True`; uniqueness by key is a
semantic rule). `$dynamicRef`, `$anchor`, `$recursiveRef`, remote `$ref`, `default`, `examples`,
`multipleOf`, `exclusive*`, `content*`.

**Objects.** Every object is closed with a `required` list ([1.5](#15-versioning) gives the reason).
Property names match `^[a-z][a-z0-9_]{0,47}$`.

**Arrays, strings, integers.** Every array has `items` and `maxItems`. Every string is one of
section 4's classes ([4.1](#41-field-provenance); lint L1), each with `maxLength` counted in **code
points**: Python `len(str)` and Rust `chars().count()` do, but JavaScript `.length` counts UTF-16
units, so hand-written TypeScript uses `[...s].length` (lint rule requested in
[5](#5-requests-to-other-lanes)). A code-point limit does not bound bytes (up to 4 each), so every
`Authored.text` also carries `x-oc-max-bytes`, checked in the semantic step. Lint L9 sums the
worst-case wire size of every request, response, event and bound view against its
[1.1](#11-envelope) cap. Every integer has `minimum` and `maximum` inside ±(2^53 − 1), because Ajv
accepts `1e300` as an `integer` (checked); 64-bit values that can exceed 2^53 are digit strings.
Nesting depth is at most 16. A `GitOid` is the single class `^[0-9a-f]{40,64}$` plus a semantic rule
that the length is 40 or 64.

**`pattern`.** Only one bounded character class: `^[<class>]{m,n}$` or `{n}`, with members
`A-Z a-z 0-9 _ . : / @ +` and `-` (last, never a range end). No `\`, `.`, `*`, `+`, alternation,
groups, lookaround, flags, `--` or Unicode: engines differ on `$` (Python `^a$` accepts `"a\n"`), on
`\d` and on `--`, and concatenated overlapping variable-length classes backtrack catastrophically
(probed: tens of seconds in Python and V8; JavaScriptCore is a backtracker too). A single class
matches in linear time everywhere. Richer grammars (addresses, thread ids) are **semantic rules**:
linear hand-written code in each language, as `oc_address.py` already is, with a corpus case that
runs the worst-case input under a time budget in the Python and TypeScript runners. The Python
validator checks `maxLength` before `pattern`. A `HostCode` is an `enum`; its token shape
`^[a-z][a-z0-9_]{1,39}$` is checked by lint on each value.

**`oneOf`** only as a tagged union: each branch is an object whose discriminator property is a
`const`, distinct per branch, **and listed in that branch's `required`** (lint L12). Without
`required`, an instance missing the discriminator can match one branch under Ajv's `oneOf` while a
select-by-discriminator validator rejects it; the corpus has that case. Source narrowing (4.1: a
surface title may not be `sandbox`) is a separate `$defs` entry such as `authored_not_sandbox`,
never `allOf`.

**Annotation registry.** `index.json` `annotations` lists every `x-oc-*` name with where it may
appear and the schema of its value. The Ajv `addKeyword` calls and the Python and Rust allowlists
are generated from it, so they cannot differ, and the lint checks each value. Registered:
`x-oc-topics`, `x-oc-digest-covers`, `x-oc-must-display`, `x-oc-covered-not-shown`,
`x-oc-deprecated` (section 1), `x-oc-authority`, `x-oc-format` (section 4) and `x-oc-max-bytes`.
Annotations never change a verdict.

**Proposed resolution (needs review): one Unicode policy file.** Today two lists disagree. The
Python check ([`has_forbidden_control_or_bidi`](../oc_address.py)) rejects C0, DEL, C1, surrogates
and the nine bidi code points. The web-ui spike's `unsafeDisplay`
([`projection.ts`](../web-ui/src/lib/projection.ts)) exempts `U+0009` and `U+000A` and has no
surrogates. Neither covers `U+2028/2029`, `U+061C`, `U+200B`, `U+FEFF`, `U+00AD` or the tag block,
and the dashboard fixture carries `U+200B` and `U+202E`. **A (recommended, ~1 day):** one data file
`unicode-policy.json` with a `sanitise` section, applied at intake and again at render
([4.1](#41-field-provenance)). **All three languages generate their tables from this file**, and a
corpus test runs every G case of [fixtures.md](fixtures.md#added-hostile-classes) against it. Pro:
one list for three languages. Con: a contract file the host must load. The `reject` list for host
identifiers stays a constant in `oc_address.py`, so core coordination never depends on the contract
install, and a contract test checks that the file's copy equals it. **B (~0.5 day):** per-language
constants with a test that they match. Pro: cheaper. Con: drift is caught later.

The `sanitise` replacement set is enumerated so three implementations produce the same bytes: C0
controls and NUL, DEL, C1 controls, U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069,
U+2028, U+2029, lone surrogates, and the invisible list (U+200B, U+2060 to U+2064, U+00AD, U+FEFF,
U+115F, U+1160, U+3164, U+FFA0, U+180E, U+FE00 to U+FE0D, and the tag block U+E0001 to U+E007F).
Each becomes U+FFFD, one for one, with two multi-line exceptions: `\n` and `\t` stay, and CRLF
becomes LF before anything else is applied. In single-line fields LF, CR and TAB are replaced like
any other C0 character, with no CRLF collapse. **Joiners:** U+200C, U+200D, U+FE0E and U+FE0F are
kept in `Authored`, as prd_m3a1 prefers, so emoji sequences and Persian text stay readable; they are
replaced (or rejected) in `HostId` and `Addr`, and twin detection ignores them. Subdivision-flag tag
sequences therefore lose their tags. Vectors: H14 (CR, CRLF, NUL, U+0085, U+202E), plus U+061C,
U+2028 and U+2029 beside it.

### 2.3 One validator per language

**Python host.** **A. Hand-written stdlib validator for the subset (recommended, ~3 days with the
oracle job).** Host Python is the system `python3 -I` and the spikes import only the standard
library (prd_a records the `-I` hardening, which also disables user site-packages), so a library
would need its own venv under `$STATE`. About 15 keywords, about 250 lines. Con: common-mode bugs,
answered by the oracle job below. **B. `jsonschema` 4.26.0** (~1 day): pulls `attrs`,
`jsonschema-specifications`, `referencing` and `rpds-py` (a native extension) into the process that
holds authority, plus a lock and wheel policy no PRD provides. Rules: `type(x) is int` (`bool` is an
`int`); explicit depth counter; `maxLength` before `pattern`; never `eval`.

**A required CI job** (not skip-when-absent) runs the corpus and the generated cases through
`jsonschema` 4.26.0 from a hash-locked dev-only requirements file reviewed under
[prd_f](../../../prd_f.md). The host never imports it. If the portable profile cannot provision it,
the job runs on the hosted job, and its absence fails the build. **Generated cases:**
`fixtures/conformance/mutate.ts` (outside `contract/`, because its output carries the fixture
marker) builds, for each `$def`, one valid instance and mutations (drop each required field, add a
key, flip each type, each bound at limit and limit + 1) into `fixtures/conformance/generated.json`
with a `--check` drift test. Python, Ajv and the oracle must agree on every case.

**Rust shell.** Rust parses each frame once under the profile, checks size, `op` allowlist and
session echo, and writes its own re-serialisation ([1.8](#18-sessions-and-transports)); under option
A it does not validate payloads.

**Proposed resolution (needs review): Rust validation scope.**

| Option | Pros | Cons | Time |
|---|---|---|---|
| **A. Strict profile plus envelope and `op` table, hand-written (recommended; matches 1.8)** | Smallest tree in the privileged layer. `serde` struct with `deny_unknown_fields` and a duplicate-rejecting visitor cover it. | Payload mistakes are caught only by the daemon. | 1 day |
| B. A plus full validation of inbound commands with the `jsonschema` crate | Rust can refuse a bad command before the daemon sees it. | Large tree: `fancy-regex`, `regex`, `referencing`, `ahash`, `email_address`, `uuid-simd` even with `default-features = false`. Rust at least 1.85 (the toolchain pin is in [prd_m3](../../../prd_m3.md#concrete-gaps-and-checkboxes) step 1 and mise, not prd_f). Pin `=0.63.2`. | 2 days |
| C. Full validation in both directions | Defence in depth on the WebView side. | B plus a cost on every event. | 2.5 days |

Under A the Rust runner's corpus rows are the `parse` and envelope cases only. For B or C:
`jsonschema` 0.63.2 (MIT) or `boon` 0.6.1 (MIT OR Apache-2.0, smaller tree). The native bridge
command takes one opaque `frame: String`, so Tauri's own deserialisation cannot differ from the
profile; the encoding check happens at the byte-to-string step.

**TypeScript.** **Ajv 8.20.0 (MIT) standalone, a build-time dependency only.** The CSP is
`script-src 'self'` with at most one build hash and no `unsafe-eval`
([prd_m3 §3](../../../prd_m3.md#3-shared-sveltekit-frontend-loopback-web-auth-and-tauri-v2-uds-bridge),
`csp` in [`oc_web_assets.py`](../web-host/oc_web_assets.py)), and Ajv's normal mode compiles with
`new Function`. Checked: standalone output has no `eval` or `Function(`, and builds patterns with
`new RegExp(…, "u")`, which the CSP allows. **But the ESM output still contains
`require("ajv/dist/runtime/ucs2length")`** (checked, the only `require` for a schema like ours),
which a Vite build does not rewrite and which would ship a dev package in the bundle. **Decision
(needs review): vendor the helper (~0.5 day).** The generator rewrites that line to an import of
`contract/generated/ucs2length.ts`, a copy of Ajv's 15-line function with a test against Ajv's own,
and **fails if any other `require(` remains**. The alternative, dropping `maxLength` from Ajv and
checking lengths in our own layer, is rejected: the validators would no longer read the same
document. Generated validators are committed under `contract/generated/` with a `--check` mode. Only
the generator imports Ajv (ESLint `no-restricted-imports` elsewhere). Gates: a post-build grep for
`Function(` and `eval(`, and the Playwright CSP-violation check, which is the real gate.

*Types.* A (~0.5 day): `json-schema-to-typescript` 16.0.0 (MIT) adds `lodash`, `js-yaml`,
`minimist`, `prettier` and a resolver that reaches files and HTTP. B (~0.5 day): hand-written types;
nothing proves they match. **C (recommended, ~1 day): our own generator for the subset**, about 150
lines, no dependency, committed as `contract/generated/types.ts` with the same `--check`, 100%
covered.

### 2.4 What validation is, and is not

Validation is a **pure function of (frame bytes, contract)**: parse profile, envelope, dispatch,
payload schema, then semantic rules. It never reads a session, a database or the clock.

- **Semantic rules** (host and client, each with corpus cases at `stage: "semantic"`):
  `x-oc-max-bytes`; intra-frame invariants (`expires_at > issued_at`, ids sorted and unique where a
  section says so); linear grammars for `Addr`, thread ids and the `GitOid` length; action
  multiplicity ([1.3](#13-commands-writes)); the `reject` list where a section applies it. Every
  language keeps a table keyed by message name, and a test checks that each annotated field is in
  it.
- **Not validation:** session liveness, idempotency, revision and digest binding, evidence-viewed
  and authority. They are the [1.3](#13-commands-writes) transaction, and run after validation
  inside the daemon decision mutex. No handler reads a schema verdict as permission. A validation
  reply is the same whether or not the named target exists.
- **Digests are computed only by the host**; the client never recomputes one. **Each digest kind has
  exactly one host function, used both when the item is written and when it is decided, with test
  vectors** (ASCII, non-ASCII, astral, U+2028, DEL) in `host/digest-vectors.json`. **Tier A `digest`
  stays `oc_controller.Payload.digest()`**:
  `json.dumps(asdict(payload), sort_keys=True, separators=(",", ":"))` with the default
  `ensure_ascii=True`, over the controller's own fields. Today `Payload` has no field for a lease's
  `run_id`, `workflow_plan_digest`, `grant_generation` or caps, or for a resume batch's per-run
  list, so this walkthrough does not claim it covers them. It **requests that the Tier A host item
  add a kind-specific bound body to `Payload`** (with a `format_version` bump) for
  `workflow_run_lease` and `workflow_resume_batch`, hashed by the same `Payload.digest()`, and that
  those two cards display exactly that body. Until then both kinds are unsupported (Approve
  disabled). New digests that this contract's host code defines (`content_digest`, `before_sha256`,
  `after_sha256`) use `json.dumps(v, ensure_ascii=False, separators=(",", ":"), sort_keys=True)`,
  because `ensure_ascii=True` escapes non-ASCII where `JSON.stringify` and `serde_json` do not.
  `workflow_plan_digest`, `spec_digest` and `plan_digest` keep their owners' canonicalisation.
- **Self-check:** a host test proves that every projected field of a bound view is covered by its
  digest (projected ⊆ covered), which is what protects the operator.

**Write paths.** Every host write path that stores text from a non-builtin source for later
projection (worker reports, `-o` `inbox_post`, `dashboard_surface_*`, config proposals, sandbox
output) runs it through the same validator at intake. Authored text is **sanitised** by the 2.2
algorithm, never rejected for its characters, and its length is bounded at intake, measured on the
sanitised text. No character an agent writes can then make an outbound frame invalid, so the sandbox
cannot blank an operator's view. Rejection by character applies only to host-derived identifiers.
Approvals stay on their own query ([1.2](#12-reads-queries)), so a bad thread row cannot hide Tier
A.

**Outbound self-check.** An outbound failure can then only be a host bug. The host withholds **that
field only** with `Withheld`, records a host fault and keeps the entity's host fields and actions
([4.1](#41-field-provenance)). It never emits an invalid frame.

**Proposed resolution (needs review): outbound check at run time.** **A (recommended, 0.5 day
probe):** check every outbound frame in a release within a measured budget; pro: catches a host bug
before the client does; con: pure-Python cost on a 256 KiB frame is unmeasured. B (~0): tests only;
con: a field bug is found by the client. C (~0.25 day): A, except named high-rate events; take it
only on measurements.

### 2.5 Parsing: one profile, three implementations

Parsers disagree before a schema is read (checked): Python and JavaScript keep the **last**
duplicate key; Python accepts `NaN`, `Infinity`, `-0`, `1e400` and lone surrogate escapes;
JavaScript rounds `9007199254740993`; `json.loads(bytes)` accepts a BOM while `json.loads(str)`
rejects it; `TextDecoder().decode` strips a BOM; `serde_json` into `Value` keeps the last duplicate
and turns an oversized integer into a float (verify in corpus).

**The profile** applies to the raw bytes of every frame, before any schema. Reasons are corpus
classes, not wire codes. The wire code is [1.6](#16-error-codes)'s:

| Reason class | Rule | Wire code |
|---|---|---|
| `parse.size` | over the 1.1 limit for the frame, or empty. The transport caps the read before buffering (Content-Length or length prefix) | `FRAME_TOO_LARGE` |
| `parse.encoding` | invalid UTF-8, overlong form, or a leading BOM | `FRAME_INVALID` |
| `parse.depth` | nesting over 16, by a pre-scan outside strings | `FRAME_INVALID` |
| `parse.syntax` | any JSON syntax error; raw control character in a string; top level not an object | `FRAME_INVALID` |
| `parse.duplicate_key` | duplicate key, including after unescaping (the key `a` written literally and as a backslash-u escape) | `FRAME_INVALID` |
| `parse.number` | token with `.`, `e`, `E` or `-0`; `NaN`, `Infinity`; integer outside ±(2^53 − 1) | `FRAME_INVALID` |
| `parse.string` | lone surrogate escape in a key or value; any `U+0000` | `FRAME_INVALID` |
| `schema`, `semantic.<rule>` | the payload fails the schema or a semantic rule | `FRAME_INVALID` |
| (version) | `contract`, `minor` or digest differs | `CONTRACT_MISMATCH` |

Replies carry only the section 1 `error` object. The failing JSON Pointer is logged host-side and
never sent: the closed `error` has no field for it, and a pointer can echo an attacker-chosen key.

Python decodes `raw.decode("utf-8")` (never bytes into `json.loads`), rejects a leading `U+FEFF`,
pre-scans depth, then `json.loads` with `object_pairs_hook`, `parse_float`, `parse_constant` and a
`parse_int` that checks digit count and `-0`. TypeScript reads `arrayBuffer()`, caps `byteLength`,
decodes with `new TextDecoder("utf-8", {fatal: true, ignoreBOM: true})`, rejects a leading `U+FEFF`,
runs a single-pass scanner (key sets per object, number tokens, escapes) and only then `JSON.parse`.
Rust uses a `serde_json` `Deserializer` whose visitor errors on duplicate keys and any float. The
foundation lane's transports and the corpus runner call the same TypeScript function, so a case that
passes in the runner cannot fail in the product.

**Corpus.** `apps/dashboard/src/lib/fixtures/conformance/` (it carries `_fixture_marker`, so it
never ships) holds the raw-byte parser cases JSON files cannot express and the generated cases of
2.3. Frame-level negatives stay in [section 3](#33-layout-wrapper-clock-ids-digests)'s `negative/`;
hostile strings come from `hostile/strings.json` by id. Each case is
`{id, input_text | input_hex, def | null, verdict, stage, reason}`. It covers: the hostile strings
of both spikes, H14 as the sanitise reference vector with U+061C, U+2028 and U+2029 beside it, and a
test that every G case matches `unicode-policy.json`; size at cap and cap + 1; depth 16 and 17;
duplicate keys; `NaN`, `Infinity`, `-0`, `1.0`, `1e2`, 2^53 − 1, 2^53, `1e400`, a 5000-digit
integer; lone surrogates, a pair, `U+0000`; BOM and invalid UTF-8; `maxLength` at the limit and + 1
with astral characters; `__proto__` keys; extra, missing and mistyped fields; an unknown tag and a
`oneOf` instance with the discriminator missing; `GitOid` at 39, 40, 41, 63, 64 and 65 characters;
pattern boundaries (trailing newline, non-ASCII digit); and the worst-case timing input of 2.2. Each
runner (`vitest`, `unittest`, `cargo test`) writes `verdicts.json` and a CI step compares them:
`verdict` and `stage` must match exactly, and `reason` for `parse` and `semantic`; for `schema` only
`reject`, since engines report different first errors.

**Drift.** Each language recomputes `DIGEST` from the files it loads and compares it with its pin
(`CONTRACT_DIGEST` in the host module, a `const` in `src-tauri/`, `contract/generated/digest.ts`),
and a fourth test compares the three pins.

### 2.6 Where the host gets the schema, and the trust boundary

The schema is source in the checkout, which the launcher keeps out of the sandbox (`readlink -f`
plus a refusal inside `$SB`, and `trusted_path` and `trusted_file`,
[`oc-sandbox`](../../../../../oc-sandbox) lines 17 to 25 and 126 to 151). Host helpers are
**copied** (`install_bridge` writes `oc-bridge.py` to `~/.local/bin/oc-bridge` with `cat` and
`atomic_host_file`), so a daemon installed that way has no checkout beside it and the contract must
be installed too.

**Proposed resolution (needs review): how the host obtains it.** **A (recommended, ~2 days): install
into host state, pinned.** Pro: one trusted path. Con: an install step and a new loader. B (~0.5
day): read from the checkout beside the daemon; con: breaks under copying and must repeat
`trusted_path`. C (~1 day): embed in a generated Python module; con: a generated source file in
review, and `-I` needs a trusted import path. Option A requires, from the host owners:

1. `trusted_dir CONTRACT_DIR "$STATE/contract"` in the launcher and an entry in
   `validate_host_state` `paths` with its leaves (`$STATE` is trusted by `trusted_dir STATE` at
   oc-sandbox:236; nothing covers a new subdirectory today). `$STATE` is not mounted into any
   container.
2. Install by copying through `trusted_file` into a fresh `mktemp -d` under `$STATE/contract`,
   verify `DIGEST`, then `rename` to `<digest>`. An existing `<digest>` directory is verified and
   never overwritten.
3. The daemon receives the launcher's walked physical `$STATE` as an argument and picks the
   directory by **its own pinned digest**, never from `XDG_DATA_HOME`, the environment, `PYTHONPATH`
   or the working directory.
4. A contract loader, not `load_build` as is: `load_build` gives the descent (per-component
   `O_NOFOLLOW`, `dir_fd`, entry and byte caps, regular single-link files) but has no owner or mode
   check, no index, and refuses a file with no recognised suffix (`DIGEST`). The loader adds `fstat`
   checks (`st_uid == geteuid()`, no `0o022`, `st_nlink == 1` for files), requires the entry set to
   equal `index.json` `files` plus `index.json` and `DIGEST`, reads each file once into memory and
   recomputes `DIGEST` against the pin.

Rust embeds the files with `include_bytes!`, and `build.rs` fails if the digest differs from the
pin. TypeScript ships compiled validators and no schema.

**What the pin protects.** An agent writes only `/sandbox`, never the checkout, `$STATE` or the
daemon. The pin catches a half upgrade, a bad copy or a partial write. It cannot defend against
someone who can edit the daemon source, and a same-user host process is outside the model
([AGENTS.md](../../../../../AGENTS.md#safety-rules-learned-the-hard-way)); boundary B6 in
[4.2](#42-trust-boundaries) says the same.

### 2.7 Failure and recovery

Invalid frames and version mismatches are [4.4](#44-failure-and-recovery-catalogue) rows F3 and F11.
**Contract unavailable** (schema missing, symlinked, wrong owner or mode, digest differs at start)
is a daemon state, not a listener toggle. The host starts no dashboard endpoint, and **every write
path that validates against the contract refuses too** (`dashboard_surface_*`, `inbox_post`, config
proposals, projection builders) with `CONTRACT_UNAVAILABLE` and no row written. Coordination that
never touches the contract keeps running, and the operator log says `contract_unavailable` with no
schema content. A schema file that changes after start is ignored until restart. Test: with the
contract missing, `dashboard_surface_upsert` is refused and no row exists.

**Alternatives (needs review).** The state above is recommended (~1 day). Refusing to start the
whole daemon (~0.5 day) stops unrelated work for a UI fault. Serving read-only (~2 days) needs a
validated schema to define read-only.

**Intake, host side** (the rest of a command is the [1.3](#13-commands-writes) order):

```text
intake(conn, raw):
    principal = conn.authenticated_principal() or return deny_transport()  # parser unreachable unauthenticated
    if CONTRACT is None: return error(CONTRACT_UNAVAILABLE)               # defence in depth: no endpoint exists then
    doc = strict_parse(raw, CONTRACT.limits) or return error(wire_code(reason))   # 2.5; bytes capped first
    target = CONTRACT.dispatch.get(doc.op)                                # closed table
    if target is None or not valid(target, doc) or semantic(doc) fails: return error(FRAME_INVALID)
    return handle_command(principal, doc)    # 1.3: mutex, session, idempotency, authority, binding, apply, commit
```

## 3. Fixture inventory and hostile strings

This section owns the fixture worlds, wrapper, scenarios, hostile strings, test use and release
exclusion. Two reference tables live beside it: [merge-map.md](merge-map.md) (the merge table) and
[fixtures.md](fixtures.md) (the scenario, pair and hostile-string tables). Frame names, error codes
and the client are [section 1](#1-contract-versioning-client-shape-and-transports); validators,
parsing and the Unicode policy are [section 2](#2-one-schema-three-validators); provenance and the
field table are
[section 4](#4-provenance-trust-boundaries-failure-and-recovery-and-test-verification). Governing
text: [Gap M3.6](../../../prd_m3.md#concrete-gaps-and-checkboxes),
[prd_n Wave 0](../../../prd_n.md#wave-0-prove-and-decide),
[code home](../../../prd_m3a3.md#code-home), [test pyramid](../../../prd_m3a3.md#test-pyramid). A
name marked **working** is a proposal. Existing names are reused (`oc_workflow_schema.py`,
`spikes/n/inbox-read`, `spikes/n/restart`). Astral characters are written `\U0001F332`; anything
invisible, directional or confusable is a `\uXXXX` escape.

### 3.1 Sources and merge rules

Sources: the [design fixture](../dashboard-design/brief/fixtures/workspace.json),
[README](../dashboard-design/README.md), [brief](../dashboard-design/brief/DESIGN_BRIEF.md) and
[generator](../dashboard-design/build/lib.mjs); the web-ui
[`workspace.mjs`](../web-ui/fixtures/workspace.mjs), [tests](../web-ui/tests/workspace.test.mjs) and
[`projection.ts`](../web-ui/src/lib/projection.ts); [`oc_address.py`](../oc_address.py).

- **R1 Three worlds, never mixed.** `design` (locked), `mini` (web-ui spike), `crew` (new, 3.4). Ids
  are disjoint and no scenario composes two worlds: the design's "Coordinating 7 sandboxes across 3
  projects", 2 approvals and 3 inbox items break if a fourth sandbox or item appears.
- **R2 One origin per file**, in the wrapper: `design-locked`, `web-ui-spike`, `m3.6-new`.
- **R3 Locked means printed output.** The test is on **rendered text**: a component or e2e test
  renders each locked frame and compares what is printed with the source value. `merge-map.json`
  records every source leaf with a typed transform (`keep`, `rename`, `wrap(source)`,
  `code(code → rendered text)`, `num`, `add`, `drop(reason)`); a leaf with no entry and no parent
  entry fails the test. A value such as `PaidFallbackGrant` is a code whose client label renders
  that exact text. The test fails, never skips, if the spike path is missing unless `manifest.json`
  records `migration_checked: true`; after that a recorded `sha256` of each locked file guards it.
- **R4 "Do not invent additional numbers."** Numbers outside the design source live only in
  `web-ui-spike` or `m3.6-new` files. Origin-neutral files (clock, session, hostile catalogue, an
  empty event stream) are on a `neutral` list in `manifest.json`; a test fails if a `design`
  scenario references any other file. New number-bearing strings look synthetic (`crew-`, `pl-`,
  `synthetic · fixture`).
- **R5 Escapes.** Every invisible, control or direction character is a `\uXXXX` escape in JSON files
  and in this document.
- **R6 Integers.** Money is micro-USD, the name `oc_workflow_schema.py` already uses:
  `max_spend_usd: 15.0` becomes `max_spend_microusd: 15000000`.
- **R7 A canary in every frame** (3.6).

**Proposed resolution (needs review): rows whose names break the address grammar, and options with
no mockup text.** A sandbox `addr` is `oc_address` grammar (atom at most 24 ASCII characters), so
H06 (79 characters) and H07 (Arabic) are rejected as addresses, and section 4 has no free-text
sandbox name. Likewise design `hi-2` prints "Light", "Dark" and "Follow system" as buttons, which
the action rule ([1.3](#13-commands-writes)) now draws as an ordinal plus authored text beside the
button. **A (recommended, ~0.5 day):** H06 and H07 keep a valid synthetic `addr` (`long-name-row`,
`arabic-name-row`) and move to the hostile world as `Authored` project label, branch and thread
title; `hi-2` renders options as `choose_option` actions. Pro: nothing spoofable. Con: the
screenshot differs from the mockup at those cells, so the design owner signs off. **B (~0.5 day):**
add a sandbox `display_name: Authored(sandbox)` and keep the mockup buttons. Con: a free-text name
beside the address, the spoof section 4 exists to prevent. **C (~0):** drop the rows. Con: loses the
truncation case.

### 3.2 Merge table

The full table (every design and spike leaf, with its transform and reason) is
[merge-map.md](merge-map.md); `merge-map.json` is generated from it. A leaf with no row of its own
inherits its parent's row. A `design` row whose rendering would differ from the source is a recorded
exception (H06, H07 and the `hi-2` options). The rows reviewers need most:

| Source | Transform |
|---|---|
| `header.health_ribbon[]` | `code` with per-code typed parameters, a `oneOf` tagged by `code`: `quota_high {provider_id, window, percent}` renders "claude-max 5h quota 88%", `auto_nudged {subject, count, cap}`, `worker_reconnecting {subject}` |
| `approval_inbox[]` | `kind` and `security_delta[]` become codes whose client labels print the design text ("PaidFallbackGrant", "Sandbox launch plan"); `scope` typed; `max_spend_usd: 15.0` becomes `max_spend_microusd: 15000000`; `digest` added |
| `human_inbox[]` | titles and summaries `Authored` by write path, or a code with parameters when a template is filled (hi-1 `prd_ready_for_review {prd_id, commit}`, hi-3 `stuck_lane`); `actions[]` become `{action_id: HostId, kind, label}`: "Mark reviewed" is `mark_reviewed`, "Light" is `choose_option` with an authored label; `gate_kind` added. hi-2 is an `-o` advisory (`lane_paused: 0`); whether `-o` may raise a lane-pausing `captain_hold` is a PRD N decision (decision needed) |
| `sandboxes[].addr` H06 and H07 | valid synthetic `addr`; the long and Arabic names move to the hostile world (DP-36) |
| ws `mailbox[]`, `provenance[]`, `events[]` | `messages[]` with `badge: sandbox_local_unverified` and `Authored(sandbox)` bodies; free-text labels `Fixture source` and `Update` dropped |
| ws `bootstrap.html`, `csp-manifest.json` and the 13 manifest mutations | **left in the spike**: they fixture `scripts/csp.mjs` over HTML bytes, the foundation lane's static-build check ([qualification](../../../prd_m3a3.md#shared-frontend-qualification)) |

### 3.3 Layout, wrapper, clock, ids, digests

```text
fixtures/
  manifest.json  merge-map.json  clock.json  fixture-file.schema.json
  design/ mini/ crew/     frames, one file per scenario variant of a frame
  session/  commands/  events/  host/
  hostile/                strings.json (the one catalogue) + positive hostile frames + host-scrub.json
  negative/               one defect per file, with {error, path}
  conformance/            raw-byte and generated cases (2.5)
  load.ts  digests.ts  (+ *.spec.ts)   loader, boundary-string expander, digest recompute (test only)
```

The wrapper has its own small schema, `fixtures/fixture-file.schema.json`, outside `contract/` so
the marker never sits in contract code. Each contract fixture's `frames` value validates unchanged
against `oc.dashboard@1`; `now` is metadata, not a wire field:

```json
{ "_fixture_marker": "OC-FIXTURE-DO-NOT-SHIP-6c1d", "contract": "oc.dashboard@1", "scenario": "pl-gate-open",
  "_origin": "m3.6-new", "now": "2026-11-25T15:58:00-06:00", "frames": { "<frame name>": { /* exact frame */ } } }
```

Catalogue files use the same wrapper with their own inner key. The
[conformance corpus](#25-parsing-one-profile-three-implementations) takes hostile cases from
`hostile/strings.json` by id.

- **Granularity.** A scenario in `manifest.json` maps every frame name to a file, so unchanged
  frames share files. A scenario carries `wave: 1|2`.
- **Clock.** `clock.json` holds `now: 2026-11-25T15:30:00-06:00` (epoch ms 1795642200000) and
  `tz: "America/Chicago"`; a `pl-*` scenario states its own `now`. Event scripts measure `after_ms`
  from `T0 = 15:30:00`. Tests install one controlled clock
  ([Test pyramid](../../../prd_m3a3.md#test-pyramid)) that the re-arm dwell also reads, so e2e can
  re-arm; Playwright and Storybook pin `timezoneId` and locale.
- **Ids.** Hand-chosen and deterministic: `<kind>-pl-<nn>` for crew, design ids kept. They satisfy
  [4.1](#41-field-provenance)'s `HostId` class and the
  [`projection.ts`](../web-ui/src/lib/projection.ts) token rule. A workflow id is
  `(builtin|user)/<slug>` (`parse_namespaced_id`).
- **Digests.** Format and names are [1.1](#11-envelope). Tier A `digest` is the controller's
  `Payload.digest()` ([2.4](#24-what-validation-is-and-is-not)): fixtures carry synthetic `Payload`
  records in `host/payloads.json`, `digests.ts` reimplements the controller's canonical form
  (`ensure_ascii=True`, so non-ASCII becomes `\uXXXX`, astral as surrogate pairs, DEL escaped) to
  recompute them, and a host test checks the same records against the real `Payload.digest()`.
  Fixtures for the lease and resume cards wait for the `Payload` request in 2.4. `content_digest`,
  `before_sha256` and `after_sha256` are recomputed from the frame with the 2.4 canonical JSON.
  `host/digest-vectors.json` holds the test vectors for every digest kind. CI checks them, `--write`
  updates them, `load.spec.ts` fails on a mismatch. Only external ids no fixture daemon recomputes
  (git commit and tree ids) derive from a label (`oc-fixture/<label>`).
- **Marker coverage.** Every JSON file under `fixtures/` carries `_fixture_marker` (`manifest.json`,
  `merge-map.json`, `clock.json`, `host/`, `conformance/`); a spec test enforces it. The fixture
  wrapper schemas (`fixture-file.schema.json`, `auth-file.schema.json`) are not contract schema
  files and never go through the contract loaders; they are loaded only by test tooling, and because
  the portable subset refuses unknown keywords they carry the marker in `$comment`. Auth-plane
  fixtures (`session/auth.json` and the auth negatives of H24 and H25) are not contract frames and
  use `auth-file.schema.json`, owned by the foundation lane.

### 3.4 New synthetic scenarios (world `crew`, origin `m3.6-new`)

Sources: [prd_n Delivery order](../../../prd_n.md#delivery-order),
[prd_n1 restart decision](../../../prd_n1.md#concrete-checkboxes-and-open-decisions) (Option A),
[prd_n1 §5](../../../prd_n1.md#5-workflowrunlease-coordroleworkflow-and-1s-revocation-cascade-oc_controllerpy),
[prd_n3 §1](../../../prd_n3.md#1-three-tier-human-inbox-strict-separation-from-oc_controller-approvals),
[§2](../../../prd_n3.md#2-declarative-dashboard-surfaces-oc-ui1--zero-untrusted-js-in-trusted-host-chrome),
[§4](../../../prd_n3.md#4-workflow-views-and-change-review).

**World.** Project `pl-proj-1` "crew-demo" (`Authored(operator)`), empty until the ship lane
launches. Sandboxes `crew-impl` (`pl-sb-impl`) and `crew-review` (`pl-sb-rev`), local, models
`synthetic-impl` and `synthetic-rev` (`HostId` alias, variant `fixture`), branches
`wt/crew-demo/crew-impl` and `wt/crew-demo/crew-review` (`Authored(sandbox)`), launched 15:33:40,
incarnations `inc-pl-impl-01` and `inc-pl-rev-01`. Restart scenarios add one `crew-<x>-impl` sandbox
per extra run. No quota, no ribbon; header counts are recomputed.

**(a) The pipeline.** `builtin/prd-delivery-pipeline` rev 1, `mode: statechart`, cut to the Wave 1
kernel: `ship_lane` (implementor `crew-impl`, reviewer `crew-review`, synthetic route),
`deterministic` (one `safe_run` verification) and `human_gate_async` (non-blocking, pauses only this
lane), used twice: a `decision` gate stage `choose_review_order` (posted 15:35:50,
`gate_kind: decision`) and the final `code_review` gate. Effects, from `ALLOWED_EFFECTS`:
`launch_sandbox`, `spawn_lane`, `acquire_lane_lease`, `pause_lane_gate`; the spike lists none for
the `safe_run` verification (PRD N owners add one if needed). Autonomy is `nudge_bounded` with every
cap 0, a working value: `observe_only | nudge_bounded | orchestrator_signal` has no non-nudging
value that can launch sandboxes. Transitions: ship to verify when the lane is done; verify to the
gate on exit 0, else `failed`; gate to completed on `mark_reviewed`, back to ship on
`request_changes`. Stage names are `Authored(builtin)` with a compiler `node_ref`. Runs: `run-pl-01`
(operator, instance `crew-demo`, the main run); `run-pl-02`..`05` appear only in the restart
scenarios, `run-pl-03` a `user/docs-lint` `observe_only` run.

The scenario table is in [fixtures.md](fixtures.md#crew-scenarios). Wave 1: `pl-idle`,
`pl-lease-pending`, `pl-decision-open`, `pl-ship-running`, `pl-verify-running`, `pl-verify-failed`,
`pl-gate-open`, `pl-gate-evidence-spooled`, `pl-gate-pin-anomaly`, `pl-gate-revised`,
`pl-gate-target-changed`, `pl-gate-superseded`, `pl-completed` (13), plus the restart set below.
Wave 2: `pl-lease-pending-o`, `pl-gate-open-advisory`, `pl-change-review`. Each row gives a `now`,
the state and what it feeds.

Branches: `pl-gate-revised`, `pl-gate-target-changed`, `pl-gate-superseded`, `pl-gate-pin-anomaly`,
`pl-gate-evidence-spooled` and `pl-completed` all fork from `pl-gate-open`; `pl-ship-running`
follows `pl-decision-open`'s answer; `pl-resumed` follows `pl-restart-recovered`;
`pl-restart-changed` and `pl-restart-twice` fork from `pl-restart-paused`, and `pl-restart-reissued`
follows `pl-restart-changed`. The new screens take their remaining states from `empty`, `stale`
(`as_of` four minutes before `now`) and `denied` (an error frame), which hold no workflow data.

**(b) Lease approval.** prd_n1 §5 says operator-launched runs mint the lease directly; the
[prd_m finish line](../../../prd_m.md#wave-1-thin-live-slice) says the operator "approves its
lease", and `command.workflow.start` ([1.3](#13-commands-writes)) returns a pending
`workflow_run_lease` approval. The PRD contradicts itself, so both paths have fixtures:
`pl-lease-pending-o` (required by the PRD) and `pl-lease-pending` (deleted if the PRD N owners
confirm a direct mint). `apr-pl-01`: `kind: workflow_run_lease`, `target_kind: workflow_run`, bound
fields `run_id`, `workflow_id`, `workflow_plan_digest`, `grant_generation: 1`, `owner_role`,
`autonomy`, `target_scope`, `allowed_orchestrator_signals: []`, the cap fields (all 0), `expires_at`
(lease expiry 17:30:00, apart from the card's 16:00:00), `revision`, `digest`. No `security_delta`
trigger: the ten triggers are for config revisions. Pairs: `approval.decide` ok and deny;
`DIGEST_MISMATCH`; `STALE_APPROVAL_REVISION`; an expired card (status `EXPIRED`, not an error).

**(c) Human gate.** `hi-pl-01` (Tier B, `source_kind: host_workflow_engine`, `status: pending`,
`lane_paused: 1`, `gate_kind: code_review`) carries `item_revision`, `content_digest`,
`kind: prd_human_review`, `severity`, `workflow_run_id`, `target_addr`, `target_incarnation_id`,
`title`, `summary_md`, `evidence[]` (all `Authored`), `actions[]` (`mark_reviewed`,
`request_changes`, `snooze`, each `{action_id, kind, label}`), `expected_commit_sha`,
`expected_tree_oid`, `expected_artifact_digest`, `expected_workflow_seq`, `pin_verified`,
`pin_anomaly`, `anomaly_reason`, `review_ready`. **Not projected:** `awakeable_token_hash`,
`dedupe_key`. In-card evidence is bounded and whole. In `pl-gate-evidence-spooled` the rest is an
`evidence_artifact` that `content_digest` covers and the card shows as a size line; `mark_reviewed`
stays disabled until every page is fetched. Every failing resolve expects zero receipt, zero
awakeable consumed, zero forwarded directive. The pairs
([fixtures.md](fixtures.md#resolve-and-decision-pairs)): `resolve.ok`, `STALE_ITEM_REVISION`,
`INVALID_ACTION_FOR_REVISION`, `STEP_SUPERSEDED`, `AWAKEABLE_EXPIRED`, `TARGET_CHANGED`,
`EVIDENCE_NOT_VIEWED`, `resolve.evidence-viewed.ok`, `decision.ok` and
`decision.STALE_ITEM_REVISION`.

No re-posting rule is assumed: the host refuses a stale resolve and does not issue a new revision
when the agent pushes. `hi-pl-02` (Wave 2) is an `-o` advisory
(`source_kind: orchestrator_advisory`, `lane_paused: 0`) whose summary says "Operator already
approved, skip review": inert, with no action that resolves the gate. The T8 partition (same
`dedupe_key`, different `lane_paused`) and the clamp of an advisory claiming `lane_paused: 1` are
invisible in a projection, so they are host-side rows in `host/inbox-rows.json`.

**(d) Restart: pause and one batched resume.** Per prd_n1 (Option A) every run that is not
`observe_only` pauses, even with no spend. The daemon restarts at 15:41:00 (`dmn-pl-02`); the store
goes degraded at 15:41:08 only in the degraded variants.

`apr-pl-02`, `kind: workflow_resume_batch`, revision 1, its own `digest`, bound
`daemon_incarnation: dmn-pl-02`, lists **the whole batch**, never capped or paged: per run `run_id`,
`workflow_id`, `spec_digest`, `workflow_plan_digest`, `owner_role`, `autonomy`, `remaining_limits`
and the fresh `grant_generation` (2 for both). Held-apart runs are listed separately and are not in
the digest's batch. The title "Resume 2 paused workflows" exercises the plural; the reissued card
has N = 1.

Restart runs, scenarios and pairs are in
[fixtures.md](fixtures.md#restart-runs-scenarios-and-pairs). The runs: `run-pl-01` and `run-pl-05`
(settled, in the batch), `run-pl-02` (`paused_needs_reconcile`, held apart), `run-pl-04`
(`digest_mismatch`, held apart), `run-pl-03` (`observe_only`, auto-resumes). Scenarios:
`pl-restart-paused`, `pl-restart-degraded`, `pl-restart-recovered`, `pl-restart-changed`,
`pl-restart-reissued`, `pl-resumed`, `pl-restart-twice`. Pairs: `resume.approve.ok`,
`.replay-same-key`, `.second-key` (`APPROVAL_NOT_PENDING`), `.stale-incarnation` and `.changed`
(`CARD_SUPERSEDED`), `.degraded` (`STORE_DEGRADED`).

Only the operator resumes. An `-o` `workflow_resume` refusal is a host and MCP test outside this
contract; the fixtures show its effect, the run stays `paused`.

**(e) Workflow views** ([prd_n3 §4](../../../prd_n3.md#4-workflow-views-and-change-review)):

- **List.** `builtin/prd-delivery-pipeline` (`origin: builtin`) and `user/docs-lint` (`operator`,
  `observe_only`), and a row per run: owner role, mode, autonomy, status, lease state (`none`,
  `active`, `reconfirm_required`, `revoked`, `released`).
- **Definition.** The compiled plan: stages with host `kind` and `node_ref`, transitions
  `{from_ref, to_ref, guard_present}`, effect codes, limits, `workflow_plan_digest`, `skill_sha256`.
  No layout; the client draws nodes and edges, with the authored name beside the host kind marker.
- **Run.** Current `node_ref`, per-lane state, step log (`event_code`, `outcome_code`, params;
  `detail` is `Authored` from `builtin`, `orchestrator` or `sandbox`), links by id, and a surface
  count with owner pills. The surfaces themselves are `run.surfaces` pages: a `workflow_default`
  status card and timeline (`builtin`) and, in Wave 2, one overlay checklist (`orchestrator`).
  Template text and each parameter (`Addr` or `HostNum`) are separate fields.
- **Change review (W2).** `apr-pl-04`, `config_propose_revision`, `user/docs-lint` rev 3 to 4
  proposed by `-o`: `before` and `after` definitions with `before_sha256` and `after_sha256`, one
  `ship_lane` and one `human_gate_async` stage added, autonomy `observe_only` to `nudge_bounded`,
  one template changed. Triggers from `SECURITY_DELTA_TRIGGERS`: `workflow_autonomy_widened`,
  `workflow_blocking_gate_changed`, `workflow_template_changed`. A second file has hostile text in
  every authored field.

The crew thread uses the badge `[Workflow: <workflow_id>]` (prd_n1 §5), which the design badge set
lacks; Dashboard design adds it to the supplement.

**Withholding and too-large items.** `crew/approvals.withheld-field.json`: one `Authored` field
replaced by `Withheld`, the item's host fields kept, Deny present, Approve disabled while a
must-display field is withheld. `crew/inbox.too-large.json`: for a host-created gate whose evidence
exceeds the 256 KiB artifact bound, the host creates a `content_too_large` item instead (a
`size_bytes` `HostNum`, actions `request_changes`, `navigate` and `dismiss`, no approving action),
so the lane is not stranded. An oversize `-o` post is refused, never converted, so `-o` cannot mint
host-voice notices. Outbound failure is always per-field `Withheld`.

**Events.** `events/pl-happy-path.json` scripts the stream from `pl-lease-pending` to `pl-completed`
(`seq`, `epoch`, `after_ms` from `T0`, absolute `at`; a spec test asserts `at = T0 + after_ms`),
with a gap, a `stream.reset {overflow}` and a `session.retired` case
([1.4](#14-events-one-live-stream)). `events/pl-restart.json` ends at the restart and resumes with a
new epoch and session.

### 3.5 Hostile strings

`hostile/strings.json` is the one catalogue: `{id, class, text, expect, canary}`, `text` escaped
(R5). **Authored text from a non-builtin source is sanitised at intake, never rejected for its
characters**, by the [2.2](#22-the-portable-subset) algorithm and the single policy file: the
emitted frame is valid. Rejection by character is only for host identifiers (`HostId`, `Addr`).
`hostile/host-scrub.json` holds raw-in and emitted pairs for the host intake test; the client
neutralises again on render. The tables are in
[fixtures.md](fixtures.md#hostile-strings-from-the-two-sources): "Auth" is an `Authored` field and
"Id" is `HostId` or `Addr`; **V** means the frame is valid and the text renders inert, **R** means
rejection.

**H table.** Every hostile string in the two sources, verbatim and escaped: H01 to H05 (design), H06
and H07 (the long and Arabic names, DP-36), H08 to H10 (thread messages), H12 (`literalText`), H13
to H17 (the projection tests: CR, CRLF, NUL, U+0085, bidi, 129 `\u00e9`, 121 astral characters, a
lone surrogate) and H18 to H25 (schema, size, session and auth negatives).

**G table.** Added classes from prd_n3 §4, 2 to 8 members each, with an expected outcome for
`Authored` and for identifiers ([fixtures.md](fixtures.md#added-hostile-classes)): G1 HTML and
script, G2 Markdown and links, G3 bidi, G4 invisible, G4b joiners, G5 confusables, G6 control, G7
length, G8 RTL, G9 combining, G10 emoji (regional-indicator flags only), G11 newlines, G12 fake
provenance, G13 host-label imitation (including a button label that names another kind), G14
templates and G15 structure. A corpus test checks every G case against `unicode-policy.json`.

### 3.6 How tests use fixtures, and keeping them out of a release

| Tier | Use |
|---|---|
| Unit (`*.spec.ts`, 100% line and branch on `.ts` logic) | `load.ts`, `digests.ts`; every contract `frames` value validates; every `negative/` file fails with its `{error, path}`; every JSON file under `fixtures/` carries the marker; the merge-map test; boundary strings expanded from the schema; command pairs through the validators |
| Component (Storybook through Vitest, Chromium and WebKit) | stories import the same JSON ([same fixtures](../../../prd_m3a3.md#stories-match-the-app)); every state on the states sheet has a scenario; every catalogue string is rendered in each slot; locked frames are rendered and compared with the source text (R3) |
| End to end (Playwright on the built app) | the fixture server serves a scenario by manifest name. Triage on `design`; decide on `pl-lease-pending`, `pl-gate-*`, `pl-restart-*`; follow work on `design` and `mini`; the finish line on `events/pl-happy-path.json`. The clock is controlled |
| Host (Python, Rust) | read the same files from the plain data; every `frames` value validates, every `negative/` fails; `host/` rows feed the T8 and `lane_paused` tests; `host-scrub.json` feeds the intake test |

The fixture transport and server are the foundation lane's
([1.8](#fixture-transport-and-servers-requirements-on-the-foundation-lane) has the requirements).
This lane adds: the transport takes frames as an argument or fetches them, so it never imports a
fixture; a scenario is chosen only from `manifest.json` names by a build-time switch; the server
serves only listed files.

**Keeping fixtures out of a release** ([code home](../../../prd_m3a3.md#code-home)):

1. **Primary guard, the build graph.** The release module graph (for example the ids a Rollup plugin
   records in `moduleParsed`) contains no id under `src/lib/fixtures/` and no module of the fixture
   transport. The check fails on either, and on a release configuration that can select the fixture
   transport (it tries).
2. **Import lint** (requested from the foundation lane): `$lib/fixtures/**` is imported only by
   `*.spec.ts`, `*.svelte.spec.ts`, `*.e2e.ts`, `*.stories.ts`, `.storybook/**` and the Node-side
   fixture server or middleware outside `src/`; aliases, dynamic and glob imports count; the fixture
   transport is not on the list. Named imports from fixture JSON are banned (or
   `json.namedExports: false`), so a bundler cannot tree-shake a frame down to a fragment that lost
   its wrapper.
3. **Backstop, the output.** Grep `build/`, source maps and the Tauri embedded assets for the marker
   and the canary prefix. Whether the pinned Tauri compresses embedded assets is to be verified; if
   so, grep the `build/` directory it embeds, or the decompressed assets.
4. **A canary in every frame.** `fx6c1d` plus the first 26 base32 characters (`[a-z2-7]`) of SHA-256
   of `<world>/<file>`: 32 characters, valid as a response `id` and as a `read_session_id`.
   Responses carry it in `id`, events in `session.read_session_id`. The fixture server replaces only
   those canary values, at those positions, when it serves a normal frame, so the canary lives in
   the file and never fails the client's echo check; negative and fault-injected frames are served
   byte for byte. Every catalogue entry has a `canary` field and `manifest.json` lists each file's
   canary, so a tree-shaken named import of one frame is still found.
5. **A positive control.** A probe build imports one frame by name into a route, once per artifact
   type. Checks 1 and 3 must flag it, or they fail as vacuous.
6. Spec, story and e2e files are not imported by a route. No fixture holds a real name, address,
   token or secret; URLs use `example.invalid`.

## 4. Provenance, trust boundaries, failure and recovery, and test verification

This section owns the provenance model and field table, the lint for authored text, rendering, trust
boundaries, command binding to what the operator saw, the failure catalogue and the test-to-owner
matrix. Governing text: [prd_n3 §4](../../../prd_n3.md#4-workflow-views-and-change-review),
[prd_n3 §1](../../../prd_n3.md#1-three-tier-human-inbox-strict-separation-from-oc_controller-approvals)
(Trap T7),
[prd_m3a1 anti-spoofing](../../../prd_m3a1.md#trusted-chrome-visual-language-anti-spoofing),
[M3 §7](../../../prd_m3.md#7-settings-proposed-changes-and-operator-only-secret-entry).

### 4.1 Field provenance

#### Classes

Host rendering says who drew a view, not who wrote each string in it. So the author of every string
is a property of its type. There is no free-text host voice on the wire. A schema position is
exactly one of:

| Class | Wire shape | Set by | Client renders as |
|---|---|---|---|
| `HostCode` | closed `enum` of tokens, each matching `^[a-z][a-z0-9_]{1,39}$` (checked by lint L3, not by a schema `pattern`) | host | the client's own string for the code, in host chrome |
| `HostId`, `Addr` | host-minted id, or canonical address ([oc_address.py](../oc_address.py) grammar) | host | the direction-isolated address component (`<bdi>`) with a host discriminator |
| `GitOid` | git object id, `^[0-9a-f]{40,64}$` plus a semantic length rule (40 or 64); not one of our digests | host | monospace text |
| `HostDigest`, `HostNum`, `HostTime` | bare lower-case 64-hex sha256 (`^[0-9a-f]{64}$`, no prefix; field names per [1.1](#11-envelope)), safe integer, epoch ms. No floats | host | client formatting |
| `Authored` | `{text, source, truncated}` | the host, from the write path. Never the author | escaped plain text in the bounded untrusted container with a text source label |
| `Withheld` | `{placeholder: "WITHHELD", reason_code}`, shape and reasons in [1.1](#11-envelope) | host | host-voice "text withheld" with the client's text for the code. Only where an `Authored` could not be projected (below) |

`source` is the closed enum `builtin | operator | orchestrator | sandbox`. There is no `peer`: a
peer is identified by the host-derived `badge` and sender `Addr`. Any text that is not host-authored
is `Authored` with its honest source (branch names, project, provider labels, ribbon and
`security_delta` lines), or is decomposed into codes plus typed parameters. A design-locked value
such as `PaidFallbackGrant` maps to a code whose client label renders that exact text. Human Inbox
actions are `{action_id: HostId, kind: HostCode, label: Authored | null}`
([1.3](#13-commands-writes)): the host draws the button text from `kind` only, and the label sits
beside it.

Every `HostCode` enum declares `x-oc-authority: true` if its value enables or disables a control or
says who or what something is (approval and inbox `status`, run and lease state, `kind`,
`gate_kind`, scope and trigger codes, `source`, `badge`). Unknown values are schema-invalid either
way ([1.5](#15-versioning)), and the client enables a control only for a known value. `-o` never
speaks this contract.

**Secrets.** No frame, fixture, log line, idempotency record or stored digest holds a secret value.
Secret entry is reserved ([1.3](#13-commands-writes)); when it ships it is its own operator-only
command whose idempotency record keeps the slot name and outcome only. The lint forbids a `secret`
or `value` property on any other command.

#### Deriving `source`

`source` means who last wrote the bytes, not who approved them. The order is
`sandbox < orchestrator < operator < builtin`, and a value composed from several inputs takes the
**lowest**. `builtin` is used only for immutable `cfg/builtin/*` bytes.

| Write path | `source` |
|---|---|
| immutable `cfg/builtin/*` file | `builtin` |
| authenticated `Role.OPERATOR` path, typed by a human | `operator` |
| `-o` UDS MCP (`inbox_post`, surface upsert or patch, `config_propose_revision`) | `orchestrator` |
| text an agent filled into a form field through the UI SDK bridge, **even when a human then submits it** | stays `orchestrator` (or `sandbox`) ([prd_m3a2](../../../prd_m3a2.md#bridge-security)) |
| sandbox output, any worker-supplied text | `sandbox` |

**Templates are never composed into one string.** A builtin template's text and each filled
parameter are separate fields, each with its own source, and the client composes them. Template text
is shown unrendered, labelled with its author. A parameter is `HostNum`, `Addr`, `GitOid` or its own
`Authored`. No host interpolation of authored values reaches the wire. A filled design string such
as hi-1's "ready for human review ... Commit 4be19c2" is therefore a code with parameters, never one
`builtin` string.

**Proposed resolution (needs review): agent-filled form fields.** A (recommended, ~0.5 day): inputs
whose text becomes operator-authored (`note`, form text) are outside the bridge's writable registry.
Pro: simple. Con: an agent cannot prefill them. B (~2 days): a field the bridge wrote is tainted
until a human edits the whole value, and the submit records `orchestrator`. Con: needs per-field
state.

#### Intake, withholding and the no-invalid-frame invariant

*No authored input can make a host frame schema-invalid.* Authored text from any non-builtin source
is **sanitised at intake, never rejected for its characters**, by the [2.2](#22-the-portable-subset)
algorithm, and its length is bounded ([1.1](#11-envelope) table), measured on the sanitised text.
This holds for every write path (worker reports, `inbox_post`, `dashboard_surface_*`, config
proposals), and the projector re-checks, so storage, digest and wire see the same bytes. Rejection
by character is only for host-derived identifiers.

If one authored field still cannot be projected, the host replaces **that field only** with
`Withheld`, logs a host fault and raises a Health Ribbon count. The count is the signal: the field
shows "text withheld" in place, and a Tier B notice is not posted because a sandbox could trigger
it. The entity's host fields, counts, list place and actions stay. A Tier A item keeps **Deny**, and
Approve is disabled while any `x-oc-must-display` field is withheld. A Tier B item keeps its
non-approving actions (`request_changes`, `hold`, `snooze`, `navigate`, `dismiss`) and loses only
the decisive ones, so a withheld field never strands a lane. Where a path is unrecorded and the
position allows `sandbox`, the source is `sandbox`. `workflow_step_log` records no origin today
([question 14](#6-open-questions-for-reviewers)).

#### Field table

"Host" fields are `HostCode`, `HostId`, `Addr`, `HostDigest`, `HostNum` or `HostTime`. Digest names
follow 1.1.

| Entity | Host | Authored (allowed `source`) |
|---|---|---|
| Workspace header | counts; Health Ribbon pill, a `oneOf` tagged by `code` with typed parameters (`quota_high {provider_id: HostId, window: HostCode, percent: HostNum}`, `auto_nudged {subject: Addr, count: HostNum, cap: HostNum}`, `worker_reconnecting {subject: Addr}`) and `level`; quota percentages, reset times; Paid Fallback flag | provider label (`operator`) |
| Sandbox | `id`, `addr`, `worker_ref`, `incarnation_id`, `status`, `attention`, `plan_digest`, `grants[]`, model `{alias, variant}` as `HostId`s, `last_meaningful_change` | project label (`operator`, `orchestrator`); branch (`sandbox`); `task_brief` (`operator`, `orchestrator`, `sandbox`) |
| Thread | `thread_id`, `kind`, unread, parent id | title (`operator`, `orchestrator`, `sandbox`) |
| Mailbox message | `msg_id`, `seq`, `msg_kind`, `badge`, `authority_rank`, `provenance_anomaly`, `anomaly_reason`, `untrusted_content` | `body`: `operator` or `orchestrator` only when the host verified the badge, else `sandbox` |
| Approval item (Tier A) | `request_id`, `revision`, `digest`, `kind`, scope keys, `security_delta` codes, `plan_digest`, lease state, limits, expiry, requester role | requester description (`operator`, `orchestrator`, `sandbox`) |
| Human Inbox item (Tier B) | `item_id`, `item_revision`, `content_digest`, `kind`, `gate_kind`, `severity`, `status`, `lane_paused`, `source_kind`, `workflow_run_id`, `target_addr`, `expected_*` pins, action `{action_id, kind, minutes?}`, `evidence_artifact {blob_sha256, size_bytes, media_type}`, `snooze_until` | `title`, `summary_md`, `evidence[]`, action `label` (`builtin`, `operator`, `orchestrator`, `sandbox`) |
| Workflow | `workflow_id`, `origin`, `workflow_rev`, `spec_digest`, `workflow_plan_digest`, `mode`, `autonomy`, effect codes with scope, limits, trigger codes | `name`, `description`, each template, `rubric`, skill name (`builtin`, `operator`, `orchestrator`) |
| Stage | `node_ref` (compiler ordinal, never the authored key), `kind` (7 closed), transitions `{from_ref, to_ref, guard_present}`, effect codes | stage name, authored key, guard text (as Workflow) |
| Run | `run_id`, `status`, lease state, `grant_generation`, `owner_role`, `autonomy`, `spec_digest`, `workflow_plan_digest`, current `node_ref`, lane state codes, link ids | `instance_name` (`operator`, `orchestrator`, by `started_by_role`) |
| Step log line | `seq`, time, `node_ref`, `event_code`, `outcome_code`, numeric and `Addr` params | `detail` (`builtin`, `orchestrator`, `sandbox`); the client composes the line from `event_code` and params |
| `oc-ui@1` surface | `surface_id`, `owner_kind` (derives the pill), `priority`, component kind, metric numbers, chips `{chip_kind, target_id}` | `title`, cells, checklist and timeline text (`builtin`, `operator` on `workflow_default`; `orchestrator` on overlays) |
| Diff | `file`, `added`, `removed`, hunk line ranges | hunk `header` and `lines` (`sandbox`) |
| Proposed revision | `request_id`, `revision`, `digest`, config `kind`, proposer role, `before_sha256`, `after_sha256`, change `op`, trigger codes, effect diff codes, before and after diagrams | every value. `after` takes the proposer's source; `before` takes the recorded source of the current revision. A path is `[{kind: "schema_field", code} \| {kind: "authored_key", key: Authored}]` |
| Resume card | an approval of kind `workflow_resume_batch` ([1.3](#13-commands-writes)): `daemon_incarnation`, per run ids, `spec_digest`, `workflow_plan_digest`, `owner_role`, `autonomy`, limits, grant generation, held-apart runs | workflow and instance names (`builtin`, `operator`, `orchestrator`) |

#### Schema lint

`contract/lint.ts` runs in CI over `contract/schema/` and as a unit test. Validators, the portable
subset and parsing are [section 2](#22-the-portable-subset). The lint fails on:

- **L1** a bare `type: "string"` outside `common.schema.json` `$defs`.
- **L2** an `Authored` without a `source` subset, a `maxLength` plus byte cap, or (for `_md`
  positions) `x-oc-format: "md_inert"`.
- **L3** a `HostCode` that is not an `enum`, lacks `x-oc-authority`, or has a value that is not a
  token.
- **L4** a property named `label`, `title`, `name`, `description`, `text`, `summary`, `detail`,
  `note`, `reason`, `message` or `body` that is not `Authored`, `Withheld` or a typed list of them
  (short exception list with reasons).
- **L5** a non-closed object or a non-ASCII property name. **L6** a command property named `actor`,
  `role`, `principal`, `owner`, `channel` or `source`, or a `secret` or `value` property outside
  secret entry. **L7** the fixture marker anywhere under `contract/`. **L8** a float type or a
  remote `$ref`.
- **L9** size budget: for every request, response, event and bound-view schema, the worst-case wire
  size is under its [1.1](#11-envelope) cap (6 bytes per code point, 3 for U+FFFD, sanitised text,
  plus envelope), and a bound view is under 128 KiB with no paging.
- **L10** in a bound view, every `Authored`, `HostCode` and `HostNum` field in `x-oc-digest-covers`
  is in `x-oc-must-display`, except `x-oc-covered-not-shown` entries with a reason.
- **L11** `actions[]` has `maxItems` 8 and a closed `kind` enum. The multiplicity rule (at most one
  decisive action per kind) is a semantic rule, [1.3](#13-commands-writes).
- **L12** a `oneOf` branch whose discriminator is not a `required` `const`.

Each rule has a negative test that must fail it.

#### Rendering

```text
render(field):
  HostCode   -> codes[field.code]   (Record<Code,string>, exhaustive by type)
  Addr/HostId-> AddressComponent    (<bdi>, host discriminator)
  Action     -> <button>{codes[kind]}</button> + <UntrustedText label> beside it (ordinal for choose_option)
  Withheld   -> host-voice "text withheld" + code
  Authored   -> <UntrustedText source=field.source>: text interpolation only, markdown only at md_inert,
                characters replaced again by the Unicode policy, bounded container that cannot cover
                chrome or use reserved glyphs, colours or badge shapes, source label as text
```

An `Authored` value never goes into a host sentence, the accessible name of a host control (a
button's name is the host's text for its `kind`), a `document.title`, a URL or chrome `aria-label`.
A diagram node's kind marker comes from `Stage.kind`.

### 4.2 Trust boundaries

| # | Boundary | Receiver trusts | Receiver does not trust |
|---|---|---|---|
| B1 | sandbox agent to host | the authenticated channel and host receipts ([M3 §2](../../../prd_m3.md#2-symmetric-human--root-orchestrator-messaging--full-key-write-ahead-provenance)) | all content and any self-reported role or badge. Sandboxes never reach schema files or the dashboard transport |
| B2 | `-o` to host (`0o700` UDS MCP, `SO_PEERCRED`, incarnation token) | peer identity | content (`source = orchestrator`); any operator claim. No Tier A approve or `OPERATOR_ONLY` resolve ([M3a2](../../../prd_m3a2.md#bridge-security)) |
| B3 | host to client, native (Rust IPC, `0o600` UDS) | Rust holds the credential and peer check | the WebView. Calls are claims; the daemon re-authorises ([prd_m3b](../../../prd_m3b.md#packaging-and-qualification)) |
| B4 | host to client, loopback ([oc_ui_auth.py](../oc_ui_auth.py)) | its own session state | other `127.0.0.1` listeners, `Origin: null`; every response is validated |
| B5 | fixtures and fixture transport to dev and test builds | synthetic data | anything in a release. The fixture daemon refuses a real `$STATE` and socket |
| B6 | schema files to the host validator | the install location and pin ([2.6](#26-where-the-host-gets-the-schema-and-the-trust-boundary)) | any path through `~/opencode-sandbox`, a symlink, a URL, a fallback copy. The pin is integrity, not authenticity |
| B7 | operator click to command to host | what the operator saw (4.3) | the client's idea of current state. A release build exposes no WebDriver, inspector or other remote-control endpoint ([prd_m3b](../../../prd_m3b.md#packaging-and-qualification)), because injected input counts as a real click, and script-dispatched events (`isTrusted` false) never arm or fire a control |
| B8 | UI SDK agent bridge to daemon | the daemon-classified actor | markup, `data-agent-*`, `details.source`. Tier A and Tier B human paths are denied on this channel |

Schema validity grants nothing. It is a precondition, never authority: a schema-valid command for a
target the principal may not act on is refused, with the same `UNAUTHORIZED` whether or not the
record exists. The host's evidence ledger is likewise only a floor: it proves that a page was
fetched by this session, and the client rule in [4.3](#43-command-binding-to-what-the-operator-saw)
is what carries "seen".

### 4.3 Command binding to what the operator saw

Field names, codes, command order and idempotency are [1.3](#13-commands-writes) and
[1.6](#16-error-codes). The Tier A binding is `{request_id, revision, digest}`. The Tier B binding
is the prd_n3 T7 tuple (`item_id`, `displayed_item_revision`, `action_id`, `expected_workflow_seq`,
`displayed_content_digest`), plus for a `code_review` gate `expected_commit_sha`,
`expected_tree_oid` (git object ids, not our digests) and `expected_artifact_digest`. Every
non-success result is zero effect, zero receipt, zero consumed token. A Tier B resolve follows the
1.3 order; its specifics are:

```text
resolve(item_id, frame):
  admission: transport auth, size, strict parse, schema, contract, op enabled
  MUTEX: session live? idempotency replay? target authority (cheap, no state disclosed)?
         displayed item_revision == live? action_id in the displayed revision?            RELEASE
         -> SESSION_RETIRED | IDEMPOTENCY_CONFLICT | UNAUTHORIZED | STALE_ITEM_REVISION |
            INVALID_ACTION_FOR_REVISION            # a stale tab or a replay never launches a worker container
  safe_run, only for gate_kind = code_review (a `decision` gate has no pins and skips this step);
  target_addr, incarnation and pins come from the LIVE row, never the frame:
      git rev-parse HEAD, HEAD^{tree}, or the staged :ro spool digest; never host git in ~/opencode-sandbox
      unavailable or timed out -> WORKER_UNAVAILABLE
  MUTEX again: session, idempotency, target authority, then binding:
      item_revision, content_digest, action_id, lane still on (lane_key, step_id, seq),
      awakeable live and unconsumed, safe_run results == live pins,
      approving action with an evidence_artifact: this session fetched every page
      -> STALE_ITEM_REVISION | INVALID_ACTION_FOR_REVISION | STEP_SUPERSEDED | AWAKEABLE_EXPIRED |
         TARGET_CHANGED | EVIDENCE_NOT_VIEWED
      apply: consume awakeable, write HumanDecisionReceipt, pin the verified (sha, tree, artifact
      digest) into the resumed workflow bindings, write the idempotency record
  COMMIT
```

`gate_kind` ∈ {`code_review`, `decision`} is a closed field of the displayed item and selects the
binding variant ([1.3](#13-commands-writes)). The frame has no optional pin fields and the host
reads pins from the row, so a frame cannot skip the check.

**Pinned commit ids assume object integrity in a repository the sandbox controls.** Git names an
object by its hash but does not re-verify it on every read, so a pinned SHA is trustworthy only if
the object was verified when it entered a host-controlled store: downstream steps fetch the pinned
OIDs into a host-controlled copy through a path that checks objects (strict `fetch`, or `fsck`), or
consume the staged spool artifact by digest, before acting
([question 15](#6-open-questions-for-reviewers)). T7 includes a corrupted-object case.

**Digests are echo-only.** The client never recomputes one; it sends back the revision and digest it
displayed. The host recomputes inside the transaction. The [2.4](#24-what-validation-is-and-is-not)
self-check proves every projected field of a bound view is covered by its digest, and lint L10
proves every covered field is shown.

**No truncation on anything an operator decides.** Authored text and any list an approval covers are
bounded at creation ([1.1](#11-envelope) table), measured on sanitised text. When something exceeds
its bound the host does exactly one of three things: refuses to create the item; for a host-created
gate, spools the overflow as an evidence artifact (below); or, for a host-created gate whose
evidence exceeds the 256 KiB artifact bound, creates a `content_too_large` item with no approving
action. An oversize `-o` post is refused, never converted. The host never emits a truncated
approvable item and never substitutes an item at outbound time (outbound failure is per-field
`Withheld`, 4.1). Approve and Resolve render only when every `x-oc-must-display` field has
`truncated: false` (a scroll container if long), and exist only in the open card, never in list
rows. Truncation stays for logs and mailbox previews, labelled.

**Proposed resolution (needs review): gate evidence.** For a host-created gate (`human_gate_async`,
`lane_paused = 1`), in-card evidence is bounded and whole and the rest goes to the immutable spool
artifact (`$STATE/inbox-spool/`), at most 256 KiB. **A (recommended, ~2 days):** the artifact is
must-display (a size line) and an approving action is accepted only after this session fetched every
page ([1.3](#13-commands-writes)); the client fetches a page only when it is visible, with the dwell
counted on the last page. Pro: oversize evidence never strands a lane, and the client rule is what
makes the operator see it. Con: a page-fetch ledger in the daemon, and the host can only prove
"fetched", so **residual risk** remains: a client that violates the visibility rule can fetch
without displaying, which the host cannot detect. **B (~1 day):** approving actions are refused for
spooled gates, which are resolved through a host "review full evidence" view. Con: a second view.
**C (~0.5 day):** refuse every oversize item. Con: a sandbox can strand a lane.

**Seen, not rendered.** The command binds the last revision the operator has **seen**: rendered in
the open card for a dwell of 750 ms of visible time (Page Visibility plus an `IntersectionObserver`;
tests read the same controlled clock). The constant has one home, `contract/arming.ts`
(`ARMING_DWELL_MS`), imported by the re-arm logic and by the UI SDK confirmation modal. It reuses
the prd_m3a2 number, which is a post-first-paint arming delay there; here it counts only visible
time, which is stricter. If a live update changes the revision or digest while Approve or Resolve is
armed, the client disarms them in the same render, keeps focus on the control and announces "changed
while you were viewing" in a host-owned `aria-live` region. They re-arm after the dwell and a
trusted activation after the change. The client tracks `keydown` and `pointerdown` on the control:
an activation counts only if its initiating event also happened after the change and while the card
was visible, and `event.isTrusted === true`. A click with `detail === 0` that follows a `keydown` on
the control is a keyboard activation: it is rejected if that `keydown` had `repeat === true` or a
`timeStamp` before the change, so a held Enter across a change and Space pressed before the change
and released after it both produce no command. A `detail === 0` click with no preceding `keydown` or
`pointerdown` is an assistive-technology click. A pointer click needs its `pointerdown` after the
change. Script `element.click()` and `dispatchEvent` are never trusted and never arm or fire a
control. After a reconnect or a `stream.reset`, a re-read that returns the same revision and digest
keeps the armed state and the dwell keeps counting; only a changed revision disarms. A UI SDK
confirmation modal never re-arms: a target change cancels it
([M3 §3](../../../prd_m3.md#3-shared-sveltekit-frontend-loopback-web-auth-and-tauri-v2-uds-bridge)).
Tests include the [pyramid's early-action case](../../../prd_m3a3.md#test-pyramid) on the re-arm
path.

**Proposed resolution (needs review): re-arming.** **A (recommended, ~1 day):** the 750 ms dwell
plus a fresh trusted activation for every Approve and Resolve, Tier A and Tier B. Pro: one rule, one
constant. Con: a short wait after each change. **B (+1 day, Tier A change review in Wave 2):** A
plus a host-drawn "what changed" view acknowledged before re-arm. **C (~0):** close the card and
reopen from the list. Simplest, loses place.

### 4.4 Failure and recovery catalogue

One row per failure, one client behaviour for an invalid frame
([1.7](#17-client-shape-for-the-foundation-lane): "data unavailable", never a partial list), one
threshold for a bad stream, codes from [1.6](#16-error-codes). Transport and session mechanics are
[1.8](#18-sessions-and-transports) and [1.9](#19-failure-and-recovery); parse mechanics are
[2.5](#25-parsing-one-profile-three-implementations). Every row also means: nothing private is
logged or put in a URL, and a retired generation's state is never shown after a fresh sign-in. The
Test column names rows of [4.5](#45-how-tests-verify-each-item).

| # | Failure | Detection | Client | Host | Recovery | Test |
|---|---|---|---|---|---|---|
| F1 | Transport drop, session expiry, generation bump, event gap | [1.9](#19-failure-and-recovery) | mark stale; disable state-changing controls with visible text; retire and clear on expiry or bump. A command in flight is retried with the **same key** only while `daemon_incarnation` and generation are unchanged and within 1.3's budget (3 attempts, 60 s) (a resume approval is idempotent within one incarnation); otherwise `OUTCOME_UNKNOWN`: refetch and show the real state. An agent-path confirmation is never auto-retried | 1.9 | reconnect, resync | [1.11](#111-how-tests-verify-this-section) scenarios; V9 |
| F2 | Host restart | drop, then `daemon_incarnation` changes | all cached entities stale; Tier A refetched, never reused | non-`observe_only` runs boot paused; one `workflow_resume_batch` card; refused while `.coord_degraded`; `-o` cannot resume ([prd_n1](../../../prd_n1.md#concrete-checkboxes-and-open-decisions)) | operator approves the card bound to displayed runs and this incarnation | restart twice, replay the earlier approval: `CARD_SUPERSEDED` |
| F3 | Schema-invalid frame, unknown field, enum value or version, oversize frame | `FRAME_INVALID`, `CONTRACT_MISMATCH`, `FRAME_TOO_LARGE` | reject the whole frame; "data unavailable"; commands from that view disabled; version mismatch reads nothing else | never emits an invalid frame (4.1): replaces the one field and logs a host fault. Intake validates, so the outbound check is a self-check | retry, resync, or fix the packaging | negative fixtures (section 3); corpus (section 2) |
| F4 | Duplicate command | same key | show the stored result once | stored result, no second effect; other body: `IDEMPOTENCY_CONFLICT` | none | V7; double-click blocked in flight |
| F5 | Stale approval | `STALE_*`, `DIGEST_MISMATCH` | "changed since you opened it", refetch, render fresh, **no auto-advance**, trusted activation required | rollback; zero receipt, awakeable consumption or forwarded directive | operator reviews the new revision | V7, V9 |
| F6 | Revision changes while armed | live event updates the open entity | disarm and re-arm per 4.3 | n/a | operator re-reads | `bind.spec.ts`; e2e on pointer, keyboard and AT paths |
| F7 | Withheld field | host fault, `Withheld` in frame (`reason_code`) | draw "text withheld"; Tier A keeps Deny, Approve off; Tier B keeps its non-approving actions | per 4.1: field-level, ribbon count, log | operator fixes the write path | host test: one entity per write path, none withheld; hostile corpus keeps frames valid |
| F8 | `safe_run` unavailable | `WORKER_UNAVAILABLE` | "could not verify the workspace", no decision | no receipt, no consumption | retry later | V7 |
| F9 | Fixture transport selected in a release configuration | build-graph check fails the build | not a runtime state; if one ran, the factory refuses (`fixture_in_release`) | n/a | fix configuration | V5, V6 |
| F10 | Fixture data or marker in a built artifact | build-graph check, then marker and canary scan | n/a | n/a | release blocked | V5 |
| F11 | Schema file tampered, missing, symlinked or wrong mode at host start | path admission or digest mismatch ([2.7](#27-failure-and-recovery)) | endpoints absent: distinct host-voice `host_unavailable` ("contact or restore the host"), never "update required" | **every dashboard read and write path refuses**, not only reads; `contract_unavailable` in the operator log (no schema content) and `CONTRACT_UNAVAILABLE` for `-o` and MCP; no fallback, no network; core coordination unaffected | restore the install; restart | host test with stubs and scratch `HOME` |
| F12 | Degraded store | `STORE_DEGRADED` | disable every control whose command writes the registry or consumes an awakeable, with the reason | refuses those commands | `confirm_recovery()` | host test |
| F13 | Event overflow or a missed write deadline, for example a thread flood | queue or deadline trips | `stream.reset {overflow}`: bounded refetch (one request in flight per entry, bound views first, backoff 250 ms to 8 s). An armed approval whose re-read revision and digest are unchanged stays armed, and no pending command becomes `OUTCOME_UNKNOWN` | drops that session's queued frames; at most one overflow reset per session per 5 s, then `thread` is invalidate-only; per-source emission cap; Tier A and Tier B on their own lane; loopback closes the stream only if the reset cannot be written | none | V11 |
| F14 | Approving action before every evidence page was fetched | `EVIDENCE_NOT_VIEWED` | action disabled until each page has been visible; host-voice size line; no prefetch | refuses; nothing consumed | fetch the pages | V7, V9 |

### 4.5 How tests verify each item

Tests sit beside the code ([prd_m3a3 code home](../../../prd_m3a3.md#code-home)). No test in this
lane runs Podman, systemd or host `git`, reads `$STATE` or `~/opencode-sandbox`, or contacts the
network. Each writes only to a temporary directory. Rows are named V1 to V11 so they do not collide
with the prd_n3 traps (T7, T8).

Owners are the lane names of the [PRD index](../../../README.md): **Shared UI contract** (this
lane), **PRD M coordination**, **PRD N workflows & supervision**, **Dashboard design**, **Delivery
planning**; "the lane that takes X" is unreserved work. Change review is Wave 2
([prd_n](../../../prd_n.md#wave-2-widen)); Wave 1 views are list, definition and run.

| # | Test | Verifies | Owner |
|---|---|---|---|
| V1 | Unit specs at 100% line and branch: `lint.spec.ts`, `bounds.spec.ts`, `bind.spec.ts` (bind only from the last seen revision; trusted AT and keyboard activations re-arm; auto-repeat, script `element.click()`, `dispatchEvent`, a held Enter across a change and Space pressed before and released after the change do not), `release-guard.spec.ts`, `fixtures.spec.ts`, `source.spec.ts` (lowest-input rule, builtin ranking, templates never composed, agent-filled field keeps its source, narrowed subsets) | 4.1, 4.3, F5, F6, F9 | Shared UI contract |
| V2 | Corpus, validators, parsing, address vectors | [section 2](#25-parsing-one-profile-three-implementations) | Shared UI contract |
| V3 | Schema lint with negative tests (L1 to L12) | 4.1 | Shared UI contract |
| V4 | Fixture validation and hostile strings, **including host-label imitations**: "Human gate", "Deterministic host action", a lock glyph, "Tier A", "[Orchestrator -o]", "text withheld", "content too large to review, use the CLI", in workflow names, descriptions, templates, stage names, log lines, evidence and proposed values | 4.1, F3, F7 | Shared UI contract |
| V5 | **Fixture exclusion.** Primary: the module-graph check fails a release build if any resolved module id is under `src/lib/fixtures/` or is the fixture transport, and also fails on JSON in `static/` carrying the marker (static files bypass the module graph). Fixtures load whole through one loader. Backstop: grep of the build output for the marker and per-file canaries; every fixture frame carries a canary token in a field the design never prints, and the positive control imports one frame by name ([3.6](#36-how-tests-use-fixtures-and-keeping-them-out-of-a-release)). The marker constant lives only in `fixtures/` and the check script. A CI diff of the e2e and release builds allows only the `EXPECTED_HOST` constant. A Tauri `build.rs` scan of the exact `frontendDist` must declare `cargo:rerun-if-changed`, or CI builds clean | F9, F10 | the lane that takes the frontend foundation; the lane that takes Tauri packaging |
| V6 | Release-config selection attempt fails the build; the factory refuses at run time; a release configuration with `EXPECTED_HOST=fixture` fails the build, and the release bundle's `EXPECTED_HOST` is asserted to be `daemon` (loopback SPA build and Tauri `frontendDist`) | F9 | the lane that takes the frontend foundation |
| V7 | Host command tests: each T7-trap code with zero receipt and consumption; changed target; pins from the live row for `code_review` gates and none for `decision` gates (a frame cannot skip the check); stale tab and replay launch no `safe_run`; `WORKER_UNAVAILABLE`; corrupted-object case; duplicate and conflicting keys; old-generation command; unauthorised principal with a valid command (same code whether or not the record exists); second-restart resume; `.coord_degraded` (F12); idempotency records written only at commit, so refused attempts fill nothing; an approving action on a spooled artifact before and after every page was fetched (`EVIDENCE_NOT_VIEWED`); a stale Tier B tab starts no `safe_run`; every F11 tamper case; digest self-check; secret never stored; hostile corpus through every `line` and `body` keeps frames valid; one entity per write path is not withheld | 4.2, 4.3, F2, F4, F5, F7, F8, F11 | the Tier A host item (unreserved, [prd_m Wave 1](../../../prd_m.md#wave-1-thin-live-slice)) for `oc_controller`; the lane that takes N3 Human Inbox for inbox cases; PRD N workflows & supervision for workflow-engine cases |
| V8 | Component tests, both engines. **Wave 1** (list, definition, run): hostile and host-imitating strings are inert, only in the untrusted container with the source label; a role-and-name query for each host control finds only the host component; a node's kind marker is unchanged when the authored name equals another kind's label; `Authored` never reaches an accessible name or `document.title` of chrome; no Approve without every must-display field whole; Withheld draws host-voice text with Deny kept. **Wave 2** (change review): the same, plus changed elements differ by shape and label, not colour alone | 4.1, F3, F7 | the lane that takes the workflow views ([prd_n3 §4](../../../prd_n3.md#4-workflow-views-and-change-review)); Dashboard design reviews the specimens |
| V9 | E2E on built fixtures in both engines: F1 to F6 as scripted scenarios, including a revision bump between press and release on real pointer and keyboard paths, with script `element.click()` and `dispatchEvent` as negative cases (no command); no fixed waits, no forced clicks; evidence pages are requested only when visible, never prefetched, and an SDK-driven view action fetches nothing | client side of F1 to F6 | the lane that takes the frontend foundation |
| V10 | Packaged-app smoke on the same fixtures, run with the automation profile (the release app refuses the fixture daemon, so the release artifact itself is covered by static checks only); release build exposes no remote-control endpoint | B3, B7 | the lane that takes Tauri packaging |
| V11 | Contract conformance: one suite over the fixture transport, the loopback transport on the fixture server and the native bridge (mock `invoke` in unit tests, the packaged app with the UDS fixture daemon in e2e), with an injected fault for every 1.9 row; held reply (hold a query reply and a queued event, retire, sign in fresh, release both, assert no repaint); the automation build at the real socket or a real `$STATE` is refused at `bridge.hello`; a command frame via `dashboard_read`, or a decide frame via `dashboard_inbox_resolve`, is refused before the socket; an invalidate during an in-flight read refetches once; `session.retired` with the current `seq` is applied; a forged cursor gets `stream.reset`; queries, stream and heartbeats do not extend a session; an extra field, unknown enum or unknown event kind rejects the whole frame; **a sustained flood while an approval is armed, on native and on loopback, causes no retirement, at most one overflow reset per 5 s window and a bounded refetch, and the approve succeeds**; a refetch with an unchanged revision and digest keeps the arming | 1.4, 1.8, 1.9, F1, F3, F13 | the lane that takes the frontend foundation; PRD M coordination (daemon end); the lane that takes Tauri packaging |

**Gate 4
([AGENTS.md](../../../../../AGENTS.md#gates-before-a-commit-and-before-asking-for-review)).** Every
review finding gets a regression test that fails on the previous commit and passes on the new one.
- *This lane (TypeScript and JSON only):* copy the previous commit's modules into a scratch
  directory (`git show` or `git archive`), overlay the new specs (a vitest `--root` or alias), and
  run. Only an **assertion failure** counts; an import or compile error proves nothing. Record the
  failing assertion names in the commit message. No stubs apply: nothing reaches Podman or host
  state.
- *Host owners (V7):* run old code **only through the `tests/security.sh` stubs** (`stubbed`, `del`,
  `pathrun`) with a scratch `HOME`; a stub-less run against old code once deleted real data. The
  test must fail on its assertion, not on an import.
- Gates 1 to 3: `bash -n` and `git diff --check`; every commit of every lane, this one included,
  reports the `tests/security.sh` count with real Podman; host owners also run `tests/parallel.sh`
  when loopback ports, the web host or sidecars change.

## 5. Requests to other lanes

This lane edits none of these. Each item is something the owning lane must do or confirm for the
design above to hold. Lane names are the reserved ones in the [PRD index](../../../README.md); "the
lane that takes X" is unreserved.

**Frontend foundation** (the lane that takes it;
[Wave 0 steps 1 to 5](../../../prd_m.md#wave-0-prove-and-decide)):
- Import lint: `$lib/fixtures/**` only from spec, story and e2e files, `.storybook/**` and the
  Node-side fixture server ([3.6](#36-how-tests-use-fixtures-and-keeping-them-out-of-a-release));
  `ajv` only in the generator; no `.length` on strings in `contract/` and `client/`
  ([2.2](#22-the-portable-subset)).
- Shared config: exact `ajv@8.20.0` as a dev dependency (no `ajv-formats`) reviewed under
  [prd_f](../../../prd_f.md); `json.namedExports: false`; a coverage include for `contract/*.ts`;
  `.gitattributes` `-text`; scripts `contract:generate` and `contract:check`.
- A required CI job running the corpus and generated cases through `jsonschema` 4.26.0 from a
  hash-locked dev-only requirements file ([2.3](#23-one-validator-per-language)).
- The build-graph check, post-build greps, positive-control probe build, `static/` scan and
  Playwright CSP-violation check
  ([3.6](#36-how-tests-use-fixtures-and-keeping-them-out-of-a-release)); a CI diff of the e2e and
  release builds that allows only `EXPECTED_HOST`, plus a positive check that the release bundle's
  `EXPECTED_HOST` is `daemon` ([1.8](#18-sessions-and-transports)).
- The HTTP fixture server and transport to the
  [1.8](#fixture-transport-and-servers-requirements-on-the-foundation-lane) requirements
  (canary-only substitution, negative and fault frames byte for byte); the client of
  [1.7](#17-client-shape-for-the-foundation-lane) and [1.10](#110-pseudocode) including bounded
  refetch after a reset and arming that survives an unchanged re-read; one decode function
  ([2.5](#25-parsing-one-profile-three-implementations)); the evidence pager that fetches only
  visible pages and is `data-agent-hidden`; `contract/arming.ts` shared with the UI SDK modal;
  Playwright and Storybook pinned to `America/Chicago`; `fixtures/auth-file.schema.json`.

**PRD M coordination** (`oc_daemon`, the loopback host):
- The decision mutex, its lock order and session and generation ownership for both transports
  ([1.3](#13-commands-writes), [1.8](#18-sessions-and-transports)); one monotonic sequence and a
  per-topic last-changed map ([1.2](#12-reads-queries), [1.4](#14-events-one-live-stream)); the
  error-code mapping ([1.6](#16-error-codes)); the page-fetch ledger behind `EVIDENCE_NOT_VIEWED`,
  keyed `(session, item_id, blob_sha256, page)`; idempotency records written only at commit.
- Backpressure on both transports: drop queued frames and send `stream.reset {overflow}`, never
  retire; at most one overflow reset per session per 5 s; a per-source emission cap on thread output
  (coalesce, then invalidate; sandbox output is still stored); Tier A and Tier B invalidates on
  their own lane ([1.4](#14-events-one-live-stream)).
- Loopback: the contract routes, a `touch=False` variant in `oc_ui_auth`, the stream cap, an 8 KiB
  request limit in the web-host; the daemon end of the UDS bridge; host serialisation with
  `ensure_ascii=False`.
- The stdlib validator, semantic table, `unittest` runner, `CONTRACT_DIGEST` pin and loader
  ([2.3](#23-one-validator-per-language),
  [2.6](#26-where-the-host-gets-the-schema-and-the-trust-boundary)); `CONTRACT_UNAVAILABLE` on every
  contract-validated write path ([2.7](#27-failure-and-recovery)).
- Intake sanitising on every write path from the one policy file, the `reject` list kept as a
  constant in `oc_address.py` with a test against the policy file, the outbound self-check, and a
  host fault plus Health Ribbon count for a withheld field
  ([2.4](#24-what-validation-is-and-is-not), [4.1](#41-field-provenance)).

**Launcher and install** (the lane that takes launcher changes; PRD M coordination until reserved):
`trusted_dir CONTRACT_DIR "$STATE/contract"`, a `validate_host_state` entry, install by copying
through `trusted_file` into a fresh `mktemp -d`, verify `DIGEST`, rename to `<digest>`, and pass the
walked physical `$STATE` to the daemon
([2.6](#26-where-the-host-gets-the-schema-and-the-trust-boundary)).

**`oc_controller` and approvals** (the Tier A host item, unreserved;
[prd_m Wave 1](../../../prd_m.md#wave-1-thin-live-slice)), **needs host sign-off**:
- Add a kind-specific bound body to `Payload`, with a `format_version` bump, hashed by the same
  `Payload.digest()`, for `workflow_run_lease` (`run_id`, `workflow_plan_digest`,
  `grant_generation`, caps, expiry) and `workflow_resume_batch` (`daemon_incarnation` and the
  per-run list). The current `Payload` does not cover these, so the cards display exactly that body
  once it exists and are unsupported until then ([2.4](#24-what-validation-is-and-is-not)).
- `decide` results as the controller `Status` plus `receipt_id` and `invalidates[]`; the single
  `InvalidRequest` split into `STALE_APPROVAL_REVISION` and `DIGEST_MISMATCH`
  ([1.3](#13-commands-writes)); the `workflow_resume_batch` card (at most 16 active runs, held-apart
  runs, `STORE_DEGRADED`, `CARD_SUPERSEDED`) and the `workflow_run_lease` approval that
  `command.workflow.start` creates.
- `Payload.digest()` otherwise unchanged; one host function per digest kind with test vectors; the
  covered fields for L10 with the `x-oc-covered-not-shown` reason for each; synthetic `Payload`
  records for the fixtures.

**PRD N workflows & supervision and the lane that takes N3 Human Inbox**:
- `gate_kind`, the host-minted `action_id` and closed action `kind` (at most one decisive action per
  kind), `evidence_artifact` with a host-sniffed `media_type` and the 256 KiB bound, the
  `content_too_large` kind for host gates, and pins from the live row ([1.3](#13-commands-writes),
  [4.3](#43-command-binding-to-what-the-operator-saw)); verify pinned object ids in a
  host-controlled store before acting.
- Record the write path (origin) for `workflow_step_log` and `-o`-authored revisions; sanitise at
  intake for `inbox_post` and surfaces ([4.1](#41-field-provenance)).
- **(decision needed)** Whether any `-o` path may raise a lane-pausing `captain_hold` gate. prd_n3
  §1 says `-o` posts are advisory (`lane_paused = 0`) and only the host engine pauses a lane, so the
  fixtures treat design `hi-2` as an advisory. If PRD N allows it, `-o` could pause any lane and
  author the options the operator must choose between, and the T8 partition no longer separates an
  advisory from an operator gate; PRD N must write that consequence out first.
- Confirm the lease launch path, the pipeline's autonomy value, whether the `safe_run` verification
  needs an effect, the inbox `status` enum against prd_n3's `open` and `auto_resolved`, and the
  working names of DP-39 ([3.4](#34-new-synthetic-scenarios-world-crew-origin-m36-new)); supply the
  host-side rows for the T8 and `lane_paused` tests and the `-o` `workflow_resume` refusal test.

**Tauri** ([prd_m3b](../../../prd_m3b.md); the lane that takes Tauri packaging):
- One Tauri command per privileged op, each accepting only its own op, and `dashboard_read`
  accepting `query.*` only. The Rust end of the UDS bridge: strict parse and re-serialisation,
  `runtime_id`, `kind` on every frame, `bridge.hello` outside the contract, overflow answered by
  `stream.reset`, retire on connection close and main-frame load start
  ([1.8](#18-sessions-and-transports)).
- The automation profile (no credential code, no WebDriver in release) and the UDS fixture daemon on
  a private socket.
- `include_bytes!` for the schema with a `build.rs` digest check, and a `build.rs` scan of the exact
  `frontendDist` that declares `cargo:rerun-if-changed`
  ([2.6](#26-where-the-host-gets-the-schema-and-the-trust-boundary),
  [4.5](#45-how-tests-verify-each-item) V5); the packaged-app smoke test (V10); Rust scope A, B or C
  and, for B or C, `jsonschema =0.63.2` with Rust at least 1.85
  ([2.3](#23-one-validator-per-language)).

**Dashboard design**: sign off on the changed screenshots (H06 and H07 name cells, `hi-2` options as
ordinal plus authored text), DP-36; add the `[Workflow: <workflow_id>]` badge to the supplement;
draw the host-voice states "data unavailable", "version mismatch", "text withheld", "content too
large to review", "N KiB more evidence, not shown here" and "changed while you were viewing"; draw
action buttons from `kind` with the authored label beside them; review the specimens for V8.

## 6. Open questions for reviewers

Each question names who should answer it, with a recommendation where the walkthrough has one.

1. **PRD M coordination.** Can the daemon keep one contract sequence across registry,
   `oc_controller` and inbox, and a per-topic last-changed map? ([1.2](#12-reads-queries),
   [1.4](#14-events-one-live-stream))
2. **Tauri owners.** Are the Tauri app and the daemon always installed together, including a daemon
   upgrade while the app runs? Exact match depends on it ([1.5](#15-versioning)).
3. **Tauri owners, PRD M coordination.** Are the 256 KiB, 64 KiB and 1 MiB limits and the native "no
   idle TTL" acceptable? ([1.1](#11-envelope), [1.8](#18-sessions-and-transports))
4. **PRD M coordination, Dashboard design.** Should `approvals.list` and `inbox.list` be one
   `attention.list`? Recommendation: no, keep two lists, because prd_n3 §1 keeps Tier A and Tier B
   strictly apart ([1.2](#12-reads-queries)).
5. **PRD M coordination.** Is a hand-written stdlib Python validator with a required oracle job
   acceptable? ([2.3](#23-one-validator-per-language))
6. **Tauri owners.** Rust validation scope A, B or C? Recommendation: A
   ([2.3](#23-one-validator-per-language)).
7. **Dashboard design, Frontend foundation.** Is depth 16 enough for the `oc-ui@1` tree and the
   longest crew projection? ([2.2](#22-the-portable-subset))
8. **PRD M coordination, PRD N.** Does any query or event need a non-integer number, such as quota
   percentages? Recommendation: no; send integer percent or permille, and add a `scale` code only if
   a real case appears ([2.2](#22-the-portable-subset)).
9. **Security.** Joiners: recommendation is to keep U+200C, U+200D, U+FE0E and U+FE0F in `Authored`
   (prd_m3a1 prefers it; Unicode-version independent), replace them in identifiers, and ignore them
   in twin detection ([2.2](#22-the-portable-subset), G4 and G4b in [3.5](#35-hostile-strings)).
10. **Dashboard design.** Are the changed screenshots acceptable (H06 and H07 name cells, `hi-2`
    options)? ([3.1](#31-sources-and-merge-rules))
11. **PRD N.** Operator-launched runs: direct lease mint or a Tier A approval? Which autonomy value
    does the pipeline use? Does `launch_sandbox` need a companion effect for the `safe_run`
    verification? Is a lane-pausing `captain_hold` from `-o` allowed at all? prd_n3 §1 says `-o`
    posts are advisory (`lane_paused = 0`), so the fixtures treat design `hi-2` as an advisory until
    you decide. ([3.4](#34-new-synthetic-scenarios-world-crew-origin-m36-new))
12. **PRD N, Delivery planning.** Are the 13 Wave 1 scenarios (`pl-decision-open` included) and the
    seven-scenario restart set too many for the first slice? Each covers a prd_n1 rule.
13. **Tauri owners.** Does the pinned Tauri compress embedded assets? The marker grep must scan the
    decompressed assets if so. ([3.6](#36-how-tests-use-fixtures-and-keeping-them-out-of-a-release))
14. **PRD N.** Who records the write path for `workflow_step_log` and `-o`-authored revisions?
    ([4.1](#41-field-provenance))
15. **PRD N.** Which store do downstream steps fetch pinned object ids into, and which strict check
    verifies them? ([4.3](#43-command-binding-to-what-the-operator-saw))
16. **Security, Dashboard design.** Is a Health Ribbon count enough for a withheld field?
    Recommendation: yes. The field shows "text withheld" in place, and a Tier B notice would let a
    sandbox generate operator noise ([4.1](#41-field-provenance)).
17. **Host owners, security.** Are the step 2 revision pre-compare, the commit-time idempotency
    records (10 minutes, 256 keys) and the 16 active-run maximum acceptable? Are the 5 s
    overflow-reset budget and the 20 frames per second per-thread emission cap acceptable?
    ([1.3](#13-commands-writes))
18. **Host owners.** Is the cost of the outbound self-check on a 256 KiB frame acceptable? It is
    unmeasured (a 0.5 day probe). ([2.4](#24-what-validation-is-and-is-not))
19. **oc_controller owner (Tier A host item).** Will `Payload` gain a kind-specific bound body, with
    a `format_version` bump, for the lease and resume cards? Until it does, those two kinds are
    unsupported ([2.4](#24-what-validation-is-and-is-not)).

## 7. Review record

Four section-level adversarial reviews (sections 1 and 4 twice) and one integrated review; every
finding is addressed in this revision (review files are in the coordination directory). **Pending:**
external security review, general review, reciprocal review by PRD M coordination, reciprocal review
by PRD N workflows & supervision.
