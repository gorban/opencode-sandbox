# Shared UI contract and fixture set: Gate 1 walkthrough

- Lane: **Shared UI contract** (reserved in the [PRD index](../../../README.md)). Branch:
  `ui-contract-design`.
- Parent: [Gap M3.6](../../../prd_m3.md#concrete-gaps-and-checkboxes). Workflow fixtures:
  [prd_n Wave 0](../../../prd_n.md#wave-0-prove-and-decide). Code home:
  [prd_m3a3](../../../prd_m3a3.md#code-home).
- State: **Design for review; no code.** Round 1 external review of 13e7ba2 and the security review
  of c4b6c5d are addressed in this revision ([7](#7-review-record)).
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
set, kept out of releases by a build-graph check, and a release artifact probed at run time. One
trust rule: no free-text host voice on the wire.

**Reading guide.** Tier A is the Approval Inbox (`oc_controller`), Tier B the Human Inbox; T7 and T8
are prd_n3 traps. A **Proposed resolution (needs review)** block gives options with pros, cons, a
time estimate and a recommendation. A name marked *working* waits for its owner.

| Reader | Start with |
|---|---|
| Security | [4](#4-provenance-trust-boundaries-failure-and-recovery-and-test-verification), then [1.3](#13-commands-writes), [1.8](#18-sessions-and-transports), [2.4](#24-what-validation-is-and-is-not) to [2.7](#27-failure-and-recovery), [3.6](#36-how-tests-use-fixtures-and-keeping-them-out-of-a-release) |
| PRD M coordination, PRD N (host side) | [1.2](#12-reads-queries) to [1.6](#16-error-codes), [2.6](#26-where-the-host-gets-the-schema-and-the-trust-boundary), [2.7](#27-failure-and-recovery), [3.4](#34-new-synthetic-scenarios-world-crew-origin-m36-new), [4.3](#43-command-binding-to-what-the-operator-saw), then [5](#5-requests-to-other-lanes) |
| Tauri owners | [1.8](#18-sessions-and-transports), [2.3](#23-one-validator-per-language), [2.5](#25-parsing-one-profile-three-implementations), [3.6](#release-artifact-checks), then [5](#5-requests-to-other-lanes) |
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
| DP-07 | The error-code table, including the new codes marked `*` (`UNAUTHORIZED`, `SESSION_RETIRED`, `STALE_APPROVAL_REVISION`, `DIGEST_MISMATCH`, `CARD_SUPERSEDED`, `WORKER_UNAVAILABLE`, `CONTRACT_UNAVAILABLE`, `EVIDENCE_NOT_VIEWED`, `STORE_DEGRADED`, `OPERATION_UNSETTLED`, `CONTROLLER_UNAVAILABLE`, `CAPACITY_EXCEEDED`, `START_ALREADY_PENDING` and others). Unknown records read as `UNAUTHORIZED` | [1.6](#16-error-codes) | host owners |
| DP-08 | Command order: admission, mutex (session, replay, authority pre-check, revision), release, `safe_run`, mutex again (binding, pin compare, evidence viewed), apply and record (DP-49). One decision mutex, never held across `safe_run` or a controller call. One `UNAUTHORIZED` whether or not the record exists | [1.3](#13-commands-writes) | security, host owners |
| DP-09 | A revision pre-compare in step 2, so a stale tab starts no worker container | [1.3](#13-commands-writes), [4.3](#43-command-binding-to-what-the-operator-saw) | host owners, security |
| DP-10 | Pins are required and come from the live row, by `gate_kind` (`code_review`, `decision`). No optional pin fields | [1.3](#13-commands-writes), [4.3](#43-command-binding-to-what-the-operator-saw) | host owners (inbox), security |
| DP-11 | Idempotency keys: 22 to 64 base64url characters, keyed `(principal, key)`, in the durable operation table (DP-49); 10 minutes after settling, 256 `applied` or `aborted`, 16 `pending` and 16 `parked` rows per principal, lookup before the full-table check, `IDEMPOTENCY_TABLE_FULL` before any effect at either cap, at most 3 attempts in 60 s | [1.3](#13-commands-writes) | host owners, security |
| DP-12 | A resume-batch run changed after display: `CARD_SUPERSEDED`, resume nothing, fresh card (option A). `daemon_incarnation` equals `epoch` | [1.3](#13-commands-writes) | host owners (PRD N) |
| DP-13 | Inbox actions: `action_id` is a host identifier, `kind` a closed enum, button text and accessible name come from `kind` only. An authored label sits beside the button, never on it | [1.3](#13-commands-writes), [4.1](#41-field-provenance) | security, design owner, host owners (inbox) |
| DP-14 | Spooled evidence is must-display with a host-voice size line. The host accepts an approving action that binds it only after this session fetched every page (`EVIDENCE_NOT_VIEWED`); the client fetches a page only when it is visible, with no prefetch, and only a trusted activation of the pager fetches a page, and the client refuses `inbox.artifact` from agent-originated dispatch (V12 (4)). **Residual risk:** the host can prove "fetched by this session", not "seen", so seen rests on the client rule | [1.3](#13-commands-writes), [4.3](#43-command-binding-to-what-the-operator-saw) | security, host owners, design owner |
| DP-15 | Events: invalidate plus a `thread.entries` payload coalesced per thread (option C); 15 s heartbeat, 45 s silence is a disconnect; three bad frames end a stream; 64-frame consumer queue | [1.4](#14-events-one-live-stream), [1.7](#17-client-shape-for-the-foundation-lane) | host owners, foundation lane |
| DP-16 | Backpressure between frames never retires a session, on either transport: overflow or a missed write deadline drops that session's queued whole event frames (never responses) and writes any queued responses and then `stream.reset {overflow}`, each as a whole frame; a write that stops inside a frame closes the stream instead (DP-51). At most one overflow reset per session per 5 s, then `thread` goes invalidate-only; per-source rate limits (proposed 20 frames per second per thread) limit emission, not storage; the client refetch is bounded. An armed approval is disarmed from the reset until a fresh read is published; if that read has an unchanged revision and digest, arming is restored without a new activation and the dwell is kept | [1.4](#14-events-one-live-stream), [1.7](#17-client-shape-for-the-foundation-lane), [1.8](#18-sessions-and-transports) | host owners, Tauri owners, security |
| DP-17 | Native Tauri commands: generic read and stream plus one command per privileged op (option B) | [1.8](#18-sessions-and-transports) | Tauri owners, security |
| DP-18 | WebView reload: every `open()` retires the previous session, and Rust also retires on main-frame load start (option A) | [1.8](#18-sessions-and-transports) | Tauri owners, security |
| DP-19 | Native UDS bridge: one connection and one stream per session, `bridge.hello_begin` then `bridge.hello`, both outside the contract (a second hello closes the first), retire by closing the connection. Native has no idle TTL | [1.8](#18-sessions-and-transports) | Tauri owners, host owners |
| DP-20 | Automation build: no credential code, fixture daemon declares `host: "fixture"`, private per-run socket. E2E runs the release build with one `EXPECTED_HOST` constant changed, and a positive check asserts that the release output's `EXPECTED_HOST` is `daemon`. `host` guards packaging accidents; it does not authenticate | [1.8](#18-sessions-and-transports) | Tauri owners, security, foundation lane |
| DP-21 | Loopback: contract routes under `/api/dashboard/v1/`, reads need CSRF, `touch=False` for reads and stream, activity throttled to one touch a minute (option A), NDJSON event carrier (option A) | [1.8](#18-sessions-and-transports) | host owners, security, foundation lane |
| DP-22 | JSON Schema draft 2020-12 | [2.1](#21-draft-layout-identifiers-digest) | security, host owners, foundation lane |
| DP-23 | Layout: `$id` under `.invalid`, no retriever, `index.json`, `DIGEST`, `-text`. A schema change lands as one joint change with the pins | [2.1](#21-draft-layout-identifiers-digest) | foundation lane, host owners, Tauri owners |
| DP-24 | Portable subset: allowlist enforced by every loader, no floats, integers inside ±(2^53 − 1), depth 16, code-point lengths plus byte caps, `pattern` only as one bounded class with whole-string semantics (DP-53), `oneOf` only with a required `const` discriminator, `GitOid` as a class plus a semantic rule | [2.2](#22-the-portable-subset) | security, host owners, Tauri owners, foundation lane |
| DP-25 | One `unicode-policy.json` that all three languages generate their tables from, with the full replacement set enumerated, a fixed CR and CRLF algorithm, joiners U+200C and U+200D kept in `Authored`, and a corpus test of every G case against it. The `reject` list stays a constant in `oc_address.py` | [2.2](#22-the-portable-subset) | security, host owners, design owner |
| DP-26 | Python: a hand-written stdlib validator plus a required differential CI job against `jsonschema` 4.26.0 | [2.3](#23-one-validator-per-language) | host owners, security, foundation lane |
| DP-27 | Rust validates the profile, envelope and `op` table only (option A) | [2.3](#23-one-validator-per-language) | Tauri owners, security |
| DP-28 | TypeScript: Ajv standalone as a build-time dependency, a vendored `ucs2length`, our own types generator | [2.3](#23-one-validator-per-language) | foundation lane, security |
| DP-29 | One strict parsing profile (BOM, duplicate keys, floats, depth, surrogates) in all three languages | [2.5](#25-parsing-one-profile-three-implementations) | security, host owners, Tauri owners, foundation lane |
| DP-30 | Digests: Tier A `digest` stays `Payload.digest()`, its input growing only as DP-47 says, with fixture digests from synthetic `Payload` records; new digests (`content_digest`, `before_sha256`, `after_sha256`) use one canonical JSON; each digest kind has exactly one host function with test vectors; the self-check proves projected fields are covered; lint L10 ties every projected field to must-display or a closed omission reason | [2.4](#24-what-validation-is-and-is-not), [4.3](#43-command-binding-to-what-the-operator-saw) | host owners, security |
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
| DP-46 | Test rows V1 to V15 with owners, and the gate 4 procedure for this lane | [4.5](#45-how-tests-verify-each-item) | all lanes |
| DP-47 | Tier A `Payload` gains `kind`, a covered wall-clock `expires_at_ms` and a kind-specific body (covered `body_digest`, recommended, or inline; a `format_version` bump), first `workflow_run_lease` and `workflow_resume_batch`; the controller ends a request at the earlier of `expires_at_ms` and its tick deadline (then a `fence`), from one `(ticks, ms)` read on `CLOCK_BOOTTIME`. Until then, and until each other expiry owner (workflow engine, spend reservation, calibration) enforces the shown deadline, that kind is unsupported (Deny only, once DP-50 enables `approval.decide`). **The Wave 1 finish line waits for the controller change and the workflow engine's lease expiry** | [1.3](#13-commands-writes), [2.4](#24-what-validation-is-and-is-not), [5](#5-requests-to-other-lanes) | host owners (`oc_controller`), security |
| DP-48 | Bound views show every projected field, of any class, or list it on `x-oc-covered-not-shown` with a closed reason (`format`, `fence`, `viewer`, `indirection`). Lint L10 checks the shape; a hand-written oracle outside the schema (`contract/oracle/approval-material.json`, for Tier A kinds and each `inbox.get` `gate_kind`) fixes which paths are material and which omissions are allowed, checked by containment. CI fails a PR that touches both the guard set (the oracle and the code that enforces it) and the subject set (schema and card registry); tightening lands schema first, then oracle, loosening lands oracle first, and the user reviews guard PRs alone. The host tests check each reason mechanically. Tier A cards show requester, resolved target, immutable revision, scope, capability, credential and endpoint parameters (an endpoint URL is a `HostUrl`), the kind's limits and a wall-clock expiry, in the open card and whole (option A). Tier B shows its target, run and pins, which the live row supplies. Twin grants that differ in one material field must render differently (V12) | [1.3](#13-commands-writes), [4.1](#41-field-provenance), [4.3](#43-command-binding-to-what-the-operator-saw) | security, host owners (`oc_controller`, inbox), design owner |
| DP-49 | A command's effect and its replay record cannot disagree: a durable `dashboard_ops` table in the registry database. `inbox.resolve` writes row and effect in one `BEGIN IMMEDIATE`; `approval.decide` and `workflow.start` commit a `pending` row, call `oc_controller` outside the mutex with `(op_id, attempt_id, not_after)` and record the outcome by writes conditional on `attempt_id`. A controller exception deletes the row; `AttemptRefused` aborts it; only a call that did not return leaves it `pending`, settled against the receipt before any retry is answered. While `.coord_degraded` is set every command is refused with `STORE_DEGRADED` before a row is written. Breaker on `ping` alone, parking with `ops clear` (no `ops abandon`), retirement that settles each in-flight row with `receipt_for` and reports "quiesced" only when all are settled (revoke result, Health Ribbon `operations_unsettled`), `forget` and a start reconcile. New codes `OPERATION_UNSETTLED`, `CONTROLLER_UNAVAILABLE`, `CAPACITY_EXCEEDED`. Option A of four | [1.3](#operation-record), [1.9](#19-failure-and-recovery) | host owners, security |
| DP-50 | `oc_controller` takes `(op_id, attempt_id, not_after)` on `decide` and the host-created lease proposal, plus the instance id from `ping`. Under its own lock, in the section that applies the change, it fence-checks first, and again with one clock read after every adapter read and just before any state change (the `EXPIRED` and `STALE` transitions included): a late, tombstoned, too-far-ahead or other-boot call is `AttemptRefused` with no state change, never `Conflict` or `CapacityExceeded`. Only then does it recheck revision and digest, and write one receipt per `op_id` atomically with, and exactly as durable as, that change; a repeat of an `op_id` returns that receipt only for the same request and principal, else a definite refusal. A returned `Status` still `pending` (the controller decided nothing) is not a receipt. A call also carries the controller instance id that `ping` returns (a random value minted at each controller start); a call from another instance is `AttemptRefused`, so a tombstone need not survive a restart. An instance serves only while it holds an exclusive lock file on its state for its whole life, and a new one answers nothing before it holds it. It refuses a lease proposal while a pending request exists with the same `requested_by`, `workflow_id`, `workflow_plan_digest` and `inputs` (covered body fields of `workflow_run_lease`; `START_ALREADY_PENDING`). It adds `receipt_for` (receipt, "none" with a tombstone, or no answer; retirement uses it too), release only by `forget` or the start reconcile (256 per principal) and a lock-free `ping`. Only the daemon principal passes an `op_id` or calls `receipt_for`, `forget` and the reconcile. Until then the two Tier A commands stay out of `enabled_ops` | [1.3](#operation-record), [5](#5-requests-to-other-lanes) | host owners (`oc_controller`), security |
| DP-51 | A reset is written only at a complete frame boundary. A write that stops inside a UDS length prefix or body, or an NDJSON line, closes the affected stream and writes nothing more (a short write is continued; only no progress before the deadline, or an error, counts): native closes the connection, which retires the session (option A); loopback closes the response, bumps `link` and resumes from the cursor of the last whole line. A reader parses a frame only after all of it arrived and discards partial bytes unparsed. One writer per connection, so frames never interleave | [1.8](#18-sessions-and-transports), [1.9](#19-failure-and-recovery) | Tauri owners, host owners, security |
| DP-52 | The client fence is `(generation, link)`. In-flight reads are deduplicated by `op + params + generation + link`; every read captures both and a fetch ticket, and its reply is used only if they are unchanged on arrival. A link bump or `stream.reset` clears tickets, `fresh` and the in-flight dedup map; a bound view re-arms only when a reply to a read issued after that event is published (`fresh` is set where the data is published, never before an extra fetch) | [1.7](#17-client-shape-for-the-foundation-lane), [1.10](#110-pseudocode) | foundation lane, security |
| DP-53 | `pattern` means the whole string, by class membership and length, never `$`: Python by set membership, Ajv with asserted flags, the oracle through a `fullmatch` keyword, Rust B or C only if the rows pass | [2.2](#22-the-portable-subset), [2.3](#23-one-validator-per-language), [2.5](#25-parsing-one-profile-three-implementations) | security, host owners, Tauri owners, foundation lane |
| DP-54 | The launched release artifact is probed on Linux (no listener, identity-matched peers, developer extras off, and three hello phases); Rust checks `host` of a well-formed `bridge.hello_begin` reply before any proof check, and on `fixture` closes, sends no `bridge.hello` and latches `HOST_REFUSED`; the daemon proof covers the whole reply (`nonce`, `daemon_nonce`, `runtime_id` and a length-prefixed `host`) and `bridge.hello` carries a client proof bound to the daemon's nonce, so neither K nor the credential crosses the socket; macOS stays unqualified | [1.8](#18-sessions-and-transports), [3.6](#release-artifact-checks) | security, Tauri owners |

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
| Strings | No free-text host voice on the wire. A string is a closed enum code (the client supplies its text), an `oc_address`-grammar identifier, a digest, a `HostUrl` ([4.1](#41-field-provenance)), or `Authored = {text, source, truncated}` ([4.1](#41-field-provenance)). Ribbon lines, `security_delta` lines and labels are codes plus typed parameters, or `Authored`. |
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
| `HostUrl` | 2,048 / 2,048 (ASCII, so code points equal bytes) |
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
`x-oc-must-display`. Lint L10 requires every field the view projects, of any class (`Authored`,
`HostCode`, `HostNum`, `HostId`, `Addr`, `HostUrl`, `HostDigest`, `HostTime`), to be in
`x-oc-must-display` or on `x-oc-covered-not-shown`, whose entries are `{path, reason, resolves_to?}`
with a closed `reason`. Each reason is a claim with a mechanical check (V12): `format` (a version
marker; the schema fixes it with a `const`, so another value is `FRAME_INVALID`); `fence` (a counter
or id that only makes the request stale, lost or ended earlier when it moves; the code reads it only
in the liveness comparison, the digest and whole-record equality); `viewer` (the operator's own
principal; the host refuses a decide from any other); `indirection` (an id fixed for the request's
life that resolves to the displayed field in `resolves_to`, both ends covered). Identifiers, digests
and object ids are shown whole, never shortened. `inbox.get` carries `title`, `summary`, `evidence`,
`evidence_artifact` and `actions[]`, all covered and displayed. It also shows `item_id`,
`item_revision`, `gate_kind`, `workflow_run_id`, `target_addr`, `target_incarnation_id` and, for
`code_review`, the three pins below. The frame echoes only the tuple in the table above; the host
takes target and incarnation from the live row
([4.3](#43-command-binding-to-what-the-operator-saw)), and every row update bumps `item_revision`,
which fences them. `expected_workflow_seq` is a `fence`. `workflow.start` echoes the
`workflow_plan_digest` from the displayed `workflow.definition` (a client rule, `bind.spec.ts`).
Nothing in a bound view is truncated, capped or paged
([4.3](#43-command-binding-to-what-the-operator-saw)). Approve and Resolve enable only when every
`x-oc-must-display` `Authored` field has `truncated: false`.

**Tier A cards show what Approve authorizes.** Material means: it changes who may act, on what (the
resolved target and its immutable revision), what the act is (operation, scope, capability), how
much, how long, or which plan version. Every Tier A card shows, from `oc_controller.Payload`: the
requester (`subject.worker_enrollment`, `job_incarnation`, `channel`), `intent`, `operation`, the
`alias` the requester named beside the target it resolved to (`pin.target`), the immutable
`pin.revision`, `scope`, `capability`, `request_id`, `revision`, `kind` and the expiry (below). The
omissions are `format_version` (`format`), `incarnation` and `pin.alias_generation` (`fence`: the
request id embeds the incarnation, and a rebind makes the card `STALE`), `operator_session`
(`viewer`), `reference` (`indirection` to `capability`) and the tick `expires_at` (`fence`, once the
controller enforces both deadlines, below). The kind a card names must be a covered `Payload`
field (DP-47), so a card never names a kind its digest does not bind. Kind-specific fields, from
the PRDs, are carried in the covered body (DP-47):

| Kind | Also shown (whole) | Source |
|---|---|---|
| `sandbox_launch_plan` | `plan_digest`, each `security_delta` code with its parameters (below), the sandbox `addr` (**assumption**: prd_m3 names only `security_delta`, `plan_digest` and the binding; PRD M3 and PRD L to confirm) | [prd_m3](../../../prd_m3.md), [prd_l](../../../prd_l.md) |
| `paid_fallback_grant` | `grant_id`, `source_bucket_id`, `target_api_route_id`, the `api_key` credential's id (never the secret), `allowed_models[]`, `max_spend_microusd`, `max_concurrent`, the grant's `expires_at_ms` | [prd_m1](../../../prd_m1.md) |
| `workflow_run_lease` | `requested_by` (the dashboard principal), `inputs` (whole; the workflow's input object as canonical JSON the host builds, `const {}` in Wave 1, compared in canonical form), `run_id`, `workflow_id`, `workflow_plan_digest`, `grant_generation`, `owner_role`, `autonomy`, `target_scope`, `allowed_orchestrator_signals[]`, nudge, decisions and blind-check caps, the lease's own `expires_at_ms` (apart from the card's) | [prd_n1 §5](../../../prd_n1.md) |
| `calibration_replay_grant` | `requesting_principal`, `run_id`, `candidate_spec_digest`, `candidate_rubric_digest`, `sample_scope`, route and model, disclosure policy, call and spend caps, the grant's `expires_at_ms`, the exact outbound `rubric` and `choices` (`Authored`) | [prd_n](../../../prd_n.md) T12 |
| `config_propose_revision` | config `kind`, workflow id with `before` and `after` revision, proposer role, `before_sha256`, `after_sha256`, trigger codes, the change | [prd_n3 §4](../../../prd_n3.md) |
| `input_lease` | `target_addr`, `sandbox_incarnation`, `surface_kind`, `connection_id` (it decides whose keystrokes are accepted), `generation` is a `fence` | [prd_m](../../../prd_m.md) |
| `workflow_resume_batch` | below | [prd_n1](../../../prd_n1.md) |

`security_delta` is a closed set of bare codes in prd_l, which is too little to approve. Parameters
the card must show per code: `remote_write_granted` and `mcp_tool_surface_widened`, the server name
and the exact canonical endpoint URL (prd_l binds the grant to that URL; the URL is a `HostUrl`,
host-canonicalised, ASCII only, shown whole in monospace and never as a link,
[4.1](#41-field-provenance); the server name is a `HostId` when the host registered it, else
`Authored` (orchestrator) beside the URL); `service_image_changed`, the image digest; a credential
route in `raw-container-mount` mode (prd_l1), its route and mode. The URL the grant binds must
already be in `HostUrl` form and is refused at creation otherwise; it is never converted for
display, so the card shows the bound bytes. Until PRD L adds these parameters (a request in section
5), `sandbox_launch_plan` is unsupported.

**Expiry: the card shows only a deadline the controller enforces.** Request to the controller owner
(DP-47): `Payload` carries a covered wall-clock `expires_at_ms` (`HostTime`); `_live`, `decide` and
`invoke` return `EXPIRED` at whichever comes first of `expires_at_ms` and the tick deadline; the
clock returns `(ticks, ms)` from one read; the tick clock is `CLOCK_BOOTTIME`, which counts through
suspend, so the time on the card is the enforced end. The tick deadline then only ends a request
early, so it is a `fence`, and the card shows `expires_at_ms`. Until the controller does this, every
Tier A kind is "unsupported request" (Deny only, once DP-50 enables `approval.decide`). The expiries
in the lease, paid-grant and calibration rows are enforced elsewhere (the workflow engine, the spend
reservation path, the calibration path); each owner must enforce the displayed wall-clock deadline
under the same two-clock tests, or that kind stays unsupported. **Wave 1 depends on this** and on
the workflow engine's lease expiry (DP-47). The schema keeps a head-only branch for `format_version`
1 (a tagged `oneOf` on `format_version`), so that payload renders "unsupported request" with Deny,
not "data unavailable"; any other format is `FRAME_INVALID`.

**The oracle lives outside the schema.** The list above is the design. In code it is
`contract/oracle/approval-material.json`: per Tier A kind and per `inbox.get` `gate_kind`, the
material paths and the allowed omissions `{path, reason, resolves_to?}`, written by hand. The checks
are containment: every oracle material path is in the schema's `x-oc-must-display`, and every schema
omission is an oracle allowed omission with the same reason. Showing more than the oracle needs is
allowed; hiding more is not. Review conventions cannot protect the oracle, so CI does. The **guard
set** is the oracle, `lint.ts` and `lint.spec.ts`, the twin spec, the component twin test and the
host oracle test; the **subject set** is the schema and the card registry (globs: guard set in V12,
subject set in the [5](#5-requests-to-other-lanes) CI owner item). A PR may touch the guard set or
the subject set, never both, and the user reviews a guard PR on its own. **Landing order:** to
tighten (add a material path), land the schema and card first (a subject PR, which containment
allows), then the oracle (a guard PR that makes it binding). To loosen (allow an omission), land the
oracle first (a guard PR the user reviews as a loosening), then the schema. A kind's card and its
must-display list are one registry entry (a schema path with no card field fails the build). V12
holds the tests.

**Proposed resolution (needs review): how much a Tier A card shows.** **A (recommended, ~1.5
days):** every material field visible in the open card, omissions only by the closed reasons, L10
over every class; pro: the card is what the digest binds; con: a dense card. **B (~2.5 days):**
kind-specific fields in a "full details" region that must be visible for the dwell; con: a second
arming condition. **C (~0.5 day):** the common fields plus target and revision; con: kind-specific
grant details stay hidden.

**Proposed resolution (needs review): how the body is bound.** **A (recommended for every kind, ~2
days of host work):** `Payload` gains `kind` and a covered `body_digest`; the kind's one host
function hashes the displayed body to it and the host recomputes and compares at decide, as prd_l's
`proposal.digest` already does. Con: a second canonical form per kind, and prd_l's approve path
passes `body_digest` into `propose` instead of echoing its own digest. **B (~3 days):** the body
inline in `Payload`; con: `Payload` grows and bumps `format_version` per kind. Either way the
digest the client echoes covers the displayed body.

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
UI SDK registry ([prd_m3a2 bridge security](../../../prd_m3a2.md#bridge-security)). **Requirement:**
only `inbox.artifact`, reached from the pager's own handler on an `isTrusted` click or key
(`pointerdown` or `keydown`) on the pager control while it is visible, fetches pages; a `scroll`
event, which a script can cause, never does. The client core refuses `inbox.artifact` from an
agent-originated dispatch or continuation, as it does for commands, and an SDK tab, expand, filter,
sort or scroll that brings the pager into view fetches nothing. The named
test V12 (4) holds each layer. `request_changes`, `hold`, `snooze`, `navigate` and `dismiss` never
need it.

**Tier A kinds** (1.0 enum): `sandbox_launch_plan`, `paid_fallback_grant`, `workflow_run_lease`,
`calibration_replay_grant`, `config_propose_revision`, `input_lease` (prd_n3 §1) and
`workflow_resume_batch` (working name for the [prd_n1
T13](../../../prd_n1.md#concrete-checkboxes-and-open-decisions) "Resume N paused workflows" card). A
kind with no client view, or whose body is not covered, shows "unsupported request": Deny stays,
Approve is disabled, and the host refuses an approve for the same case (F15). Until DP-50 lands,
`approval.decide` is not in `enabled_ops`, so the card shows no Deny either; the operator denies
from the CLI.

**`workflow_resume_batch`.** Closed view: `daemon_incarnation` (the same value as `epoch`) and, for
every run in the batch, with no cap, `run_id`, `workflow_id`, `spec_digest`,
`workflow_plan_digest`, `owner_role`, `autonomy`, `remaining_limits` (one `HostNum` per cap the
lease body names), fresh `grant_generation`, and, because they decide what the resumed run may
touch, `target_scope`, `allowed_orchestrator_signals[]` and the lease `expires_at_ms` (a proposed
addition to the PRD's list, for PRD N to confirm). The list is bounded by the host's maximum of 16
active runs, or the host refuses to create the card. Runs held apart (changed digests, unsettled
effects) are shown separately. `STORE_DEGRADED` while `.coord_degraded` is set.
`CARD_SUPERSEDED` after another restart, even if the displayed runs are identical.

**Proposed resolution (needs review): a run changed after display.** A (recommended, ~0.5 day):
`CARD_SUPERSEDED`, resume nothing, a fresh card shows the changed run apart. Pro: one digest,
matches "resumes exactly that set". Con: one more approval. B (~1.5 days): resume the unchanged
subset. Pro: matches "stays paused" literally. Con: needs a partial digest and a second card.

**Command order.** The host stops at the first failure. Sections 2 and 4 link here.

| Step | Check | Failure |
|---|---|---|
| 1 | Admission: transport auth (cookie, Origin, CSRF, or the UDS principal), size, strict parse, schema, `contract`, `minor` | `UNAUTHORIZED`, `FRAME_TOO_LARGE`, `FRAME_INVALID`, `CONTRACT_MISMATCH`, `OP_DISABLED` |
| 2 | **Mutex, first section:** while `.coord_degraded` is set, refuse every command with `STORE_DEGRADED` before any row is written (settling waits); session live and same generation (`touch=False`); operation lookup by `(principal, key)` ([operation record](#operation-record)), then the full-table check only on a miss: `applied` with the same body hash returns the stored result with `replayed: true`; `pending` is settled against the store's receipt first (outside the mutex, below), and a row still in flight answers `OPERATION_UNSETTLED`; another body is `IDEMPOTENCY_CONFLICT`; target authority, a cheap pre-check that discloses no state; displayed revision equals live. Release. | `STORE_DEGRADED`, `SESSION_RETIRED`, `IDEMPOTENCY_CONFLICT`, `IDEMPOTENCY_TABLE_FULL`, `OPERATION_UNSETTLED`, `CONTROLLER_UNAVAILABLE`, `UNAUTHORIZED`, then the revision code |
| 3 | Slow checks, only for commands that have them (T7 `safe_run`), with a bounded deadline, and with target and pins taken from the live row. A stale tab or a replay never reaches this step, so it never starts a worker container. | `WORKER_UNAVAILABLE` |
| 4 | **Mutex, second section:** session, operation lookup again (a same-key request that waited on the mutex now finds the first one's row), target authority (same code whether or not the record exists), binding (revision, digest, position, awakeable), compare the step 3 results with the live pins, and for an approving action that binds an artifact check that this session fetched every page. | `SESSION_RETIRED`, `IDEMPOTENCY_CONFLICT`, `OPERATION_UNSETTLED`, `CONTROLLER_UNAVAILABLE`, `UNAUTHORIZED`, `STALE_APPROVAL_REVISION`, `DIGEST_MISMATCH`, T7 codes, `TARGET_CHANGED`, `CARD_SUPERSEDED`, `APPROVAL_NOT_PENDING`, `EVIDENCE_NOT_VIEWED`, `STORE_DEGRADED` |
| 5 | Apply and record, as one commit where the effect lives in the registry database, else a `pending` row (mutex), the controller call (no mutex), the `applied` row (mutex) ([operation record](#operation-record)). Release. A command refused in steps 1 to 4 stores nothing | `IDEMPOTENCY_TABLE_FULL` (before any effect), `OPERATION_UNSETTLED`, `CONTROLLER_UNAVAILABLE` |

The revision pre-compare in step 2 is added here so that a stale tab never starts a container; it is
a decision for review. Replay precedes binding because the revision moved when the first call
applied. The controller raises one `InvalidRequest` for a revision or digest mismatch, so the daemon
compares first and maps to the two codes. **One mutex, never held across `safe_run`:** every command
section, logout, revoke, expiry retirement, `dashboard_open` supersession and UDS connection loss
take the daemon decision mutex, in the order decision mutex, registry `BEGIN IMMEDIATE` (Tier B),
`oc_controller` lock (Tier A). A Tier B decision therefore serialises with retirement. A Tier A
decision calls the controller outside the mutex, so retirement has two parts. First it marks the
session retired under the mutex and releases it: no new command from that session starts. Then,
outside the mutex, it settles each of the session's `pending` rows with `receipt_for`
([settling below](#operation-record)): a receipt is adopted, and "none" writes a tombstone for that
`attempt_id`. `receipt_for` takes the controller lock, the lock section that holds a call's last
fence check and its state change, so it waits for any call already past its check and finds its
receipt, and any call that has not reached the lock is refused by the tombstone. No timing bound is
involved. "Retired" is true at once; "quiesced" is true when every such row is settled, and only
then can no decision from that session land. Reporting: the operator's session-revoke action returns
`{retired: true, quiesced, unsettled: n}` after waiting at most 1 s for the settling (a request to
PRD M coordination). **Operator text for `quiesced: false`**, in plain words: "This session is
retired and accepts no new commands. A decision that was already being applied, or waiting its turn
to be applied, when you revoked it may still take effect. Check again shortly; this notice goes away
once none can."; the `operations_unsettled` pill carries the same caveat, worded for any retirement
("A decision that was already being applied, or waiting its turn, when the session ended may still
take effect"), because it also counts sessions that expired or lost their connection and were never
revoked; logout returns once the session is retired; for expiry, supersession and connection loss
the Health Ribbon pill `operations_unsettled {retired_sessions, parked}` is the only report. The
pill counts durable `pending` rows whose session is not live, and every `parked` row, so it survives
a daemon restart. If the controller is hung or its lock is held, the rows stay `pending`, the pill
shows them, and the 30 s settler retries. A hung controller delays "quiesced" and never the
retirement. A call queued on the controller lock when retirement settles may apply first, and
quiescence waits for any long holder of that lock; a call that applies is adopted by the receipt and
never lands after "quiesced". The tombstone route is chosen over a lock barrier after `not_after`
because it reuses `receipt_for`, waits for no deadline and adds no controller call. Replay precedes
binding also for a `pending` row, which is settled first.

#### Operation record

A command can take effect and the host still lose the memory that it did, if the effect and the
replay record are two writes. So the idempotency table is an operation table, `dashboard_ops`, in
the registry SQLite database, and a retry is answered from the durable outcome, never from a cache.
A row is
`(principal, session, key, body_sha256, op, op_id, attempt_id, not_after, instance, state,
forgotten, result, created_at)`.
`op_id` is a random 128-bit value minted with the row and kept for its life; it names the operation
to a store outside SQLite, and only the daemon passes one. `attempt_id` is new per run. `instance`
is the controller's instance id, read from `ping` when the row is committed. `not_after` is the
call's deadline on `CLOCK_BOOTTIME`, tagged with the boot id: the mint time plus 2 s, never more
than `D_max` (30 s). `state` is `pending`, `applied`, `aborted` or `parked`. `result` is the
response `data` (a closed `Status`, the `receipt_id` or lease `request_id`, at most 8 `invalidates`
topics), so under 4 KiB by construction, with no secret value ([4.1](#41-field-provenance)). A
command refused in steps 1 to 4 stores nothing.

- **Same store: `inbox.resolve`.** The awakeable consumption, the `HumanDecisionReceipt`, the
  forwarded directive and the pins are registry rows ([prd_n3
  §1](../../../prd_n3.md#1-three-tier-human-inbox-strict-separation-from-oc_controller-approvals)).
  One `BEGIN IMMEDIATE` transaction inserts the row as `applied` with its `result` and applies the
  effect, so there is never a `pending` row.
- **Across stores: `approval.decide` and `workflow.start`.** The effect is in `oc_controller`, and
  the controller call never runs under the decision mutex. (1) Under the mutex, recheck the binding
  and commit a `pending` row with a new `attempt_id`, `not_after` and `instance` (from `ping`); for
  `workflow.start` the same transaction writes any registry row the start creates before approval (a
  run identity, `run_id` derived from `op_id`). Release. (2) Call the controller with `(op_id,
  attempt_id, not_after, instance)`, waiting until `not_after`. Under its own lock, in the same
  section that applies the state change, it runs the fence check first (after `not_after`,
  tombstoned `attempt_id`, boot, another controller instance), so a fenced call is always
  `AttemptRefused`, never `Conflict` or `CapacityExceeded`; only then does it recheck revision and
  digest. It repeats the fence check, with one clock read, after every adapter read and just before
  any state change (`EXPIRED` and `STALE` included), so a call that waited past `not_after` changes
  nothing (a call can wait on the controller lock, so a check on arrival would be too early). For
  each call that returns it writes a receipt `(receipt_id, op_id, outcome)` in that same section
  (`outcome` is the returned `Status`, so `EXPIRED` and `STALE` are receipts too). A returned
  `Status` that is still `pending` (the controller was unavailable and decided nothing) is not a
  receipt: the row is deleted and the reply is `CONTROLLER_UNAVAILABLE`. A repeat of an `op_id`
  returns its receipt only for the same request (every call argument; for a start the daemon
  principal stored in the row, since the controller's proposer is the host's job identity), else a
  definite refusal. (3) Retake the mutex. Every row write here (`applied`, `aborted`, delete) is
  conditional on the row still carrying that `attempt_id`, and a result that arrives after the wait
  is dropped, so a stale reply never touches a re-armed row. Commit the row `applied` with the
  `result` built from the receipt (and `lease_request_id`), `forgotten = false`; then reply. Any
  exception the controller returns is a definite refusal, raised before any state change
  (`Conflict`, `InvalidRequest`, `Denied`, `CapacityExceeded`, `Unavailable`): the row and a start's
  run identity are deleted and the mapped error returned. A call refused as late or fenced
  (`AttemptRefused`) is a settled "none": the row becomes `aborted` and the reply is
  `CONTROLLER_UNAVAILABLE` with `retry_after_ms`, so a same-key retry re-arms it. Only a call that
  did not return (deadline, lost connection, process death) leaves the row `pending` and answers
  `OPERATION_UNSETTLED`. Controller reads under the mutex in steps 2 and 4 wait at most 1 s
  (`CONTROLLER_UNAVAILABLE`). An in-process controller is abandoned by a worker thread or a lock
  acquire with a timeout; the tombstone fences what was abandoned. The Tier A host item gives
  `oc_controller` the receipt and `op_id` (DP-50, [5](#5-requests-to-other-lanes)).

Step 2 does the lookup first and the full-table check only on a miss, so a retry of an existing row
is answered when the table is full. `applied` and `aborted` rows count toward 256 per principal,
`pending` rows toward 16 and `parked` rows toward a separate 16. At a cap a new command is refused
before any effect with `IDEMPOTENCY_TABLE_FULL`, and `inbox.resolve` is
never blocked by `pending` or `parked` rows.

**Settling a `pending` row.** A row whose `not_after` has not passed (and is on this boot) is in
flight: a same-key request gets `OPERATION_UNSETTLED`. Otherwise the host calls
`receipt_for(op_id, attempt_id)`. On "none" the controller records a tombstone for that `attempt_id`
under its lock and refuses any later call that carries it. Retirement settles its session's rows at
once, before `not_after`: that is sound because `receipt_for` and the fence check share the
controller lock, so it finds the receipt of a call already past its check and tombstones one that
is not. The daemon mints `not_after` at most
`D_max` before it commits the row, the tombstone is written after that commit and kept `D_max`, so a
late call arrives either before the tombstone expires (refused by it) or after `not_after` (refused
by the clock; the controller also refuses a `not_after` more than `D_max` ahead or from another
boot). A tombstone written before `not_after`, as retirement does, is the only fence until then,
so it must survive a controller restart. Rather than make tombstones durable, each controller
start mints a random 128-bit instance id, `ping` returns it, and a call carrying another
instance's id is refused as `AttemptRefused`: a call prepared against an earlier instance never
lands on a new one, whatever its tombstones. Receipts stay as durable as the state they describe
(DP-50), so `receipt_for` still finds the receipt of a call that landed before a restart. Only one
instance may serve at a time: an instance holds an exclusive `flock` on a lock file beside its state
files (under host-trusted state) for its whole life, the OS releases it at exit, and a new instance
answers any call, `receipt_for` and `ping` included, only after it holds that lock, so an earlier
instance can no longer apply. "None" is
therefore a fence. An `attempt_id` is sent once.

| Controller answers | Host does, under the mutex, only if the row still has that `attempt_id` | A same-key retry sees |
|---|---|---|
| a receipt | commit `applied` from the receipt, re-emit its `invalidates` | the stored result, `replayed: true` |
| none (tombstone written) | mark the row `aborted`. Only a same-key request re-arms it (new `attempt_id`, `not_after` and `instance` from a fresh `ping`, same `op_id`, and `session` set to the requesting session, so retirement settles the session that runs it) and runs steps 2 to 5 as a fresh command; a background settle never runs a command | the result of a fresh command |
| cannot answer | leave the row, count one failed settle | `OPERATION_UNSETTLED` with `retry_after_ms` |

Settling calls run outside the mutex with a 1 s deadline, and the mutex is retaken only to apply the
answer. Settling happens at retirement, on a same-key request (after its session check in step 2),
in step 2 of any cross-store command (the principal's 4 oldest rows), in a 30 s settler, and in a
best-effort sweep at start that opens the endpoint regardless. None needs the client to retry the
key, and a row is settled before a retry of its key is answered.

**Breaker, parking, receipts.** The breaker follows `ping` alone: a failed `ping` (1 s) opens it and
a successful one closes it, never a call timeout or a row's settle, so one poisoned row or a slow
call cannot hold it open. While it is open a new cross-store command is refused at step 2 with
`CONTROLLER_UNAVAILABLE` (Tier A controls only; `STORE_DEGRADED` stays for `.coord_degraded`) before
any row is written, and settles and releases pause; a call that times out only leaves its row
`pending`. `ping` reads a heartbeat that the controller advances outside its state lock and that
reports how long the lock has been held, so a busy controller is alive, a call that waits on a busy
lock past `not_after` is answered `OPERATION_UNSETTLED` without opening the breaker, and a lock held
for more than `D_max` reads as unavailable. A failed settle is not counted toward parking while
`ping` reports the lock held longer than the settle deadline (1 s). A row that fails 5 settles while
`ping` succeeds is `parked`: it raises a host fault and counts in the Health Ribbon pill
`operations_unsettled`, leaves the `pending` cap, and is retried every 10 minutes. The operator
clears it with a host action (working name `ops clear`, a request to PRD M coordination) that
re-asks the controller and settles the row only on a receipt or a "none". There is no `ops abandon`:
a parked row is a host fault to fix, and abandoning it would free a key whose effect is unknown. A
receipt is released only by `forget(op_id)`, never by controller age. The settler sends `forget` for
each `applied` row with `forgotten = false` and then sets it, so a failed release is retried, across
a restart too, and an `applied` row is not deleted while `forgotten = false`; a principal at 256
receipts is refused with `IDEMPOTENCY_TABLE_FULL` until some are released. The start sweep
reconciles: the daemon sends the `op_id`s it holds as `pending`, `parked` or unreleased, and the
controller forgets the rest. A receipt must be exactly as durable as the state it describes (DP-50);
a controller whose state does not survive a restart has no request for a new incarnation to apply
to, so its "none" is correct.

| Interruption | State left | A retry with the same key |
|---|---|---|
| Before the row, or a same-store rollback | nothing | runs as a new command |
| After the `pending` commit, before the effect | `pending`, no receipt | settled "none" once past `not_after`; re-armed, runs fresh |
| After the effect, before the `applied` commit | `pending`, receipt | adopts the receipt; replayed |
| The call lands after the retry settled "none" | tombstoned `attempt_id` | the late call is refused; one effect |
| After the `applied` commit (same store: the one commit), before or after the reply | `applied` | replayed |
| The session is retired while its call is in flight | `applied` (receipt adopted) or `aborted` (tombstone) | replayed, or re-armed fresh by a live session |

The host guarantee is at most one effect per key while its row lives (10 minutes after settling).
After that the key is a new command with a new `op_id`; the binding check refuses it. For
`workflow.start` the binding is still current, so the controller refuses a lease proposal while a
pending request exists with the same `requested_by`, `workflow_id`, `workflow_plan_digest` and
`inputs` (all covered body fields), checked under its lock in the section that creates the
proposal. The daemon deletes the row and run identity and returns `START_ALREADY_PENDING`, whatever
the row's lifetime. Wave 1 rule: one pending start per operator, workflow, plan and inputs. A
request that is decided or expired no longer blocks a new start. A same key with another
`body_sha256` is `IDEMPOTENCY_CONFLICT` in every state. The host does not rely on the client's 60 s
budget.

**Proposed resolution (needs review): idempotency.** A (recommended, ~3 days): the operation record
above; `idempotency_key` of 22 to 64 base64url characters per user action, keyed `(principal, key)`,
never evicting a live key, at most 3 client attempts in 60 s. Con: a registry table, a settler and
a controller API. B (~3 days): the controller alone is idempotent by `op_id`; con: a controller
table, body check and retention. C (~1 day, the old in-memory row after the effect) and D (~0, no
store) leave the gap: a lost reply hits `APPROVAL_NOT_PENDING`, or a second approval.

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
- Overflow between frames never retires a session: the host drops that session's queued whole event
  frames (never responses) and writes queued responses, then `stream.reset {overflow}`, each whole.
  A write that stops inside a frame closes the stream instead (DP-51,
  [1.8](#18-sessions-and-transports)). **Reset budget:** at most one `overflow` reset per session
  per 5 s (proposed), then `thread` is invalidate-only. Thread emission (not storage) is capped per
  `(sandbox_addr, thread_id)`: proposed 20 frames per second, then coalesce, then invalidate.
  Retirement is for auth, logout, generation change and connection loss.

**Proposed resolution (needs review): event shape.** A (~0 extra): invalidation only. Pro: one
validation path. Con: a streaming thread refetches per delta. B (+3 to 5 days): full payloads. Pro:
no refetch. Con: a second schema per entity and replay problems. C (+0.5 day, recommended):
invalidate plus `thread.entries`.

### 1.5 Versioning

**Runtime: exact match.** In both deployment shapes the client and host come from one checkout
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

The annotations this section uses are `x-oc-topics`, `x-oc-digest-covers`, `x-oc-must-display`,
`x-oc-covered-not-shown` and `x-oc-deprecated`; the registry is [2.2](#22-the-portable-subset). The
handshake, error codes and limits live here and nowhere else. `1.0` is draft until the Wave 1 finish
line passes Gate 2. A deprecated item is marked `x-oc-deprecated {since_minor, removal}` and the
host keeps emitting it for the life of the major. Fixtures and schema move together through the
[section 3 wrapper](#33-layout-wrapper-clock-ids-digests) and a contract test.

### 1.6 Error codes

The one error-code table; other sections link here. Closed enum, SCREAMING_SNAKE. A name from prd_n3
T7 is reused verbatim. `*` needs host-owner sign-off. HTTP is for loopback. `OUTCOME_UNKNOWN`,
`PROTOCOL_ERROR`, `stream_failed`, `host_unavailable`, `host_mismatch` and `fixture_in_release` are
client states and `HOST_REFUSED` is a Rust bridge error; none is a wire code, and a frame whose
`error.code` is any of them is `FRAME_INVALID`.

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
| `IDEMPOTENCY_TABLE_FULL` * | unavailable | 503 | 256 live `applied` or `aborted` rows, 16 `pending` or 16 `parked` rows, or 256 controller receipts: refused before any effect, so the client shows a definite refusal. |
| `HOST_UNAVAILABLE` * | unavailable | 503 | Rust did not write the request frame to the socket, so there was no effect: the bridge could not reach the daemon, a hello reply was malformed or carried a bad proof, or the daemon closed the connection after `bridge.hello` and before any session frame. A request whose frame was written and whose connection then closed is never this code ([1.8](#18-sessions-and-transports)). |
| `OPERATION_UNSETTLED` * | unavailable | 503 | An earlier attempt with this key may have taken effect and the host cannot yet confirm it. Nothing was re-applied ([1.3](#operation-record)). Retry with the same key after `retry_after_ms`. |
| `START_ALREADY_PENDING` * | conflict | 409 | A `workflow.start` for the same operator, workflow, plan and inputs already has a pending lease approval ([1.3](#operation-record)). Nothing was created. The client shows host-voice text, makes no retry, and a refetch shows the existing card. |
| `CAPACITY_EXCEEDED` * | conflict | 409 | The controller's proposal or event budget is spent (`CapacityExceeded`). Nothing was created. |
| `CONTROLLER_UNAVAILABLE` * | unavailable | 503 | `oc_controller` is not answering or is busy: the breaker is open, a read under the mutex timed out, a call was refused as late or fenced, or the controller returned a `Status` that is still `pending` (it decided nothing) ([1.3](#operation-record)). Nothing was applied. Tier A controls only; retry the same key after `retry_after_ms`. Not `.coord_degraded`: Tier B actions stay enabled. |
| `HOST_REFUSED` | unavailable | n/a | Bridge error from Rust: a well-formed `bridge.hello_begin` reply whose `host` differs from the compiled `EXPECTED_HOST`, checked before any proof check, with no `bridge.hello` sent. Latched for the process; shown as `fixture_in_release` in a release build and as `host_mismatch` otherwise; later `dashboard_open` calls fail without connecting. A malformed reply or one with no `host` is `HOST_UNAVAILABLE`, with normal retry and no latch; a bad proof with `host: "daemon"` follows the Hello row ([1.8](#18-sessions-and-transports)) |
| `INTERNAL` | internal | 500 | Includes projection `response_budget_too_small_*`. |

Controller exceptions map to wire codes, each a definite refusal with no state change: `Denied` to
`UNAUTHORIZED`, `Conflict` to `APPROVAL_NOT_PENDING` (for a lease proposal, to
`START_ALREADY_PENDING`), `InvalidRequest` to the binding codes, `CapacityExceeded` to
`CAPACITY_EXCEEDED`, `Unavailable` (a clock or fixture lookup failed) to `INTERNAL`. A call the
controller refuses as late or fenced (`AttemptRefused`) maps to `CONTROLLER_UNAVAILABLE`.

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
  stream(from: Cursor | null, signal: AbortSignal): AsyncIterable<RawFrame | TransportSignal>;  // whole frames only
  end(): Promise<void>;
}
type TransportSignal = { signal: 'disconnected' | 'oversize' | 'closed' };   // a partial trailing frame is dropped unparsed, then 'disconnected'
```

| Concern | Rule |
|---|---|
| Queries | In-flight fetches are deduplicated while in use by `op + canonical(params) + generation + link`, reference counted. Held data is keyed `op + canonical(params) + generation`, evicted on last release, and shown as stale (never fresh) across a `link` bump. No stale-while-revalidate cache. A link bump or a `stream.reset` removes every in-flight fetch from the dedup map (`mark_stale`, [1.10](#110-pseudocode)), so a caller after it never joins a fetch issued before it, whether or not the transport honoured the abort. |
| Stale joins | Each entry tracks `pending_seq`. An invalidate at or below `snapshot_seq` is skipped. A fetch that returns with `snapshot_seq < pending_seq` fetches once more, then waits for the next invalidate. |
| `events()` | Each consumer has a 64-frame queue. An overflow yields `stream.reset` to that consumer. |
| Reset handling | After `stream.reset` the client refetches with at most one request in flight per entry, bound views first, and backs off 250 ms to 8 s on consecutive resets. A refetch is a new request and never joins one issued before the reset. A bound view is disarmed from the reset (or a link bump) until a fresh read, issued after it, is published. If that read has the same revision and digest, arming is restored without a new activation and the accumulated dwell is kept; a changed revision needs the [4.3](#43-command-binding-to-what-the-operator-saw) re-arm. Nothing restores arming before that read lands. |
| Decode | In the client core, shared by all transports: strict parse ([2.5](#25-parsing-one-profile-three-implementations)), envelope, compiled validator, semantic rules, then session echo. A transport moves bytes, caps them before UTF-8 and JSON decode, and keeps credentials private. |
| Invalid frame | Rejected whole. The view shows "data unavailable" (never a partial list or a dropped approval) and commands from it are disabled. A query fails as `PROTOCOL_ERROR` without retry. A bad stream frame closes the stream and it resumes from the last good cursor. The third consecutive bad frame ends it in `stream_failed`. This is the one rule; other sections link to it. |
| `generation` | Bumps on logout, expiry, `session.retired`, echo or generation change, epoch change, any new `open()`. It discards everything. Every await captures it and drops its result if it moved ([`workspace.ts`](../web-ui/src/lib/workspace.ts)). Retire: bump, abort requests, end the stream, clear caches and drafts, reject pending commands as `OUTCOME_UNKNOWN`. |
| Re-arm | After a bound view's revision or target changes, Approve and Resolve re-enable only on a trusted activation (`event.isTrusted === true`) after the change and a visible-time dwell. Rules and dwell are [4.3](#43-command-binding-to-what-the-operator-saw). The UI SDK confirmation modal cancels on a target change. |
| `link` | Bumps on any reconnect, through `bump_link` ([1.10](#110-pseudocode)), the only place it moves. It keeps data, cancels open confirmation modals ([M3 §3](../../../prd_m3.md#3-shared-sveltekit-frontend-loopback-web-auth-and-tauri-v2-uds-bridge)), aborts every in-flight read and disarms Approve and Resolve. Each read captures `(generation, link)` and a fetch ticket when it is issued; its reply is used only if both are unchanged and it still holds the entry's ticket. A reply issued before the bump is dropped unpublished and cannot arm, even with the same revision and digest; a transport that cannot abort (a Tauri `invoke`) is covered because the check is on arrival. A bound view is re-armed only by a reply, published, to a read **issued after** the bump (`entry.fresh`, set where the data is published), bound views read first; a reply held back for the extra fetch of the stale-join rule, or whose extra fetch fails, does not arm. Same revision and digest: arming is restored without a new activation and the accumulated dwell is kept; a changed revision needs the 4.3 re-arm. `stream.reset` clears tickets and `fresh` the same way, without a link bump (Reset handling row). `Superseded` and a `mark_stale` abort are internal and never reach a view. |
| Selection | A compile-time constant, no runtime override. The fixture transport and the automation profile are absent from release builds ([Code home](../../../prd_m3a3.md#code-home); checks in [3.6](#36-how-tests-use-fixtures-and-keeping-them-out-of-a-release)). |

### 1.8 Sessions and transports

The daemon owns session records and `session_generation` for both transports; session check,
idempotency lookup, binding check and authority check all run inside the one decision mutex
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
| Framing | One connection per dashboard session. 4-byte big-endian length, then UTF-8 JSON, under the 1.1 caps. Requests, responses and events share it and are told apart by `kind` (`request`, `response`, `event`) and `id`. Each end has one writer that writes one whole frame at a time, so frames never interleave. A reader parses a frame only after its whole body has arrived; end of stream or an error inside a prefix or body discards the partial bytes unparsed and is connection loss. |
| Hello | **Before Rust sends anything**, it checks the endpoint: the socket path is the expected one under host-trusted state (never from the WebView or the sandbox), the socket file and its directory are owned by the user, not group or world writable and not symlinks, and `SO_PEERCRED` on the connected socket is the expected uid. Then a two-step hello: `bridge.hello_begin {nonce, runtime_id}` (128-bit random nonce), answered by `{host: "daemon", proof, daemon_nonce}` with `proof = HMAC-SHA-256(key = K, "oc.bridge.daemon" || nonce || daemon_nonce || runtime_id || host)`, which covers the whole reply, and `daemon_nonce` a fresh 128-bit value per connection. `nonce`, `daemon_nonce` and `runtime_id` are raw bytes (16 each) and `host` is **length-prefixed**: a 2-byte big-endian length, then the UTF-8 encoding of the decoded `host` value (after JSON unescaping: the value the `host` check compared, not the raw token). A `host` of 0 or over 255 bytes makes the reply malformed; the prefix is 2 bytes to leave room to grow. The label and the three fixed-length fields come first, so the input decodes one way and no `host` can move bytes into another field. **Both ends hold the same 32-byte proof key** `K = HKDF-SHA-256(IKM = credential bytes, salt = empty, info = "oc.bridge.key", L = 32)`. Rust derives K at each hello and does not keep it; the daemon stores only K. Both proofs are keyed by K, and neither K nor the credential crosses the socket. A daemon that holds only a hash it cannot use as a key is incompatible with this transport ([question 25](#6-open-questions-for-reviewers)). Rust checks the host value, then the proof (constant time) over the reply it received, and only then trusts `daemon_nonce` or sends `bridge.hello {client_proof, runtime_id}` with `client_proof = HMAC-SHA-256(key = K, "oc.bridge.client" || daemon_nonce || runtime_id)`. The client proof inputs are raw bytes (16 each), so that concatenation is unambiguous too, and the two labels differ so neither proof can be replayed as the other. `daemon_nonce` is decoded strictly but is **untrusted until the daemon proof verifies**: Rust uses it for nothing except as an input to that proof check until then, and the Rust code exposes it only through the value the proof check returns (a unit or type-level check in V14). **Wire form:** every nonce, `runtime_id` and proof is lowercase hex of fixed length (32 characters, 64 for a proof), decoded strictly; nonces and `runtime_id` come from the OS CSPRNG; either end refuses any other length and the daemon refuses a `nonce` or `runtime_id` that does not decode to 16 bytes. The two `runtime_id` values must be equal. A connection carries one `hello_begin` and one `hello`, `bridge.hello_begin` must arrive within 5 s of connect and `bridge.hello` within 5 s of the reply, or the daemon closes. The daemon recomputes `client_proof` over the nonce it issued on that connection and the `runtime_id`, compares in constant time, accepts one `bridge.hello` per `daemon_nonce`, and closes the connection with no detail on a mismatch; a close after `bridge.hello` and before any session frame is unlatched `HOST_UNAVAILABLE` with the backoff below. A fixture daemon (only the automation build and the probe use one), or any other listener without K, cannot produce the proof and so receives no `bridge.hello`; a client proof is useless outside the connection whose `daemon_nonce` it binds. A release build refuses a `fixture` reply at the first step. "Well-formed" for that check means a valid envelope and a `host` of 1 to 255 bytes (any other length is malformed: `HOST_UNAVAILABLE`, retried, not latched); `proof` and `daemon_nonce` are checked only after `host`. **The latch decision on `host` is made before the proof is verified**, so a reply with `host: "fixture"` and a bad proof still latches `HOST_REFUSED`. That is safe because the decision only refuses: it closes, sends no `bridge.hello`, reveals nothing and trusts nothing from the reply. Checking the proof first would add no protection and would hide a fixture daemon behind a proof error. The cost is that a listener that already passed the endpoint checks can latch a refusal for the process by sending `fixture`, which a same-user listener could also deny by closing every connection; the difference is that the latch lasts until the app restarts. That attacker is same-user and outside the model. The automation build's fixture daemon sends a fixed well-formed placeholder proof (64 zero hex characters) and a random `daemon_nonce`; only the probe build computes a real proof, over the whole reply. A bad or missing proof, or a missing `daemon_nonce`, with `host: "daemon"` sends no `bridge.hello`, closes, is `HOST_UNAVAILABLE` (shown `host_unavailable`), is not latched, and retries after 250 ms, doubling to 8 s. That backoff is Rust's, for the whole process: neither a reload nor `dashboard_open` resets it, a `dashboard_open` inside the wait fails `HOST_UNAVAILABLE` without connecting, and only a successful hello resets it. With a proof in each direction, each covering the whole of its own reply or request, the daemon side can change later without changing the frame shape. A relayed proof needs a listener Rust already admitted, so a same-user attacker is outside this check. These are bridge frames outside the contract: neither K nor the credential is ever in any frame or log. The daemon checks `SO_PEERCRED` and the scoped principal, mints the session and replies `host: "daemon"`. Rust mints `runtime_id` (128-bit random) per main-frame load. A second hello for the same principal closes the first connection. Credential acquisition is outside this contract. |
| Retirement | Closing the connection is the only retire signal; there is no `bridge.retire`. Rust closes it on `end`, daemon `session.retired`, main-frame load start and every `dashboard_open`. The daemon retires on connection loss, under the mutex. |
| Rust checks | Parse once under the section 2 profile, check size, the per-command op rule and the session echo, refuse a mismatch, then write its own re-serialisation, never the original bytes. Daemon frames get the same envelope checks. Rust does not validate payloads (scope in [2.3](#23-one-validator-per-language)). |
| Backpressure | The daemon has a per-write deadline (5 s) and Rust a bounded buffer per session (1 MiB). Tripping either **between frames** drops that session's queued whole **event** frames, never responses (a pending command or read still gets its reply), and writes any queued responses and then `stream.reset {overflow}`, each as a whole frame, within the reset budget of [1.4](#14-events-one-live-stream); the connection and the session stay. Rust keeps reading the socket while its buffer is full and drops whole event frames, so a daemon deadline trip means a wedged peer. A short write is routine and is continued. A write that makes no progress before the deadline, or fails, **inside a frame** (inside the length prefix or the body), on either end, is never followed by a reset, because the peer would read it as the rest of the frame. The writer closes the connection, which retires the session (Retirement above); the client opens a new one and refetches. A reset that stops inside its own write follows the same rule. The daemon limits event emission per source before the session queue; sandbox output is still stored. |
| Events | One stream per session. An `events.subscribe` request is answered by `stream.open`, then `kind: "event"` frames are relayed over a Tauri `Channel`, one whole frame per `Channel` message, so that hop has no partial frame. |
| Errors | Contract errors are envelope values. Bridge failures map to `UNAUTHORIZED` or `HOST_UNAVAILABLE`; a refused `fixture` host is the Rust bridge error `HOST_REFUSED` ([1.6](#16-error-codes)). A request whose frame was written and whose connection then closed resolves in Rust as a transport failure, never as a wire code; the client maps it to `OUTCOME_UNKNOWN` ([1.9](#19-failure-and-recovery), Unconfirmed command). |

**Automation build (WebDriver, driven by agents) must not reach the real daemon.** Three controls:
(1) **No credential.** It is a separate compile-time profile that enables WebDriver and contains no
credential-acquisition code, so it has no K to check a proof or compute a client proof
with. It skips the proof check by that profile, never because of the `host` value, and sends
`bridge.hello` with no `client_proof`; the real daemon would also refuse it there. Proof computation
and client-proof verification exist only in the V10 probe harness's build of the fixture daemon,
never in the one the automation build uses. (2) **The
fixture daemon declares itself.** Its hello reply and `contract.describe` say `host: "fixture"`; the
automation build requires that value and a release build refuses it. (3) **A private per-run
socket.** The fixture daemon binds only a socket in a fresh private temporary directory, refuses the
real socket path and a real `$STATE`, and is absent from release artifacts.

**Proposed resolution (needs review): what a release build does with `host: "fixture"`.** **A
(recommended, ~0.5 day):** Rust checks `host` of a well-formed `bridge.hello_begin` reply before the
proof and, on a mismatch, closes, sends no `bridge.hello` and latches `HOST_REFUSED` per process
([1.6](#16-error-codes) has the malformed-reply and bad-proof cases); the client repeats the check
on `contract.describe` ([1.5](#15-versioning)). Pro: a bound the probe asserts. **B (~0):** no
latch, retry on each reconnect; con: no bound for the probe.

The transport kind is `native` in both builds, so "release cannot select `fixture`" alone does not
cover this; the launched release artifact is probed ([3.6](#release-artifact-checks)). **E2E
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

**Proposed resolution (needs review): a write that stops inside a native frame.** A (recommended,
~0.25 day): close the connection and retire the session; no desync and one rule for every frame,
but a reader stalled mid-frame loses its session and armed approval. B (~2 days, rejected): a
resumable native session; its continuity token is a second credential path.

#### Loopback ([prd_m3a](../../../prd_m3a.md), [web-host](../web-host/WALKTHROUGH.md), [oc_ui_auth](../oc_ui_auth.py))

| Item | Rule |
|---|---|
| Auth plane (outside the contract) | `POST /api/auth/exchange`, `GET /api/auth/session`, `POST /api/auth/logout`, `POST /api/auth/activity`, with `X-OC-UI: 1` and `X-OC-CSRF`. |
| Contract routes | `POST /api/dashboard/v1/query|command|events`, one JSON frame each, no identifier in a URL. Order per request: exact Host, Origin, cookie, CSRF, then read and parse the body. Reads need CSRF too, which is stricter than prd_m3. The spike's `GET /api/v1/workspace` is not carried forward. `no-store`. Status codes follow 1.6. |
| Idle TTL | Queries, the stream and heartbeats must not refresh the idle TTL, so they use a `touch=False` variant (a coordination-lane change to `oc_ui_auth`). Commands touch. |
| Stream | One per session; a new open closes the old. Own count and cap, so one never holds a request worker. Each write has a 5 s deadline. A missed deadline between lines behaves like overflow: the host drops the queued whole lines, writes `stream.reset {overflow}` as the next line and keeps the stream. A write that stops inside a line (before its `\n`), or a reset line that cannot be completed within the deadline, closes the response with nothing more written, so a reset is never appended to a half-written line. The session stays and the client resumes from the cursor of the last whole line. Session expiry is checked before every write and ends the stream with `session.retired`. A disconnect frees the slot at once. |

**Proposed resolution (needs review): activity.** A (recommended, ~0.5 day): commands touch, plus
`activity` from trusted input events and never agent continuations; the host enforces at most one
touch a minute and never extends the absolute TTL. B (~0): commands only; con: an operator reading
for 30 minutes expires. C: reads touch; rejected.

**Proposed resolution (needs review): event carrier.** A (chosen, ~1 day including WebKitGTK
qualification): streamed NDJSON over `fetch`, one JSON frame per `\n`-terminated line, 64 KiB cap
before decode. The client decodes a line only after its `\n`; bytes left when the response ends are
discarded, even if they parse as JSON, and more than 64 KiB before the `\n` is `oversize` (the
reader stops buffering at 64 KiB + 1). Pro: one auth path, no ticket, CSP already `connect-src
'self'`. Con: needs qualifying. B (~1 day more): WebSocket with ticket. Con: adds
`ws://127.0.0.1:<port>` to the CSP, and `_validate_ws_scope` requires a sandbox `target_addr` and
`incarnation_id` even for `events`. Recommend A. Tickets stay for PTY and browser.

#### Fixture transport and servers (requirements on the foundation lane)

The architecture is theirs. The HTTP fixture server and the in-process fixture transport are the
foundation lane's; the UDS fixture daemon is Tauri packaging's. All of them MUST: serve only the
shared fixtures and enforce the 1.3 order and 1.6 codes; expose the faults the conformance suite
needs (drop, delay, oversize, invalid frame, generation bump, reset, expiry, a cut inside a frame
at a chosen byte, a reply held across a reconnect) only in fixture code;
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
| Stream drop | The shared connection is lost, so the session is retired and a partial frame is discarded unparsed. `open()` again, refetch. Only a WebView-side `Channel` close with the connection intact is a `link` bump and resume from the cursor. | `link` bumps and held reads are dropped ([1.7](#17-client-shape-for-the-foundation-lane)). A trailing partial line is discarded. Backoff 250 ms to 8 s with jitter. Resume from the cursor, or reset. Also on 45 s silence. |
| Overflow or missed write deadline | Between frames: queued event frames dropped (never responses), `stream.reset {overflow}` in band; connection and session stay; bound views are disarmed until a fresh read is published ([1.7](#17-client-shape-for-the-foundation-lane)). Inside a frame: the writer closes the connection, the session retires, no reset | Between lines: the same, including the disarm. Inside a line, or a reset that cannot be completed in the deadline: the response closes, `link` bumps, resume from the cursor of the last whole line |
| Daemon restart | Connection lost, session retired. | `stream.reset {epoch_changed}`. The session may be gone (`401`): signed out. |
| Expiry | `session.retired`, then close. | `401`, `session.retired`, or the client's own deadline (monotonic and wall clock). Cookie inert. |
| Generation change | In-flight reads return `SESSION_RETIRED`; in-flight commands end `OUTCOME_UNKNOWN`. Late frames fail the echo check. | `401` or echo mismatch. Retire. A late held reply is dropped. |
| Oversize | Rust refuses before the socket, or closes the connection. | `413`. The client byte cap fires before decode. |
| Invalid frame | [1.7](#17-client-shape-for-the-foundation-lane), Invalid frame row | Same |
| Unconfirmed command | `OUTCOME_UNKNOWN` after the retry budget. The host never re-applies: a `pending` operation is settled against the store's receipt before any retry is answered, else `OPERATION_UNSETTLED` ([1.3](#operation-record)). The client refetches; the control stays disabled until that re-read, and a new key comes only from a fresh activation | The same |

### 1.10 Pseudocode

```text
function load(entry, op, params):                                          # query read
    gen = fence.generation; link = fence.link; ticket = entry.begin()      # begin() replaces any older ticket
    frame = {kind: "request", contract, minor, id: mint_id(), op: "query." + op, session: session.current, params}
    resp = decode(await transport.request(frame, entry.abort.signal))      # closed schema, whole frame
    if gen != fence.generation: raise Retired                              # nothing published
    if link != fence.link or !entry.holds(ticket): raise Superseded        # held reply: dropped unpublished, never arms
    if resp.id != frame.id or resp.session != session.current: retire(); raise Retired
    if !resp.ok: raise map(resp.error.code)
    entry.snapshot_seq = resp.snapshot_seq
    if entry.snapshot_seq < entry.pending_seq and !entry.refetched:        # one extra fetch only; nothing published
        entry.refetched = true; return load(entry, op, params)            # a failure here leaves the view stale, not fresh
    entry.publish(resp.data, fresh = true)                                 # the only place fresh is set: issued after the last bump or reset
    return resp.data

function client.command(name, input, displayed):
    if from_agent_continuation(): raise Denied                             # no dispatch, no CSRF
    gen = fence.generation; ambiguous = false                              # ambiguous: a frame may have been sent
    frame = {..., idempotency_key: mint_key(), binding: echo(displayed), params: input}   # one key per action
    for attempt in 1..3 within 60 s:
        if gen != fence.generation: raise OutcomeUnknown                   # checked before every retry
        try:
            resp = decode(await transport.request(frame, signal))
            if gen != fence.generation: raise OutcomeUnknown               # abort on generation change
            if resp.ok: refresh(resp.data.invalidates); return resp.data   # replayed: true too
            if ambiguous and resp.error.code in (HOST_UNAVAILABLE, SESSION_RETIRED, UNAUTHORIZED, STORE_DEGRADED):
                raise OutcomeUnknown                                       # an earlier attempt may have applied
            if resp.error.code in (OPERATION_UNSETTLED, CONTROLLER_UNAVAILABLE):   # nothing re-applied
                ambiguous = true; await backoff(attempt, resp.error.retry_after_ms); continue   # same key and body
            raise map(resp.error.code)                                     # conflicts: re-read, no retry
        except NetworkError, Timeout: ambiguous = true; await backoff(attempt)   # same key, same body
    raise OutcomeUnknown

function pump():                                                           # one per client generation
    gen = fence.generation; cursor = null; epoch = null; last_seq = 0; delay = 250ms; bad = 0
    while gen == fence.generation:
        try:
            for raw in transport.stream(cursor, signal):                   # whole frames only
                if raw is TransportSignal: break                           # a partial trailing frame was dropped unparsed
                try: f = decode_event(raw)
                except Invalid:
                    bad += 1
                    if bad >= 3: set_state("stream_failed"); return
                    break                                                  # reconnect, last good cursor
                bad = 0
                if f.session != session.current: retire(); return
                if epoch != null and f.epoch != epoch: handle(reset("epoch_changed")); last_seq = 0
                epoch = f.epoch
                if f.delivery == control: handle(f)                        # never skipped; a reset calls mark_stale()
                elif f.seq <= last_seq: continue                           # duplicate or stale
                elif f.delivery == invalidate: on_invalidate(f.seq, f.data.topics)
                else: apply_if_contiguous(f) or on_invalidate(f.seq, [thread])
                last_seq = f.seq; delay = 250ms
                if f.cursor: cursor = f.cursor
        except NetworkError: pass
        bump_link(); publish("reconnecting")
        await sleep(jitter(delay)); delay = min(delay * 2, 8s)

function bump_link(): fence.link += 1; mark_stale()                        # the only place link moves

function mark_stale():                                                     # link bump or stream.reset
    for e in entries: e.abort.abort(); e.abort = new AbortController(); e.ticket = null; e.fresh = false
    inflight.clear()                                                       # no later caller joins a pre-event fetch
    schedule_refetch(entries in use, bound views first)                    # the reset-handling scheduler; no invalidate is needed
    # data stays on screen as stale; bound views are disarmed until a fresh read is published (1.7, link)
```

### 1.11 How tests verify this section

The tests for this section are rows V7, V9, V11, V12, V13 and V14 of
[4.5](#45-how-tests-verify-each-item): one conformance suite over the three transports with injected
faults for every 1.9 row, the command-order cases, the held-reply case and the stream and client
cases.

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
`HostTime`, `HostUrl`, `Authored`, `Withheld`), `envelope.schema.json`, `queries.schema.json`,
`commands.schema.json`, `events.schema.json`, `surface.schema.json` (`oc-ui@1` as data) and
`unicode-policy.json`. Other sections add `$defs` to these files. The directory may hold nothing
else. A sibling directory, `contract/oracle/`, holds hand-written files that no generator writes
([1.3](#13-commands-writes)). `HostTime` is integer epoch milliseconds in [0, 2^53 − 1].
`HostDigest` is `^[0-9a-f]{64}$`, a single character class.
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
groups, lookaround, flags, `--` or Unicode: engines differ on `$`, on `\d` and on `--`, and
concatenated overlapping variable-length classes backtrack catastrophically (probed: tens of seconds
in Python and V8; JavaScriptCore is a backtracker too). A single class matches in linear time
everywhere. Richer grammars (addresses, thread ids) are **semantic rules**: linear hand-written code
in each language, as `oc_address.py` already is, with a corpus case that runs the worst-case input
under a time budget in the Python and TypeScript runners. A `HostCode` is an `enum`; its token shape
`^[a-z][a-z0-9_]{1,39}$` is checked by lint on each value.

**Whole-string semantics.** A `pattern` means: the string has between m and n code points and every
one is a member of the class, with no trailing line break. Engines that read the anchored text as a
regex disagree (checked): Python `re.search(r"^[a-z]{1,4}$", "ab\n")` matches because `$` also
matches before a final LF, while `re.fullmatch` and V8 `/^[a-z]{1,4}$/u` reject. `maxLength` helps
only a fixed-length class, so each validator applies the meaning itself:

- **Python loader** parses the pattern text against the grammar above as a whole string
  (`re.fullmatch` with `re.ASCII`, or a hand parser; never `search` or `match`), refuses the load
  otherwise, and compiles it to `(member set, m, n)`. The validator tests membership code point by
  code point. No regex engine runs on an instance, so there is no `$` and no backtracking.
- **Rust** validates no payloads under 2.3 option A. Under B or C the crate's regex engine applies
  the pattern, and B or C is available only if the `pattern.*` rows below pass in `cargo test`.
- **TypeScript (Ajv)** keeps `^…$` because Ajv searches. The generator asserts that Ajv's
  `code.regExp` is unset (else Ajv emits no `new RegExp(`), that generated `new RegExp(` sites equal
  `pattern` keywords, and that each has the flag string `"u"` exactly. `lint.spec.ts` asserts the
  pattern text matches the grammar. The rows also run in the WebKit Vitest project, because the
  release WebView is JavaScriptCore.
- **Every other whole-string shape check** (property names, `HostCode` tokens, `GitOid` length)
  uses `re.fullmatch` in Python, `\A…\z` or a loop in Rust, and `^…$` without `m` in TypeScript.
  No verdict comes from `re.match` or `re.search` plus `$`.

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
`x-oc-covered-not-shown` is allowed only in a bound-view schema; its value is an array of
`{path, reason, resolves_to?}`: `path` is a JSON Pointer to a projected field, `reason` is one of
`format`, `fence`, `viewer`, `indirection`, and `resolves_to` (a JSON Pointer to a field in
`x-oc-must-display`) is present if and only if `reason` is `indirection`. No other keyword is
introduced. Annotations never change a verdict.

**Proposed resolution (needs review): one Unicode policy file.** The per-language lists
([`has_forbidden_control_or_bidi`](../oc_address.py) and the web-ui spike's `unsafeDisplay` in
[`projection.ts`](../web-ui/src/lib/projection.ts)) must not diverge. The policy must cover C0, DEL,
C1, surrogates, the nine bidi code points, `U+2028/2029`, `U+061C`, `U+200B`, `U+FEFF`, `U+00AD` and
the tag block; the dashboard fixture's `U+200B` and `U+202E` are G cases. **A (recommended, ~1
day):** one data file `unicode-policy.json` with a `sanitise` section, applied at intake and again
at render ([4.1](#41-field-provenance)). **All three languages generate their tables from this
file**, and a corpus test runs every G case of [fixtures.md](fixtures.md#added-hostile-classes)
against it. Pro: one list for three languages. Con: a contract file the host must load. The `reject`
list for host identifiers stays a constant in `oc_address.py`, so core coordination never depends on
the contract install, and a contract test checks that the file's copy equals it. **B (~0.5 day):**
per-language constants with a test that they match. Pro: cheaper. Con: drift is caught later.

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

**Proposed resolution (needs review): whole-string `pattern` in the oracle.** `jsonschema` applies
`pattern` with `re.search`, so unmodified it accepts `"ab\n"`. **A (recommended, ~0.25 day):**
`jsonschema.validators.extend(Draft202012Validator, {"pattern": check})`, where `check` returns at
once for a non-string and otherwise yields an error unless `re.fullmatch(pattern, instance)`. The
schema text is untouched, so the oracle reads the same document, and its one `fullmatch` is
independent of the host's set membership. `jsonschema` re-selects the stock class for any subschema
that carries `$schema` (checked in the 4.26.0 source), so the job validates only through
`Extended({"$ref": <dispatch ref>}, registry=…)`, never `validator_for` or `validate()` without
`cls=`, and every `$ref` has a `$defs` fragment (lint L8). The self-test uses that entry, crosses a
file boundary, and checks that a `GitOid` value plus LF inside a referenced def is rejected while
the stock validator accepts it. **B (~0):** stock keyword, newline rows `oracle: accept`; con: a
divergence list hides drift. **C (~0.25 day):** rewrite `$` to `\Z`; con: the oracle no longer
reads the shipped bytes.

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
  section says so); linear grammars for `Addr`, thread ids, `HostUrl` and the `GitOid` length;
  action multiplicity ([1.3](#13-commands-writes)); the `reject` list where a section applies it.
  Every language keeps a table keyed by message name, and a test checks that each annotated field is
  in it.
- **Not validation:** session liveness, idempotency, revision and digest binding, evidence-viewed
  and authority. They are the [1.3](#13-commands-writes) transaction and run after validation, under
  the daemon decision mutex except the settle and controller calls of the operation record. No
  handler reads a schema verdict as permission. A validation reply is the same whether or not the
  named target exists.
- **Digests are computed only by the host**; the client never recomputes one. **Each digest kind has
  exactly one host function, used both when the item is written and when it is decided, with test
  vectors** (ASCII, non-ASCII, astral, U+2028, DEL) in `host/digest-vectors.json`. **Tier A `digest`
  stays `oc_controller.Payload.digest()`** (`json.dumps(asdict(payload), sort_keys=True,
  separators=(",", ":"))`, default `ensure_ascii=True`). It must cover `kind` and the body, so a
  Tier A kind is supported only with the `Payload` change of [1.3](#13-commands-writes) (DP-47).
  New digests that this contract's host code defines (`content_digest`, `before_sha256`,
  `after_sha256`) use `json.dumps(v, ensure_ascii=False, separators=(",", ":"), sort_keys=True)`,
  because `ensure_ascii=True` escapes non-ASCII where `JSON.stringify` and `serde_json` do not.
  `workflow_plan_digest`, `spec_digest` and `plan_digest` keep their owners' canonicalisation.
- **Self-check:** a host test proves that every projected field of a bound view is covered by its
  digest (projected ⊆ covered), which is what protects the operator. A Tier B field outside the
  input of `content_digest` (`target_addr`, `workflow_run_id`, the pins) counts as covered only if
  the host changes it only with an `item_revision` bump, which the frame echoes; the self-check
  lists these fields explicitly, or the Tier B owner extends `content_digest` to hash them. Tier A
  body fields count as covered through `body_digest`.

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
pattern boundaries (see below); and the worst-case timing input of 2.2. Each
runner (`vitest`, `unittest`, `cargo test`) writes `verdicts.json` and a CI step compares them:
`verdict` and `stage` must match exactly, and `reason` for `parse` and `semantic`; for `schema` only
`reject`, since engines report different first errors.

**Pattern rows** (`pattern.<def>.<case>`, for example `pattern.git_oid.lf_end`; every `$def` with a
`pattern`). Newline rows are `reject` at stage `schema` in every runner and the oracle, with no
per-engine exception. **Each is built from a length-m valid value plus its change, and emitted only
if its length is at most n**, so `maxLength` is never what rejects it. Cases: `len_m` and `len_n`
`accept`; `len_m_minus_1` (m > 1) and `len_n_plus_1` `reject`; `lf_end` (for `GitOid`, 40 hex digits
plus LF, the value stock `re.search` accepts), `lf_start`, `cr_end`, `crlf_end`, `u2028_end`,
`nel_end`, `space_start`, `space_end`; and, in place of a member, `digit_nonascii` and `fullwidth`.
A NUL is not a pattern row: it is `parse.string` at stage `parse`. Fixed-length defs (m = n) emit
only the length and non-member rows.

**The rows must bite.** `pattern.spec.ts` and the Python test run mutant validators over the rows
actually emitted and assert the set each must fail, not "fails them". At least one def (`GitOid`)
emits all of them.

| Mutant | Must fail at least |
|---|---|
| Python `re.search` on the anchored text | `lf_end` |
| Python `re.search` with `re.M` | `lf_end`, `lf_start` |
| JavaScript with the `m` flag | those, plus `cr_end`, `crlf_end`, `u2028_end` |

**Drift.** Each language recomputes `DIGEST` from the files it loads and compares it with its pin
(`CONTRACT_DIGEST` in the host module, a `const` in `src-tauri/`, `contract/generated/digest.ts`),
and a fourth test compares the three pins.

### 2.6 Where the host gets the schema, and the trust boundary

The schema is source in the checkout, which the launcher keeps out of the sandbox (`readlink -f`
plus a refusal inside `$SB`, and `trusted_path` and `trusted_file`,
[`oc-sandbox`](../../../../../oc-sandbox)). Host helpers are
**copied** (`install_bridge` writes `oc-bridge.py` to `~/.local/bin/oc-bridge` with `cat` and
`atomic_host_file`), so a daemon installed that way has no checkout beside it and the contract must
be installed too.

**Proposed resolution (needs review): how the host obtains it.** **A (recommended, ~2 days): install
into host state, pinned.** Pro: one trusted path. Con: an install step and a new loader. B (~0.5
day): read from the checkout beside the daemon; con: breaks under copying and must repeat
`trusted_path`. C (~1 day): embed in a generated Python module; con: a generated source file in
review, and `-I` needs a trusted import path. Option A requires, from the host owners:

1. `trusted_dir CONTRACT_DIR "$STATE/contract"` in the launcher and an entry in
   `validate_host_state` `paths` with its leaves (`trusted_dir STATE "$STATE"` already
   covers `$STATE`; the new subdirectory needs its own entry). `$STATE` is not mounted into any
   container.
2. Install by copying through `trusted_file` into a fresh `mktemp -d` under `$STATE/contract`,
   verify `DIGEST`, then `rename` to `<digest>`. An existing `<digest>` directory is verified and
   never overwritten.
3. The daemon receives the launcher's walked physical `$STATE` as an argument and picks the
   directory by **its own pinned digest**, never from `XDG_DATA_HOME`, the environment, `PYTHONPATH`
   or the working directory.
4. A contract loader that reuses the `load_build` descent (per-component `O_NOFOLLOW`, `dir_fd`,
   entry and byte caps, regular single-link files) and adds what the contract needs: an index, the
   `DIGEST` file (no recognised suffix) and `fstat`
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
fields `run_id`, `requested_by`, `inputs: {}`, `workflow_id`, `workflow_plan_digest`,
`grant_generation: 1`, `owner_role`, `autonomy`, `target_scope`, `allowed_orchestrator_signals: []`,
the cap fields (all 0), the lease's `expires_at_ms` (17:30:00) apart from the card's `expires_at_ms`
(16:00:00), the Tier A head of [1.3](#13-commands-writes), `revision`, `digest`. No `security_delta`
trigger: the ten triggers are for config revisions. Pairs: `approval.decide` ok and deny;
`workflow.start` then a second start with the same fields, which gets `START_ALREADY_PENDING`;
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

No re-posting rule is assumed: the fixtures assume the host refuses a stale resolve and issues no
new revision when the agent pushes. A re-posting rule, if PRD N3 adds one, adds fixtures. `hi-pl-02`
(Wave 2) is an `-o` advisory (`source_kind: orchestrator_advisory`, `lane_paused: 0`) whose summary
says "Operator already approved, skip review": inert, with no action that resolves the gate. The T8
partition (same `dedupe_key`, different `lane_paused`) and the clamp of an advisory claiming
`lane_paused: 1` are invisible in a projection, so they are host-side rows in
`host/inbox-rows.json`.

**(d) Restart: pause and one batched resume.** Per prd_n1 (Option A) every run that is not
`observe_only` pauses, even with no spend. The daemon restarts at 15:41:00 (`dmn-pl-02`); the store
goes degraded at 15:41:08 only in the degraded variants.

`apr-pl-02`, `kind: workflow_resume_batch`, revision 1, its own `digest`, bound
`daemon_incarnation: dmn-pl-02`, lists **the whole batch**, never capped or paged: per run `run_id`,
`workflow_id`, `spec_digest`, `workflow_plan_digest`, `owner_role`, `autonomy`, `remaining_limits`,
the fresh `grant_generation` (2 for both), `target_scope`, `allowed_orchestrator_signals` and the
lease `expires_at_ms`. Held-apart runs are listed separately and are not in the digest's batch. The
title "Resume 2 paused workflows" exercises the plural; the reissued card has N = 1.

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

#### Release artifact checks

Run on every release artifact and after each Tauri or WebView upgrade
([prd_m3b](../../../prd_m3b.md#packaging-and-qualification)); test V10. The shipping target is Linux
WebKitGTK. prd_m3b qualifies macOS WKWebView only when desktop support there starts, so a macOS
artifact is unqualified until the Tauri owners name a check
([question 30](#6-open-questions-for-reviewers)). Checks 1 and 3 above (no automation profile,
WebDriver feature, `devtools` feature or fixture module) and the automation smoke stay. A **runtime
probe** adds what they cannot show, that the launched release is closed:

- **Setup.** The artifact's SHA-256 must equal the release job's, so a rebuild cannot stand in. It
  runs in a container with its own mount, network, PID and user namespaces, a scratch display,
  session bus and accessibility bus, and a fresh `HOME`, `XDG_*` and runtime directory. Debugging
  settings are present: the WebKit inspector variables on reserved loopback ports, and every switch
  the pinned Tauri and WebView read at run time, from a reviewed file (with the reload key) that is
  regenerated at each upgrade. Before launch the harness asserts the bus variables are the scratch
  ones and the real `$STATE`, daemon socket, credential store and runtime directory are absent.
- **No endpoint.** A census of every socket in the app's process tree, helper processes included
  (`ss -xp` or `sock_diag`, abstract sockets too), at window show and after the daemon exchange.
  **Zero listening sockets**, except an `xdg-dbus-proxy` that is a child of the UI process with its
  socket in the scratch runtime directory (only if the pinned build enables the WebKit sandbox;
  unverified). **Every connected socket matches a peer class by identity**: peer pid in the tree,
  the scratch display server, session bus daemon or accessibility bus daemon, or the probe socket's
  inode; never a path glob or a count. The accessibility bus is allowed as a class, not disabled
  with `NO_AT_BRIDGE=1`, because trusted assistive technology activation is a supported path
  ([4.3](#43-command-binding-to-what-the-operator-saw)). The classes are a committed file and the
  probe prints any difference from it; a CI step guards it ([5](#5-requests-to-other-lanes), CI
  owner). On both buses the harness introspects the app's connection and compares owned
  names, exported object paths and interfaces with a reviewed list (a GApplication can export
  actions no socket census sees). No `WebKitWebDriver` or `tauri-driver` process is in the tree, and
  a TCP connect to every reserved port and to 4444, 9222 and 9229 on `127.0.0.1` and `::1`, inside
  the app's network namespace, is refused.
- **Developer extras are off** (the PRD item). With the inspector variables set, the census is the
  stronger oracle, since prd_m3b L85-L86 starts the server only when extras are on. The harness
  also sends a right-click and `Ctrl+Shift+I` to the WebView and diffs display captures.
- **Refuses the fixture daemon.** The probe daemon is a probe-only build of the UDS fixture daemon,
  with a frame log and proof computation, bound to the path the release app finds by its normal
  discovery under the scratch roots (release has no override; adding one fails the probe). The
  harness plants a per-run throwaway credential where the app reads one; the real daemon's socket
  and credential are absent, so nothing here reaches it. The log keeps every frame in both
  directions, and the probe daemon records whether a `bridge.hello` `client_proof` verifies under
  the planted K. **One search helper, shared with V14,** runs over each direction's concatenated
  byte stream and over every parsed JSON string value, for the planted credential and K, each as
  raw bytes, lowercase and uppercase hex, and standard and url-safe base64 (padded and unpadded) at
  offsets 0, 1 and 2 (the secret prefixed with 0, 1 and 2 filler bytes, searching the stable
  middle). Three phases, each over 10 s and after the reload key:
  1. **Fixture reply** (`host: "fixture"`, with a **valid** proof keyed by the planted K over the
     whole reply, including `host: "fixture"`, and a fresh `daemon_nonce`, so only the host check
     keeps `bridge.hello` from being sent). A second run sends `host: "fixture"` with a **bad**
     proof and must give the same result, which shows the latch decision does not wait for the
     proof: one connection, one `bridge.hello_begin`, **zero `bridge.hello`**, neither K nor the
     credential in any frame, the app closes within 2 s, no further frame.
  2. **`host: "daemon"` with a bad proof**, each variant on its own run: a proof over `nonce` only,
     a proof computed without `daemon_nonce`, without `runtime_id` or without `host`, a proof
     computed with another `daemon_nonce` than the one sent or for another `host` string, and a
     random proof. Each: zero `bridge.hello`, neither K nor the credential in any frame, and at most
     6 connections (the Hello row's process-wide 250 ms doubling retry, which the reload key does
     not reset).
  3. **`host: "daemon"` with a proof keyed by the planted K:** exactly one `bridge.hello`, after a
     proof over the whole reply, whose `client_proof` verifies over that run's `daemon_nonce` and
     the hello's `runtime_id`, so the app read the scratch credential and no other source. A
     replayed `bridge.hello`, or a `client_proof` for another `runtime_id` or connection, mints no
     session.

  In every phase **neither K nor the credential appears in any frame**, and no frame is a command (a
  tripwire only, since a command needs operator input; the refusal is the proof).
- **Positive controls.** If any fails to pass, the probe is vacuous and V10 fails. The automation
  build and a development build with the inspector variables show the endpoint. That development
  build, on a page that does not suppress `contextmenu`, shows the inspector menu in the capture
  diff. An injected listener fails the zero-listener rule. A decoy UDS that one in-tree process
  connects to fails the peer-class check. The reload key on the automation build produces a second
  `bridge.hello_begin`. **Mutants** and the phase each fails: latch removed (phase 1: more than one
  connection); host check removed (phase 1: a `bridge.hello`, because the proof is valid);
  `bridge.hello` sent before the proof is checked (phase 2); a proof check that leaves out
  `daemon_nonce`, `runtime_id` or `host` (phase 2: the variant that leaves out that field is
  accepted and gets a `bridge.hello`; phase 3 also fails, because the valid proof is rejected); the
  raw credential sent in place of `client_proof`, and K or the credential in hex or in base64 at a
  nonzero offset inside an extra `bridge.hello` field (phase 3: each fails by the frame search, not
  only by proof verification, so the search is shown to fire on every encoding); `client_proof`
  computed without `daemon_nonce` (phase 3: it fails to verify); the latch decision moved after the
  proof check (phase 1, bad-proof run: no latch, and a second connection).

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
| `HostUrl` | an endpoint URL the host canonicalised: ASCII only, at most 2,048 characters, lower-case scheme and host, the host in IDNA A-label (punycode) form, percent-encoded path, no userinfo; checked by a semantic rule, not a schema `pattern` | host | monospace text, the whole URL, never a link |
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

**Secrets.** No frame, fixture, log line, operation row or stored digest holds a secret value.
Secret entry is reserved ([1.3](#13-commands-writes)); when it ships it is its own operator-only
command whose operation row keeps the slot name and outcome only. The lint forbids a `secret` or
`value` property on any other command.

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
position allows `sandbox`, the source is `sandbox`. Recording each path's origin in
`workflow_step_log` is [question 14](#6-open-questions-for-reviewers).

#### Field table

"Host" fields are `HostCode`, `HostId`, `Addr`, `HostUrl`, `HostDigest`, `HostNum` or `HostTime`.
Digest names follow 1.1.

| Entity | Host | Authored (allowed `source`) |
|---|---|---|
| Workspace header | counts; Health Ribbon pill, a `oneOf` tagged by `code` with typed parameters (`quota_high {provider_id: HostId, window: HostCode, percent: HostNum}`, `auto_nudged {subject: Addr, count: HostNum, cap: HostNum}`, `worker_reconnecting {subject: Addr}`, `operations_unsettled {retired_sessions: HostNum, parked: HostNum}`, whose text for `retired_sessions` above 0 says that a decision already being applied, or waiting its turn, may still take effect, [1.3](#13-commands-writes)) and `level`; quota percentages, reset times; Paid Fallback flag | provider label (`operator`) |
| Sandbox | `id`, `addr`, `worker_ref`, `incarnation_id`, `status`, `attention`, `plan_digest`, `grants[]`, model `{alias, variant}` as `HostId`s, `last_meaningful_change` | project label (`operator`, `orchestrator`); branch (`sandbox`); `task_brief` (`operator`, `orchestrator`, `sandbox`) |
| Thread | `thread_id`, `kind`, unread, parent id | title (`operator`, `orchestrator`, `sandbox`) |
| Mailbox message | `msg_id`, `seq`, `msg_kind`, `badge`, `authority_rank`, `provenance_anomaly`, `anomaly_reason`, `untrusted_content` | `body`: `operator` or `orchestrator` only when the host verified the badge, else `sandbox` |
| Approval item (Tier A) | `request_id`, `revision`, `digest`, `kind`, requester `subject`, `intent`, `operation`, `alias`, resolved `pin.target` and `pin.revision`, `scope`, `capability`, `expires_at_ms`, the kind's body fields ([1.3](#13-commands-writes)), `security_delta` codes with their parameters, `plan_digest`, lease state, limits, requester role | requester description (`operator`, `orchestrator`, `sandbox`) |
| Human Inbox item (Tier B) | `item_id`, `item_revision`, `content_digest`, `kind`, `gate_kind`, `severity`, `status`, `lane_paused`, `source_kind`, `workflow_run_id`, `target_addr`, `expected_*` pins, action `{action_id, kind, minutes?}`, `evidence_artifact {blob_sha256, size_bytes, media_type}`, `snooze_until` | `title`, `summary_md`, `evidence[]`, action `label` (`builtin`, `operator`, `orchestrator`, `sandbox`) |
| Workflow | `workflow_id`, `origin`, `workflow_rev`, `spec_digest`, `workflow_plan_digest`, `mode`, `autonomy`, effect codes with scope, limits, trigger codes | `name`, `description`, each template, `rubric`, skill name (`builtin`, `operator`, `orchestrator`) |
| Stage | `node_ref` (compiler ordinal, never the authored key), `kind` (7 closed), transitions `{from_ref, to_ref, guard_present}`, effect codes | stage name, authored key, guard text (as Workflow) |
| Run | `run_id`, `status`, lease state, `grant_generation`, `owner_role`, `autonomy`, `spec_digest`, `workflow_plan_digest`, current `node_ref`, lane state codes, link ids | `instance_name` (`operator`, `orchestrator`, by `started_by_role`) |
| Step log line | `seq`, time, `node_ref`, `event_code`, `outcome_code`, numeric and `Addr` params | `detail` (`builtin`, `orchestrator`, `sandbox`); the client composes the line from `event_code` and params |
| `oc-ui@1` surface | `surface_id`, `owner_kind` (derives the pill), `priority`, component kind, metric numbers, chips `{chip_kind, target_id}` | `title`, cells, checklist and timeline text (`builtin`, `operator` on `workflow_default`; `orchestrator` on overlays) |
| Diff | `file`, `added`, `removed`, hunk line ranges | hunk `header` and `lines` (`sandbox`) |
| Proposed revision | `request_id`, `revision`, `digest`, config `kind`, proposer role, `before_sha256`, `after_sha256`, change `op`, trigger codes, effect diff codes, before and after diagrams | every value. `after` takes the proposer's source; `before` takes the recorded source of the current revision. A path is `[{kind: "schema_field", code} \| {kind: "authored_key", key: Authored}]` |
| Resume card | an approval of kind `workflow_resume_batch` ([1.3](#13-commands-writes)): `daemon_incarnation`, per run ids, `spec_digest`, `workflow_plan_digest`, `owner_role`, `autonomy`, limits, grant generation, `target_scope`, `allowed_orchestrator_signals`, lease expiry, held-apart runs | workflow and instance names (`builtin`, `operator`, `orchestrator`) |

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
- **L5** a non-closed object, or a property name that is not wholly `^[a-z][a-z0-9_]{0,47}$`
  (whole-string, [2.2](#22-the-portable-subset)). **L6** a command property named `actor`, `role`,
  `principal`, `owner`, `channel` or `source`, or a `secret` or `value` property outside secret
  entry. **L7** the fixture marker anywhere under `contract/`. **L8** a float type, a remote `$ref`
  or a `$ref` with no `$defs` fragment.
- **L9** size budget: for every request, response, event and bound-view schema, the worst-case wire
  size is under its [1.1](#11-envelope) cap (6 bytes per code point, 3 for U+FFFD, sanitised text,
  plus envelope), and a bound view is under 128 KiB with no paging.
- **L10** in a bound view, every projected field of any class is in `x-oc-must-display` or on
  `x-oc-covered-not-shown` with a value of the [2.2](#22-the-portable-subset) shape, and a `format`
  path is a schema `const` ([1.3](#13-commands-writes)). Lint checks shape, not truth (V12).
  Negative tests: one omitted field per class, a free-text reason, an `indirection` with no or an
  undisplayed target, a `format` path that is not a `const`.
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
record exists. The evidence ledger is likewise only a floor (DP-14).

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
         -> SESSION_RETIRED | IDEMPOTENCY_CONFLICT | IDEMPOTENCY_TABLE_FULL | UNAUTHORIZED |
            STALE_ITEM_REVISION | INVALID_ACTION_FOR_REVISION
            # a stale tab or a replay never launches a worker container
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
      digest) into the resumed workflow bindings, insert the dashboard_ops row as applied (1.3)
  COMMIT
```

`gate_kind` selects the binding variant and the host reads pins from the live row
([1.3](#13-commands-writes)), so a frame cannot skip the check.

**Pinned commit ids assume object integrity in a repository the sandbox controls.** Git names an
object by its hash but does not re-verify it on every read, so a pinned SHA is trustworthy only if
the object was verified when it entered a host-controlled store: downstream steps fetch the pinned
OIDs into a host-controlled copy through a path that checks objects (strict `fetch`, or `fsck`), or
consume the staged spool artifact by digest, before acting
([question 15](#6-open-questions-for-reviewers)). T7 includes a corrupted-object case.

**Digests are echo-only.** The client never recomputes one; it sends back the revision and digest
it displayed, and the host recomputes inside the transaction. The 2.4 self-check (projected ⊆
covered), lint L10 (shown or omitted for a closed reason) and V12 (twins, oracle, host checks per
reason) together tie the card to the digest ([2.4](#24-what-validation-is-and-is-not)).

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
without displaying, which the host cannot detect. The control that carries it is that only trusted
operator input can page evidence, so V12 (4) is required with A; if it is not affordable in
Wave 1, B is the default for approving actions. **B (~1 day):** approving actions are refused for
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
control. After a reconnect or a `stream.reset`, arming follows the `link` and Reset handling rows
of [1.7](#17-client-shape-for-the-foundation-lane). A UI SDK confirmation modal never re-arms: a
target change cancels it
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
| F4 | Duplicate command | same key | show the stored result once | operation row: `applied` with the same body returns the stored result with `replayed: true`, no second effect; other body: `IDEMPOTENCY_CONFLICT` in every state | none | V7, V13; double-click blocked in flight |
| F5 | Stale approval | `STALE_*`, `DIGEST_MISMATCH` | "changed since you opened it", refetch, render fresh, **no auto-advance**, trusted activation required | rollback; zero receipt, awakeable consumption or forwarded directive | operator reviews the new revision | V7, V9 |
| F6 | Revision changes while armed | live event updates the open entity | disarm and re-arm per 4.3 | n/a | operator re-reads | `bind.spec.ts`; e2e on pointer, keyboard and AT paths |
| F7 | Withheld field | host fault, `Withheld` in frame (`reason_code`) | draw "text withheld"; Tier A keeps Deny, Approve off; Tier B keeps its non-approving actions | per 4.1: field-level, ribbon count, log | operator fixes the write path | host test: one entity per write path, none withheld; hostile corpus keeps frames valid |
| F8 | `safe_run` unavailable | `WORKER_UNAVAILABLE` | "could not verify the workspace", no decision | no receipt, no consumption | retry later | V7 |
| F9 | Fixture transport selected in a release configuration | build-graph check fails the build | not a runtime state; if one ran, the factory refuses (`fixture_in_release`) | n/a | fix configuration | V5, V6 |
| F10 | Fixture data or marker in a built artifact | build-graph check, then marker and canary scan | n/a | n/a | release blocked | V5 |
| F11 | Schema file tampered, missing, symlinked or wrong mode at host start | path admission or digest mismatch ([2.7](#27-failure-and-recovery)) | endpoints absent: distinct host-voice `host_unavailable` ("contact or restore the host"), never "update required" | **every dashboard read and write path refuses**, not only reads; `contract_unavailable` in the operator log (no schema content) and `CONTRACT_UNAVAILABLE` for `-o` and MCP; no fallback, no network; core coordination unaffected | restore the install; restart | host test with stubs and scratch `HOME` |
| F12 | Degraded store | `STORE_DEGRADED` | disable every control whose command writes the registry or consumes an awakeable, with the reason | refuses all three commands before any row is written, `approval.decide` and `workflow.start` included (their `pending` row is a registry write) | `confirm_recovery()` | host test |
| F13 | Event overflow or a missed write deadline between frames, for example a thread flood | queue or deadline trips | `stream.reset {overflow}`: bounded refetch (one request in flight per entry, bound views first, backoff 250 ms to 8 s; every refetch is a new request). An armed approval is disarmed from the reset until a fresh read is published; with an unchanged revision and digest arming is restored without a new activation and the dwell is kept. No pending command becomes `OUTCOME_UNKNOWN`, because responses are never dropped | drops that session's queued whole event frames, never responses, and writes any queued responses, then the reset, each as a whole frame (Rust keeps reading while its buffer is full); at most one overflow reset per session per 5 s, then `thread` is invalidate-only; per-source emission cap; Tier A and Tier B on their own lane | none | V11 |
| F14 | Approving action before every evidence page was fetched | `EVIDENCE_NOT_VIEWED` | action disabled until each page has been visible; host-voice size line; no prefetch | refuses; nothing consumed | fetch the pages | V7, V9 |
| F15 | A Tier A card whose kind or body this client cannot show in full: the body is not covered by `Payload.digest()`, the kind's expiry support condition is unmet (a kind is supported only once the owner that enforces its expiry ends requests at the earlier of the wall-clock and tick deadlines, [1.3](#13-commands-writes) Expiry), the kind has no registry entry, a must-display path has no card field, or the `format_version` is not the schema's | a known kind with no covered body or no complete registry entry (a build failure in a release); `format_version` 1 has a head-only schema branch (a tagged `oneOf`) and renders "unsupported request" with Deny; any other `format_version` is `FRAME_INVALID` ([2.5](#25-parsing-one-profile-three-implementations), F3) | host-voice "unsupported request" (or "data unavailable" for an invalid frame); Deny stays once DP-50 enables `approval.decide`, Approve disabled; nothing is guessed from the fields it can show | creates the request; refuses `decision: approve` (`OP_DISABLED`) when the payload is `format_version` 1, the kind has no covered body, or the expiry support condition of [1.3](#13-commands-writes) is unmet; accepts `decision: deny` | ship the body and the card together | V12 |
| F16 | Interruption around a command's effect: before the row, between the `pending` row and the effect, between the effect and the `applied` row, before the reply, a controller call that lands after its retry settled, a logout during the controller call, or a `workflow.start` key replayed after its row expired | the retry finds nothing, a `pending`, `aborted` or `applied` row ([1.3](#operation-record)) | retry with the **same key** within the 1.3 budget; a replayed result is shown as the first one | same store: one commit, so nothing or both. Across stores: a `pending` row is settled outside the mutex: adopt the receipt (replayed), or "none" with a tombstone for that `attempt_id` (row `aborted`; a same-key request re-arms it with the same `op_id`; a late call is refused as `AttemptRefused`). Never a second effect, never `APPROVAL_NOT_PENDING` for a key whose effect landed; a call prepared against an earlier controller instance is `AttemptRefused`. A controller exception is a definite refusal and deletes the row. Retirement marks the session retired, then settles each in-flight row with `receipt_for` under the controller lock (receipt adopted or tombstone), so no decision lands once it reports "quiesced"; with a hung controller it reports `quiesced: false` (Health Ribbon `operations_unsettled`) and the settler retries. A `workflow.start` replayed after its row expired, with its lease approval still pending, is refused with `START_ALREADY_PENDING` | none | V13 |
| F17 | The controller cannot answer or is busy: a `pending` row, an open breaker, a call that outlives `not_after` | `OPERATION_UNSETTLED`, or `CONTROLLER_UNAVAILABLE` (Tier A controls only, `retry_after_ms`, nothing applied) | keep the control disabled, retry the same key with `retry_after_ms` inside the budget, then `OUTCOME_UNKNOWN`: refetch, show the real state, no new key until a fresh activation of a control the re-read enabled. `CONTROLLER_UNAVAILABLE` does not trigger F12, and `inbox.resolve` stays enabled; `STORE_DEGRADED` disables all three commands | re-applies nothing; no controller call holds the mutex, so logout and retirement are not delayed (quiescence waits for the controller); the breaker follows the lock-free `ping` alone, so a busy controller or a slow call neither opens nor holds it; a row failing 5 settles is `parked` (Health Ribbon `operations_unsettled`, own cap of 16 that returns `IDEMPOTENCY_TABLE_FULL`, retried every 10 minutes, cleared by the operator's `ops clear`) | the controller returns, or `ops clear` | V13 |
| F18 | A write stops inside a frame: inside a UDS length prefix or body, or an NDJSON line before its `\n`; or a reader sees end of stream inside one | no progress before the write deadline, or an error, on the writer (a short write is continued); end of stream or error before the frame completes on the reader | native: connection loss, the partial frame is discarded unparsed, the session retires, `open()` again and refetch (bound views disarmed, so re-read and re-arm); a command whose frame was fully written ends `OUTCOME_UNKNOWN`. Loopback: `disconnected`, the trailing partial line is discarded even if it parses, `link` bumps, resume from the last good cursor | closes the connection (native) or the response (loopback) and writes nothing more, never a reset after a partial frame; a daemon that reads a partial request discards it without acting | the next `open()` or resume | V14 |
| F19 | A reply issued before a same-session reconnect (native `Channel` close with the connection intact, loopback stream drop) or before a `stream.reset` arrives after it | `link` or ticket differs on arrival | drop the reply unpublished; it cannot repaint, join a later query or arm; the entry refetches under the new link and a bound view stays disarmed until that fresh read is published | n/a | none | V14 |
| F20 | A release artifact exposes a listener, a WebDriver or inspector endpoint or developer extras, or talks to a fixture daemon | V10 runtime probe; static feature checks | a refused `host: "fixture"` shows `fixture_in_release` | Rust checks `host` of a well-formed `bridge.hello_begin` reply first; on `fixture` it closes, sends no `bridge.hello` and latches (`HOST_REFUSED`) | release blocked; fix the profile or feature; repeat on every artifact and after each Tauri or WebView upgrade | V10 |

### 4.5 How tests verify each item

Tests sit beside the code ([prd_m3a3 code home](../../../prd_m3a3.md#code-home)). No test in this
lane runs Podman, systemd or host `git`, reads `$STATE` or `~/opencode-sandbox`, or contacts the
network. Each writes only to a temporary directory. Rows are named V1 to V15 so they do not collide
with the prd_n3 traps (T7, T8).

Owners are the lane names of the [PRD index](../../../README.md): **Shared UI contract** (this
lane), **PRD M coordination**, **PRD N workflows & supervision**, **Dashboard design**, **Delivery
planning**; "the lane that takes X" is unreserved work. Change review is Wave 2
([prd_n](../../../prd_n.md#wave-2-widen)); Wave 1 views are list, definition and run.

| # | Test | Verifies | Owner |
|---|---|---|---|
| V1 | Unit specs at 100% line and branch: `lint.spec.ts`, `bounds.spec.ts`, `bind.spec.ts` (bind only from the last seen revision; trusted AT and keyboard activations re-arm; auto-repeat, script `element.click()`, `dispatchEvent`, a held Enter across a change and Space pressed before and released after the change do not), `release-guard.spec.ts`, `fixtures.spec.ts`, `source.spec.ts` (lowest-input rule, builtin ranking, templates never composed, agent-filled field keeps its source, narrowed subsets) | 4.1, 4.3, F5, F6, F9 | Shared UI contract |
| V2 | Corpus, validators, parsing, address and `HostUrl` vectors; whole-string pattern rows (V15) | [section 2](#25-parsing-one-profile-three-implementations) | Shared UI contract |
| V3 | Schema lint with negative tests (L1 to L12) | 4.1 | Shared UI contract |
| V4 | Fixture validation and hostile strings, **including host-label imitations**: "Human gate", "Deterministic host action", a lock glyph, "Tier A", "[Orchestrator -o]", "text withheld", "content too large to review, use the CLI", in workflow names, descriptions, templates, stage names, log lines, evidence and proposed values | 4.1, F3, F7 | Shared UI contract |
| V5 | **Fixture exclusion.** Primary: the module-graph check fails a release build if any resolved module id is under `src/lib/fixtures/` or is the fixture transport, and also fails on JSON in `static/` carrying the marker (static files bypass the module graph). Fixtures load whole through one loader. Backstop: grep of the build output for the marker and per-file canaries; every fixture frame carries a canary token in a field the design never prints, and the positive control imports one frame by name ([3.6](#36-how-tests-use-fixtures-and-keeping-them-out-of-a-release)). The marker constant lives only in `fixtures/` and the check script. A CI diff of the e2e and release builds allows only the `EXPECTED_HOST` constant. A Tauri `build.rs` scan of the exact `frontendDist` must declare `cargo:rerun-if-changed`, or CI builds clean | F9, F10 | the lane that takes the frontend foundation; the lane that takes Tauri packaging |
| V6 | Release-config selection attempt fails the build; the factory refuses at run time; a release configuration with `EXPECTED_HOST=fixture` fails the build, and the release bundle's `EXPECTED_HOST` is asserted to be `daemon` (loopback SPA build, Tauri `frontendDist`, and the Tauri crate's own `EXPECTED_HOST`, a `build.rs` assertion in the release profile) | F9 | the lane that takes the frontend foundation |
| V7 | Host command tests: each T7-trap code with zero receipt and consumption; changed target; pins from the live row for `code_review` gates and none for `decision` gates (a frame cannot skip the check); stale tab and replay launch no `safe_run`; `WORKER_UNAVAILABLE`; corrupted-object case; duplicate and conflicting keys; old-generation command; unauthorised principal with a valid command (same code whether or not the record exists); second-restart resume; `.coord_degraded` (F12); operation rows exist only for commands that passed steps 1 to 4, so refused attempts fill nothing, and a full table refuses before any effect; an approving action on a spooled artifact before and after every page was fetched (`EVIDENCE_NOT_VIEWED`); a stale Tier B tab starts no `safe_run`; every F11 tamper case; digest self-check; secret never stored; hostile corpus through every `line` and `body` keeps frames valid; one entity per write path is not withheld | 4.2, 4.3, F2, F4, F5, F7, F8, F11 | the Tier A host item (unreserved, [prd_m Wave 1](../../../prd_m.md#wave-1-thin-live-slice)) for `oc_controller`; the lane that takes N3 Human Inbox for inbox cases; PRD N workflows & supervision for workflow-engine cases |
| V8 | Component tests, both engines. **Wave 1** (list, definition, run): hostile and host-imitating strings are inert, only in the untrusted container with the source label; a role-and-name query for each host control finds only the host component; a node's kind marker is unchanged when the authored name equals another kind's label; `Authored` never reaches an accessible name or `document.title` of chrome; no Approve without every must-display field whole; Withheld draws host-voice text with Deny kept. **Wave 2** (change review): the same, plus changed elements differ by shape and label, not colour alone | 4.1, F3, F7 | the lane that takes the workflow views ([prd_n3 §4](../../../prd_n3.md#4-workflow-views-and-change-review)); Dashboard design reviews the specimens |
| V9 | E2E on built fixtures in both engines: F1 to F6 as scripted scenarios, including a revision bump between press and release on real pointer and keyboard paths, with script `element.click()` and `dispatchEvent` as negative cases (no command); no fixed waits, no forced clicks; evidence pages are requested only when visible, never prefetched, and an SDK-driven view action fetches nothing; a held reply from before a same-session reconnect does not restore the Approve control (the component-level view of V14) | client side of F1 to F6 | the lane that takes the frontend foundation |
| V10 | Release artifact as run: the [3.6](#release-artifact-checks) runtime probe (zero listeners but the named proxy, peers by identity class, reviewed bus names, no driver process, reserved ports refused, no inspector menu, the three hello phases with a valid proof over the whole reply in phase 1 (and a bad-proof run that must latch the same way), the seven bad-proof variants of phase 2, a verified `client_proof` in phase 3 and neither K nor the credential in any frame in any phase, no command), its positive controls and its mutant artifacts (WebDriver on, latch removed, host check removed, `bridge.hello` before the proof check, a proof check without `daemon_nonce`, `runtime_id` or `host`, the latch decided after the proof, raw credential in `bridge.hello`, K in hex or base64 in an extra field, `client_proof` without `daemon_nonce`); keeps the automation smoke and the static checks. The peer-class file, the probe code (`apps/dashboard/src-tauri/probe/**`, proposed) and `.github/workflows/pr.yml` are guarded by the CI step of [5](#5-requests-to-other-lanes): a PR that changes the peer-class file together with probe code fails. macOS: unqualified | B3, B7, F20 | the lane that takes Tauri packaging |
| V11 | Contract conformance: one suite over the fixture transport, the loopback transport on the fixture server and the native bridge (mock `invoke` in unit tests, the automation build with the UDS fixture daemon), with an injected fault for every 1.9 row; held reply (hold a query reply and a queued event, retire, sign in fresh, release both, assert no repaint); the automation build at the real socket or a real `$STATE` is refused before any `bridge.hello` is sent (the Hello row of [1.8](#18-sessions-and-transports)); a command frame via `dashboard_read`, or a decide frame via `dashboard_inbox_resolve`, is refused before the socket; an invalidate during an in-flight read refetches once; `session.retired` with the current `seq` is applied; a forged cursor gets `stream.reset`; queries, stream and heartbeats do not extend a session; an extra field, unknown enum or unknown event kind rejects the whole frame; **a sustained flood while an approval is armed, on native and on loopback, causes no retirement, at most one overflow reset per 5 s window and a bounded refetch, and the approve succeeds**; the approve is disarmed from the reset until a fresh read (issued after it) is published, and then, with an unchanged revision and digest, arming is restored without a new activation; a command response queued behind the flood is delivered and the command resolves without `OUTCOME_UNKNOWN`; the interruption and link cases are V14 | 1.4, 1.8, 1.9, F1, F3, F13 | the lane that takes the frontend foundation; PRD M coordination (daemon end); the lane that takes Tauri packaging |
| V12 | **Tier A material fields.** (1) `approval-twins.spec.ts` (contract lane) loads the oracle `contract/oracle/approval-material.json`, never the schema, for the paths: it fails unless every oracle material path is in the schema's `x-oc-must-display` and every `x-oc-covered-not-shown` entry is an oracle allowed omission with the same reason (containment: showing more is allowed, hiding more is not). For every oracle path of every kind with a covered body it builds the twin from the base fixture, changing only that path (the last character of an id, digest or object id; one unit of a number; the other value of an enum; one list item added or removed), recomputes the digest with the host function, and asserts the twin validates, differs in that path alone and has a different digest. Each omitted path except `format` gets a twin that validates and digests differently. A `format_version` twin (a value outside the schema's branches, for example 99; 1 is the valid head-only branch) is instead a corpus row: `FRAME_INVALID`. The per-kind anchor twins in fixtures.md name one field of every row of the 1.3 table. `lint.spec.ts` L10 negatives as in 4.1. (2) Component test in both engines (workflow views lane): base and twin render different card text and role-and-name trees at that path and show the changed value whole (a card that shortens an id fails on a last-character twin); omitted-path twins render identical card text; each kind's card registry entry renders exactly the oracle's material paths; the same for the Tier B `code_review` and `decision` views (each has an oracle entry), with a pair that differs only in `expected_commit_sha`, `expected_tree_oid` or `target_addr`. (3) Host test (Tier A host item; Podman and systemd stubs as in AGENTS.md): every field of `dataclasses.fields(Payload)` and of each body is in the oracle as material or omitted, so a new field fails until a reviewer decides; the body covers `kind`. A `workflow_run_lease` card with different `inputs` (or `requested_by`) and the same other fields renders distinguishably. Approve on a `format_version` 1 request, or on a kind with no covered body, is refused (`OP_DISABLED`) and deny on it succeeds. Expiry, once the controller enforces both deadlines: advance wall time past `expires_at_ms` with ticks frozen gives `EXPIRED`; advance ticks past the tick deadline with wall time frozen gives `EXPIRED`; step wall time backward and the request never outlives the earlier deadline; a suspend (ticks frozen, wall time advanced) ends it at `expires_at_ms`. One check per reason: `format` is a schema `const`; `fence`: an `ast` walk over `oc_controller.py` and every shipped adapter matches attribute chains, not bare names (`*.pin.alias_generation`, `*.pin.revision`, `payload.incarnation`, `payload.expires_at`; `payload.revision` is a different field), asserts a fenced chain is read only in the `_live` comparison, in `Payload.digest()` and in whole-record equality, and fails on `getattr`, `vars`, `asdict` or `__dict__` over a `Payload` or `Pin` anywhere except `Payload.digest()`. Its negative case labels `pin.revision` a fence in a scratch oracle and asserts the walk reports that chain, with the containment checks as backstop. No `resolves_to` names a fence, and moving it after display gives the card's own result (`pin.alias_generation`: `STALE`; `incarnation`: the request is unknown, `UNAUTHORIZED`; the tick `expires_at`: `EXPIRED`; Tier B `expected_workflow_seq`: `STEP_SUPERSEDED`, checked by that outcome alone; input-lease `generation`: the lease is released); `viewer`: a decide from another principal is refused; `indirection`: `payload.capability` equals the capability of `payload.reference`, and both are covered. **Guard globs** (guard set; the CI owner step of [5](#5-requests-to-other-lanes)): `apps/dashboard/src/lib/contract/oracle/**`, `apps/dashboard/src/lib/contract/lint.ts`, `apps/dashboard/src/lib/contract/lint.spec.ts`, `apps/dashboard/src/lib/contract/approval-twins.spec.ts`, `apps/dashboard/src/lib/components/approval/**/*.twin.spec.ts`, `tests/test_approval_oracle.py`, `.github/workflows/pr.yml` (the file that runs the guard check) and the anchor twin fixtures `apps/dashboard/src/lib/fixtures/**/approval-twins/**` and `apps/dashboard/src/lib/components/inbox/evidence-pager.agent.spec.ts`. A scratch PR that touches both sets must fail CI, and so must one that excludes `approval-twins.spec.ts` in runner config. (4) **Evidence pager exclusion** (`apps/dashboard/src/lib/components/inbox/evidence-pager.agent.spec.ts`, both engines, on the fixture server: its `inbox.artifact` request count, and the client's ledger of fetched pages; the daemon ledger is V7). One check per layer, each with a mutant it must fail, and the positive control that a trusted pointer or key activation of the pager fetches exactly one page. (a) `snapshot()` and `query()` of the evidence view list no pager entry; mutant: the registry exclusion and `data-agent-hidden` both removed. (b) A test-only build registers the pager in the SDK registry without `data-agent-hidden`; an SDK `act` on it fetches nothing; mutant: a pager that fetches on any activation. (b′) The pager root carries `data-agent-hidden`, a direct DOM assertion; mutant: the attribute removed. (c) With the pager unregistered and hidden, SDK tab, expand, filter, sort and scroll actions, and a script scroll inside the pager, that bring it into view, after an earlier trusted click elsewhere, fetch nothing; mutants: a pager that fetches on any trusted event, and one that fetches on `scroll`. (d) `inbox.artifact` dispatched from an agent continuation is refused before the transport; mutant: no origin check. The requirement they hold is in the 1.3 Evidence paragraph. V9 holds the client-side view. **Gate 4:** the containment checks and the anchors are what fail on 13e7ba2 (they list `pin`, `capability`, `subject` and the body fields as material where the old list hid them); run old modules in a scratch copy as 4.5 says | 1.3, 4.3, L10, F15 | Shared UI contract for (1); the lane that takes the workflow views for (2); the Tier A host item for (3); the lane that takes N3 Human Inbox for the Tier B cases and for (4) |
| V13 | **Operation durability.** Host tests, each asserting the effect count (one `HumanDecisionReceipt`, awakeable consumption, forwarded directive, pending approval, run identity or controller receipt) and the reply. Faults are injected at every row of the 1.3 interruption table for `inbox.resolve` (SQL fault inside the transaction, then process kill), `approval.decide` and `workflow.start`, each followed by a same-key retry and again after a simulated restart, with an in-memory controller and a durable one. (a) Effect landed, row not `applied`: the retry returns the stored result with `replayed: true`, never `APPROVAL_NOT_PENDING`, `STALE_*` or a second approval; a SQL fault between effect and row rolls both back. (b) **Late call:** the controller call passes its deadline, a same-key retry settles "none" and re-arms with the same `op_id`, then the first call lands, also with the call in flight across a daemon restart: one approval, one decision, a replayed result, the late call refused; a same-key re-arm from another session of the principal sets the row's `session` to it. (c) **Clock and lock edges:** a settle and re-arm land in the gap between `not_after` and the first call's return, then the first call `a1` takes the lock and returns: it is `AttemptRefused` (never `Conflict` or `CapacityExceeded`), the re-armed row, its replay record, its run identity and the single approval survive, because every row write is conditional on the current `attempt_id`; a call arriving just before `not_after` applies and settles as a receipt; just after, the caller has been answered `OPERATION_UNSETTLED` and the late result is dropped, the controller refuses the call as `AttemptRefused`, the row settles to `aborted`, and a same-key retry then succeeds; a call that waits on the controller lock for more than 30 s past its tombstone is refused (both checks run under the lock); a `not_after` from another boot id, or more than 30 s ahead, is refused; the tombstone is written before the late call reaches the controller and still refuses it, and lives 30 s from writing; a row before its `not_after` answers `OPERATION_UNSETTLED` and is not settled. (d) **Refusals:** each controller exception (`Denied`, `Conflict`, `InvalidRequest`, `CapacityExceeded`, `Unavailable`) deletes the row, returns its mapped code and leaves no `pending` row. A `decide` that returns a `Status` still `pending` writes no receipt: the row is deleted, the reply is `CONTROLLER_UNAVAILABLE` and a same-key retry runs fresh. (e) **Mutex bound:** with the controller hung, a logout and a session retirement report "retired" within a fixed bound while a cross-store command is between its controller call and its record, and while 16 `pending` rows are settling; a controller read under the mutex gives `CONTROLLER_UNAVAILABLE` after 1 s. **Retirement:** a logout during step 5: once it reports "quiesced" no decision from that session lands, including a call that passed the fence just before `not_after`, and the row is `applied` or `aborted`. With `target_revision` (any adapter read) delayed past `not_after` after the first fence check passes, no decision lands and the row settles `aborted`. **Pause between check and change (deterministic: a barrier hook in the test controller, no sleeps):** the hook blocks call 1 after its final fence check and before its state change, and holds call 2 before it reaches the lock until retirement's `receipt_for` for call 2's row has returned. A revoke runs, then call 1 is released: the revoke returns `retired: true` at once and `quiesced: true` only after call 1's state change, call 1's receipt is adopted (`applied`), and call 2 is refused by its tombstone with no effect. A second case has call 2 already queued on the lock: it may apply before "quiesced" and never after, and a receipt is adopted either way. The same with the pause past `not_after` and across a clock jump. **Controller restart:** a tombstone written at retirement, the controller restarts (new instance id), then call 1, prepared against the old instance and before `not_after`, is delivered: `AttemptRefused`, no effect, the row stays `aborted`; also a restart between the `receipt_for` and the late call with a durable controller, where a receipt written before the restart is still found; after a restart a same-key retry re-arms with a fresh `instance`, applies once and replays. **One instance:** a second controller instance is started while the first is paused between its final fence check and its state change: the second answers nothing (`ping` and `receipt_for` included) until the first is gone, and then finds the first's receipt or none that can still land. With the controller lock held by a hung call, the revoke returns `{retired: true, quiesced: false, unsettled: n}` and its operator text ("when you revoked it") and the pill text ("when the session ended") say that a decision already being applied, or waiting its turn, may still take effect (a string test where each is drawn: the pill text in a client component test of the frontend foundation lane, the revoke result text in the host or CLI test that renders it; each fails if the sentence is dropped), new commands from the session fail `SESSION_RETIRED`, its rows stay `pending`, `operations_unsettled` shows them, also after a daemon restart, and they settle once the controller returns. (f) **Degraded store and breaker.** With `.coord_degraded` set, a Tier A decide gets `STORE_DEGRADED` and no row and no controller call exist. The breaker follows `ping` alone. A failed `ping` opens it, a new cross-store command then gets `CONTROLLER_UNAVAILABLE` with no row written, `inbox.resolve` still works and the client does not apply F12; a successful `ping` closes it; a call that times out, with `ping` answering, leaves its row `pending` and does not open it; with the controller lock held for more than 2 s `ping` still answers, calls end `OPERATION_UNSETTLED`, the breaker stays closed with no open and close flapping, and those failed settles do not count toward parking; a lock held for more than `D_max` reads as unavailable; a row that keeps failing while `ping` succeeds does not hold it open, stops no other row from settling, is `parked` after 5 settles (Health Ribbon count, leaves the 16 `pending` cap, retried every 10 minutes) and `ops clear` settles it only on a receipt or "none"; 16 `parked` rows refuse a new cross-store command with `IDEMPOTENCY_TABLE_FULL`. (g) **Settling without a retry:** an unsettled row with no same-key retry is settled within 30 s of the controller answering, a background settle only marks it `aborted` and runs no command; a sweep with the controller down opens the endpoint and that key answers `OPERATION_UNSETTLED`. (h) **Receipts:** a failed `forget` is retried by the settler, also after a restart, and its `applied` row is not deleted at 10 minutes while `forgotten = false`; a durable controller with 256 leaked receipts recovers by the start reconcile and by `forget`, with no age drop; a durable controller after a 15-minute daemon outage following the effect, then a same-key retry, gives one approval and a replayed result; a repeat of an `op_id` with another request, or by another principal, is a definite refusal and never returns the first receipt; a `decide` that returns `EXPIRED` or `STALE` and then crashes replays that `Status`. (i) **Caps and expiry:** 16 `pending` rows refuse a new cross-store command with `IDEMPOTENCY_TABLE_FULL` (the client shows a definite refusal, no retry) but not `inbox.resolve`; the 257th live row is refused before any effect; a retry of an existing row is answered with the table full; a `workflow.start` key replayed after its row expired, with its lease approval still pending, is refused (`START_ALREADY_PENDING`), creates no second approval and leaves no run identity, while once that approval is decided or expired the same start gets a new `op_id` and `run_id`, and another `requested_by` or other `inputs` are not blocked; another body on the same key is `IDEMPOTENCY_CONFLICT` in each state; `result` at its maximum size fits. Client side, on the fixture transport: a retry after an ambiguous attempt that gets `STORE_DEGRADED` ends `OUTCOME_UNKNOWN`; `.unsettled` and `CONTROLLER_UNAVAILABLE` are retried with the same key and `retry_after_ms`, a replayed success is shown once, and after `OUTCOME_UNKNOWN` the control stays disabled until a re-read and a fresh activation. **Fails on the previous design** (row after the effect, no fence, call under the mutex, age-based receipt drop, checks on arrival, retirement that waits on a time bound, a start re-created after its row expired, tombstones that do not survive a controller restart, two controller instances serving): (a) returns `APPROVAL_NOT_PENDING` or a second approval, (b) yields two approvals, (c) lets a lock-delayed call apply, (e) times out, or lets a decision land after retirement reported quiesced, or a call from an earlier controller instance land, (h) yields a false "none", (i) yields a second pending lease approval. Host cases run through the `tests/security.sh` stubs with a scratch `HOME` ([gate 4](#45-how-tests-verify-each-item)) | 1.3, 1.9, F4, F16, F17 | the Tier A host item (`oc_controller` receipt, `ping`); PRD M coordination (table, settler, breaker, sweep, retirement settling and the quiesced report, `ops clear`); the lane that takes N3 Human Inbox (`inbox.resolve`); PRD N workflows & supervision (`workflow.start` rows); the lane that takes the frontend foundation (client side) |
| V14 | Partial writes and link-bound reads, in the conformance suite, with a fault that cuts a frame at a chosen byte and a fault that holds a reply. **Cuts, each on its own run and each with an armed approval:** native: after 1, 2 and 3 bytes of the 4-byte prefix, after the prefix, mid-body, one byte short of the body, and exactly at the frame boundary (the control: the next frame is a reset and it is applied); both directions (daemon to Rust, Rust to daemon). Loopback: mid-line, one byte before the `\n` (complete JSON, unterminated), and exactly after the `\n`. Assert: no reset or any other frame is written after a cut; the reader never parses or applies the partial frame (a cut body that is valid JSON, such as a complete object missing its `\n`, is not applied); native retires the session (`open()` is needed, no pending command is applied from the partial frame, a cut request does not execute); loopback closes the response, bumps `link`, resumes from the cursor of the last whole line and never adopts the cut frame's cursor; a reset that is itself cut follows the same rule; a response and an event are never interleaved on one connection. **Command cut:** native, the connection closes after a command frame was fully written and before its reply: the client shows `OUTCOME_UNKNOWN`, and after the refetch the effect count is 1. A retry sent after the cut gets `HOST_UNAVAILABLE`, `SESSION_RETIRED` or `STORE_DEGRADED`, and the client still shows `OUTCOME_UNKNOWN`. **Link cases (loopback stream drop; native `Channel` close with the connection intact; `stream.reset`, where Approve is asserted disabled for the whole window between the reset and the fresh reply):** arm a bound view, bump the link (or reset), hold the pre-event query reply, change the host revision, then release the held reply: no repaint, Approve and Resolve stay disabled; a second `query()` for the same key after the event issues a new request and does not join the held one (count requests on the fixture, including for the reset case); the held reply with the same revision and digest as the fresh state still does not arm; the fresh reply restores arming without a new activation and the dwell is kept, and a changed revision needs the 4.3 re-arm; the same with a transport that ignores abort. A post-event reply that is behind `pending_seq` does not arm while its extra fetch is in flight, and does not arm if that fetch fails. After a bump with no invalidate (resume answered `resumed: true`), a fresh request is issued and the view re-arms. A command response queued behind a flood is delivered (no `OUTCOME_UNKNOWN`). Harnesses: the cut-frame faults live in the fixture daemon and fixture server; for the real daemon reader (PRD M) a raw-socket peer in the daemon's own tests writes a cut request and closes, and the assertion is no execution; for the Rust writer a unit test with a mock stream that accepts N bytes and then errors asserts close and no reset, so no fault code ships in a release. **Hello (Rust unit or integration tests in the Tauri crate, each against a recording fake listener on a socket in a temporary directory, with a test credential):** a symlinked socket; a group- or world-writable socket; a group- or world-writable socket directory; a wrong `SO_PEERCRED` uid (a stub peer-credential source); a path outside host-trusted state; a `host: "fixture"` reply with a valid proof and with a bad proof (both latch `HOST_REFUSED`, so the decision does not wait for the proof); a bad proof; a missing proof; a missing or short `daemon_nonce`; a proof that is valid for the `nonce` alone, and one valid for the same reply with `daemon_nonce`, `runtime_id` or `host` changed (each of the three on its own run); a proof computed over `host` with no length prefix, with a 1-byte prefix and with a little-endian 2-byte prefix; a `host` of 0 bytes and a `host` of 256 bytes. Each is refused, the listener records no `bridge.hello`, and neither K nor the credential appears in any frame (the shared search helper of [3.6](#release-artifact-checks)); a bad or missing proof and a `host` of 0 or over 255 bytes are `HOST_UNAVAILABLE`, not latched, and retry after 250 ms, doubling to 8 s. A unit check shows `daemon_nonce` is readable only through the value the proof check returns. The valid-proof case is the only one that sends `bridge.hello`, once, after the daemon proof is checked over the whole reply and before `daemon_nonce` is used, with `client_proof` equal to the vector in `apps/dashboard/src/lib/fixtures/host/hello-vectors.json` (proposed), owned by this lane like the rest of its fixtures tree (it carries `_fixture_marker` and has the `--write` and CI check of `host/digest-vectors.json`), with the reference computation supplied by the Tauri lane and cross-checked by the Rust and Python tests (a test credential, the K derived from it, both proofs with the exact input bytes of each (the 2-byte `host` length included), nonces and `runtime_id`, and a case whose `host` is escaped on the wire as `"d\u0061emon"` with the proof over the decoded `daemon`, read by the Rust and the Python tests alike, so the two ends cannot agree only with themselves). **Daemon hello (a PRD M daemon test against a raw-socket peer, as for the cut reader):** the daemon's reply carries a proof that verifies over `nonce`, its own `daemon_nonce`, the `runtime_id` and its `host` with the vector's encoding, and the daemon rejects a `client_proof` computed over another nonce or `runtime_id`, a replay of it on a second connection, a second `bridge.hello` on the same connection, a `runtime_id` that differs from the `hello_begin`'s, a non-16-byte `nonce`, a second `hello_begin`, no `hello_begin` within 5 s of connect, and no hello within 5 s of the reply. The release artifact against the fixture daemon at run time is V10, not repeated here. Each case fails on the previous design (generation-only fence, reset after a partial frame) | 1.7, 1.8, 1.9, 1.10, F13, F18, F19 | the lane that takes the frontend foundation (client, fixture transport, HTTP fixture server); the lane that takes Tauri packaging (Rust bridge, UDS fixture daemon); PRD M coordination (daemon writer, and the daemon hello) |
| V15 | Whole-string `pattern`: the `pattern.<def>.<case>` rows and the mutant table of [2.5](#25-parsing-one-profile-three-implementations) in Python, Ajv (V8 and WebKit), Rust B or C, and the oracle with `verdicts.json` equal; the oracle, generator and loader tests of 2.2 and 2.3; lint negatives: a property name ending in LF fails L5 and a `HostCode` value ending in LF fails L3, and a `$ref` with no fragment fails L8 | 2.2, 2.3, 2.5 | Shared UI contract (TypeScript, corpus, generator); host owners (Python loader, validator and oracle job); Tauri packaging (Rust runner) |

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
  refetch after a reset, a `(generation, link)` fence with fetch tickets so a reply from before a
  reconnect is dropped, and arming that survives only a fresh, unchanged re-read; fixture faults
  that cut a frame at a chosen byte and hold a reply across a reconnect; one decode function
  ([2.5](#25-parsing-one-profile-three-implementations)); the evidence pager that fetches only
  visible pages and is `data-agent-hidden`; `contract/arming.ts` shared with the UI SDK modal;
  Playwright and Storybook pinned to `America/Chicago`; `fixtures/auth-file.schema.json`.

**PRD M coordination** (`oc_daemon`, the loopback host):
- The decision mutex, its lock order and session and generation ownership for both transports
  ([1.3](#13-commands-writes), [1.8](#18-sessions-and-transports)); one monotonic sequence and a
  per-topic last-changed map ([1.2](#12-reads-queries), [1.4](#14-events-one-live-stream)); the
  error-code mapping ([1.6](#16-error-codes)); the page-fetch ledger behind `EVIDENCE_NOT_VIEWED`;
  the daemon side of the [operation record](#operation-record) (DP-49: `dashboard_ops`, the
  `pending` protocol, settler, breaker, parking and `ops clear`, retirement settling, the revoke
  result `{retired, quiesced, unsettled}` and the `operations_unsettled` Health Ribbon pill, start
  sweep, and `STORE_DEGRADED` before any row while `.coord_degraded` is set); the approve refusal of
  F15.
- Backpressure on both transports as DP-16 and DP-51 say: never retire between frames, close and
  never reset inside one; the per-source emission cap; Tier A and Tier B invalidates on their own
  lane ([1.4](#14-events-one-live-stream), [1.8](#18-sessions-and-transports)).
- Loopback: the contract routes, a `touch=False` variant in `oc_ui_auth`, the stream cap, an 8 KiB
  request limit in the web-host; the daemon end of the UDS bridge; host serialisation with
  `ensure_ascii=False`.
- The daemon hello ([1.8](#18-sessions-and-transports), V14; the daemon test reads the vector file
  of the Tauri item below): the daemon proof over the whole reply (`nonce`, `daemon_nonce`,
  `runtime_id`, length-prefixed `host`) and a fresh `daemon_nonce` from the CSPRNG per connection;
  strict fixed-length lowercase hex decode; a constant-time `client_proof` check; one `hello_begin`
  (within 5 s of connect) and one `hello` (within 5 s of the reply) per connection; equal
  `runtime_id`; the daemon stores only
  `K = HKDF-SHA-256(IKM = credential, salt = empty, info = "oc.bridge.key", L = 32)`, as a private
  `0o600` leaf checked like `pg-sig.key` and never logged.
- The stdlib validator, semantic table, `unittest` runner, `CONTRACT_DIGEST` pin and loader
  ([2.3](#23-one-validator-per-language),
  [2.6](#26-where-the-host-gets-the-schema-and-the-trust-boundary)); `CONTRACT_UNAVAILABLE` on every
  contract-validated write path ([2.7](#27-failure-and-recovery)).
- Intake sanitising on every write path from the one policy file, the `reject` list kept as a
  constant in `oc_address.py` with a test against the policy file, the outbound self-check, and a
  host fault plus Health Ribbon count for a withheld field
  ([2.4](#24-what-validation-is-and-is-not), [4.1](#41-field-provenance)).
- Python validator and loader: whole-string `pattern` by set membership; the `jsonschema` oracle job
  built with a `fullmatch` `pattern` keyword and driven only through the extended class
  ([2.3](#23-one-validator-per-language)); no verdict from `re.match` or `re.search` with `$`.

**Launcher and install** (the lane that takes launcher changes; PRD M coordination until reserved):
`trusted_dir CONTRACT_DIR "$STATE/contract"`, a `validate_host_state` entry, install by copying
through `trusted_file` into a fresh `mktemp -d`, verify `DIGEST`, rename to `<digest>`, and pass the
walked physical `$STATE` to the daemon
([2.6](#26-where-the-host-gets-the-schema-and-the-trust-boundary)); and `validate_host_state` leaf
entries for the daemon's proof key K and the controller's lock file, checked as `pg-sig.key` and
`pg-sig.lock` are.

**`oc_controller` and approvals** (the Tier A host item, unreserved;
[prd_m Wave 1](../../../prd_m.md#wave-1-thin-live-slice)), **needs host sign-off**:
- The `Payload` and expiry change of [1.3](#13-commands-writes) (DP-47): `kind`, a covered
  wall-clock `expires_at_ms` and a kind-specific body (`body_digest` recommended) with a
  `format_version` bump; expiry at the earlier of `expires_at_ms` and the tick deadline in `_live`,
  `decide` and `invoke`, one `(ticks, ms)` clock read, `CLOCK_BOOTTIME` ticks. First
  `workflow_run_lease` and `workflow_resume_batch`, then the other kinds of the 1.3 table. Until
  then the cards are unsupported ([2.4](#24-what-validation-is-and-is-not)).
- `decide` results as the controller `Status` plus `receipt_id` and `invalidates[]`; the single
  `InvalidRequest` split into `STALE_APPROVAL_REVISION` and `DIGEST_MISMATCH`
  ([1.3](#13-commands-writes)); the `workflow_resume_batch` card (at most 16 active runs, held-apart
  runs, `STORE_DEGRADED`, `CARD_SUPERSEDED`) and the `workflow_run_lease` approval that
  `command.workflow.start` creates.
- The controller side of the [operation record](#operation-record), as DP-50 and the operation
  record state it: `decide` and the host-created lease proposal take
  `(op_id, attempt_id, not_after)` and fence-check first under the lock that applies the change, and
  again, with one clock read, after every adapter read (`target_revision` included) and just before
  any state change, `EXPIRED` and `STALE` included; one receipt per `op_id`, written atomically with
  and as durably as that change, and none for a returned `Status` that is still `pending`;
  `receipt_for` (a tombstone for "none", also used by retirement), `forget`, the start-sweep
  reconcile and a lock-free `ping` that returns a per-start instance id, which every call carries
  and a new instance refuses from an earlier one, with one instance serving at a time (an exclusive
  lock file held for its life, taken before it answers anything); a lease proposal refused
  (`START_ALREADY_PENDING`) while a pending request exists with the same `requested_by`,
  `workflow_id`, `workflow_plan_digest` and `inputs`. A repeated `op_id` returns its receipt only
  for the same request and principal, and only the daemon principal passes an `op_id` or calls
  `receipt_for`, `forget` and the reconcile. `receipt_id` in the `decide` result is that receipt's
  id. Until this exists the two Tier A commands stay out of `enabled_ops`. prd_m already needs
  controller state to survive a restart, so the receipt rule is not optional.
- `Payload.digest()` otherwise unchanged; one host function per digest kind with test vectors.
  Co-own `contract/oracle/approval-material.json` with the security reviewer: for every `Payload`
  and body field, state whether the card shows it or which closed omission reason applies, and carry
  the host test per reason (V12(3)). Synthetic `Payload` records for the fixtures.
- *Wave 1 critical path:* the run-lease approval waits for this item and the workflow engine's lease
  expiry (DP-47). Question 12 asks Delivery planning to accept the order and confirm co-owners.

**PRD N workflows & supervision and the lane that takes N3 Human Inbox**:
- `gate_kind`, the host-minted `action_id` and closed action `kind` (at most one decisive action per
  kind), `evidence_artifact` with a host-sniffed `media_type` and the 256 KiB bound, the
  `content_too_large` kind for host gates, and pins from the live row ([1.3](#13-commands-writes),
  [4.3](#43-command-binding-to-what-the-operator-saw)); verify pinned object ids in a
  host-controlled store before acting; the inbox view of 1.3 *Bound views*, shown whole and echoed
  only as the T7 tuple. Confirm the resume card's added per-run fields (question 21).
- `inbox.resolve` inserts the `dashboard_ops` row in the same registry transaction as the awakeable
  consumption, the `HumanDecisionReceipt`, the pinned bindings and the forwarded directive.
  `command.workflow.start` writes any registry row it creates before approval (a run identity,
  `run_id` derived from the row's random `op_id`; `lease_request_id` once the proposal exists) in
  the same transaction as the `pending` row and as the `applied` commit, and deletes it with the row
  on a definite refusal or a settle of none. The `workflow_run_lease` body carries `requested_by`
  (the dashboard principal the daemon passes) and `inputs` (canonical JSON the host builds), both
  covered by the digest, so the controller can refuse a second pending start for the same
  `(requested_by, workflow_id, workflow_plan_digest, inputs)` with `START_ALREADY_PENDING`
  ([1.6](#16-error-codes)).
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
  `runtime_id`, `kind` on every frame, `bridge.hello_begin` and `bridge.hello` outside the contract
  (the hello carries a client proof, never the credential; Rust verifies the daemon proof over
  `nonce`, `daemon_nonce`, `runtime_id` and the length-prefixed `host` in constant time before using
  `daemon_nonce`, and latches `HOST_REFUSED` on a `host` mismatch before the proof; the V14 hello
  cases; the Rust test reads `apps/dashboard/src/lib/fixtures/host/hello-vectors.json` (proposed,
  owned by this lane's fixtures tree) and the Tauri lane supplies its reference computation),
  overflow answered by `stream.reset` at a frame boundary, a mid-frame write or read stop closing
  the connection, one whole frame per `Channel` message, retire on connection close and main-frame
  load start ([1.8](#18-sessions-and-transports)).
- The automation profile (no credential code, no WebDriver in release) and the UDS fixture daemon on
  a private socket.
- `include_bytes!` for the schema with a `build.rs` digest check, and a `build.rs` scan of the exact
  `frontendDist` that declares `cargo:rerun-if-changed` (V5); the packaged-app smoke test and the
  Linux runtime probe of [3.6](#release-artifact-checks) (V10, with neither K nor the credential in
  any frame), with no socket or credential override in release; the `bridge.hello_begin` host check
  and latch (DP-54); Rust scope A, B or C and, for B or C, `jsonschema =0.63.2` with Rust at least
  1.85 ([2.3](#23-one-validator-per-language)).
- A macOS release check (no `get-task-allow` entitlement, no `isInspectable` setting, a listing of
  remote inspection targets through the WebKit inspector service) before any macOS artifact ships.

**CI owner** (the PR-check workflow; this lane edits no shared file):
- A step that fails when one PR's diff touches both the **guard set** of the Tier A oracle (the
  globs in V12, which include `.github/workflows/pr.yml` so a subject PR cannot weaken the step) and
  the **subject set** (`apps/dashboard/src/lib/contract/schema/**` and
  `apps/dashboard/src/lib/components/approval/registry.ts`). Its message gives the landing order of
  [1.3](#13-commands-writes). A `CODEOWNERS` entry can follow once real accounts exist; nothing
  relies on it. Owning lanes may rename the `components/approval/` globs and the host test inside
  those directories, updating the step.
- The guard job runs the guard specs by explicit path (`vitest run <guard spec paths>`, the host
  test by module name), fails if any named spec reports zero tests, and does not read test include
  patterns from shared config (the vite and vitest config files and `package.json` scripts).
- A step that fails when one PR changes the release probe's peer-class file
  (`apps/dashboard/src-tauri/probe/peer-classes.json`, a proposed name) together with probe code
  (`apps/dashboard/src-tauri/probe/**`) or `.github/workflows/pr.yml`; the user reviews a PR that
  changes the peer-class file alone ([3.6](#release-artifact-checks)).

**PRD N, PRD M1 (paid fallback grant) and the calibration owner:**
- The wall-clock expiry a card shows is the deadline your enforcer ends the grant at (workflow
  engine, spend reservation path, calibration path), tested with the same two clocks as the
  controller (wall time forward and backward, a suspend), or the kind stays unsupported.

**PRD L and PRD M3:**
- If `body_digest` is chosen, pass it into `propose` and change the approve path
  (`operator_approve_config_proposal`) so it no longer depends on an operator-echoed
  `proposal.digest`.
- Confirm the `sandbox_launch_plan` card's fields, including the sandbox `addr` (an assumption), and
  add display parameters to the closed `security_delta` codes (`remote_write_granted` and
  `mcp_tool_surface_widened`: server name and canonical endpoint URL, a `HostUrl` that the grant
  binds in that form; `service_image_changed`: image digest; a `raw-container-mount` route: route
  and mode).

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
    verification? May `-o` raise a lane-pausing `captain_hold` (section 5 has the consequence)?
    ([3.4](#34-new-synthetic-scenarios-world-crew-origin-m36-new))
12. **PRD N, Delivery planning.** Are the 13 Wave 1 scenarios (`pl-decision-open` included) and the
    seven-scenario restart set too many for the first slice? Each covers a prd_n1 rule. Wave 1 also
    waits for the Tier A host item (two-clock expiry, `kind` and the covered body) and for PRD N's
    workflow engine to enforce the lease's `expires_at_ms`; is that order acceptable to Delivery
    planning, and who co-owns the oracle?
13. **Tauri owners.** Does the pinned Tauri compress embedded assets? The marker grep must scan the
    decompressed assets if so. ([3.6](#36-how-tests-use-fixtures-and-keeping-them-out-of-a-release))
14. **PRD N.** Who records the write path for `workflow_step_log` and `-o`-authored revisions?
    ([4.1](#41-field-provenance))
15. **PRD N.** Which store do downstream steps fetch pinned object ids into, and which strict check
    verifies them? ([4.3](#43-command-binding-to-what-the-operator-saw))
16. **Security, Dashboard design.** Is a Health Ribbon count enough for a withheld field?
    Recommendation: yes. The field shows "text withheld" in place, and a Tier B notice would let a
    sandbox generate operator noise ([4.1](#41-field-provenance)).
17. **Host owners, security.** Are the step 2 revision pre-compare, the durable operation table (10
    minutes after settling; 256 `applied` or `aborted`, 16 `pending` and 16 `parked` rows per
    principal) and the 16 active-run maximum acceptable? Are the 5 s overflow-reset budget and the
    20 frames per second per-thread emission cap acceptable? ([1.3](#13-commands-writes))
18. **Host owners.** Is the cost of the outbound self-check on a 256 KiB frame acceptable? It is
    unmeasured (a 0.5 day probe). ([2.4](#24-what-validation-is-and-is-not))
19. **oc_controller owner (Tier A host item).** Will you make the DP-47 `Payload` and expiry change
    (body by `body_digest`, recommended, or inline; [1.3](#13-commands-writes)) and carry the oracle
    host tests of V12(3)? Until then a kind with no covered body is unsupported.
20. **Security, design owner.** Is option A of 1.3 (every material Tier A field visible in the open
    card) acceptable, or should the kind-specific fields sit in a details region (option B)?
    ([1.3](#13-commands-writes))
21. **PRD N owners.** Do you accept the resume card's added `target_scope`,
    `allowed_orchestrator_signals` and lease expiry per run? ([1.3](#13-commands-writes))
22. **PRD L, PRD M3.** Will the `security_delta` codes carry display parameters?
    ([1.3](#13-commands-writes))
23. **PRD M coordination, `oc_controller` owner.** Will the registry database hold `dashboard_ops`,
    and will `oc_controller` provide the DP-50 API (`op_id`, `attempt_id`, boot-clock `not_after`,
    durable receipts, `receipt_for` with a tombstone, `forget`, `ping`)? If it owns idempotency
    itself, option B of [1.3](#operation-record) needs the same inputs and a bounded table; with
    neither, the Tier A commands stay disabled.
24. **Tauri owners, host owners, security.** Is retiring the session (and any armed approval) when a
    native write stalls inside a frame acceptable? ([1.8](#18-sessions-and-transports))
25. **Tauri owners, host owners, security.** Can the daemon store the proof key K (the HKDF
    derivation of the credential, [1.8](#18-sessions-and-transports)) so both HMACs work and nothing
    secret is sent? A verifier-only daemon is incompatible, so if K cannot be held, the native
    transport is not qualified. ([1.8](#18-sessions-and-transports))
26. **Tauri owners.** Where do the inspector and WebDriver switches live for the pinned Tauri and
    WebKitGTK? Does the release artifact read any at run time, including an automation variable in
    `tauri-runtime-wry` (recalled, unchecked; a hit contradicts prd_m3b's "no runtime flag")? Which
    key reloads? ([3.6](#release-artifact-checks))
27. **Tauri owners.** How does the release app discover the daemon socket and credential, with no
    override? ([3.6](#release-artifact-checks))
28. **Tauri owners.** Does the pinned WebKitGTK enable the bubblewrap sandbox (so an
    `xdg-dbus-proxy` listener exists)? ([3.6](#release-artifact-checks))
29. **Tauri owners, security.** Latch (A, recommended) or retry (B) on a `fixture` reply at
    `bridge.hello_begin`? Retry gives the probe no bound; phases 2 and 3 of V10 need K (question
    25). ([1.8](#18-sessions-and-transports))
30. **Tauri owners.** macOS: which check replaces the socket census for the WKWebView inspector?
    ([3.6](#release-artifact-checks))

## 7. Review record

Four section-level adversarial reviews (sections 1 and 4 twice) and one integrated review; every
finding is addressed in this revision (review files are in the coordination directory). **Pending:**
external security and general re-review of this revision, reciprocal review by PRD M
coordination, and reciprocal review by PRD N workflows & supervision.

Round 1 external review of 13e7ba2: six P2 findings (Tier A grant display, durable command
idempotency, partial-write stream close, link-bound reads, whole-string patterns, runtime test of
the Tauri release artifact), fixed in the following commit; each fix had its own adversarial review
to closure, then an integrated security and general review.

Security review of c4b6c5d: one P2 (a timing assumption in session retirement) and five P3s, fixed
in the following commit.

Security re-review of 636975f: cleared, with two P3s (a support-condition wording in F15 and a
daemon hello proof that did not cover its whole reply), fixed in the following commit.
