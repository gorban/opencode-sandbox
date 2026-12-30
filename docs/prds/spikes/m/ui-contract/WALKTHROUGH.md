# Shared UI contract and fixture set: Gate 1 walkthrough

- Lane: **Shared UI contract** (reserved in the [PRD index](../../../README.md)). Branch:
  `ui-contract-design`.
- Parent: [Gap M3.6](../../../prd_m3.md#concrete-gaps-and-checkboxes). Workflow fixtures:
  [prd_n Wave 0](../../../prd_n.md#wave-0-prove-and-decide). Code home:
  [prd_m3a3](../../../prd_m3a3.md#code-home).
- State: **Design for review; no code.** Round 2 external review of 902d228 and the PRD N reciprocal
  review of 902d228 are addressed in this revision, after round 1 (13e7ba2) and the security reviews
  of c4b6c5d and 636975f ([7](#7-review-record)).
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
| DP-03 | Wire limits (request 20 KiB, response 256 KiB, event 64 KiB, cursor 512 bytes) and size budgets: lint L9 proves every request, response, event and bound-view schema fits its cap at 6 bytes per code point, measured on sanitised text, and an `OperatorInput` text position at 2 bytes per byte of its cap (the three ASCII identifier defs at 1 byte per character). This holds only because every serialiser writes non-ASCII as raw UTF-8: the host with `ensure_ascii=False`, and the clients that build requests (`JSON.stringify` and `serde_json`). The request cap is set by `command.workflow.start` (worst case 17,655 bytes), see DP-55 | [1.1](#11-envelope), [4.1](#41-field-provenance) | host owners, Tauri owners, security |
| DP-04 | Per-position bounds (names, titles, summaries, evidence, step-log lines, thread entries, 16 active runs, 16 KiB artifact pages of at most 256 KiB and 16 pages, `note` 2 KiB, and the `workflow.start` inputs (`task_title` 200 bytes, `task_brief_md` 8,192 bytes)) | [1.1](#11-envelope) | host owners (PRD N), design owner |
| DP-05 | `oc-ui@1` surfaces move to their own `run.surfaces` query, one surface per page. The run view keeps a count and owner pills | [1.2](#12-reads-queries) | host owners (PRD N), design owner |
| DP-06 | One monotonic sequence across registry, `oc_controller` and inbox; a per-topic last-changed map and no event ring | [1.2](#12-reads-queries), [1.4](#14-events-one-live-stream) | host owners |
| DP-07 | The error-code table, including the new codes marked `*` (`UNAUTHORIZED`, `SESSION_RETIRED`, `STALE_APPROVAL_REVISION`, `DIGEST_MISMATCH`, `CARD_SUPERSEDED`, `WORKER_UNAVAILABLE`, `CONTRACT_UNAVAILABLE`, `EVIDENCE_NOT_VIEWED`, `CONTENT_TOO_LARGE_NO_APPROVE`, `RUN_PAUSED`, `STORE_DEGRADED`, `OPERATION_UNSETTLED`, `CONTROLLER_UNAVAILABLE`, `CAPACITY_EXCEEDED`, `START_ALREADY_PENDING`, `START_INPUTS_INVALID` and others). Unknown records read as `UNAUTHORIZED` | [1.6](#16-error-codes) | host owners |
| DP-08 | Command order: admission, mutex (session, replay, Wave 1C schema selector on `sqlite_master` before any `human_inbox_items` read (`INTERNAL` on any schema not matching the host's `:memory:`-derived Wave 1C fresh/migrated or Wave 1B DDL sets, 1.3), per-item authority pre-check on `review_items.audience_role` alone, then the `gate_kind` shape match (both columns a request to PRD N, `prdn-item-authority-columns`), closed-status exit before `pin_state` (`resolved`, `auto_resolved` or any other non-`'open'` status -> `STALE_ITEM_REVISION`, `superseded` -> `STEP_SUPERSEDED`, `expired` -> `AWAKEABLE_EXPIRED`), and then `pin_state` for a matching open `code_review` row for every frame, stateless action-kind check, revision, ruling 6.7 rows 1 to 5 in order), release, step 3 (the staged-spool verification, plus `safe_run` in Wave 2+), mutex again (the same schema selector, staged item-only read for authority and `gate_kind`, closed-status exit before `pin_state`, then `pin_state` for open `code_review`, stateless action-kind check, click revision/digests (`STALE_ITEM_REVISION`), `expected_lane_seq` (`STEP_SUPERSEDED`), six echoed pins/spool/mode (`TARGET_CHANGED`), ruling 6.7 rows 1 to 8 in order, `content_too_large`, evidence viewed, ruling 6.7 row 9 snapshot integrity, ruling 6.8 plan-derived `gate_kind` proof and verified `GateSnapshotPin`, ruling 6.7/6.8 row 10), apply and record (DP-49). One decision mutex, never held across a spool hash, `safe_run` or a controller call. One `UNAUTHORIZED` whether or not the record exists | [1.3](#13-commands-writes) | security, host owners |
| DP-09 | A revision pre-compare in step 2, so a stale tab starts no worker container | [1.3](#13-commands-writes), [4.3](#43-command-binding-to-what-the-operator-saw) | host owners, security |
| DP-10 | Binding fields are required and come from the live row, by `gate_kind`: `code_review` binds nine (`displayed_item_revision`, `displayed_content_digest`, `expected_lane_seq`, `expected_repo_id`, `expected_base_commit_sha`, `expected_commit_sha`, `expected_tree_oid`, `expected_artifact_digest`, `review_pin_v2_sha256`), `decision` the first three, and a pin-anomaly item (`pin_state: "anomaly"`) `displayed_item_revision`, `displayed_content_digest` and the tag. `expected_lane_seq` replaces `expected_workflow_seq` with no alias. `review_pin_v2_sha256` is a second covering digest whose inputs the card shows whole (`lane_key`, `step_id`, `spec_digest`, `workflow_plan_digest`, `target_addr` and `target_incarnation_id` included; those two are a request to PRD N, `prdn-pin-target`). No optional fields | [1.3](#13-commands-writes), [4.3](#43-command-binding-to-what-the-operator-saw) | host owners (inbox), security |
| DP-11 | Idempotency keys: 22 to 64 base64url characters, keyed `(principal, key)`, in the durable operation table (DP-49); 10 minutes after settling, 256 `applied` or `aborted`, 16 `pending` and 16 `parked` rows per principal, lookup before the full-table check, `IDEMPOTENCY_TABLE_FULL` before any effect at either cap, at most 3 attempts in 60 s | [1.3](#13-commands-writes) | host owners, security |
| DP-12 | A resume-batch run changed after display: `CARD_SUPERSEDED`, resume nothing, fresh card (option A). `card_digest` covers the batch and the held-apart runs; each batch run's `state_version`, `last_event_seq` and `head_hash` are `fence` omissions. A held-apart run's `state_version` is not projected until PRD N's `approve_resume_batch` re-reads the held-apart runs (request in [5](#5-requests-to-other-lanes)); until then the pair `.held-apart-changed` is skipped with `PENDING(prdn-held-apart-reread)`. `daemon_incarnation` is the `DaemonEpoch` of `epoch`; the head's `incarnation` is the controller's own `ControllerInstance`, a different value. Both are `fence` omissions | [1.3](#13-commands-writes), [1.1](#11-envelope) | host owners (PRD N) |
| DP-13 | Inbox actions: `action_id` is a host identifier, `kind` a closed enum (`reject` is a non-approving terminal gate rejection, distinct from advisory `dismiss`, and needs no evidence coverage), button text and accessible name come from `kind` only. An authored label sits beside the button, never on it | [1.3](#13-commands-writes), [4.1](#41-field-provenance) | security, design owner, host owners (inbox) |
| DP-14 | Spooled evidence is must-display with a host-voice size line. The host accepts an approving action that binds it only after this session fetched every page (`EVIDENCE_NOT_VIEWED`; the in-memory ledger is keyed `(session, session_generation, item_id, item_revision, artifact_digest)` and evicted with the item and the session); the client fetches a page only when it is visible, with no prefetch, and only a trusted activation of the pager fetches a page, and the client refuses `inbox.artifact` from agent-originated dispatch (V12 (4)). **Residual risk:** the host can prove "fetched by this session", not "seen", so seen rests on the client rule | [1.3](#13-commands-writes), [4.3](#43-command-binding-to-what-the-operator-saw) | security, host owners, design owner |
| DP-15 | Events: invalidate plus a `thread.entries` payload coalesced per thread (option C); 15 s heartbeat, 45 s silence is a disconnect; three bad frames end a stream; 64-frame consumer queue | [1.4](#14-events-one-live-stream), [1.7](#17-client-shape-for-the-foundation-lane) | host owners, foundation lane |
| DP-16 | Backpressure between frames never retires a session, on either transport: overflow or a missed write deadline drops that session's queued whole event frames (never responses) and writes any queued responses and then `stream.reset {overflow}`, each as a whole frame; a write that stops inside a frame closes the stream instead (DP-51). At most one overflow reset per session per 5 s, then `thread` goes invalidate-only; per-source rate limits (proposed 20 frames per second per thread) limit emission, not storage; the client refetch is bounded. An armed approval is disarmed from the reset until a fresh read is published; if that read has an unchanged revision and digest, arming is restored without a new activation and the dwell is kept | [1.4](#14-events-one-live-stream), [1.7](#17-client-shape-for-the-foundation-lane), [1.8](#18-sessions-and-transports) | host owners, Tauri owners, security |
| DP-17 | Native Tauri commands: generic read and stream plus one command per privileged op (option B) | [1.8](#18-sessions-and-transports) | Tauri owners, security |
| DP-18 | WebView reload: every `open()` retires the previous session, and Rust also retires on main-frame load start (option A) | [1.8](#18-sessions-and-transports) | Tauri owners, security |
| DP-19 | Native UDS bridge: one connection and one stream per session, `bridge.hello_begin` then `bridge.hello`, both outside the contract (a second hello closes the first), retire by closing the connection. Native has no idle TTL | [1.8](#18-sessions-and-transports) | Tauri owners, host owners |
| DP-20 | Automation build: no credential code, fixture daemon declares `host: "fixture"`, private per-run socket. E2E runs the release build with one `EXPECTED_HOST` constant changed, and a positive check asserts that the release output's `EXPECTED_HOST` is `daemon`. `host` guards packaging accidents; it does not authenticate | [1.8](#18-sessions-and-transports) | Tauri owners, security, foundation lane |
| DP-21 | Loopback: contract routes under `/api/dashboard/v1/`, reads need CSRF, `touch=False` for reads and stream, activity throttled to one touch a minute (option A), NDJSON event carrier (option A) | [1.8](#18-sessions-and-transports) | host owners, security, foundation lane |
| DP-22 | JSON Schema draft 2020-12 | [2.1](#21-draft-layout-identifiers-digest) | security, host owners, foundation lane |
| DP-23 | Layout: `$id` under `.invalid`, no retriever, `index.json`, `DIGEST`, LF only (CR refused by a check). A schema change lands as one joint change with the pins | [2.1](#21-draft-layout-identifiers-digest) | foundation lane, host owners, Tauri owners |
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
| DP-37 | A dashboard start is a `workflow_run_lease` proposal (PRD N confirmed; the prd_n1 §5 direct mint is CLI-only, `local_cli_attended`): `pl-lease-pending` is the Wave 1 fixture and `pl-lease-pending-o` the Wave 2 `-o` one | [3.4](#34-new-synthetic-scenarios-world-crew-origin-m36-new) | PRD N owners |
| DP-38 | Crew pipeline autonomy `nudge_bounded` with every cap 0 (PRD N confirmed); the scenario and restart set; wire inbox `status` `pending\|resolved\|superseded\|expired`, prd_n3's `open` mapped to `pending` host-side and `auto_resolved` (in Wave 1B's status `CHECK`, written by no Wave 1 path) projected as wire `resolved` (`oc_workflow/inbox.py:146`). No `-o` path raises a lane-pausing `captain_hold` gate: `-o` inbox posts are advisory only (`source_kind = orchestrator_advisory`, `lane_paused = 0`), which keeps the T8 partition. Decided by the maintainer; PRD N's answer is the same | [3.4](#34-new-synthetic-scenarios-world-crew-origin-m36-new), [1.2](#12-reads-queries) | PRD N owners |
| DP-39 | Working names (`kind` values, `approvable`, held-apart reason codes) and the `[Workflow: <workflow_id>]` badge added to the design supplement | [3.2](#32-merge-table), [3.4](#34-new-synthetic-scenarios-world-crew-origin-m36-new) | host owners, design owner |
| DP-40 | Fixture exclusion: the build-graph check is primary; import lint, marker and per-frame canary grep, and a positive control are backstops. Canary is `fx6c1d` plus 26 base32 characters | [3.6](#36-how-tests-use-fixtures-and-keeping-them-out-of-a-release) | foundation lane, Tauri owners, security |
| DP-41 | Provenance: closed `source` enum with no `peer`, order `sandbox < orchestrator < operator < builtin`, lowest input wins, templates never composed | [4.1](#41-field-provenance) | security, host owners, design owner |
| DP-42 | Agent-filled form fields stay outside the bridge's writable registry (option A) | [4.1](#41-field-provenance) | security, design owner |
| DP-43 | Per-field `Withheld` only. Tier A keeps Deny; Tier B keeps its non-approving actions. A withheld field raises a Health Ribbon count | [4.1](#41-field-provenance) | security, host owners, design owner |
| DP-44 | No truncation of anything an operator decides. Oversize at creation is refused, or spooled (host gates), or, for a host gate beyond the artifact bound (256 KiB, or more than 16 pages after code point cuts), an item with `content_too_large: true`, no approving action and `reject` and `request_changes` kept (`CONTENT_TOO_LARGE_NO_APPROVE`); an oversize `-o` post is refused. Approve and Resolve exist only in the open card | [1.3](#13-commands-writes), [4.3](#43-command-binding-to-what-the-operator-saw) | security, host owners |
| DP-45 | Re-arm after a change: a trusted (`isTrusted`) activation whose initiating keydown or pointerdown also came after the change and while visible, plus 750 ms of visible dwell, for every Approve and Resolve; the constant has one home, `contract/arming.ts`; change review adds an acknowledged "what changed" view | [4.3](#43-command-binding-to-what-the-operator-saw) | security, design owner |
| DP-46 | Test rows V1 to V16 with owners, and the gate 4 procedure for this lane | [4.5](#45-how-tests-verify-each-item) | all lanes |
| DP-47 | Tier A `Payload` gains `kind`, a covered wall-clock `expires_at_ms` and a kind-specific body (covered `body_digest`, recommended, or inline; a `format_version` bump), first `workflow_run_lease` (its body adds `spec_digest`, `route_kind`, `lane_caps` and `reachable_effects[]`) and `workflow_resume_batch` (each run adds `route_kind` and `reachable_effects[]`; until PRD N supplies the entry field and the V12 resume fence walk, that kind is an unsupported request); the controller ends a request at the earlier of `expires_at_ms` and its tick deadline (then a `fence`), from one `(ticks, ms)` read on `CLOCK_BOOTTIME`. Until then, and until each other expiry owner (workflow engine, spend reservation, calibration) enforces the shown deadline, that kind is unsupported (Deny only, once DP-50 enables `approval.decide`). **The Wave 1 finish line waits for the controller change and the workflow engine's lease expiry** | [1.3](#13-commands-writes), [2.4](#24-what-validation-is-and-is-not), [5](#5-requests-to-other-lanes) | host owners (`oc_controller`), security |
| DP-48 | Bound views show every projected field, of any class, or list it on `x-oc-covered-not-shown` with a closed reason (`format`, `fence`, `viewer`, `indirection`). Lint L10 checks the shape; a hand-written oracle outside the schema (`contract/oracle/approval-material.json`, for Tier A kinds and each `inbox.get` `gate_kind`) fixes which paths are material and which omissions are allowed, checked by containment. CI fails a PR that touches both the guard set (the oracle and the code that enforces it) and the subject set (schema and card registry); tightening lands schema first, then oracle, loosening lands oracle first, and the user reviews guard PRs alone. The host tests check each reason mechanically. Tier A cards show requester, resolved target, immutable revision, scope, capability, credential and endpoint parameters (an endpoint URL is a `HostUrl`), the kind's limits and a wall-clock expiry, in the open card and whole (option A). Tier B shows its target, run, pins and the pin's other inputs (`lane_key`, `step_id`, `spec_digest`, `workflow_plan_digest`, `target_addr`, `target_incarnation_id`), which the live row supplies; `content_digest` and `review_pin_v2_sha256` are its two covering digests. Twin grants that differ in one material field must render differently (V12) | [1.3](#13-commands-writes), [4.1](#41-field-provenance), [4.3](#43-command-binding-to-what-the-operator-saw) | security, host owners (`oc_controller`, inbox), design owner |
| DP-49 | A command's effect and its replay record cannot disagree: a durable `dashboard_ops` table in the registry database. `inbox.resolve` writes row and effect in one `BEGIN IMMEDIATE`; `approval.decide` and `workflow.start` commit a `pending` row, call `oc_controller` outside the mutex with `(op_id, attempt_id, not_after)` and record the outcome by writes conditional on `attempt_id`. A controller exception deletes the row; `AttemptRefused` aborts it; only a call that did not return leaves it `pending`, settled against the receipt before any retry is answered. While `.coord_degraded` is set every command is refused with `STORE_DEGRADED` before a row is written. Breaker on `ping` alone, parking with `ops clear` (no `ops abandon`), retirement that settles each in-flight row with `receipt_for` and reports "quiesced" only when all are settled (revoke result, Health Ribbon `operations_unsettled`), `forget` and a start reconcile. New codes `OPERATION_UNSETTLED`, `CONTROLLER_UNAVAILABLE`, `CAPACITY_EXCEEDED`. Option A of four | [1.3](#operation-record), [1.9](#19-failure-and-recovery) | host owners, security |
| DP-50 | `oc_controller` takes `(op_id, attempt_id, not_after)` on `decide` and the host-created lease proposal, plus the instance id from `ping`. Under its own lock, in the section that applies the change, it fence-checks first, and again with one clock read after every adapter read and just before any state change (the `EXPIRED` and `STALE` transitions included): a late, tombstoned, too-far-ahead or other-boot call is `AttemptRefused` with no state change, never `Conflict` or `CapacityExceeded`. Only then does it recheck revision and digest, and write one receipt per `op_id` atomically with, and exactly as durable as, that change; a repeat of an `op_id` returns that receipt only for the same request and principal, else a definite refusal. A returned `Status` still `pending` (the controller decided nothing) is not a receipt. A call also carries the controller instance id that `ping` returns (a random value minted at each controller start); a call from another instance is `AttemptRefused`, so a tombstone need not survive a restart. An instance serves only while it holds an exclusive lock file on its state for its whole life, and a new one answers nothing before it holds it. It refuses a lease proposal while a pending request exists with the same `requested_by`, `workflow_id`, `workflow_plan_digest` and `run_parameters_digest` (covered body fields of `workflow_run_lease`; `START_ALREADY_PENDING`). It adds `receipt_for` (receipt, "none" with a tombstone, or no answer; retirement uses it too), release only by `forget` or the start reconcile (256 per principal) and a lock-free `ping`. Only the daemon principal passes an `op_id` or calls `receipt_for`, `forget` and the reconcile. Until then the two Tier A commands stay out of `enabled_ops` | [1.3](#operation-record), [5](#5-requests-to-other-lanes) | host owners (`oc_controller`), security |
| DP-51 | A reset is written only at a complete frame boundary. A write that stops inside a UDS length prefix or body, or an NDJSON line, closes the affected stream and writes nothing more (a short write is continued; only no progress before the deadline, or an error, counts): native closes the connection, which retires the session (option A); loopback closes the response, bumps `link` and resumes from the cursor of the last whole line. A reader parses a frame only after all of it arrived and discards partial bytes unparsed. One writer per connection, so frames never interleave | [1.8](#18-sessions-and-transports), [1.9](#19-failure-and-recovery) | Tauri owners, host owners, security |
| DP-52 | The client fence is `(generation, link)`. In-flight reads are deduplicated by `op + params + generation + link`; every read captures both and a fetch ticket, and its reply is used only if they are unchanged on arrival. A link bump or `stream.reset` clears tickets, `fresh` and the in-flight dedup map; a bound view re-arms only when a reply to a read issued after that event is published (`fresh` is set where the data is published, never before an extra fetch, and is cleared by an invalidate that concerns the entry (its topic and key, or no key) above the published `snapshot_seq`; the extra-fetch budget is one per read cycle, local to the `load` call, and a reply still behind `pending_seq` after it does not arm and is re-read on a bounded backoff) | [1.7](#17-client-shape-for-the-foundation-lane), [1.10](#110-pseudocode) | foundation lane, security |
| DP-53 | `pattern` means the whole string, by class membership and length, never `$`: Python by set membership, Ajv with asserted flags, the oracle through a `fullmatch` keyword, Rust B or C only if the rows pass | [2.2](#22-the-portable-subset), [2.3](#23-one-validator-per-language), [2.5](#25-parsing-one-profile-three-implementations) | security, host owners, Tauri owners, foundation lane |
| DP-54 | The launched release artifact is probed on Linux (no listener, identity-matched peers, developer extras off, and three hello phases); Rust checks `host` of a well-formed `bridge.hello_begin` reply before any proof check, and on `fixture` closes, sends no `bridge.hello` and latches `HOST_REFUSED`; the daemon proof covers the whole reply (`nonce`, `daemon_nonce`, `runtime_id` and a length-prefixed `host`) and `bridge.hello` carries a client proof bound to the daemon's nonce, so neither K nor the credential crosses the socket; macOS stays unqualified | [1.8](#18-sessions-and-transports), [3.6](#release-artifact-checks) | security, Tauri owners |
| DP-55 | `command.workflow.start` carries the closed five-field `inputs` of Wave 1 (`instance_name`, `repo_id`, `base_commit_sha`, `task_title`, `task_brief_md`). All five are `OperatorInput` in the request, with only structural schema bounds and the grammars as semantic rules; on the card `instance_name` and `repo_id` are `OperatorIdent`, `task_title` and `task_brief_md` are `Authored` (the author is the operator or orchestrator, not the host) and the commit is `GitOid`. `OperatorIdent` is a grammar-checked ASCII identifier: a JSON string like PRD N's `HostId` whose grammar is a subset of PRD N's (lower case only), never withheld and never sanitised, on every card including the Tier B `expected_repo_id`. The only difference from `HostId` is the provenance label, a host-drawn "set by" line naming the bound proposer role (question 31). A rejected value is the new `START_INPUTS_INVALID` with `field` and `reason`, a definite refusal that leaves the view and its commands enabled; `FRAME_INVALID` stays for broken frames. Operator text is rejected against the `sanitise` set, never sanitised, so intake, `run_parameters_digest`, the `START_ALREADY_PENDING` key and the card agree, whoever proposes it (an `-o` proposal included); other sandbox and orchestrator text stays sanitised. "Blank" is one named code-point list for the form and the host. `run_parameters_digest` is `sha256(b"oc-wf-params-v1:" \|\| utf8(canonical))` with one pinned vector. Request cap 20 KiB. Response `{request_id, workflow_plan_digest, invalidates[]}`; no `workflow_runs` row before approval. **Cap options.** **A (recommended, ~0.25 day):** one 20 KiB request cap, `task_brief_md` 8,192 bytes (worst case 17,655 bytes, 2,825 spare). Pro: one cap, matches PRD N's brief limit; con: every op can send 20 KiB. **B (~0.5 day):** keep the 8 KiB cap and cut `task_brief_md` to 3,072 bytes (worst case 7,415, 777 spare). Pro: smaller attack surface; con: PRD N re-limits its brief, briefs get cut. **C (~0.5 day):** a per-op cap (8 KiB, 20 KiB for `workflow.start`). Pro: no op above 8 KiB but one; con: two caps, and a per-op cap applies only after parsing, so it does not reduce the bytes buffered. | [1.1](#11-envelope), [1.3](#13-commands-writes), [2.2](#22-the-portable-subset), [4.1](#41-field-provenance) | host owners (PRD N), security, Tauri owners |
| DP-56 | An answer is matched with its question before anything is published. Every name in the question comes back exactly equal in the answer; an evidence page is also the next page of the artifact the item describes. Otherwise the frame is invalid, although its `id`, session and schema are right. A command whose answer is invalid or does not match ends `OUTCOME_UNKNOWN`, because it may have applied. What the answers do not repeat today is question 33 | [1.7](#17-client-shape-for-the-foundation-lane), [1.10](#110-pseudocode) | foundation lane, security |
| DP-57 | Every attempt of a command has its own `id`; the `idempotency_key`, `binding` and `params` stay the same. `body_sha256` covers `contract`, `minor`, `op`, `params` and `binding` under a prefix of its own, so an attempt with a new `id` is the same command, and one for another version of the format is not. After an unclear attempt every refusal ends `OUTCOME_UNKNOWN`, except a short closed list of codes that are sent after the operation lookup, stay true for the same binding, and cannot come from the earlier attempt's own effect. A new code is not on the list. The 60 s for retries count by the steady clock and by the wall clock. On a first attempt, with nothing sent before, a refusal is definite. **Contract proposal** | [1.1](#11-envelope), [1.3](#operation-record), [1.10](#110-pseudocode) | security, host owners |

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
| `id` | Client-minted `[A-Za-z0-9_-]{1,64}`, no authority. A duplicate in-flight `id` is refused (`FRAME_INVALID`), so every request has a new one, also a retry of a command. |
| `session` | `{read_session_id, session_generation}`: 32-character noncredential alias, positive safe integer ([web-ui spike](../web-ui/WALKTHROUGH.md#projection-and-transport)). No credential is ever in a frame. |
| Actor | No field names an actor or role. The host derives the principal from the authenticated transport. |
| `epoch`, `daemon_incarnation` | One value, minted at daemon start: 256 random bits from a CSPRNG as lower-case 64-hex (`^[0-9a-f]{64}$`), never restored from disk, so a restart mints a new one. The schema gives both fields one type, `DaemonEpoch`; any other shape is `FRAME_INVALID`, except a stream cursor whose decoded `epoch` is not a `DaemonEpoch`, which gets `stream.reset {cursor_expired}`. It is on every event and in `contract.describe`, so it is a non-secret fence, never an authenticator. |
| Strings | No free-text host voice on the wire. A string is a closed enum code (the client supplies its text), an `oc_address`-grammar identifier, a digest, a `HostUrl` ([4.1](#41-field-provenance)), or `Authored = {text, source, truncated}` ([4.1](#41-field-provenance)). Ribbon lines, `security_delta` lines and labels are codes plus typed parameters, or `Authored`. |
| Withholding | Per field, never per entity. A field the host cannot project is `Withheld = {placeholder: "WITHHELD", reason_code}`, `reason_code` in `source_not_allowed`, `unrecorded_write_path`, `self_check_failed`, `too_large`. The entity's host fields and actions stay. An authored field's type is `Authored \| Withheld`. |
| Digests | Bare lower-case 64-hex SHA-256 (`^[0-9a-f]{64}$`), no prefix. A field a PRD already names keeps its name (`digest`, `content_digest`, `displayed_content_digest`, `expected_artifact_digest`, `spec_digest`, `workflow_plan_digest`, `plan_digest`, `blob_sha256`, `skill_sha256`). A new field ends `_sha256`. Host codes in data are lower snake_case enums; only error codes are SCREAMING_SNAKE. |
| `error` | `{code, retry_after_ms?, field?, reason?}`, `code` from [1.6](#16-error-codes). `field` and `reason` (closed `HostCode` enums, [1.3](#13-commands-writes)) are present if and only if `code` is `START_INPUTS_INVALID`; a semantic rule on the response (host self-check, client decoder, a negative corpus case), since L12 allows no schema branch for it. |
| Limits (proposed) | Request 20 KiB (20,480 bytes; the web-host enforces it before reading the body), response 256 KiB (`MAX_RESPONSE_BYTES`), event frame 64 KiB, cursor 512 bytes. Both ends enforce before decode. `command.workflow.start` is the largest request and sets the request cap: an 8,192-byte `task_brief_md` and a 200-byte `task_title` made only of escaped characters (2 bytes each), 63, 64 and 40 bytes of identifiers and the maximal envelope come to 17,655 bytes, which leaves 2,825. Lint L9 ([4.1](#41-field-provenance)) proves that every request, response, event and bound-view schema fits its cap at the worst-case wire size: 6 bytes per code point, 3 for U+FFFD, measured on sanitised text. An `OperatorInput` text position (request-only, rejected rather than sanitised, [1.3](#13-commands-writes)) is bounded by 2 bytes per byte of its `x-oc-max-bytes` instead (the three ASCII identifier defs `start_instance_name`, `start_repo_id` and `start_commit_sha` count 1 byte per character: none of their characters is escaped, so an invalid identifier still reaches `START_INPUTS_INVALID` instead of `FRAME_TOO_LARGE`, at 18,156 bytes in raw UTF-8 or 18,490 in `\u` escapes), because the only characters the serialiser escapes in it are `"`, `\`, LF and TAB, each 1 byte to 2; at the 6-bytes-per-code-point rule the brief alone would be 49,152 bytes. That holds only if the host serialises with `ensure_ascii=False`, as `oc_web_host.py` and the projection spike do, and the client serialisers (`JSON.stringify`, `serde_json`) write non-ASCII as raw UTF-8; Python's default would escape an astral character as 12 bytes, and a frame that does so can exceed the cap and is `FRAME_TOO_LARGE`. |
| Page cursors | Projection codec (projection spike §4.2, [codec](../projection/PROJECTION_WALKTHROUGH.md#42-collision-free-canonical-cursor-codec)). `cursor_malformed` and `cursor_scope_mismatch` map to `CURSOR_INVALID`; the client restarts without a cursor. |
| Stream cursor | Opaque `"v1." + base64url({epoch, seq})` on every non-control event. It is unauthenticated. The host answers `stream.reset` to a cursor from another epoch or with `seq` above its own current value, and never waits on it. |

Proposed bounds for `Authored` positions and lists, sized so that L9 passes. L9 proves a bound view
from these per-field maxima alone; no container total is a schema keyword. The PRD limits are inputs
(`inbox_post` 16 KiB in total, which is a host intake check; overlay `state_json` 32 KiB; 8
overlays).

| Position | `maxLength` (code points) / `x-oc-max-bytes` |
|---|---|
| Name, label, branch, stage name | 120 / 480 |
| `instance_name` (`OperatorIdent`) | 63 / 63 (ASCII, so code points equal bytes) |
| Title, thread title | 200 / 800 |
| `HostUrl` | 2,048 / 2,048 (ASCII, so code points equal bytes) |
| Action `label` | 80 / 320. `snooze` `minutes` is 1 to 1440 |
| Inbox `summary_md` | 4,000 / 16 KiB |
| Inbox `evidence[]` | at most 8 items of 2,000 / 8 KiB. At most 8 actions |
| Workflow description, template; `rubric` | 500 / 2 KiB; rubric 2,048 bytes |
| Request ids | `workflow_id` 128 / 128 (ASCII); frame `id` 64; `idempotency_key` 22 to 64; `minor` 0 to 99 |
| `workflow.start` `inputs` | `instance_name` 63 / 63; `repo_id` 64 / 64; `base_commit_sha` 40; `task_title` 200 / 200 bytes, one line; `task_brief_md` 8,192 / 8,192 bytes. The request positions are `OperatorInput`. The card shows `task_title` and `task_brief_md` as `Authored` and the two identifiers as `OperatorIdent`, all with the same caps, so a card never truncates |
| Step-log `detail` | 300 / 1.2 KiB; at most 50 lines per page |
| `thread.entries` text | 2,000 / 8 KiB; at most 4 entries per event frame |
| Overlay `state_json` | 32 KiB; one surface per `run.surfaces` page; at most 8 overlays |
| Runs in a resume batch | at most 16 active runs, fixed at creation |
| `inbox.artifact` | 16 KiB pages (`page_bytes` 16384, cut on code point boundaries, so the page count is not `size_bytes` over 16 KiB); an artifact is approvable at most 256 KiB and 16 pages |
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
| `approvals.list`, `approval.get` | `status?`, `request_id` | Tier A view; `approvals.list` rows carry the card head without the kind's body fields (`inputs` included); `approval.get` carries the whole card | `approvals` |
| `inbox.list`, `inbox.get` | `status?` (`pending\|resolved\|superseded\|expired`, the [inbox spike](../../n/inbox-read/WALKTHROUGH.md) enum; PRD N maps prd_n3's `open` to `pending` host-side, and `auto_resolved` (in Wave 1B's status `CHECK`, written by no Wave 1 path) is projected as wire `resolved`, `oc_workflow/inbox.py:146`), `item_id` | Tier B view | `human_inbox` |
| `inbox.artifact` | `item_id`, `item_revision`, `blob_sha256`, `cursor?` | pages of a spool artifact, as `Authored` with source `sandbox`, 16 KiB each. The digest must equal the one the item binds, and `item_revision` the live one, else `STALE_ITEM_REVISION` with nothing recorded. The host checks in this order: unknown item (`UNAUTHORIZED`), `content_too_large`, the revision, then the digest. The host records the pages this session fetched ([1.3](#13-commands-writes)). An item whose `content_too_large` is true gets `CONTENT_TOO_LARGE_NO_APPROVE` and nothing is recorded. | `human_inbox` |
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
| `command.inbox.resolve` `{action_id, note?}` | the [T7](../../../prd_n3.md#human-inbox-lifecycle-firstmate-verb-parity--display-bound-toctou-protection-trap-t7) tuple: `item_id`, `displayed_item_revision`, `displayed_content_digest`, `expected_lane_seq`, and the pins for its `gate_kind` (below). Every field is required. | `note` is operator text, sanitised at intake like stored `Authored` text and at most 2 KiB measured on the sanitised text; it is in no digest, key or card, so the `workflow.start` rejection rule does not apply. |
| `command.workflow.start` `{workflow_id, inputs}` | `{workflow_plan_digest}` | Creates a pending `WorkflowRunLease` approval; it never starts a run and writes no `workflow_runs` row. Result `data`: `{request_id, workflow_plan_digest, invalidates[]}` (`invalidates` is `[{topic: "approvals", key: <request_id>}]`, one [1.4](#14-events-one-live-stream) item), with `snapshot_seq` in the response envelope. `request_id` is the pending approval's id on the wire (the host's `lease_request_id`). `inputs` is the closed five-field object below. |

**`workflow.start` inputs.** `inputs` is a closed object of exactly five required fields, so that
Wave 1's `builtin/prd-delivery-pipeline` can start from the dashboard. The binding stays the
`workflow_plan_digest`; the inputs are request parameters that the operator reads on the card
before approving. All five are typed by the operator or the orchestrator, so none is host-authored:

| Field | Request | Semantic rule (`START_INPUTS_INVALID`) | On the card |
|---|---|---|---|
| `instance_name` | `OperatorInput`, `maxLength` 63 | 1 to 63 of `a-z 0-9 -`, first not `-` | `OperatorIdent`, labelled with the proposer's role |
| `repo_id` | `OperatorInput`, `maxLength` 64 | 1 to 64 of `a-z 0-9 . _ -`, first in `a-z 0-9` (lower case and ASCII only, never `isalnum()` or `\w`) | `OperatorIdent`, labelled with the proposer's role |
| `base_commit_sha` | `OperatorInput`, `maxLength` 40 | exactly 40 of `0-9 a-f` (a subset of PRD N's 40 or 64) | `GitOid`, def `git_sha1` (`^[0-9a-f]{40}$`, a single class) |
| `task_title` | `OperatorInput`, `maxLength` 200 | at most 200 bytes; one line; not blank | `Authored`, source the proposer's role |
| `task_brief_md` | `OperatorInput`, `maxLength` 8,192 | at most 8,192 bytes; LF and TAB allowed; not blank | `Authored`, source the proposer's role, `x-oc-format: "md_inert"` |

`OperatorInput` is a family of request-only string defs in `common.schema.json` (so L1 holds), one
per field (`start_instance_name`, `start_repo_id`, `start_commit_sha`, `start_task_title`,
`start_task_brief`), each with `maxLength` and, for the two text fields, `x-oc-max-bytes`. None has
a `pattern`: the grammars above are semantic rules, because the portable subset allows one bounded
class per pattern ([2.2](#22-the-portable-subset)), and because a rule failure must be
`START_INPUTS_INVALID`, not a schema failure. The schema checks structure only (the closed object, a
string, `maxLength` as an `<input maxlength>` enforces it), so a value over `maxLength` means a
broken form and is `FRAME_INVALID`. A def never appears in a response; the card uses
`OperatorIdent`, `Authored` and `git_sha1`. A semantic failure is `START_INPUTS_INVALID` with
`field` (one of the five names) and `reason` (`forbidden_char`, `blank`, `too_long`, `pattern`), for
the first failing field in the table's order and, within it, the first failing rule in that order
(`blank` and `too_long` apply to the two text fields only; the others check `forbidden_char`, then
`pattern`, which includes length). A title that is over 200 bytes and holds U+202E is therefore
`forbidden_char`. The three runners must agree on `field` and `reason` exactly. The value is never
carried or echoed. The card's `source` is the proposer's authenticated role (`operator` for a
dashboard start), never read from the request, so a later `-o` proposal cannot label orchestrator
text as `operator`; on the Run row and the resume card it is `started_by_role`. `instance_name` and
`repo_id` are not text: on the card they are `OperatorIdent` ([4.1](#41-field-provenance)), the bare
string that passed the grammar above, drawn as an identifier with a host-drawn "set by" label naming
the bound `owner_role`.

**Name holding** is `START_ALREADY_PENDING`, not `START_INPUTS_INVALID`: an `instance_name` that an
active run or a pending proposal holds refuses the start, whatever its other fields ([operation
record](#operation-record)).

**Blank.** A value is blank when every code point is one of U+0009, U+000A, U+0020, U+00A0,
U+1680, U+2000 to U+200A, U+202F, U+205F, U+3000. The form and the host use this one list, never a
language's `strip()`. An all-U+00A0 or all-U+3000 title is `blank`.

Intake **rejects** a code point of the [2.2](#22-the-portable-subset) `sanitise` set (LF and TAB
allowed in `task_brief_md`) as `forbidden_char` and never sanitises it, so the typed bytes are the
bytes the host validates, hashes, compares and shows; the client form applies the same table and
caps, and a refusal leaves the view and its commands enabled (F21).

**Digest.** `run_parameters_digest` is the lower-case hex of
`sha256(b"oc-wf-params-v1:" || utf8(canonical))`, where `canonical = json.dumps(inputs,
sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)` over the validated
five-field object. The canonical text is encoded to bytes once, and never run through `json.dumps`
or the domain function again. One host function computes it
(`oc_workflow.canonical.compute_run_parameters_digest`), when the proposal is written and when it is
compared, and `host/digest-vectors.json` (proposed path) carries a `run_parameters` kind that pins
it ([2.3](#23-one-validator-per-language), V16(d)). The card's `inputs`, the digest, the
`START_ALREADY_PENDING` key `(requested_by, workflow_id, workflow_plan_digest,
run_parameters_digest)` and the controller's lease body all come from that one object. Before it
arms a card the host recomputes the digest from the `inputs` it is about to show and compares it
with the proposal's `run_parameters_digest`; a difference is a host fault, the two `Authored` text
fields are `Withheld` (`self_check_failed`), the identifiers are not (they cannot be) and Approve is
disabled. At the L9 rate the brief is 49,152 bytes of the card, well under the 128 KiB bound-view
limit.

Not enabled: `thread.send`, `grants.revoke`, `workflow.signal|pause|resume|stop`, `inbox.snooze`,
input leases, settings writes, secret entry. Resume is the approval kind below, not a command.
Controls enable only for ops in `enabled_ops`.

**Bound views.** A bound view lists `x-oc-digest-covers` (an object from each covering digest's path
to the paths it hashes) and `x-oc-must-display`. Lint L10 requires every field the view projects, of
any class (`Authored`, `HostCode`, `HostNum`, `HostId`, `Addr`, `HostUrl`, `HostDigest`,
`HostTime`), to be in `x-oc-must-display` or on `x-oc-covered-not-shown`, whose entries are `{path,
reason, resolves_to?}` with a closed `reason`. Each reason is a claim with a mechanical check (V12):
`format` (a version marker; the schema fixes it with a `const`, so another value is
`FRAME_INVALID`); `fence` (a counter or id that only makes the request stale, lost or ended earlier
when it moves; the code reads it only in the liveness comparison, the digest and whole-record
equality); `viewer` (the operator's own principal; the host refuses a decide from any other);
`indirection` (an id fixed for the request's life that resolves to the displayed field in
`resolves_to`, both ends covered). Identifiers, digests and object ids are shown whole, never
shortened. `inbox.get` carries `title`, `summary`, `evidence`, `evidence_artifact` and `actions[]`,
all covered and displayed. On a `normal` or `decision` leaf it also shows `item_id`,
`item_revision`, `gate_kind`, `workflow_run_id`, `target_addr`, `target_incarnation_id`,
`owner_role` and, for a `code_review` `normal` leaf, the five pins below and the four other inputs
of the review pin (`lane_key`, `step_id`, `spec_digest`, `workflow_plan_digest`). The frame echoes
only the bound fields in the table above; the host takes target and incarnation from the live row
([4.3](#43-command-binding-to-what-the-operator-saw)), and every row update bumps `item_revision`,
which fences them. On a `decision` leaf, whose binding has no pins, `content_digest` also covers
`workflow_run_id`, `target_addr` and `target_incarnation_id`, so a click binds what the card named
by digest as well as by revision (decided 2026-12-01 in the PR #218 review). `expected_lane_seq` is a `fence`: it moves only when the lane has moved, and the
host reads the frame's value only in an equality comparison. `content_digest` and
`review_pin_v2_sha256` are the digests a Tier B leaf's `x-oc-digest-covers` names (both on `normal`,
`content_digest` alone on `anomaly`); like Tier A's `digest` they are echoed, not displayed, and L10
exempts exactly the paths that `x-oc-digest-covers` names. `workflow.start` echoes the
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
request id embeds the incarnation, and a rebind makes the card `STALE`; `incarnation` is the
controller's per-start id, a `ControllerInstance` ([4.1](#41-field-provenance)), fresh at every
controller start and the id the operation record's `instance` holds, so a request from an earlier
start is unknown, and it is never the daemon's `DaemonEpoch`), `operator_session` (`viewer`),
`reference` (`indirection` to `controller_capability` for the three workflow kinds and to
`capability` on the four drafts) and the tick `expires_at` (`fence`, once the controller
enforces both deadlines, below). The kind a card names must be a covered `Payload` field (DP-47), so
a card never names a kind its digest does not bind. Kind-specific fields, from the PRDs, are carried
in the covered body (DP-47):

| Kind | Also shown (whole) | Source |
|---|---|---|
| `sandbox_launch_plan` | `plan_digest`, each `security_delta` code with its parameters (below), the sandbox `addr` (**assumption**: prd_m3 names only `security_delta`, `plan_digest` and the binding; PRD M3 and PRD L to confirm) | [prd_m3](../../../prd_m3.md), [prd_l](../../../prd_l.md) |
| `paid_fallback_grant` | `grant_id`, `source_bucket_id`, `target_api_route_id`, the `api_key` credential's id (never the secret), `allowed_models[]`, `max_spend_microusd`, `max_concurrent`, the grant's `expires_at_ms` | [prd_m1](../../../prd_m1.md) |
| `workflow_run_lease` | `requested_by` (the dashboard principal), `inputs` (whole: the five fields of [1.3](#13-commands-writes), `instance_name` and `repo_id` as `OperatorIdent` (bare strings, labelled with `owner_role`), `task_title` and `task_brief_md` as `Authored` (source: the proposer's authenticated role, `operator` for a dashboard start, never read from the request), `base_commit_sha` as `GitOid`; the same bytes as the request and as `run_parameters_digest`, which the controller compares in canonical form), `run_id`, `workflow_id`, `spec_digest`, `workflow_plan_digest`, `route_kind` (`synthetic` or `live`: whether the run may reach a live provider), `owner_role`, `autonomy`, `target_scope`, `allowed_orchestrator_signals[]`, `reachable_effects[]` (every effect code the plan can reach: sorted, distinct, at most 16, each a `HostCode`), `lane_caps` (`max_turns`, `max_review_rounds`, `max_spawns`), nudge, decisions and blind-check caps, the lease's own `lease_expires_at_ms` (the body's `expires_at_ms`, separate from the card's). It has no `grant_generation`: that is minted at invoke, after approval, so the proposal card cannot show it (the Run view and the resume card do). The body also fixes `semantics_version` (`const`, `wave1-statechart-v1` in Wave 1, bound by `workflow_plan_digest`), `is_resume_batch: false` and `resume_from_run_id: null` as schema `const`s, all three `format` omissions; a request that sets `is_resume_batch` or a `resume_from_run_id` has no body that validates, so no lease card (unsupported request: Deny only) | [prd_n1 §5](../../../prd_n1.md) |
| `calibration_replay_grant` | Principal ID and role, grant, run and workflow IDs, active and candidate digests, exact sample IDs and digest, Route (`approved_decisions_route`), Effort (`approved_model_effort`), route kind, full excerpt policy, sample, call and spend caps, grant expiry, rubric, ordered choices with their classes, output policy, diff flags and the verified summary | [prd_n2](../../../prd_n2.md) line 327 requires a model, which the current grant does not bind. Only synthetic replays are supported. |
| `config_propose_revision` | config `kind`, workflow id with `before` and `after` revision, proposer role, `before_sha256`, `after_sha256`, trigger codes, the change | [prd_n3 §4](../../../prd_n3.md) |
| `input_lease` | `target_addr`, `sandbox_incarnation`, `surface_kind`, `connection_id` (it decides whose keystrokes are accepted), `generation` is a `fence` | [prd_m](../../../prd_m.md) |
| `workflow_resume_batch` | below | [prd_n1](../../../prd_n1.md) |

**Closed scopes and pins.** In each row only the listed keys are allowed and all are required.
Compare every repeated value exactly, including list order, before showing one copy. A preview
drops only `format_version` and `kind_body`. Never infer authority from a preview. A partial
list or a mismatched preview cannot stand in for the whole card. Launch, paid, configuration and
input are draft projections pending owner confirmation. The controller has no typed bodies for them.

| Kind | Dashboard operation / capability | Scope keys | Pin target and revision |
|---|---|---|---|
| Launch | launch_sandbox / sandbox_launch | capabilities, model (scope only) | addr, integer |
| Paid | grant_paid_fallback / llm_paid_route | allowed_models, max_spend_microusd, max_concurrent | resolved address, integer |
| Run | start_workflow / workflow_run | controller_scope, run_id | workflow_lease_engine, DaemonEpoch |
| Replay | replay_calibration / calibration_replay | controller_scope, grant_id, approved_decisions_route, approved_model_effort, max_spend_microusd | workflow_lease_engine, DaemonEpoch |
| Configuration | propose_config_revision / config_revision | workflow_id, before_revision, after_revision | config_store_target, SHA-256 of store revision |
| Input | take_input_lease / input_lease | connection_id | target_addr, integer |
| Resume | resume_workflows / workflow_resume | controller_scope, card_id, run_ids (eligible only) | workflow_lease_engine, DaemonEpoch |

The three workflow kinds use the same fixed alias and target. Show the subject ID and keep the
daemon start ID in technical details. The controller binds the exact `kind:id` scope, technical
operation `apply`, capability `cap_workflow_apply` and body digest in Payload.digest(). The
dashboard operation and capability are labels derived from kind. Preserve principal IDs separately
from roles. The store alias is `config_store` and its reference is `config_store_apply` (PRD L).
Configuration changes require after alone for add, before alone for remove and both for replace.

For replay the route must match `^decisions:[a-z0-9][a-z0-9._-]{0,63}$` in ASCII. Effort is
`none`, `low`, `medium`, `high` or `max`. Compare both copies. Never label either as Model.
A synthetic route uses no network and requires zero spend. A live replay is unsupported
(`unsupported_live_replay`) until the grant binds a model ID and execution checks it.

For paid grants require 1–4 distinct models, positive concurrency and exactly one `spend_cap`
equal to both copies of the amount. Zero permits no spending. Only `new_paid_route` may accompany it.
Launch allows only `new_sandbox`, `browser_capability`, `remote_write_granted`,
`mcp_tool_surface_widened`, `service_image_changed` and `credential_route`. Require
`browser_capability` exactly for `cap:browser.chromium@1.0`. Each code occurs once at most,
except distinct servers or routes for a parameterized code. Never truncate to fit four entries.

Launch, run and resume show “This request does not state an overall spending limit.” Check both
`max_decisions_spend_microusd` and `max_blind_check_spend_microusd` on a lease and on **every**
resumed run. A positive amount makes the request unsupported (`unsupported_lease_spend`).
A missing or malformed required amount is invalid. Unknown limits, effects, signals, reasons and
out-of-range lists are unsupported. Preserve all values or decline the whole projection. In either
case leave approval unavailable. Until approval.decide is enabled, denial is through the CLI only.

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
under the same two-clock tests, or that kind stays unsupported. An owner that keeps microseconds
shows `expires_at_us // 1000`, never rounded up, so the shown deadline is never later than the
enforced one (PRD N accepted this for the lease). **Wave 1 depends on this** and on the workflow
engine's lease expiry (DP-47). The schema keeps a head-only branch for `format_version` 1 (a tagged
`oneOf` on `format_version`), so that payload renders "unsupported request" with Deny, not "data
unavailable"; any other format is `FRAME_INVALID`.

**Reproducing the workflow fixtures.** The four entries in
[approval-captures.json](../../../../../apps/dashboard/src/lib/contract/approval-captures.json)
pair a controller view with its projected detail and preview. Use Python 3.12 and revision
`6000f8867982023f0e47316166f25e89ada31aad`, temporary stores, fake clocks and test principals.
Keep each raw view. Check the controller payload and body digests before projecting it.
Request IDs, controller incarnations and grant IDs can change on each run.

1. In the setup of `tests/test_oc_workflow_controller_adapter.py`, build a pipeline lease
   with `_make_lease_request`. Bind `lane-alpha` and `runner-b / lane-alpha`, allow remote
   workers and call `propose_run_lease`. Capture the operator's `controller.view`.
2. Admit two separate restartable test runs with `_approve_flow_a_run`. Mark both running in
   the test store, shut down and call `_start_restarted_daemon`. Use `build_resume_batch_card`
   with only the first ID selected. Capture `propose_resume_batch` through the operator view.
   Require both an eligible run and a held-apart run.
3. Use the sample setup in `tests/test_oc_workflow_supervision_runtime.py` for
   `build_calibration_replay_grant_body`. For the synthetic case use two samples,
   `decisions:local-rules-v1`, effort `none`, no disclosure and zero spend. For the refusal
   case use three samples, `decisions:haiku-fast`, effort `low`, error excerpts and a
   50,000 micro-USD cap. Submit each with `propose_calibration_replay_grant` and capture the
   view. Both use a test catalogue. Stop before approval, consumption or any provider call.

Use the mappings above to project the views. The controller capture checks in
`schema-core.spec.ts` reconstruct the source payload and body from the projections and
compare both, including every target, limit, sample ID and held-apart reason.

**The oracle lives outside the schema.** The list above is the design. In code it is
`contract/oracle/approval-material.json`: per Tier A kind and per `inbox.get` leaf (`gate_kind` and,
for `code_review`, `pin_state`), the material paths and the allowed omissions `{path, reason,
resolves_to?}`, written by hand. The checks are containment: every oracle material path is in the
schema's `x-oc-must-display`, and every schema omission is an oracle allowed omission with the same
reason. Showing more than the oracle needs is allowed; hiding more is not. Review conventions cannot
protect the oracle, so CI does. The **guard set** is the oracle, `lint.ts` and `lint.spec.ts`, the
twin spec, the component twin test and the host oracle test; the **subject set** is the schema and
the card registry (globs: guard set in V12, subject set in the [5](#5-requests-to-other-lanes) CI
owner item). A PR may touch the guard set or the subject set, never both, and the user reviews a
guard PR on its own. **Landing order:** to tighten (add a material path), land the schema and card
first (a subject PR, which containment allows), then the oracle (a guard PR that makes it binding).
To loosen (allow an omission), land the oracle first (a guard PR the user reviews as a loosening),
then the schema. A kind's card and its must-display list are one registry entry (a schema path with
no card field fails the build). V12 holds the tests.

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
carries a closed `gate_kind` that selects the binding variant. `code_review` binds nine fields: the
common three (`displayed_item_revision`, `displayed_content_digest`, `expected_lane_seq`) and six
pins: `expected_repo_id` (`OperatorIdent`, the same bare string as the lease card's `repo_id`,
labelled with the run's `owner_role`; the frame echoes it as is). It has no `Withheld` branch: it is
a validated ASCII identifier, so projection cannot fail for its characters, and if the host still
cannot project it the item is projected as a pin anomaly (`pin_state: "anomaly"`, the pins and pin
inputs absent, `review_ready: false`, only `reject` offered, which binds the item revision,
`content_digest` and the tag, as in [2.4](#24-what-validation-is-and-is-not)); the other pins:
`expected_base_commit_sha`, `expected_commit_sha` and `expected_tree_oid` (`GitOid`);
`expected_artifact_digest` (`HostDigest`, the staged review artifact of prd_n3 T7); and
`review_pin_v2_sha256` (`HostDigest`, the second covering digest). It covers `expected_lane_seq`,
the five pins, `content_digest` and the item and run fields the card shows (`item_id`,
`item_revision`, `workflow_run_id`, `lane_key`, `step_id`, `spec_digest`, `workflow_plan_digest`,
the actions, the artifact's `blob_sha256`, and `target_addr` and `target_incarnation_id`, a proposed
addition to PRD N's pin), so it hides nothing. A `decision` gate binds the common three, has no pins
and carries no `evidence_artifact`. `expected_lane_seq` is the only name for the lane position: no
alias, no second field. The host reads all nine values from the live rows inside its transaction,
recomputes `content_digest` and `review_pin_v2_sha256` from live columns, and compares each with the
frame's echo; a frame value is never trusted. A pin or digest mismatch is `TARGET_CHANGED`, a
revision or content mismatch `STALE_ITEM_REVISION`, a lane position mismatch `STEP_SUPERSEDED`. The
projection recomputes `review_pin_v2_sha256` too ([2.4](#24-what-validation-is-and-is-not)
self-check).

**Anomaly and closed variants.** The `code_review` branch of `inbox.get` and `inbox.list` rows is a
tagged `oneOf` on `pin_state` (`normal`, `anomaly`, `closed`) with the tag in `required` (lint
L12); `inbox.resolve` binding accepts only `normal` and `anomaly` (a command frame tagged `closed`
is `FRAME_INVALID`). **`pin_state` is `closed` if and only if `status` is one of `resolved`,
`auto_resolved`, `superseded` or `expired` (a status outside the five Wave 1B values is
unprojectable); otherwise (`status = 'open'`) it is `anomaly` if and only if the host's projector
sets `pin_anomaly`, for any reason.** Each leaf is a closed object with `gate_kind` and `pin_state`
as `required` `const`s:

- `normal`: the six pin fields; `pin_anomaly` is `const false`, `pin_verified` `const true` and
  `anomaly_reason` null.
- `anomaly`: every pin field and every pin input absent (the six pins, `workflow_run_id`,
  `lane_key`, `step_id`, `spec_digest`, `workflow_plan_digest`, `owner_role`, `target_addr`,
  `target_incarnation_id`, `expected_lane_seq`, `evidence_artifact`; one present is invalid). It
  carries only fields that always have a valid value: `item_id`, `item_revision`, `content_digest`,
  the tags, `anomaly_reason`, the `Authored` text (`Withheld` where it cannot be projected) and
  `actions[]`, which is `[{"action_id": "reject", "kind": "reject", "label": null}]` ONLY when the
  pinned plan for the step-one item row's run loads, passes integrity and the gate state named by
  `workflow_steps.state_name` for `(item.workflow_run_id, item.step_id)` declares `reject` with its
  `gate_reject` edge to `terminal_reject`, and `[]` otherwise (showing the recovery line instead,
  including when the run is missing, the plan snapshot fails integrity, `item.step_id` fails its
  grammar, the `workflow_steps` row is missing, or a pre-6.6 plan loads without declaring
  `reject`/`gate_reject` on that gate state; both projection and resolve derive `actions[]` from
  this same source, reading `workflow_steps` (`state_name` only) only after `pin_state` in
  projection or after the stateless action-kind check on the anomaly path in resolve; PR #183
  `5217b95`, merged on `main` as `c0c5f9d`, `WAVE1_GATE1_WALKTHROUGH.md` §3.6 rulings 6.3 and 6.6).
  `pin_anomaly` is `const true`, `pin_verified` and `review_ready` `const false`, there is no
  approving action, and `anomaly_reason` is a closed `HostCode` enum, PRD N's list:
  `tampered_storage_class`, `malformed_pin_input`, `review_pin_mismatch`, `workflow_run_missing`,
  `policy_digest_mismatch`, `primary_artifact_missing`, `ambiguous_primary_artifact`,
  `artifact_digest_mismatch` and `malformed_item_metadata`. A stored pin value that fails its
  grammar, `expected_repo_id` included, is `malformed_pin_input` ([5](#5-requests-to-other-lanes));
  it is never put in a frame, withheld or echoed. The leaf's `content_digest` is computed
  byte-identically by projection and resolve as `sha256_canonical` with domain tag
  `"oc-n3-inbox-anomaly-leaf-v1:"` over the exact projected anomaly leaf fields (omitting
  `content_digest` itself and every absent pin and pin input): `item_id`, `item_revision`,
  `pin_state: "anomaly"`, `anomaly_reason`, the outbound sanitised or `Withheld` presentation
  fields (`title`, `summary_md`, `severity`, `source_label`, timestamps), and the leaf's projected
  `actions` array (`[{"action_id": "reject", "kind": "reject", "label": null}]` or `[]`, derived
  from the pinned plan snapshot, independent of persisted `actions_json` and strictly separate from
  PRD N's persisted normal-row `human_inbox_items.content_digest`), so no field it cannot carry is
  in the digest.
- `closed`: a third `required` `const` branch of the `code_review` `oneOf` in `inbox.get` and
  `inbox.list` for rows whose `status` is one of the four closed Wave 1B values (`resolved`,
  `auto_resolved`, `superseded`, `expired`). It carries `item_id`, `item_revision`, `status` (the
  wire value, a closed enum of `resolved`, `superseded` and `expired`; `auto_resolved` is projected
  as `resolved` per `oc_workflow/inbox.py:146`; never `pending`), the sanitised or `Withheld`
  presentation fields, `pin_anomaly: const false`, `pin_verified: const false`, `review_ready:
  const false` and `actions: const []`. Like `anomaly`, it carries no pin field and no pin input
  (one present is invalid), so no unverified or tampered closed row is ever certified
  `pin_verified: true` or emits malformed pin inputs. The projector never calls `pin_state` on it
  (zero `workflow_runs` and zero `actions_json` reads); the client draws it with no tamper line and
  no buttons. A command frame tagged `closed` is `FRAME_INVALID`: resolve never needs one because
  the closed-status exit runs before the tag match.

An item whose `item_id`, `item_revision` or `content_digest` cannot be projected, a row whose
`status` is outside the five Wave 1B values (`open`, `resolved`, `auto_resolved`, `superseded`,
`expired`), or a `gate_kind = 'decision'` row with any non-NULL pin column (`expected_repo_id`,
`expected_base_commit_sha`, `expected_commit_sha`, `expected_tree_oid`,
`expected_artifact_digest`, `diff_digest`, `spool_relpath`; PR #183 §3.6 ruling 6.8), is not
projected at all: `inbox.get` gives `UNAUTHORIZED`, as for an unknown id (DP-07), the list skips it
and does not fail as a whole (PRD N's list must not, [5](#5-requests-to-other-lanes)), and the
header's Health Ribbon carries `inbox_unprojectable {count}`, drawn "N inbox items cannot be shown.
A lane may be waiting on one. No dashboard action is available. A gate timeout ends this wait only
while the run is running and its plan can be loaded. Revoking a run by hand is not available yet."
(*status: open, not decided for a release — no attended CLI command is implemented yet*), so a gate
that the operator cannot see is not a silent hang.

`pin_state(conn, item_row)` is defined for `code_review` rows only: a `decision` frame carries no
`pin_state` and the host never sets `pin_anomaly` on a `decision` item (PRD N's Wave 1 DTO has
pins on `code_review` alone), so no item is left without a valid frame; a `decision` row is valid
only when all seven pin columns above are `NULL` (else unprojectable and `UNAUTHORIZED` at shape
match, ruling 6.8). The projector and resolve call `pin_state` only on `status = 'open'`
`code_review` rows; the classifier itself never reads `status` (matching `oc_workflow/inbox.py`'s
`_detect_row_pin_anomaly`), so a test may call it directly on a closed row. Any `code_review` row
with a closed Wave 1B status projects the `closed` leaf above (never calling `pin_state`, never
claiming `pin_verified: true`, zero `workflow_runs` and zero `actions_json` reads, no tamper
warning line and `actions: []`), and any unknown `status` outside the five Wave 1B values is
unprojectable (`inbox_unprojectable`). `pin_state` is one host classifier function: the projector
calls it over each open `code_review` item row it projects, and `inbox.resolve` calls it over its
live open `code_review` item-only read after the closed-status exit inside the decision transaction
(never reusing a pre-joined `workflow_runs` row read). **The step-one item-only read
(1.3)** selects every `review_items` column except `actions_json` (identity, revision, `status`,
`gate_kind`, `audience_role`, the stored pin inputs and every other column the shared classifier
reads for `malformed_item_metadata`: presentation, state, `metadata_json`, `target_addr`,
`target_incarnation_id`, timestamps), from `review_items` only, with no `workflow_runs` join or
subquery, so zero `workflow_runs` and zero `actions_json` reads occur before authority or on a
`gate_kind` mismatch. `gate_kind` (`code_review` or `decision`) and `audience_role` are Wave 1C
columns on PRD N's `human_inbox_items` (`prdn-item-authority-columns`,
[5](#5-requests-to-other-lanes); maintainer rulings decided in PR #183 exact head `5217b95`,
`WAVE1_GATE1_WALKTHROUGH.md` §3.6, rulings 6.1 to 6.8). PRD N stores
`workflow_awakeables.allowed_resolver_role` uppercase (`OPERATOR_ONLY`, `HOST_INTERNAL`);
`post_gate` stamps `audience_role` in the same transaction via the exact closed 1:1 map
`OPERATOR_ONLY` to `operator_only` and `HOST_INTERNAL` to `host_internal` (`orchestrator_subtree`
does not exist in Wave 1; Wave 2 adds it with a stored `audience_principal`), never from
`workflow_runs.owner_role` or `owner_scope`, and immutable on the row (enforced by a
`BEFORE UPDATE OF gate_kind, audience_role` trigger and table `CHECK` constraints requiring host
gates to have non-NULL `gate_kind`/`audience_role` with `source_kind = 'host_workflow_engine'` and
`lane_paused = 1`, `decision` rows to have all seven pin columns `NULL`, and replacing Wave 1B's
`lane_paused`/`spool_relpath` check (`oc_workflow/store.py:455-461`) with `(gate_kind IS 'decision'
OR spool_relpath IS NOT NULL)` (using `IS` so SQL three-valued `NULL` on non-gate rows cannot
bypass the check) so `decision` rows can be inserted under `lane_paused = 1`). Old rows are never
deleted, only superseded: an audience change marks the retained row `status = 'superseded'`,
invalidates its old awakeable, and posts any replacement with new columns `replacement_seq`
(`0, 1, 2, ...`) and `supersedes_item_id` (`UNIQUE`, nullable FK, enforced by the
`replacement_seq`/`supersedes_item_id` chain `CHECK`), deriving `item_id` and `dedupe_key` from
`(workflow_run_id, lane_key, step_id, expected_lane_seq)` plus `replacement_seq` only when
`replacement_seq > 0` so first items keep their exact Wave 1B `dedupe_key` and `item_id` while
replacements never reuse an earlier `item_id` (enforced by `UNIQUE` host-gate-scoped
`idx_human_inbox_step_history` and `idx_human_inbox_step_open`, `idx_human_inbox_supersedes`, and a
newly minted `workflow_awakeables` token carrying immutable deferred-FK origin binding
`workflow_awakeables.item_id`; the Wave 1C SQLite two-table rebuild migration preserves existing
`human_inbox_items.item_id` and `workflow_awakeables.token_hash`, backfills
`workflow_awakeables.item_id` solely from verified `gate_posted` event evidence, sets
`replacement_seq = 0`, and refuses on collision or missing open-awakeable origin). Per-item
authority mapping: `operator_only` authorises only a `Role.OPERATOR` principal; `host_internal`
authorises no dashboard or UDS principal; any missing, null or unknown value fails closed as
`UNAUTHORIZED`. **The `pin_state` lookup (1.3)** runs only after a matching `code_review`
`gate_kind` and uses the exact same shared inputs in projection and resolve section 1: that
step-one `review_items` row, `actions_json` read **only as opaque bytes** to recompute stored
`content_digest` and `review_pin_v2_sha256` (and detect unparseable bytes as
`malformed_item_metadata`, never using `actions_json` to decide which actions are allowed), the
`workflow_runs` row by `run_id` (presence, `run_id`, `workflow_id`, plus `spec_digest` and
`workflow_plan_digest` in Wave 1 or `policy_digest` in the v1 spike; never `status` or any other
run column), and the item's primary `review_artifacts` rows (stored columns only, opening no file).
**Action-only change (negative control, ruling 6.3):** if only `actions_json` changes after
posting, `pin_state` recomputes stored `content_digest`, finds a mismatch and sets
`pin_state: "anomaly"` (`review_pin_mismatch`, or `malformed_item_metadata` if the bytes no longer
parse); the projector displays no action from `actions_json` and offers `reject` alone (from the
pinned plan snapshot, ruling 6.6, or `[]` with the recovery line if the run is missing or the
snapshot fails integrity); `approve`, `mark_reviewed` and `request_changes` fail at the anomaly
path's stateless kind check (`INVALID_ACTION_FOR_REVISION`), a `normal`-tagged click fails at the
tag match (`TARGET_CHANGED`), and `reject` succeeds if every ruling 6.7/6.8 check passes (settling
the run as `'cancelled'`), else refuses atomically with the 6.7 code and mutates nothing. A
`reject` that carries the tag the host projected is therefore never stuck on `TARGET_CHANGED` while
the row is unchanged. A differing tag is `TARGET_CHANGED` with nothing consumed; a tamper that
flips the state emits no invalidate, so a displayed card can go stale silently, and that tag check
is what refuses it. The binding of an anomaly item is `displayed_item_revision`,
`displayed_content_digest` and `pin_state: "anomaly"`, with no `expected_lane_seq`, because the
lane position may be one of the values that cannot be projected.

**The anomaly path of `inbox.resolve`** is selected by the frame's tag, and its order is in
[4.3](#43-command-binding-to-what-the-operator-saw). Every frame, this one included, begins with
the **Wave 1C schema selector** (`sqlite_master` only, before any `human_inbox_items` read and
before target authority): the expected texts are not written by hand (because SQLite strips `IF NOT
EXISTS`, quotes table names on `ALTER TABLE ... RENAME`, and stores `sql IS NULL` for
`sqlite_autoindex_*`). At host start, the host runs its own Wave 1B DDL, its fresh Wave 1C DDL, and
its Wave 1B DDL followed by the Wave 1C migration, each in a private `:memory:` database on the
same SQLite library with `PRAGMA legacy_alter_table = OFF`, and records `(type, name, tbl_name,
sql)` from `sqlite_master` for `human_inbox_items`, `workflow_awakeables`, every index on them
(existing Wave 1B indexes, `idx_workflow_awakeables_item`, the three 6.5 `UNIQUE` indexes
`idx_human_inbox_step_history`, `idx_human_inbox_step_open`, `idx_human_inbox_supersedes`, and
autoindexes), and the three `BEFORE UPDATE` immutability triggers (`workflow_awakeables.item_id`,
`human_inbox_items` `gate_kind` and `audience_role`). Both sides are normalised identically (every
whitespace run collapsed to one space and ends trimmed; rows with `sql IS NULL` compare by `(type,
name, tbl_name)` only). A store whose set equals the fresh or migrated Wave 1C set gets Wave 1C
rules; one matching the Wave 1B set gets interim rules; anything else (missing or altered object
definition) refuses `command.inbox.resolve` with `INTERNAL` before any `human_inbox_items` read on
both paths and for an unknown `item_id`. Next come the step-one
item-only read (1.3) and per-item target authority (decided from `review_items.audience_role`
alone, failing closed to `UNAUTHORIZED` if missing, null or unknown, with zero `workflow_runs` and
zero `actions_json` reads before authority; **interim rule before `prdn-item-authority-columns` is
`done`:** target authority is principal-level only: a principal that is not `Role.OPERATOR` is
`UNAUTHORIZED` for every `item_id` before any `review_items` read per PRD N's
`_require_operator_actor`, while for an operator `gate_kind` comes strictly from the step-one item
row (`code_review` iff `kind = 'human_gate_async' AND source_kind = 'host_workflow_engine' AND
lane_paused = 1`; Wave 1B posts no decision gate), with zero `workflow_runs` and zero
`workflow_spec_snapshots` reads, and `UNAUTHORIZED` for any other row; all Wave 1C
`gate_kind`-dependent and per-item-`audience_role`-dependent Tier B resolve outcomes remain blocked
as `PENDING(prdn-item-authority-columns)`, [5](#5-requests-to-other-lanes)) (the dashboard host's
interim Wave 1B awakeable check is ruling 6.7 row 1 and the interim anomaly refusal follows the
stateless action-kind check; both run after the shape and tag match, see
[4.3](#43-command-binding-to-what-the-operator-saw)) and the shape, closed-status exit and tag match
(`gate_kind` first, including rejecting `gate_kind = 'decision'` with any non-NULL pin column as
`UNAUTHORIZED`, and any gate-kind mismatch as `TARGET_CHANGED` with zero `workflow_runs` and zero
`actions_json` reads; then the **closed-status exit** before `pin_state`: `resolved` or
`auto_resolved` (both in Wave 1B's `status` `CHECK`, `oc_workflow/store.py:417-423`,
`oc_workflow/inbox.py:146`; no Wave 1 path writes `auto_resolved`) -> `STALE_ITEM_REVISION`,
`superseded` -> `STEP_SUPERSEDED`, `expired` -> `AWAKEABLE_EXPIRED`, and any other value other than
`open` -> `STALE_ITEM_REVISION` (failing closed, as `oc_workflow/inbox.py:1518-1524`; the codes are
Wave 1B's, `oc_workflow/inbox.py:2614-2617` and `1508-1511`, and unlike Wave 1B, which checks
`superseded` only after `_check_run_eligible_in_tx` at `oc_workflow/inbox.py:2619-2620`, this exit
runs before any run read); only after a matching `status = 'open'` `code_review` gate kind does
`pin_state(conn, item_row)` run the `pin_state` lookup (1.3, reading `actions_json` only as opaque
bytes for stored digest recomputation), and a differing tag is `TARGET_CHANGED` with no
`workflow_runs` column read outside the `pin_state` lookup, zero `actions_json` reads after
`pin_state`, no pause test (`status`), no awakeable, lane or lease read and no row mutated, so an
anomaly-tagged frame against a `decision` row or an open normal row never reaches the anomaly
path). The path's first check after those is
the stateless action-kind check from the host's fixed action-id-to-kind table, which reads no
state: only the host's fixed anomaly terminal action id (`"reject"`, kind `reject`) is accepted.
`mark_reviewed`, `choose_option` (the approving kinds, whose ids a stored revision may still hold)
and `request_changes` (which resumes a lane whose pins cannot be trusted) are
`INVALID_ACTION_FOR_REVISION` before any other anomaly step, with no `workflow_runs` column read
outside the `pin_state` lookup (1.3), zero `actions_json` reads after `pin_state`, no
`workflow_steps` read, no pause test, no awakeable, lane or lease read and no row mutated. Because
PRD N's compiler requires every `human_gate_async` `code_review` gate to offer `reject` with a
`gate_reject` transition to a `terminal_reject` terminal (ruling 6.6), `reject` availability comes
from the pinned plan snapshot (`workflow_spec_snapshots`) and the step's gate state
(`workflow_steps.state_name` for `(item.workflow_run_id, item.step_id)`), never from mutable
`actions_json`. In the interim before Wave 1C, the dashboard refuses anomaly-path `reject` with
`UNAUTHORIZED` right after the stateless action-kind check because origin binding does not exist
yet (no manual revoke command exists yet — *status: open, not decided for a release*; a gate
timeout ends the wait only while the run is running and its plan can be loaded). In Wave 1C, inside
the same `BEGIN IMMEDIATE` transaction
(matching merged PR #183 ruling 6.4 step 4), the host first compares `displayed_item_revision` and
the projected anomaly leaf's `content_digest` (recomputed byte-identically via
`"oc-n3-inbox-anomaly-leaf-v1:"` over the anomaly leaf's own projected fields and projected
`actions` array derived from the step-one item row's run through `pin_state` and
`workflow_steps.state_name` for `(item.workflow_run_id, item.step_id)`, strictly separate from PRD
N's persisted source-row `human_inbox_items.content_digest` and never compared against it ->
`STALE_ITEM_REVISION`), and then runs every ruling 6.7/6.8 check in `consume_gate_in_tx` in exact
order 1 to 10 before the first write: row 1 awakeable named by `item.awakeable_ref` exists, its
immutable `workflow_awakeables.item_id` equals the resolved `item_id` (origin binding; the item's
`workflow_run_id`, `lane_key` and `step_id` are not compared here because they may be the tampered
values), and its uppercase `allowed_resolver_role` maps under ruling 6.1 to an audience the
principal holds and equals `item.audience_role` (`UNAUTHORIZED` with zero side effects on missing
awakeable, origin mismatch or role mismatch), row 2 awakeable unconsumed and not invalidated
(`STEP_SUPERSEDED`), row 3 awakeable unexpired at `decision_now_us` (`AWAKEABLE_EXPIRED`), row 4
run `aw.run_id` exists (`STEP_SUPERSEDED`), row 5 run not `paused` (`RUN_PAUSED`), row 6 run is
`running` (`STEP_SUPERSEDED`; already-terminal and `admitted_staging` runs are left untouched),
row 7 run lease unexpired and grant active via `_verify_run_lease_in_tx` (`STEP_SUPERSEDED`), row 8
lane `(aw.run_id, aw.lane_key)` and step `(aw.run_id, aw.step_id)` exist and satisfy
`_awakeable_lane_step_matches` plus `step_kind = 'await_human_gate'` (`STEP_SUPERSEDED`), row 9
plan snapshot loads and passes `require_snapshot_integrity` (`SNAPSHOT_INTEGRITY_FAILED`, wire
`INTERNAL`), ruling 6.8 plan-derived `gate_kind` matches `code_review` (`TARGET_CHANGED`), and row
10 the step's gate state declares `reject` with a `gate_reject` transition to `terminal_reject`
(`INVALID_ACTION_FOR_REVISION`). Any failure
rolls back the entire transaction with zero mutation to runs, lanes, steps, items, awakeables,
events or the receipt chain (writing only the bounded `inbox_resolve_rejected` audit row in its own
transaction). Apply, inside that single `BEGIN IMMEDIATE` transaction, marks the gate rejected,
locating it by `item_id` and its origin-bound `awakeable_ref` only: it takes `workflow_run_id`,
`lane_key`, `step_id` and `expected_lane_seq` exclusively from `workflow_awakeables` (never from
the item's potentially tampered columns) for `consume_gate_in_tx`, `HumanDecisionReceipt` and
`human_inbox_resolved`, records the live row's values as `observed_*`, consumes the awakeable with
no `GateSnapshotPin`, settles the run atomically via `consume_gate_in_tx` to `'cancelled'`, and
never builds a path or key from an unprojectable value. When `reject` cannot apply (such as a
missing run or failed snapshot integrity), no dashboard action is available: a gate timeout ends
this wait only while the run is `running` and its plan can be loaded, and revoking a run by hand
is not available yet (an attended CLI revoke/stop command is open and not decided for a release;
host-internal `stop_paused_run` exists only in library code). When `[reject]` is offered, the
anomaly card shows the host-voice line "The review pins are not shown: they could not be verified
(the client's text for the reason code). This item can only be rejected." (*status: open, not
decided for a release — no attended CLI `inbox inspect` command exists yet to show the stored
values*). When `actions` is `[]`, it shows "The review pins are not shown: they could not be
verified (the client's text for the reason code). No dashboard action is available. A gate timeout
ends this wait only while the run is running and its plan can be loaded. Revoking a run by hand is
not available yet." (*status: open, not decided for a release — no attended CLI revoke command
exists yet*).
The cases are in V2, V7 and V8. Variant names are proposed, owned with section 4.

**Actions.** An inbox action is `{action_id: HostId, kind, minutes?: HostNum, label: Authored |
null}`. `kind` is a closed enum (`x-oc-authority`) with one value per distinct effect:
`mark_reviewed`, `request_changes`, `reject` (the gate's terminal rejection through the host's
reject transition), `hold` (pause the gate for later without deciding), `choose_option`, `snooze`,
`navigate`, `dismiss` (working names). `dismiss` only clears an advisory item and never ends a gate;
`reject` is never advisory. The button text and accessible name are drawn from `kind` only. An
authored `label` sits beside the button as labelled authored text and never on it; for
`choose_option` the host draws the option ordinal and the authored option text beside it. Per item,
`mark_reviewed`, `request_changes`, `reject`, `hold` and `snooze` appear at most once and
`choose_option` at most 8 times with distinct ordinals. That is a semantic rule in all three
validators and a host check at creation, because the portable subset has no uniqueness keyword; the
schema bounds `actions[]` at 8. Approving actions are `mark_reviewed` and `choose_option`; every
other kind is non-approving. A host gate mints one fixed `action_id` per kind (Wave 1, as PR #116
names them: `approve` for `mark_reviewed`, and `request_changes` and `reject` for their own kinds),
so the host recognises an approving `action_id` that a `content_too_large` item does not offer and
refuses it as `CONTENT_TOO_LARGE_NO_APPROVE`; any other `action_id` outside the revision is
`INVALID_ACTION_FOR_REVISION`. `reject` needs no evidence coverage, so it stays available on an
unfetched page, on a `Withheld` field and on a `content_too_large` item; like every resolve, it is
refused with `RUN_PAUSED` while the run is paused. While paused, the run's open gates stay waiting
with their remaining TTL held (`paused_remaining_ttl_us`) and do not time out (`check_gate_timeouts`
processes only `running` runs); if the run's lease expires before a later boot or resume check, the
host revokes the run and supersedes its open gates. Until
[question 32](#6-open-questions-for-reviewers) is answered and a stop/revoke command ships (*status:
open, not decided for a release*), a paused run has no manual stop or revoke path in the dashboard
or CLI.

**Evidence.** In-card `evidence` is bounded and shown whole. Anything beyond it is a spool artifact
`evidence_artifact {blob_sha256, size_bytes, media_type, page_bytes, total_pages,
content_too_large}`, covered by `content_digest`. `media_type` is a closed `HostCode` (`text_plain`,
`text_markdown`, `application_json`) that the host sets by its own sniffing. `page_bytes` is the
constant 16384, `size_bytes` and `total_pages` are `HostNum` of at least 1, and `content_too_large`
is a host-set boolean. The host cuts pages on code point boundaries, stepping back up to 3 bytes, so
a page can be shorter than `page_bytes` and `total_pages` cannot be derived from `size_bytes`:
262131 bytes (87377 characters of 3 bytes) need 17 pages. The host sets `content_too_large` to
`size_bytes > 262144 or total_pages > 16`, and the client reads it and never derives it. A semantic
rule in all three validators makes a descriptor invalid (`FRAME_INVALID`) when `content_too_large`
differs from that formula, when `total_pages` is below `ceil(size_bytes / page_bytes)`, or when an
item with `content_too_large` carries an approving action. There is no upper bound on `total_pages`,
so a change to the host's cut never makes a view invalid; the host checks its own cut when it posts
the gate and sets `content_too_large` if the cut gives more than 16 pages, so `reject` stays
reachable. A `content_too_large` item shows the host-voice line "N KiB of evidence, over the review
limit; approving is not offered" and no pager; it keeps its non-approving actions
(`request_changes`, `reject`), and the host refuses to create it if none would remain. For any other
artifact the card shows "N KiB more evidence, not shown here" from `size_bytes`. The descriptor is
always `x-oc-must-display`: `blob_sha256`, `media_type`, `size_bytes`, `total_pages` and
`content_too_large` are displayed (the size line and the too-large line draw on them) and
`page_bytes`, a schema `const`, is on `x-oc-covered-not-shown` as `format`. `inbox.artifact` reads
the pages from the hashed buffer, never by reopening the path. The host keeps a ledger keyed
`(session, session_generation, item_id, item_revision, artifact_digest)` that holds the set of pages
fetched, in memory only (a restart starts it empty). "Every page" means the host's own partition of
the verified bytes, not the descriptor. A page is recorded only after a re-check under the decision
mutex that `.coord_degraded` is clear, the session is live and the item is still open at that
`item_revision` and `artifact_digest`, and the host evicts an item's entries on a revision bump, a
resolve or a supersede and the session's on retirement. An approving action (`mark_reviewed`,
`choose_option`) that binds an artifact is refused as `CONTENT_TOO_LARGE_NO_APPROVE` when
`content_too_large` is true, else accepted only if this session fetched every page, else
`EVIDENCE_NOT_VIEWED`. A page the host served but the client then dropped (a `StaleRead`, or a
`Superseded` after a link bump) can still count in the ledger: the client's disabled Approve is the
display gate and the ledger the host's check, and they may differ in that direction.
**The host can only prove "fetched by this session", not "seen".** So the
client fetches a page only when that page is rendered in view (`IntersectionObserver`, visible
time), after a trusted input event and with no prefetch, and keeps the approving action disabled
until then. The evidence pager is `data-agent-hidden` and outside the UI SDK registry
([prd_m3a2 bridge security](../../../prd_m3a2.md#bridge-security)). **Requirement:** only
`inbox.artifact`, reached from the pager's own handler on an `isTrusted` click or key (`pointerdown`
or `keydown`) on the pager control while it is visible, fetches pages; a `scroll` event, which a
script can cause, never does. The client core refuses `inbox.artifact` from an agent-originated
dispatch or continuation, as it does for commands, and an SDK tab, expand, filter, sort or scroll
that brings the pager into view fetches nothing. No automatic client path fetches a page: a refetch
after an invalidate, a reset or a link bump never requests `inbox.artifact`
([1.7](#17-client-shape-for-the-foundation-lane), Stale joins), so coverage of one `item_revision`
never carries over to the next. The named test V12 (4) holds each layer. `request_changes`,
`reject`, `hold`, `snooze`, `navigate` and `dismiss` never need it.

**Tier A kinds** (1.0 enum): `sandbox_launch_plan`, `paid_fallback_grant`, `workflow_run_lease`,
`calibration_replay_grant`, `config_propose_revision`, `input_lease` (prd_n3 §1) and
`workflow_resume_batch` (working name for the
[prd_n1 T13](../../../prd_n1.md#concrete-checkboxes-and-open-decisions) "Resume N paused workflows"
card). A kind with no client view, whose body is not covered, whose `instance_name` or `repo_id` is
not a valid `OperatorIdent`, or that waits on an open PRD N dependency (below) shows "unsupported
request": Deny stays, Approve is disabled, and the host refuses an approve for the same case (F15).
Until DP-50 lands, `approval.decide` is not in `enabled_ops`, so the card shows no Deny either; the
operator denies from the CLI.

Only an operator can request a run lease or resume batch. A lease's `requested_by` identifies
the actor. Treat the card as unsupported if this differs from the controller operator. The
resume session ID has its own namespace. For replay, compare `requesting_principal` with
`operator_session` for the operator and with `workflow_orch` for the orchestrator.
The role must match the body's owner role. A mismatch makes the request unsupported.

**`workflow_resume_batch`.** Before projecting a resume entry, the host must check every key
in the captured entry. If even one entry contains a key the card cannot represent, the **whole
batch is unsupported**. The host must never copy only the known keys or omit the affected run.
In particular, any `semantics_version` key is unsupported in this version of the card, even
when the six required limit names match. The host change must include a refusal test with an
otherwise valid batch whose second entry adds `semantics_version: "wave2-statechart-v1"`.
It must refuse the entire batch before display, including when the first entry is supported.

Show card ID, digest, operator session ID, expiry in microseconds
and 1–16 eligible runs in order. Each has run and workflow IDs, instance name, spec and plan
digests, route kind, all reachable effects, starter role, autonomy, remaining limits, separate
usage, reserved generation, target selector, remote permission, bound targets, signals and fresh
lease expiry in microseconds. Both lease and resume allow 16 targets and 16 signals per run.
The host projects local targets as `{kind: local, instance}` and remote ones as
`{kind: remote, worker, instance}`. Show Worker (Local or its exact name) and Instance as
separate labels on the card itself. Follow oc_controller.py lines 365–372 and
[oc_address.py](../oc_address.py) lines 30–31 and 193–207. Atoms use lower-case ASCII letters,
digits and interior hyphens, at most 32 characters for a worker and 24 for an instance. Reject
reserved names. The Wave 1 controller accepts additional strings at lines 658–668. The host
must call the equivalent of `projectApprovalTargets` before display and require the instance
or `worker + " / " + instance` to match the captured bytes exactly. Otherwise the entire
request is unsupported. The original captured string remains the digest and binding input.

Carry up to 16 held-apart runs separately with both IDs and **all** exclusion reasons in sorted
order. The reasons are `needs_reconcile`, `digest_mismatch`, `operator_paused`,
`supervision_dispatch_reconcile`, `lease_expired`, `created_at_out_of_range`,
`operator_unchecked` and `not_reconfirm_paused`. Preserve `STORE_DEGRADED` during recovery.

**Restart fence.** `daemon_incarnation` must equal pin.revision. Show it once as “Daemon start ID”
under technical details. The separate controller incarnation stays hidden. The card digest covers
eligible and held-apart runs. Their state versions and eligible runs' sequence and head hash are
hidden fences. Restart rechecks held runs and their reasons in the consuming transaction, excluding
the selection marker `operator_unchecked` from the live comparison. A change supersedes the card.

**Dependencies on PRD N.** Requests (1) to (5) of the resume and lease cards item in
[5](#5-requests-to-other-lanes) (`reachable_effects[]` on each entry, which the adapter fills only
from the pinned plan snapshot; the held-apart re-read; the lease body; the V12 resume fence walk;
the lease clock) say what holds until each lands; the `repo_id` request of 4.1
(`prdn-repo-id-lowercase`) and the Wave 1C item columns, `workflow_awakeables.item_id` origin
binding and migration, ruling 6.7/6.8 apply checks and re-pinning `review_pin_v2_sha256` on every
`item_revision` bump of 1.3 and 5 (`prdn-item-authority-columns`) are listed with them.
`contract/oracle/pending-deps.json` (a
guard-set file) lists them with a status, and V12 fails if a dependency is `done` while anything
pending on it is still skipped. A kind that waits on an open dependency is an unsupported request
in the client and is refused for approval by the host too (F15), which carries the ids as a
constant generated from the same file.

**Proposed resolution (needs review): a run changed after display.** A (recommended, ~0.5 day):
`CARD_SUPERSEDED`, resume nothing, a fresh card shows the changed run apart. Pro: one digest,
matches "resumes exactly that set". Con: one more approval. B (~1.5 days): resume the unchanged
subset. Pro: matches "stays paused" literally. Con: needs a partial digest and a second card.

**Command order.** The host stops at the first failure. Sections 2 and 4 link here.

| Step | Check | Failure |
|---|---|---|
| 1 | Admission: transport auth (cookie, Origin, CSRF, or the UDS principal), size, strict parse, schema, `contract`, `minor` | `UNAUTHORIZED`, `FRAME_TOO_LARGE`, `FRAME_INVALID`, `CONTRACT_MISMATCH`, `OP_DISABLED`, `START_INPUTS_INVALID` (`command.workflow.start` only; the last check of step 1, after `contract`, `minor` and `OP_DISABLED`, so a disabled op or a mismatched contract never runs the input rules; it stores nothing) |
| 2 | **Mutex, first section:** while `.coord_degraded` is set, refuse every command with `STORE_DEGRADED` before any row is written (settling waits); session live and same generation (`touch=False`); operation lookup by `(principal, key)` ([operation record](#operation-record)), then the full-table check only on a miss: `applied` with the same body hash returns the stored result with `replayed: true`; `pending` is settled against the store's receipt first (outside the mutex, below), and a row still in flight answers `OPERATION_UNSETTLED`; another body is `IDEMPOTENCY_CONFLICT`; Wave 1C schema selector (`sqlite_master` only, before any `human_inbox_items` read and before target authority: normalized `(type, name, tbl_name, sql)` set compared against the host's `:memory:`-derived fresh/migrated Wave 1C and Wave 1B DDL sets (1.3) -> Wave 1C rules, interim rules, or `INTERNAL` on both paths and for an unknown `item_id`); target authority, a cheap pre-check, per item, decided from the step-one item-only read (`review_items.audience_role` alone, lowercase `operator_only | host_internal` stamped 1:1 from uppercase `workflow_awakeables.allowed_resolver_role` `OPERATOR_ONLY | HOST_INTERNAL`, failing closed to `UNAUTHORIZED` if missing, null or unknown; no `workflow_runs` join or subquery and omitting `actions_json`; until `prdn-item-authority-columns` is `done`, target authority is principal-level only: a principal that is not `Role.OPERATOR` is `UNAUTHORIZED` for every `item_id` before any `review_items` read per `_require_operator_actor`, while for an operator `gate_kind` comes strictly from the step-one item row (`code_review` iff `kind = 'human_gate_async' AND source_kind = 'host_workflow_engine' AND lane_paused = 1`, else `UNAUTHORIZED`), with zero `workflow_runs` and zero `workflow_spec_snapshots` reads, and all Wave 1C `gate_kind`-dependent and per-item-`audience_role`-dependent Tier B resolve outcomes remain `PENDING(prdn-item-authority-columns)`) (the dashboard host's interim Wave 1B awakeable check is ruling 6.7 row 1 and the interim anomaly refusal follows the stateless action-kind check; both run after the shape and tag match, see 4.3) that discloses no state (unconditionally, a missing or deleted item is `UNAUTHORIZED` here with zero `workflow_runs` and zero `actions_json` reads, and an operator-only gate probed by `-o` is `UNAUTHORIZED` with the same code, before the shape and tag match, which compares only an existing, authorised row, and before the stateless action-kind check); the frame's shape, closed-status exit and tag match against the live row's `gate_kind`, `status` and `pin_state`, for every frame, an anomaly-tagged one included (check `gate_kind` first on the item-only read, refusing `gate_kind = 'decision'` with any non-NULL pin column as `UNAUTHORIZED`, and a `decision`-shaped frame against a `code_review` row or a `code_review` frame, tagged `normal` or `anomaly`, against a `decision` row as `TARGET_CHANGED` with zero `workflow_runs` and zero `actions_json` reads; then the closed-status exit before `pin_state` (1.3: `status` `'resolved'`, `'auto_resolved'` or any other non-`'open'` value -> `STALE_ITEM_REVISION`, `'superseded'` -> `STEP_SUPERSEDED`, `'expired'` -> `AWAKEABLE_EXPIRED`, using Wave 1B's codes ahead of any run read); only `status = 'open'` reaches `pin_state`: after a matching open `code_review` gate kind, `pin_state(conn, item_row)` runs the `pin_state` lookup (1.3, reading `actions_json` only as opaque bytes for stored digest recomputation, never for action authorization), and a differing tag is `TARGET_CHANGED` before the stateless action-kind check, revision compare and ruling 6.7 rows 1 to 5; any shape or tag mismatch forbids reading any `workflow_runs` column outside the `pin_state` lookup, reading `actions_json` outside `pin_state`, reading `workflow_steps`, reading the run's `status` (the pause test), reading any awakeable, lane or lease, or mutating any row; a matching anomaly-tagged frame then takes the anomaly path of 4.3); stateless action-kind check (fixed host table only, zero `actions_json` read for action membership); displayed revision equals live (`STALE_ITEM_REVISION`, matching merged PR #183 ruling 6.4 step 4); for a Tier B normal resolve, ruling 6.7 rows 1 to 5 in exact order (row 1: dashboard host's own interim Wave 1B predicate `workflow_awakeables WHERE token_hash = item.awakeable_ref` exists, `run_id`/`lane_key`/`step_id` match item, `allowed_resolver_role = 'OPERATOR_ONLY'` -- not Wave 1B's `_check_awakeable_in_tx` -- or Wave 1C `workflow_awakeables.item_id` origin binding, `allowed_resolver_role` <-> `audience_role` match, and `aw.run_id`/`lane_key`/`step_id` == item -> `UNAUTHORIZED`, row 2 awakeable unconsumed/not invalidated and item open -> `STEP_SUPERSEDED`, row 3 awakeable unexpired -> `AWAKEABLE_EXPIRED`, row 4 run `aw.run_id` exists -> `STEP_SUPERSEDED`, row 5 run not paused -> `RUN_PAUSED`), so no unauthorized, superseded or expired awakeable ever discloses `RUN_PAUSED` or reaches step 3; approving action not on a `content_too_large` item (the 4.3 order). Release. | `STORE_DEGRADED`, `SESSION_RETIRED`, `IDEMPOTENCY_CONFLICT`, `IDEMPOTENCY_TABLE_FULL`, `OPERATION_UNSETTLED`, `CONTROLLER_UNAVAILABLE`, `INTERNAL` (partially migrated store), `UNAUTHORIZED`, then `TARGET_CHANGED` (the shape or tag), `STALE_ITEM_REVISION` / `STEP_SUPERSEDED` / `AWAKEABLE_EXPIRED` (closed-status exit), `INVALID_ACTION_FOR_REVISION`, `STALE_ITEM_REVISION`, `STEP_SUPERSEDED`, `AWAKEABLE_EXPIRED`, `RUN_PAUSED`, `CONTENT_TOO_LARGE_NO_APPROVE` (the anomaly path's codes: [4.3](#43-command-binding-to-what-the-operator-saw)) |
| 3 | Slow checks, only for commands that have them (T7 `code_review`), with a bounded deadline, and with target and pins taken from the live row. Every `code_review` item gets the staged-spool verification below (no container, no host git); in live-workspace mode (Wave 2+) a bounded `safe_run` also reads `HEAD` and `HEAD^{tree}` from the workspace. The mode is a closed host column fixed when the gate is posted, never the frame's. A stale tab, a replay, an unauthorized, superseded or expired awakeable, a paused run or an approving action on a `content_too_large` item never reaches this step, so none hashes a spool or starts a worker container. | `WORKER_UNAVAILABLE` (the `safe_run` part only) |
| 4 | **Mutex, second section:** while `.coord_degraded` is set, `STORE_DEGRADED` (checked again, because step 3 ran unlocked); session, operation lookup again (a same-key request that waited on the mutex now finds the first one's row), the same Wave 1C schema selector (`sqlite_master` only, before any `human_inbox_items` read; `INTERNAL` on any schema not matching the `:memory:`-derived Wave 1C fresh/migrated or Wave 1B DDL sets, 1.3) and staged read as step 2 (step-one item-only read from `review_items` for target authority on `audience_role` and `gate_kind` compare, including `decision` pin-NULL check, with zero `workflow_runs` and zero `actions_json` reads, so a nonexistent `item_id` is `UNAUTHORIZED` with zero `workflow_runs` and zero `actions_json` reads, while an audience-changed item is never deleted: it keeps its immutable `audience_role` with `status = 'superseded'` and its old awakeable invalidated, with any replacement carrying `replacement_seq`, `supersedes_item_id`, a distinct `item_id` derived from `(workflow_run_id, lane_key, step_id, expected_lane_seq)` plus `replacement_seq` when `replacement_seq > 0`, and a freshly minted origin-bound awakeable: an unauthorised principal gets `UNAUTHORIZED` at target authority before any run read, and an authorised principal gets `STEP_SUPERSEDED` from the closed-status exit, whatever `pin_state` tag and revision its matching-shape frame carries; then the closed-status exit before `pin_state` (1.3: `resolved`, `auto_resolved` or any other non-`'open'` status -> `STALE_ITEM_REVISION`, `superseded` -> `STEP_SUPERSEDED`, `expired` -> `AWAKEABLE_EXPIRED`), and `pin_state(conn, item_row)` only after a matching `status = 'open'` `code_review` gate kind), binding (the `pin_state` tag match against the live `pin_state` first, then the stateless action-kind check, then click binding per merged PR #183 §3.6 ruling 6.4 step 4 split by refusal code: `item_revision`/verified `content_digest` (`STALE_ITEM_REVISION`), `expected_lane_seq` (`STEP_SUPERSEDED`), and for `code_review` the six echoed pins/step 3 result/mode/spool stamps (`TARGET_CHANGED`), then ruling 6.7/6.8 ordered checks in exact row order 1 to 8 on every action: row 1 dashboard host's interim Wave 1B predicate or Wave 1C origin/audience + item run/lane/step check (`UNAUTHORIZED`), row 2 unconsumed/not invalidated (`STEP_SUPERSEDED`), row 3 unexpired (`AWAKEABLE_EXPIRED`), row 4 run exists (`STEP_SUPERSEDED`), row 5 run not paused (`RUN_PAUSED`), row 6 run `running` (`STEP_SUPERSEDED`), row 7 lease/grant active (`STEP_SUPERSEDED`), row 8 lane/step match (`STEP_SUPERSEDED`), then `content_too_large` and evidence coverage, then row 9 snapshot integrity (`INTERNAL`), ruling 6.8 plan-derived `gate_kind` proof and same-tx verified `GateSnapshotPin` for approving actions on `require_commit_pin` states (`TARGET_CHANGED`), and row 10 pinned gate state action declaration (`INVALID_ACTION_FOR_REVISION`)). The Tier B check order is stated once, in the [4.3](#43-command-binding-to-what-the-operator-saw) pseudocode. | `SESSION_RETIRED`, `IDEMPOTENCY_CONFLICT`, `OPERATION_UNSETTLED`, `CONTROLLER_UNAVAILABLE`, `UNAUTHORIZED`, `STALE_APPROVAL_REVISION`, `DIGEST_MISMATCH`, T7 codes, `RUN_PAUSED`, `CONTENT_TOO_LARGE_NO_APPROVE`, `TARGET_CHANGED`, `CARD_SUPERSEDED`, `APPROVAL_NOT_PENDING`, `EVIDENCE_NOT_VIEWED`, `STORE_DEGRADED`, `INTERNAL` |
| 5 | Apply and record, as one commit where the effect lives in the registry database, else a `pending` row (mutex), the controller call (no mutex), the `applied` row (mutex) ([operation record](#operation-record)). Release. A command refused in steps 1 to 4 stores nothing | `IDEMPOTENCY_TABLE_FULL` (before any effect), `OPERATION_UNSETTLED`, `CONTROLLER_UNAVAILABLE` |

**Staged spool verification.** The spool is the item's three immutable files (`base_diff.patch`,
`verify_evidence.json`, `manifest.json`), in a directory no sandbox mounts, owned by the daemon
(`st_uid == euid`), mode `0o500`, with files `0o400` and `st_nlink == 1`. The sealer writes each
file to a temporary name, fsyncs, closes every handle and renames it into the item directory, so no
handle opened before the seal can write afterwards. In step 3 the host walks to the directory with a
directory fd anchored at `$STATE`, `O_DIRECTORY|O_NOFOLLOW` on each component (never resolving
through the sandbox), and opens each file with `O_NOFOLLOW` relative to it. It takes `fstat` of the
open fd before it reads, checks the invariants and the file's cap from that stamp (`base_diff.patch`
at most 4 MiB, each JSON file at most 64 KiB), hashes through that fd reading at most cap + 1 bytes,
and takes `fstat` again after the read. The stamp is the 8-tuple `(st_dev, st_ino, st_size,
st_mtime_ns, st_ctime_ns, st_mode, st_nlink, st_uid)`. `st_ctime_ns` is required: a rewrite that
restores the mtime still moves it, and a stamp taken only after the read would miss a rewrite
between hash and stamp. The host also records the directory's `(st_dev, st_ino, st_ctime_ns)` and
checks that it holds exactly the three names. Any difference, an extra file, a broken invariant or a
hash mismatch is remembered as a spool error. The step 3 result is the artifact digest, the
manifest's `repo_id`, `base_commit_sha`, `commit_sha`, `tree_oid` and diff digest, and `total_pages`
recomputed from the hashed bytes. `manifest.json` is parsed from the hashed buffer, as evidence
pages are, and is never re-read from the path. In step 4, inside the transaction and without
reading content, the host compares each with the live pins and the item's evidence, takes `fstat`
of each fd and `fstatat` of each name and of the directory, and requires every tuple, the
directory identity and the name set to be unchanged. Any difference, or a remembered error, is
`TARGET_CHANGED` with nothing consumed. A step 3 result from one mode never satisfies the other:
step 4 re-reads the mode from the row.

The revision pre-compare in step 2 is added here so that a stale tab never hashes a spool or starts
a container; it is a decision for review. Replay precedes binding because the revision moved when
the first call applied. The controller raises one `InvalidRequest` for a revision or digest
mismatch, so the daemon compares first and maps to the two codes. **One mutex, never held across a
spool hash or `safe_run`:** every command section, logout, revoke, expiry retirement,
`dashboard_open` supersession and UDS connection loss take the daemon decision mutex, in the
order decision mutex, registry `BEGIN IMMEDIATE` (Tier B), `oc_controller` lock (Tier A).
A Tier B decision therefore serialises with retirement. A Tier A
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
A row is `(principal, session, key, body_sha256, op, op_id, attempt_id, not_after, instance, state,
forgotten, result, created_at)`. `op_id` is a random 128-bit value minted with the row and kept for
its life; it names the operation to a store outside SQLite, and only the daemon passes one.
`attempt_id` is new per run. `instance` is the controller's instance id, read from `ping` when the
row is committed. `not_after` is the call's deadline on `CLOCK_BOOTTIME`, tagged with the boot id:
the mint time plus 2 s, never more than `D_max` (30 s). `state` is `pending`, `applied`, `aborted`
or `parked`. `result` is the response `data` (a closed `Status`, the `receipt_id` or lease
`request_id`, at most 8 `invalidates` entries, each the 1.4 `{topic, key?}` item), so under 4 KiB by
construction, with no secret value ([4.1](#41-field-provenance)). A command refused in steps 1 to 4
stores nothing.

**`body_sha256` (contract proposal, for security).** The lower-case hex of
`sha256(b"oc-dashboard-op-body-v1:" || utf8(canonical))`, where `canonical` is the canonical JSON of
`{contract, minor, op, params, binding}` in the same form as for `run_parameters_digest`. One host
function computes it, and `host/digest-vectors.json` carries a `dashboard_op_body` kind that pins it
(V13(j)). `contract` and `minor` are in it because a row outlives a daemon upgrade: a stored result
of an older `minor` must not answer a request of a newer one. An attempt never changes them, so this
costs a retry nothing. `kind`, `id`, `session` and `idempotency_key` are not in it. With the `id`, a
retry would get `IDEMPOTENCY_CONFLICT` after a command that had applied. The key is already the
row's key, and another session of the same principal may retry (V13(b)).

- **Same store: `inbox.resolve`.** The awakeable consumption, the `HumanDecisionReceipt`, the
  in-daemon projection event and the pins are registry rows
  ([prd_n3 §1](../../../prd_n3.md#1-three-tier-human-inbox-strict-separation-from-oc_controller-approvals)).
  One `BEGIN IMMEDIATE` transaction inserts the row as `applied` with its `result` and applies the
  effect, so there is never a `pending` row.
- **Across stores: `approval.decide` and `workflow.start`.** The effect is in `oc_controller`, and
  the controller call never runs under the decision mutex. (1) Under the mutex, recheck the binding
  and commit a `pending` row with a new `attempt_id`, `not_after` and `instance` (from `ping`); for
  `workflow.start` the `run_id` is a pure host function of `op_id` (no new column) and is carried in
  the pending proposal: the start writes no `workflow_runs` row, and none exists until the approved
  lease is invoked, so a start never counts toward the 16 active runs. Release. (2) Call the
  controller with `(op_id, attempt_id, not_after, instance)`, waiting until `not_after`. Under its
  own lock, in the same section that applies the state change, it runs the fence check first (after
  `not_after`, tombstoned `attempt_id`, boot, another controller instance), so a fenced call is
  always `AttemptRefused`, never `Conflict` or `CapacityExceeded`; only then does it recheck
  revision and digest. It repeats the fence check, with one clock read, after every adapter read and
  just before any state change (`EXPIRED` and `STALE` included), so a call that waited past
  `not_after` changes nothing (a call can wait on the controller lock, so a check on arrival would
  be too early). For each call that returns it writes a receipt `(receipt_id, op_id, outcome)` in
  that same section (`outcome` is the returned `Status`, so `EXPIRED` and `STALE` are receipts too).
  A returned `Status` that is still `pending` (the controller was unavailable and decided nothing)
  is not a receipt: the row is deleted and the reply is `CONTROLLER_UNAVAILABLE`. A repeat of an
  `op_id` returns its receipt only for the same request (every call argument; for a start the daemon
  principal stored in the row, since the controller's proposer is the host's job identity), else a
  definite refusal. (3) Retake the mutex. Every row write here (`applied`, `aborted`, delete) is
  conditional on the row still carrying that `attempt_id`, and a result that arrives after the wait
  is dropped, so a stale reply never touches a re-armed row. Commit the row `applied` with the
  `result` built from the receipt (and the proposal's `request_id`), `forgotten = false`; then
  reply. Any exception the controller returns is a definite refusal, raised before any state change
  (`Conflict`, `InvalidRequest`, `Denied`, `CapacityExceeded`, `Unavailable`): the row, and with it
  a start's run identity, is deleted and the mapped error returned. A call refused as late or fenced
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
`run_parameters_digest` (all covered body fields), checked under its lock in the section that
creates the proposal. The daemon deletes the row and returns `START_ALREADY_PENDING`, whatever the
row's lifetime. Wave 1 rule: one pending start per operator, workflow, plan and inputs. The proposal
also refuses, as definite refusals before any approval exists, a stale `workflow_plan_digest`
(`DIGEST_MISMATCH`), 16 active runs (`CAPACITY_EXCEEDED`) and an `instance_name` that an active run
or another pending proposal holds (`START_ALREADY_PENDING`), the last checked in the same
controller-locked section as the duplicate-start key. Admission checks the last two again after
approval, so a lease approved for a name or a slot taken since (by a direct local mint, say) fails
at invoke: the approval is consumed, no run starts and `workflows.list` shows none, and the operator
starts again. A request that is decided or expired no longer blocks a new start. A same key with
another `body_sha256` is `IDEMPOTENCY_CONFLICT` in every state. The host does not rely on the
client's 60 s budget.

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
| `invalidate` | `{topics[{topic, key?}]}` from the 1.2 topic enum, at most 16 entries. `key` is the id of the one record that changed (`request_id` for `approvals`, `item_id` for `human_inbox`, the record's own id elsewhere), a `HostId` of at most 128 bytes; no `key` means the whole topic changed. A client entry that depends on a key is concerned by an invalidate only when it names the topic with that key or with no key ([1.7](#17-client-shape-for-the-foundation-lane), Stale joins). |
| `payload` | Only `thread.entries {sandbox_addr, thread_id, incarnation_id, first_entry_seq, entries[]}`, built by the projection's provenance verifier and decoded by the `thread.events` decoder (parity test). Applied only to the entry whose `sandbox_addr`, `thread_id` and `incarnation_id` are the same, and only when `first_entry_seq` continues held entries, else refetch. Coalesced per `(sandbox_addr, thread_id)`; above a per-thread rate cap the host sends `invalidate {thread}` instead. `approvals` and `human_inbox` invalidates have their own lane, so a thread flood never delays them. |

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
| `START_INPUTS_INVALID` * | invalid | 400 | A `command.workflow.start` `inputs` value broke a semantic rule: shape (`pattern`), size in bytes (`too_long`), `blank`, or a code point of the `sanitise` set (`forbidden_char`, [2.2](#22-the-portable-subset)). `error.field` names the field and `error.reason` the rule, both closed codes; the value is never echoed. Nothing was stored. Unlike `FRAME_INVALID`, it changes no view state: the form shows it beside the field and every control stays enabled. |
| `OP_DISABLED` * | denied | 403 | Op not enabled on this host. |
| `CURSOR_INVALID` * | invalid | 400 | Malformed or scoped elsewhere. |
| `STALE_APPROVAL_REVISION` *, `DIGEST_MISMATCH` * | conflict | 409 | Revision moved, or digest differs from live. A `workflow.start` whose `workflow_plan_digest` is not the one the host compiles now is `DIGEST_MISMATCH`. |
| `IDEMPOTENCY_CONFLICT` *, `APPROVAL_NOT_PENDING` *, `CARD_SUPERSEDED` * | conflict | 409 | Same key other body; controller `Conflict`; card replaced or incarnation changed. |
| `STALE_ITEM_REVISION`, `INVALID_ACTION_FOR_REVISION`, `STEP_SUPERSEDED`, `AWAKEABLE_EXPIRED`, `TARGET_CHANGED` | conflict | 409 | prd_n3 T7, verbatim. `TARGET_CHANGED` also covers a staged spool that is missing, unreadable or altered. |
| `STORE_DEGRADED` * | unavailable | 503 | `.coord_degraded` set. |
| `WORKER_UNAVAILABLE` * | unavailable | 503 | The T7 `safe_run` check of a live-workspace gate (Wave 2+) could not run. Nothing was consumed. A Wave 1 gate, which has only the staged-spool check, never returns it. |
| `CONTRACT_UNAVAILABLE` * | unavailable | 503 | The contract is missing or fails its pin ([2.7](#27-failure-and-recovery)). The dashboard has no endpoint then, so only `-o`, MCP and other write paths see this code. |
| `EVIDENCE_NOT_VIEWED` * | conflict | 409 | An approving action binds a spool artifact this session has not fully fetched ([1.3](#13-commands-writes)). |
| `CONTENT_TOO_LARGE_NO_APPROVE` * | conflict | 409 | An approving `inbox.resolve`, or an `inbox.artifact` read, on an item whose `content_too_large` is true ([1.3](#13-commands-writes)). Nothing was consumed or recorded; `reject` and `request_changes` remain. |
| `RUN_PAUSED` * | conflict | 409 | An `inbox.resolve` for a gate whose run is paused (a host restart, before the `workflow_resume_batch` approval, or another pause). Nothing was consumed; the gate stays open with its remaining TTL held (`paused_remaining_ttl_us`), does not time out while the run is paused (`check_gate_timeouts` processes only `running` runs), and can be resolved after the run resumes (or is superseded if the host later revokes the run on lease expiry at boot or resume). Every resolve, `reject` included, is refused while the run is paused. Until question 32 is answered and a stop/revoke command ships (*status: open, not decided for a release*), neither the dashboard nor the CLI offers a manual stop or revoke exit for a paused run. |
| `REGISTRY_BUSY`, `READ_DEADLINE_EXCEEDED` | unavailable | 503 | Projection codes. |
| `IDEMPOTENCY_TABLE_FULL` * | unavailable | 503 | 256 live `applied` or `aborted` rows, 16 `pending` or 16 `parked` rows, or 256 controller receipts: refused before any effect, so the client shows a definite refusal. |
| `HOST_UNAVAILABLE` * | unavailable | 503 | Rust did not write the request frame to the socket, so there was no effect: the bridge could not reach the daemon, a hello reply was malformed or carried a bad proof, or the daemon closed the connection after `bridge.hello` and before any session frame. A request whose frame was written and whose connection then closed is never this code ([1.8](#18-sessions-and-transports)). |
| `OPERATION_UNSETTLED` * | unavailable | 503 | An earlier attempt with this key may have taken effect and the host cannot yet confirm it. Nothing was re-applied ([1.3](#operation-record)). Retry with the same key after `retry_after_ms`. |
| `START_ALREADY_PENDING` * | conflict | 409 | A `workflow.start` for the same operator, workflow, plan and inputs already has a pending lease approval, or an active run or another pending start already holds its `instance_name` ([1.3](#operation-record)). Nothing was created. The client shows host-voice text, makes no retry, and a refetch shows the existing card if there is one. |
| `CAPACITY_EXCEEDED` * | conflict | 409 | The controller's proposal or event budget is spent (`CapacityExceeded`), or 16 workflow runs are active (`MAX_ACTIVE_RUNS_EXCEEDED`). Nothing was created. |
| `CONTROLLER_UNAVAILABLE` * | unavailable | 503 | `oc_controller` is not answering or is busy: the breaker is open, a read under the mutex timed out, a call was refused as late or fenced, or the controller returned a `Status` that is still `pending` (it decided nothing) ([1.3](#operation-record)). Nothing was applied. Tier A controls only; retry the same key after `retry_after_ms`. Not `.coord_degraded`: Tier B actions stay enabled. |
| `HOST_REFUSED` | unavailable | n/a | Bridge error from Rust: a well-formed `bridge.hello_begin` reply whose `host` differs from the compiled `EXPECTED_HOST`, checked before any proof check, with no `bridge.hello` sent. Latched for the process; shown as `fixture_in_release` in a release build and as `host_mismatch` otherwise; later `dashboard_open` calls fail without connecting. A malformed reply or one with no `host` is `HOST_UNAVAILABLE`, with normal retry and no latch; a bad proof with `host: "daemon"` follows the Hello row ([1.8](#18-sessions-and-transports)) |
| `INTERNAL` | internal | 500 | Includes projection `response_budget_too_small_*` and engine `SNAPSHOT_INTEGRITY_FAILED` (PR #183 §3.6 ruling 6.7 row 9). |

Controller exceptions map to wire codes, each a definite refusal with no state change: `Denied` to
`UNAUTHORIZED`, `Conflict` to `APPROVAL_NOT_PENDING` (for a lease proposal, to
`START_ALREADY_PENDING`), `InvalidRequest` to the binding codes, `CapacityExceeded` to
`CAPACITY_EXCEEDED`, `Unavailable` (a clock or fixture lookup failed) to `INTERNAL`. A call the
controller refuses as late or fenced (`AttemptRefused`) maps to `CONTROLLER_UNAVAILABLE`. Workflow
engine start and resolve errors map the same way, each a definite refusal with zero state change:
`STALE_WORKFLOW_PLAN_DIGEST` to `DIGEST_MISMATCH`, `MAX_ACTIVE_RUNS_EXCEEDED` to
`CAPACITY_EXCEEDED`, an active or pending `instance_name` to `START_ALREADY_PENDING`,
`OPERATOR_CHANNEL_REQUIRED` and an unknown `workflow_id` to `UNAUTHORIZED`,
`WAVE1_USER_WORKFLOW_UNSUPPORTED` to `OP_DISABLED`, a degraded store (`StoreDegradedError`) to
`STORE_DEGRADED`, `SNAPSHOT_INTEGRITY_FAILED` to `INTERNAL`, and an `INVALID_RUN_PARAMETERS` the
daemon's own check missed to `START_INPUTS_INVALID` only when the engine raises it with a
structured `field` and `reason` (never derived from exception text); otherwise to `INTERNAL`.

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
| Queries | In-flight fetches are deduplicated while in use by `op + canonical(params) + generation + link`, reference counted. Held data is keyed `op + canonical(params) + generation`, evicted on last release, and shown as stale (never fresh) across a `link` bump. No stale-while-revalidate cache. A link bump or a `stream.reset` removes every in-flight fetch from the dedup map (`mark_stale`, [1.10](#110-pseudocode)), so a caller after it never joins a fetch issued before it, whether or not the transport honoured the abort. A read cycle is one `load` call with its one extra fetch ([Stale joins](#17-client-shape-for-the-foundation-lane)); callers that join it share its result. |
| Stale joins | Each entry tracks `pending_seq`, `snapshot_seq` (the seq of the data it shows) and its **dependencies**: the topics of its query's `x-oc-topics` and, for a query with an id parameter, that id as its key (`request_id` for `approval.get`, `item_id` for `inbox.get` and `inbox.artifact`); a list or other query with no id parameter depends on the whole topic. An invalidate `{topic, key?}` **concerns** an entry when the topic is one of its topics and the invalidate has no `key`, the entry has no key, or the keys are byte-equal after strict decoding (no case folding, no normalisation). One that does not concern an entry leaves it alone: no `pending_seq`, no `fresh`, no request, so a stream of other approvals or inbox items never touches an open card. A concerning invalidate at or below `snapshot_seq` is skipped; any other raises `pending_seq` and **clears `fresh` at once**, so a bound view is disarmed from the invalidate, not only from a reset or link bump. A command response's `invalidates` take the same path with its `snapshot_seq` as the seq. **Cycle:** each read cycle captures `target = max(pending_seq, snapshot_seq)` when a request is issued, so a lagging host can never publish a snapshot older than the one displayed. A reply at or above `target` is published and is fresh only if it is also at or above the `pending_seq` on arrival; an invalidate that arrived in flight marks the entry stale again and schedules the next cycle, and never discards that publish, so the display advances and `snapshot_seq` moves. Arming returns only when the latest published snapshot is at or above the current `pending_seq` and was read after the last bump, reset and invalidate it must cover (same revision and digest: no new activation, dwell kept; for a Tier B view "digest" means each covering digest the view has, `content_digest` and, on a `normal` leaf, `review_pin_v2_sha256`; a changed revision, a changed `pin_state` or a changed covering digest (for Tier B, any one) needs the [4.3](#43-command-binding-to-what-the-operator-saw) re-arm even when the view was already disarmed, so a fresh read alone never restores arming over a changed value). A view whose own entity changes faster than a round trip stays disarmed, which is correct. Approve and Resolve arm only from a keyed bound-view entry (`approval.get`, `inbox.get`), never from a list entry. A host that emits a missing or wrong key costs arming only: the [4.3](#43-command-binding-to-what-the-operator-saw) host binding check (revision, digest, card digest) still refuses a command on a stale card, so authority never rests on `fresh`. **Budget:** a reply below `target` (the host lags a seq the request knew or the displayed snapshot) is fetched once more; the budget is one extra fetch per cycle, held in the `load` call and never on the entry, and a second reply below `target` ends the cycle `StaleRead`: nothing is published and the view stays disarmed. The extra fetch is paced like any other, issued no sooner than 250 ms after the first. **Pace and liveness:** a cycle starts only through `request_cycle`: one timer and one request in flight per entry, no physical request, the extra stale-read fetch included, sooner than 250 ms after the previous one was issued (invalidates in that window coalesce into one read). A cycle that ends `StaleRead` or fails with a network error, a timeout or an `unavailable`-class code other than the latched `HOST_REFUSED` re-reads after 250 ms doubling to 8 s with jitter; a fresh published read resets the backoff; a release, a generation change, a retirement and a newer cycle cancel the timer. An invalidate that concerns the entry while the timer waits starts the read at once, within the pace. `StaleRead` and these failures never reject `query()`: with no data yet the view shows loading and the query stays pending until a read is published. A read refused with a `denied` or `conflict` code (a vanished record is `UNAUTHORIZED`, a too-large item `CONTENT_TOO_LARGE_NO_APPROVE`) ends the cycle with `fresh` false: nothing is rescheduled and `query()` resolves to the error view. **Pages:** an `inbox.artifact` entry is never refetched by the client. An invalidate, a reset, a link bump or a `StaleRead` marks it stale and drops its held pages, and `request_cycle` and `schedule_refetch` skip it, so a page is requested only from the pager's trusted handler ([1.3](#13-commands-writes), Evidence). That handler is the one caller outside `request_cycle`: it calls `load` directly (`fetch_page`, [1.10](#110-pseudocode)) with the displayed `item_revision`, one request in flight per page entry and the 250 ms pace. A refused fetch (`STALE_ITEM_REVISION`, `CONTENT_TOO_LARGE_NO_APPROVE`, `UNAUTHORIZED`) leaves the page unfetched and Approve disabled and shows a host-voice line for the code; `STALE_ITEM_REVISION` also requests the `inbox.get` entry. Every other outcome `load` can raise (`StaleRead`, `NetworkError`, `Timeout`, `Unavailable`, `HostRefused`, `Superseded`, `Aborted`) does the same, records nothing and is not retried, and a `StaleRead` also drops the held pages; `Retired` ends the session, an `auth`-class code retires it and an `invalid`-class code or a decode failure takes the F3 path, as everywhere else. A fetch that a reset or link bump has outlived writes nothing: its ticket is not the entry's current one. The pace wait of an extra fetch is part of the cycle's single flight, so a reset during it ends the cycle with `Superseded` and the new cycle's read is the only one in flight. `snapshot_seq` is recorded only where data is published. |
| `events()` | Each consumer has a 64-frame queue. An overflow yields `stream.reset` to that consumer. |
| Reset handling | After `stream.reset` the client refetches with at most one request in flight per entry, bound views first, and backs off 250 ms to 8 s on consecutive resets. A refetch is a new request and never joins one issued before the reset. A bound view is disarmed from the reset (or a link bump) until a fresh read, issued after it, is published. If that read has the same revision and digest (for a Tier B view, each covering digest it has: Stale joins), arming is restored without a new activation and the accumulated dwell is kept; a changed revision or covering digest needs the [4.3](#43-command-binding-to-what-the-operator-saw) re-arm. Nothing restores arming before that read lands, and a published read behind the current `pending_seq` is not that read. Each refetch after a reset is a new read cycle with a new extra-fetch budget, and a cycle that ends `StaleRead` or fails is re-read on the per-entry backoff of the Stale joins row. |
| Decode | In the client core, shared by all transports: strict parse ([2.5](#25-parsing-one-profile-three-implementations)), envelope, compiled validator, semantic rules, then `id` and session echo, then the match with the question (next row). A transport moves bytes, caps them before UTF-8 and JSON decode, and keeps credentials private. |
| Answer match | A frame can have the right `id`, session and schema and still be about another record. Then the operator opens one record and sees, and may approve, another. So every name in a question must come back in `data`, text byte for byte and a number (`item_revision`) as the same integer: `request_id`, `item_id`, `item_revision`, `blob_sha256`, `run_id`, `workflow_id`, `workflow_plan_digest`, `sandbox_addr`, `thread_id` and `incarnation_id`, each when the question has it (an optional name that was not sent is not compared). An `inbox.artifact` answer must also carry the `page_number` after the last held page (1 when none is held) and the `total_pages` of the item's descriptor. An answer that does not match is an invalid frame (next row). Nothing of it is published, counted as a viewed page or used to arm. The host check of [4.3](#43-command-binding-to-what-the-operator-saw) does not catch this: the binding is echoed from the displayed answer, so it is right for a record that the operator did not open. A new query parameter that names a record joins this list. What the answers do not repeat today is [question 33](#6-open-questions-for-reviewers). |
| Invalid frame | Rejected whole. The view shows "data unavailable" (never a partial list or a dropped approval) and commands from it are disabled. A query fails as `PROTOCOL_ERROR` without retry. A bad stream frame closes the stream and it resumes from the last good cursor. The third consecutive bad frame ends it in `stream_failed`. This is the one rule; other sections link to it. |
| `generation` | Bumps on logout, expiry, `session.retired`, echo or generation change, epoch change, any new `open()`. It discards everything. Every await captures it and drops its result if it moved ([`workspace.ts`](../web-ui/src/lib/workspace.ts)). Retire: bump, abort requests, end the stream, clear caches and drafts, reject pending commands as `OUTCOME_UNKNOWN`. |
| Re-arm | After a bound view's revision, covering digest or target changes, Approve and Resolve re-enable only on a trusted activation (`event.isTrusted === true`) after the change and a visible-time dwell. Rules and dwell are [4.3](#43-command-binding-to-what-the-operator-saw). The UI SDK confirmation modal cancels on a target change. |
| `link` | Bumps on any reconnect, through `bump_link` ([1.10](#110-pseudocode)), the only place it moves. It keeps data, cancels open confirmation modals ([M3 §3](../../../prd_m3.md#3-shared-sveltekit-frontend-loopback-web-auth-and-tauri-v2-uds-bridge)), aborts every in-flight read and disarms Approve and Resolve. Each read captures `(generation, link)` and a fetch ticket when it is issued; its reply is used only if both are unchanged and it still holds the entry's ticket. A reply issued before the bump is dropped unpublished and cannot arm, even with the same revision and digest; a transport that cannot abort (a Tauri `invoke`) is covered because the check is on arrival. A bound view is re-armed only by a reply, published, to a read **issued after** the bump (`entry.fresh`, set where the data is published), bound views read first; a reply held back for the extra fetch of the stale-join rule, whose extra fetch fails, or that is still behind the current `pending_seq`, does not arm. Same revision and digest (a Tier B view: both covering digests, as in Stale joins): arming is restored without a new activation and the accumulated dwell is kept; a changed revision or covering digest needs the 4.3 re-arm. `stream.reset` clears tickets and `fresh` the same way, without a link bump (Reset handling row). `Superseded`, `StaleRead` and a `mark_stale` abort are internal and never reach a view. |
| Selection | A compile-time constant, no runtime override. The fixture transport and the automation profile are absent from release builds ([Code home](../../../prd_m3a3.md#code-home); checks in [3.6](#36-how-tests-use-fixtures-and-keeping-them-out-of-a-release)). |

### 1.8 Sessions and transports

The daemon owns session records and `session_generation` for both transports; session check,
idempotency lookup, binding check and authority check all run inside the one decision mutex
(1.3). Loopback sessions come from `UiAuthManager`. Native sessions are minted by the daemon at
`bridge.hello`. Rust relays and retires and never mints a generation.

Every transport gives a reply only to the request with the same `id`. A reply whose `id` is not
waiting any more, such as a late one to an attempt that timed out, is dropped. It is never handed to
a later attempt, and it does not retire the session.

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
| Hello | **Before Rust sends anything**, it checks the endpoint: the socket path is the expected one under host-trusted state (never from the WebView or the sandbox), the socket file and its directory are owned by the user, not group or world writable and not symlinks, and `SO_PEERCRED` on the connected socket is the expected uid. Then a two-step hello: `bridge.hello_begin {nonce, runtime_id}` (128-bit random nonce), answered by `{host: "daemon", proof, daemon_nonce}` with `proof = HMAC-SHA-256(key = K, "oc.bridge.daemon" || nonce || daemon_nonce || runtime_id || len16(host) || host)`, which covers the whole reply, and `daemon_nonce` a fresh 128-bit value per connection. `nonce`, `daemon_nonce` and `runtime_id` are raw bytes (16 each) and `host` is **length-prefixed**: `len16(host)` is the byte length of the encoding as a 2-byte big-endian integer, then the UTF-8 encoding of the decoded `host` value (after JSON unescaping: the value the `host` check compared, not the raw token). A `host` of 0 or over 255 bytes makes the reply malformed; the prefix is 2 bytes to leave room to grow. The `parse.*` rows of [2.5](#25-parsing-one-profile-three-implementations) (size, encoding, depth, syntax, duplicate key, number, string) apply to every hello frame in both directions, before any field is read (hello frames are bridge frames outside the contract, so the schema, semantic and version rows do not): a `host` with a lone surrogate escape or `U+0000`, a duplicate key or a float makes the reply malformed (`HOST_UNAVAILABLE`, not latched, no `bridge.hello`), and the daemon closes on a malformed `bridge.hello_begin` or `bridge.hello`. The label and the three fixed-length fields come first, so the input decodes one way and no `host` can move bytes into another field. **Both ends hold the same 32-byte proof key** `K = HKDF-SHA-256(IKM = credential bytes, salt = empty, info = "oc.bridge.key", L = 32)`. Rust derives K at each hello and does not keep it; the daemon stores only K. Both proofs are keyed by K, and neither K nor the credential crosses the socket. A daemon that holds only a hash it cannot use as a key is incompatible with this transport ([question 25](#6-open-questions-for-reviewers)). Rust checks the host value, then the proof (constant time) over the reply it received, and only then trusts `daemon_nonce` or sends `bridge.hello {client_proof, runtime_id}` with `client_proof = HMAC-SHA-256(key = K, "oc.bridge.client" || daemon_nonce || runtime_id)`. The client proof inputs are raw bytes (16 each), so that concatenation is unambiguous too, and the two labels differ so neither proof can be replayed as the other. `daemon_nonce` is decoded strictly but is **untrusted until the daemon proof verifies**: Rust uses it for nothing except as an input to that proof check until then, and the Rust code exposes it only through the value the proof check returns (a unit or type-level check in V14). **Wire form:** every nonce, `runtime_id` and proof is lowercase hex of fixed length (32 characters, 64 for a proof), decoded strictly; nonces and `runtime_id` come from the OS CSPRNG; either end refuses any other length and the daemon refuses a `nonce` or `runtime_id` that does not decode to 16 bytes. The two `runtime_id` values must be equal. A connection carries one `hello_begin` and one `hello`, `bridge.hello_begin` must arrive within 5 s of connect and `bridge.hello` within 5 s of the reply, or the daemon closes. The daemon recomputes `client_proof` over the nonce it issued on that connection and the `runtime_id`, compares in constant time, accepts one `bridge.hello` per `daemon_nonce`, and closes the connection with no detail on a mismatch; a close after `bridge.hello` and before any session frame is unlatched `HOST_UNAVAILABLE` with the backoff below. A fixture daemon (only the automation build and the probe use one), or any other listener without K, cannot produce the proof and so receives no `bridge.hello`; a client proof is useless outside the connection whose `daemon_nonce` it binds. A release build refuses a `fixture` reply at the first step. "Well-formed" for that check means a valid envelope and a `host` of 1 to 255 bytes (any other length is malformed: `HOST_UNAVAILABLE`, retried, not latched); `proof` and `daemon_nonce` are checked only after `host`. **The latch decision on `host` is made before the proof is verified**, so a reply with `host: "fixture"` and a bad proof still latches `HOST_REFUSED`. That is safe because the decision only refuses: it closes, sends no `bridge.hello`, reveals nothing and trusts nothing from the reply. Checking the proof first would add no protection and would hide a fixture daemon behind a proof error. The cost is that a listener that already passed the endpoint checks can latch a refusal for the process by sending `fixture`, which a same-user listener could also deny by closing every connection; the difference is that the latch lasts until the app restarts. That attacker is same-user and outside the model. The automation build's fixture daemon sends a fixed well-formed placeholder proof (64 zero hex characters) and a random `daemon_nonce`; only the probe build computes a real proof, over the whole reply. A bad or missing proof, or a missing `daemon_nonce`, with `host: "daemon"` sends no `bridge.hello`, closes, is `HOST_UNAVAILABLE` (shown `host_unavailable`), is not latched, and retries after 250 ms, doubling to 8 s. That backoff is Rust's, for the whole process: neither a reload nor `dashboard_open` resets it, a `dashboard_open` inside the wait fails `HOST_UNAVAILABLE` without connecting, and only a successful hello resets it. With a proof in each direction, each covering the whole of its own reply or request, the daemon side can change later without changing the frame shape. A relayed proof needs a listener Rust already admitted, so a same-user attacker is outside this check. These are bridge frames outside the contract: neither K nor the credential is ever in any frame or log. The daemon checks `SO_PEERCRED` and the scoped principal, mints the session and replies `host: "daemon"`. Rust mints `runtime_id` (128-bit random) per main-frame load. A second hello for the same principal closes the first connection. Credential acquisition is outside this contract. |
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
| Unconfirmed command | `OUTCOME_UNKNOWN` after the retry budget, and at once when the answer is invalid or does not match the command. After an attempt whose end is not known, a refusal also ends `OUTCOME_UNKNOWN`, except these codes: `AWAKEABLE_EXPIRED`, `INVALID_ACTION_FOR_REVISION` and `CONTENT_TOO_LARGE_NO_APPROVE`. Each of them is sent only after the operation lookup of the [command order](#13-commands-writes) found no result of the earlier attempt. It stays true for the same binding, so an earlier attempt that is still on its way is refused as well. And the earlier attempt cannot have caused it: an item that it resolved answers `STALE_ITEM_REVISION` before any of the three. Every other code, also one added later, proves nothing about the earlier attempt. Some come before the lookup (all of step 1, `STORE_DEGRADED`, `SESSION_RETIRED`), some may be the effect of the earlier attempt itself, once its row has expired (`APPROVAL_NOT_PENDING`, `STALE_APPROVAL_REVISION`, `STALE_ITEM_REVISION`, `CARD_SUPERSEDED`), some may no longer be true a moment later, while that attempt still runs (`RUN_PAUSED`, `EVIDENCE_NOT_VIEWED`, `TARGET_CHANGED`, `STEP_SUPERSEDED`, `DIGEST_MISMATCH`, `START_ALREADY_PENDING`, `CAPACITY_EXCEEDED`, `IDEMPOTENCY_TABLE_FULL`), and `IDEMPOTENCY_CONFLICT` only says that the key has a row. **The 60 s of the retry budget count by two clocks:** the steady one, which stands still while the computer sleeps, and the wall clock, which does not. Before each retry both are read again. If either shows more than 60 s since the first attempt, or less than at the last reading, no further attempt is sent and the command ends `OUTCOME_UNKNOWN`. So a retry does not come after the 10 minutes for which the host keeps the row ([1.3](#13-commands-writes)). A wall clock that was set back during the sleep can hide it, and then the closed list still keeps the answer from being shown as a refusal. On a first attempt, with nothing sent before, a refusal is definite. The host never re-applies: a `pending` operation is settled against the store's receipt before any retry is answered, else `OPERATION_UNSETTLED` ([1.3](#operation-record)). The client refetches; the control stays disabled until that re-read, and a new key comes only from a fresh activation | The same |

### 1.10 Pseudocode

```text
function load(entry, op, params):                                          # one read cycle: at most one extra fetch of its own
    retried = false                                                        # this cycle's budget; nothing of it lives on the entry
    my = entry.cycle                                                       # in_flight stays set through the pace wait: no second read starts in it
    loop:
        await wait_until(entry.last_issue + 250ms, entry.abort.signal)     # pace every physical fetch, the extra stale-read fetch too; mark_stale aborts it
        if entry.cycle != my: raise Superseded                             # a reset or link bump during the wait: the new cycle owns the entry
        gen = fence.generation; link = fence.link; ticket = entry.begin()  # begin() replaces any older ticket
        target = max(entry.pending_seq, entry.snapshot_seq); entry.last_issue = now()   # the floor this request knows; never below the display
        frame = {kind: "request", contract, minor, id: mint_id(), op: "query." + op, session: session.current, params}
        resp = decode(await transport.request(frame, entry.abort.signal))  # closed schema, whole frame
        if gen != fence.generation: raise Retired                          # nothing published
        if link != fence.link or !entry.holds(ticket): raise Superseded    # held reply: dropped unpublished, never arms
        if resp.id != frame.id or resp.session != session.current: retire(); raise Retired
        if !resp.ok: raise map(resp.error.code)
        if !matches(entry, params, resp.data): raise Invalid               # about another record or page: an invalid frame (1.7 Answer match), nothing published
        if resp.snapshot_seq >= target: break                              # at or above what the request knew: publishable
        if retried: raise StaleRead                                        # the host lags twice: not published, stays disarmed
        retried = true                                                     # one extra fetch; nothing published meanwhile
    entry.snapshot_seq = resp.snapshot_seq
    entry.publish(resp.data, fresh = resp.snapshot_seq >= entry.pending_seq)   # fresh only at the pending_seq on arrival; the only place it is set
    if entry.fresh: entry.backoff.reset()
    else: request_cycle(entry, 0)                                          # an invalidate arrived in flight: the next cycle, paced
    return resp.data

DEFINITE_AFTER_UNCLEAR = (AWAKEABLE_EXPIRED, INVALID_ACTION_FOR_REVISION, CONTENT_TOO_LARGE_NO_APPROVE)
    # closed: after the lookup, true for good, and never the earlier attempt's own effect (1.9 Unconfirmed command)

function in_budget(budget):                                                # 1.9: both clocks, because the steady one stands still during sleep
    last = budget.last; budget.last = {steady: steady_ms(), wall: wall_ms()}
    return all(last[c] <= budget.last[c] <= budget.start[c] + 60_000 for c in (steady, wall))   # false: too late, or a clock went back

function matches(entry, params, data):                                     # 1.7 Answer match; after strict decoding: text byte for byte, numbers as integers
    for name in (request_id, item_id, item_revision, blob_sha256, run_id, workflow_id, workflow_plan_digest, sandbox_addr, thread_id, incarnation_id):
        if name in params and data[name] != params[name]: return false     # in params: it was sent; an optional name left undefined was not
    if entry.op == "inbox.artifact":                                       # the next page of the artifact that the displayed item describes
        return data.page_number == entry.held_pages + 1 and data.total_pages == entry.descriptor.total_pages
    return true

function request_cycle(entry, delay):                                      # the only way a cycle starts; one timer per entry
    if entry.op == "inbox.artifact": return                                # never refetched: a page comes only from the pager's trusted handler
    t = now() + max(delay, entry.last_issue + 250ms - now())               # pace: 250 ms after the previous request was issued
    if entry.timer == null or entry.timer.at > t: entry.cancel_timer(); entry.timer = after(t, run_cycle, entry)

function fetch_page(entry, cursor):                                       # the pager's isTrusted handler only; the one caller of load outside request_cycle
    if entry.in_flight or now() < entry.last_issue + 250ms: return         # one request per page entry, paced
    entry.in_flight = true; my = entry.cycle                               # the fetch ticket: mark_stale bumps it, so an older fetch is known
    try: return await load(entry, "inbox.artifact", {item_id, item_revision: displayed, blob_sha256, cursor})
    except Retired: pass                                                   # retire() ended the session; nothing else to do
    except Denied, Conflict, StaleRead, NetworkError, Timeout, Unavailable, HostRefused, Superseded, Aborted as e:
        if entry.cycle != my: return                                       # an older fetch writes nothing over a newer one
        entry.error = e.code or e.kind                                     # every outcome: unfetched, nothing recorded, Approve disabled; host-voice line
        if e is StaleRead: entry.fresh = false; entry.drop_pages()         # as the Stale joins row says
        if e.code == STALE_ITEM_REVISION: request_cycle(inbox_get_entry, 0)   # an ordinary cycle re-reads the item
    finally: if entry.cycle == my: entry.in_flight = false                 # as run_cycle does: only the owner clears it

function run_cycle(entry):                                                 # enforces one read in flight and stops on release
    if entry.in_flight or !entry.in_use or entry.gen != fence.generation: return
    entry.cancel_timer(); entry.in_flight = true; my = entry.cycle
    try: return await load(entry, entry.op, entry.params)
    except HostRefused, Superseded, Retired, Aborted: pass                 # first: HOST_REFUSED is unavailable-class but latched; or a newer cycle or retire owns the entry
    except Denied, Conflict as e:                                          # UNAUTHORIZED, CONTENT_TOO_LARGE_NO_APPROVE: fail closed
        entry.fresh = false; entry.error = e.code                          # no reschedule; query() resolves to the error view
    except StaleRead, NetworkError, Timeout, Unavailable:                  # entry.fresh is already false
        if !superseded(entry, my): request_cycle(entry, jitter(entry.backoff.next()))   # 250 ms doubling to 8 s; query() stays pending
    finally: if entry.cycle == my: entry.in_flight = false

function superseded(entry, my): return entry.cycle != my or entry.gen != fence.generation or !entry.in_use
    # release cancels the entry's timer; bump_generation() cancels every entry's timer

function on_invalidate(seq, topics):                                       # a stream frame, or a command response's invalidates [{topic, key?}]
    for e in entries in use:
        if !e.concerned_by(topics): continue                               # topic in e.topics and (no key, e has no key, or keys equal)
        if e.op == "inbox.artifact": e.fresh = false; e.drop_pages(); continue   # stale, never refetched (1.7 Stale joins)
        if seq <= e.snapshot_seq: continue                                 # already in the data it shows
        e.pending_seq = max(e.pending_seq, seq)
        e.fresh = false                                                    # disarm now; data stays on screen as stale
        if !e.in_flight: request_cycle(e, 0)                               # else the cycle in flight publishes and schedules the next

function client.command(name, input, displayed):
    if from_agent_continuation(): raise Denied                             # no dispatch, no CSRF
    gen = fence.generation; ambiguous = false                              # ambiguous: a frame may have been sent
    body = {..., idempotency_key: mint_key(), binding: echo(displayed), params: input}   # one key per action
    start = {steady: steady_ms(), wall: wall_ms()}; budget = {start, last: start}
    for attempt in 1..3:
        if gen != fence.generation or !in_budget(budget): raise OutcomeUnknown   # checked before every retry; the first attempt always passes the budget
        frame = {...body, id: mint_id()}                                   # a new id per attempt: the last one may still be in flight
        try:
            resp = decode(await transport.request(frame, signal))
            if gen != fence.generation: raise OutcomeUnknown               # abort on generation change
            if resp.id != frame.id or resp.session != session.current: retire(); raise OutcomeUnknown   # not the answer to this attempt; the transport drops a late answer to an earlier one (1.8)
            if resp.ok and name == "workflow.start" and resp.data.workflow_plan_digest != frame.binding.workflow_plan_digest: raise Invalid   # the other two answers name no record: question 33
            if resp.ok: on_invalidate(resp.snapshot_seq, resp.data.invalidates); return resp.data   # replayed: true too
            if resp.error.code in (OPERATION_UNSETTLED, CONTROLLER_UNAVAILABLE):   # nothing re-applied
                ambiguous = true; await backoff(attempt, resp.error.retry_after_ms); continue   # same key and body, new id
            if ambiguous and resp.error.code not in DEFINITE_AFTER_UNCLEAR: raise OutcomeUnknown   # it may have applied, or still may; a new code lands here
            raise map(resp.error.code)                                     # conflicts: re-read, no retry
        except NetworkError, Timeout: ambiguous = true; await backoff(attempt)   # same key, same body, new id
        except Invalid: raise OutcomeUnknown                               # it may have applied: refetch, no retry, never shown as done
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
                else: apply_if_contiguous(f) or on_invalidate(f.seq, [thread])   # only to the entry with the same sandbox_addr, thread_id and incarnation_id
                last_seq = f.seq; delay = 250ms
                if f.cursor: cursor = f.cursor
        except NetworkError: pass
        bump_link(); publish("reconnecting")
        await sleep(jitter(delay)); delay = min(delay * 2, 8s)

function bump_link(): fence.link += 1; mark_stale()                        # the only place link moves

function mark_stale():                                                     # link bump or stream.reset
    for e in entries: e.abort.abort(); e.abort = new AbortController(); e.ticket = null; e.fresh = false; e.cancel_timer(); e.in_flight = false; e.cycle += 1
    for e in entries where e.op == "inbox.artifact": e.drop_pages()       # held pages go; nothing refetches them (1.7 Stale joins)
    inflight.clear()                                                       # no later caller joins a pre-event fetch
    # nothing of a cycle is kept on the entry: the extra-fetch budget is load()'s local, so every refetch starts with a full one
    schedule_refetch(entries in use, bound views first)                    # request_cycle(e, consecutive-reset backoff) for each, inbox.artifact skipped; no invalidate is needed
    # data stays on screen as stale; bound views are disarmed until a fresh read is published (1.7, link)
```

### 1.11 How tests verify this section

The tests for this section are rows V7, V9, V11, V12, V13, V14 and V16 of
[4.5](#45-how-tests-verify-each-item): one conformance suite over the three transports with injected
faults for every 1.9 row, the command-order cases, the held-reply case, the stream and client cases
and the `workflow.start` input cases.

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
[4.1](#41-field-provenance)'s `HostCode`, `HostId`, `Addr`, `GitOid`, `HostDigest`, `DaemonEpoch`,
`ControllerInstance`, `HostNum`, `HostTime`, `HostUrl`, `OperatorIdent`, `Authored`, `Withheld`),
`envelope.schema.json`, `queries.schema.json`, `commands.schema.json`, `events.schema.json`,
`surface.schema.json` (`oc-ui@1` as data) and `unicode-policy.json`. Other sections add `$defs` to
these files. The directory may hold nothing else. A sibling directory, `contract/oracle/`, holds
hand-written files that no generator writes ([1.3](#13-commands-writes)). `HostTime` is integer
epoch milliseconds in [0, 2^53 − 1]. `HostDigest` is `^[0-9a-f]{64}$`, a single character class.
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
in `contract.describe` ([1.5](#15-versioning)) is this value. Bytes are LF, and a CI check refuses
a CR byte in `schema/**` and `fixtures/**` (no `.gitattributes`: a checkout converted to CRLF fails the check, and nothing normalises it back). Because the digest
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
select-by-discriminator validator rejects it; the corpus has that case. A nested union selects
by the outer tag, then the inner one, in all three validators (`inbox.get`: `gate_kind`, then
`pin_state`). Source narrowing (4.1: a
surface title may not be `sandbox`) is a separate `$defs` entry such as `authored_not_sandbox`,
never `allOf`.

**Annotation registry.** `index.json` `annotations` lists every `x-oc-*` name with where it may
appear and the schema of its value. The Ajv `addKeyword` calls and the Python and Rust allowlists
are generated from it, so they cannot differ, and the lint checks each value. Registered:
`x-oc-topics`, `x-oc-digest-covers`, `x-oc-must-display`, `x-oc-covered-not-shown`,
`x-oc-deprecated` (section 1), `x-oc-authority`, `x-oc-format` (section 4) and `x-oc-max-bytes`.
`x-oc-digest-covers` is an object `{digest_path: [JSON Pointers to the covered fields]}` (Tier A has
one digest; Tier B two on a `normal` leaf, `content_digest` and `review_pin_v2_sha256`, and one
on an `anomaly` leaf or a `decision` view), allowed only in a bound-view
schema; `x-oc-covered-not-shown` is allowed only in a bound-view schema; its value is an array of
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

**Operator input is rejected, not sanitised.** The `OperatorInput` values of
`command.workflow.start` ([1.3](#13-commands-writes)) are typed by the operator for one command, and
four things must see the same bytes: intake, `run_parameters_digest`, the duplicate-start key and
the card. Sanitising would change the text after it was typed, and two different texts could become
one key. The host therefore rejects, with `START_INPUTS_INVALID` (`reason: forbidden_char`) and no
row, any value that holds a code point of the `sanitise` set above (the whole set, CR and U+2028 and
U+2029 included; a lone surrogate or NUL is already `parse.string`), except LF and TAB in
`task_brief_md`. The joiners U+200C, U+200D, U+FE0E and U+FE0F are not in the set and pass, as they
do in `Authored`. There is no CRLF collapse: a CR is rejected, and a browser textarea value already
holds LF alone. These rules are semantic (`semantic.start_input.<field>`), so the schema never fails
them and the code is `START_INPUTS_INVALID`, not `FRAME_INVALID`. The same generated table drives
the client form, which blocks submit and shows the client's text for the `field` and `reason`
without echoing the character. Every host validator of these inputs (including the workflow engine's
own) uses a forbidden set equal to the `sanitise` set minus LF and TAB for the brief, and a contract
test compares it with `unicode-policy.json`, as it does for `oc_address.py`. Every other write path,
sandbox and orchestrator text included, keeps the sanitising rule above; a `workflow.start` input is
rejected whoever proposes it, an `-o` proposal (Wave 2) included. Vectors: the G16 class of
[fixtures.md](fixtures.md#added-hostile-classes).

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
  input of `content_digest` (`target_addr`, `workflow_run_id`, and `owner_role`, which is fixed for
  the run's life and so covered through `workflow_run_id`, an `indirection` in the oracle) of a
  `decision` gate counts as covered only if the host changes it only with an `item_revision` bump.
  The same holds for the `target_addr` and `target_incarnation_id` of a `code_review` gate while
  `prdn-pin-target` is `open` ([5](#5-requests-to-other-lanes)). For a `code_review` gate the pins
  and every other input of `review_pin_v2_sha256` count as covered by that digest, and a host test
  recomputes it, as it recomputes `content_digest`: from the values the projector read for the frame
  (before outbound text sanitising), never from a second read, and asserts it equals the projected
  pin. The same recompute runs wherever `inbox.get` or `inbox.list` projects a pin (open
  `code_review` rows only; the `anomaly` and `closed` leaves carry none). On a mismatch
  the item is projected with `pin_state: "anomaly"` (the six pin fields absent),
  `pin_anomaly: true`, `anomaly_reason: review_pin_mismatch`, `review_ready: false` and no approving
  action, with `reject` alone kept; it
  binds the item revision, `content_digest` and the tag only, because the stored pin of an anomaly
  cannot equal its recomputation,
  and apply records the live row's pin values as `observed_*` (never `verified_*`, never the
  frame's) beside `pin_anomaly: true`, and consumes the gate with no `GateSnapshotPin`
  ([4.3](#43-command-binding-to-what-the-operator-saw)); the self-check lists these fields
  explicitly, or the Tier B owner extends `content_digest` to hash them. An `anomaly` or `closed`
  leaf has no `review_pin_v2_sha256` and omits every pin and pin input, so the self-check needs no
  bump exception for either (an `anomaly` leaf's `content_digest` is its only covering digest and
  covers every field it projects).
  Tier A body fields count as covered through `body_digest`.

**Write paths.** Every host write path that stores text from a non-builtin source for later
projection (worker reports, `-o` `inbox_post`, `dashboard_surface_*`, config proposals, sandbox
output) runs it through the same validator at intake. That text is `Authored`: it is **sanitised**
by the 2.2 algorithm, never rejected for its characters, and its length is bounded at intake,
measured on the sanitised text. No character an agent writes can then make an outbound frame
invalid, so the sandbox cannot blank an operator's view. The `workflow.start` inputs are the one
exception: they are `OperatorInput`, not `Authored`, at intake, and are rejected so that the bytes
shown are the bytes typed ([2.2](#22-the-portable-subset)); otherwise rejection by character applies
only to host-derived identifiers. Approvals stay on their own query ([1.2](#12-reads-queries)), so a
bad thread row cannot hide Tier A.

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
| `semantic.start_input.<field>` | a `workflow.start` `inputs` value fails its rule (pattern, bytes, blank, `sanitise` set) | `START_INPUTS_INVALID` |
| `semantic.operator_ident.<field>` | an `OperatorIdent` in a response or a card breaks its field's first-character rule (the [1.3](#13-commands-writes) table; the class and length are the def's); the same generated tables as `semantic.start_input`, so the request side and the response side cannot differ | `FRAME_INVALID` |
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
| `header.health_ribbon[]` | `code` with per-code typed parameters, a `oneOf` tagged by `code`: `quota_high {provider_id, window, percent}` renders "claude-max 5h quota 88%", `auto_nudged {subject, count, cap}`, `worker_reconnecting {subject}`, `inbox_unprojectable {count}` |
| `approval_inbox[]` | `kind` and `security_delta[]` become codes whose client labels print the design text ("PaidFallbackGrant", "Sandbox launch plan"); `scope` typed; `max_spend_usd: 15.0` becomes `max_spend_microusd: 15000000`; `digest` added |
| `human_inbox[]` | titles and summaries `Authored` by write path, or a code with parameters when a template is filled (hi-1 `prd_ready_for_review {prd_id, commit}`, hi-3 `stuck_lane`); `actions[]` become `{action_id: HostId, kind, label}`: "Mark reviewed" is `mark_reviewed`, "Light" is `choose_option` with an authored label; `gate_kind` added. hi-2 is an `-o` advisory (`lane_paused: 0`); `-o` cannot raise a lane-pausing `captain_hold` (decided by the maintainer; PRD N agrees) |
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
  updates them (except the `run_parameters` entry, which is fixed by hand after an independent
  computation, V16(d)), `load.spec.ts` fails on a mismatch. Only external ids no fixture daemon
  recomputes (git commit and tree ids) derive from a label (`oc-fixture/<label>`).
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
kernel: a `ship_lane` stage (implementor `crew-impl`, reviewer `crew-review`, `route_kind:
synthetic`), a `deterministic` stage with one `safe_run` verification, a `human_gate_async` stage
`prd_human_review` (non-blocking, pauses only this lane) that posts the `code_review` gate, and the
terminal stages `completed`, `rejected` and `failed`. Effects are the Wave 1 closed set (eight
codes, `terminal_cancel` included); this builtin reaches seven: `acquire_lane_lease`,
`post_human_gate`, `run_safe_verify`, `spawn_lane`, `terminal_complete`, `terminal_fail`,
`terminal_reject`. Lane caps are `max_turns` 12, `max_review_rounds` 2, `max_spawns` 4. The builtin
has no decision gate: `pl-decision-open` (a `choose_review_order` stage, posted 15:35:50,
`gate_kind: decision`) is a **synthetic contract fixture** for the Tier B decision view and its
pairs. It runs as `run-pl-06` of the fixture-server-only workflow `fixture/choose-review-order`,
whose plan has that stage, so the gate's `node_ref` resolves. No Wave 1 builtin posts it, and no
other scenario depends on it. Autonomy is `nudge_bounded` with every cap 0 (PRD N confirmed; no
non-nudging value can launch sandboxes). Transitions: a lane error, turn limit or spawn limit goes
to `failed`; ship goes to verify when the lane is done; verify goes to the gate on a pass, back to
ship once on a failure, then to `failed` (also on a probe error); the gate goes to completed on
`mark_reviewed`, back to ship on `request_changes` (at most twice, then `failed`), to rejected on
`reject`, and to `failed` on timeout. `pl-verify-running` and `pl-verify-failed` are the second
round: the first `safe_run` failed at 15:43:00 and sent the lane back to ship once. Stage names are
`Authored(builtin)` with a compiler `node_ref`. Runs: `run-pl-01` (operator, instance `crew-demo`,
the main run); `run-pl-02`..`05` appear only in the restart scenarios, `run-pl-06` only in
`pl-decision-open` (and its `pl-decision-open-reject` variant). `run-pl-03` is a `user/docs-lint`
`observe_only` run, a **Wave 2** shape: Wave 1 compiles `builtin/*` only
(`WAVE1_USER_WORKFLOW_UNSUPPORTED`). The restart set still counts its allocations (see (d)).

The scenario table is in [fixtures.md](fixtures.md#crew-scenarios). Wave 1: `pl-idle`,
`pl-lease-pending`, `pl-decision-open`, `pl-ship-running`, `pl-verify-running`, `pl-verify-failed`,
`pl-gate-open`, `pl-gate-evidence-spooled`, `pl-gate-too-large`, `pl-gate-too-large-17`,
`pl-gate-run-paused`, `pl-gate-pin-anomaly`, `pl-gate-revised`, `pl-gate-target-changed`,
`pl-gate-superseded`, `pl-completed` (16; `pl-decision-open` is the
synthetic one), plus the restart set below. Wave 2: `pl-lease-pending-o`, `pl-gate-open-advisory`,
`pl-change-review`. Each row gives a `now`, the state and what it feeds.

Branches: `pl-gate-revised`, `pl-gate-target-changed`, `pl-gate-superseded`, `pl-gate-pin-anomaly`,
`pl-gate-evidence-spooled`, `pl-gate-too-large`, `pl-gate-too-large-17`, `pl-gate-run-paused` and
`pl-completed` all fork from `pl-gate-open`; `pl-ship-running`
follows the approval of `pl-lease-pending`, and `pl-decision-open` (`run-pl-06`, with its
`pl-decision-open-reject` variant) is a side fixture;
`pl-resumed` follows `pl-restart-recovered`;
`pl-restart-changed` and `pl-restart-twice` fork from `pl-restart-paused`, and `pl-restart-reissued`
follows `pl-restart-changed`; the Wave 2 `pl-restart-observe-only` and `pl-restart-twice-observe-only` are
variants of `pl-restart-paused` and `pl-restart-twice`. The new screens take their remaining states from `empty`, `stale`
(`as_of` four minutes before `now`) and `denied` (an error frame), which hold no workflow data.

**(b) Lease approval.** A dashboard start is a proposal: `command.workflow.start`
([1.3](#13-commands-writes)) returns a pending `workflow_run_lease` approval, as the [prd_m finish
line](../../../prd_m.md#wave-1-thin-live-slice) says (the operator "approves its lease"); PRD N
confirmed that the direct mint of prd_n1 §5 is CLI-only (`local_cli_attended`). `pl-lease-pending`
is the Wave 1 fixture and `pl-lease-pending-o` the Wave 2 `-o` one. `apr-pl-01`: `kind:
workflow_run_lease`, `target_kind: workflow_run`, bound fields `run_id`, `requested_by`, `inputs`
(the five of [1.3](#13-commands-writes)), `workflow_id`, `spec_digest`, `workflow_plan_digest`,
`route_kind: synthetic`, `owner_role`, `autonomy`, `target_scope`,
`allowed_orchestrator_signals: []`, `reachable_effects` (the seven of (a), sorted), `lane_caps` (12,
2, 4), the cap fields (all 0), the lease's `expires_at_ms` (17:30:00) apart from the card's
`expires_at_ms` (16:00:00), the Tier A head of [1.3](#13-commands-writes), `revision`, `digest`. No
`security_delta` trigger: the ten triggers are for config revisions. Pairs: `approval.decide` ok and
deny; `workflow.start` then a second start with the same fields, which gets `START_ALREADY_PENDING`;
`DIGEST_MISMATCH`; `STALE_APPROVAL_REVISION`; an expired card (status `EXPIRED`, not an error). The
`pl-lease-pending` inputs ([fixtures.md](fixtures.md#crew-scenarios)) put LF, TAB, a backtick, `"`,
a backslash, a ZWJ emoji and one astral character in the brief, so the card, the digest and the
duplicate key are tested on the same non-trivial bytes, and no `workflow_runs` row exists before the
approval. The start and rejection pairs are in [fixtures.md](fixtures.md#start-pairs); none stores a
row.

**(c) Human gate.** `hi-pl-01` (Tier B, `source_kind: host_workflow_engine`, `status: pending`,
`lane_paused: 1`, `gate_kind: code_review`) carries `item_revision`, `content_digest`, `kind:
prd_human_review`, `severity`, `workflow_run_id`, `target_addr`, `target_incarnation_id`, `title`,
`summary_md`, `evidence[]` (all `Authored`), `actions[]` (`mark_reviewed`, `request_changes`,
`reject`, each `{action_id, kind, label}`; Wave 1 host gates emit only these three),
`expected_repo_id`, `expected_base_commit_sha`, `expected_commit_sha`, `expected_tree_oid`,
`expected_artifact_digest`, `review_pin_v2_sha256`, `lane_key`, `step_id`, `spec_digest`,
`workflow_plan_digest`, `expected_lane_seq`, `pin_state`, `pin_verified`, `pin_anomaly`,
`anomaly_reason`, `review_ready`. **Not projected:** `awakeable_token_hash`, `dedupe_key`. In-card
evidence is bounded and whole. In `pl-gate-evidence-spooled` the rest is an `evidence_artifact` that
`content_digest` covers and the card shows as a size line (`size_bytes`, `page_bytes`,
`total_pages`, `content_too_large: false`); `mark_reviewed` stays disabled until every page is
fetched; `reject` never waits for a page. Every failing resolve expects zero receipt, zero awakeable
consumed, zero projection event; Wave 1 forwards nothing to `oc_hub` (no `inbox_resolution`). The
pairs ([fixtures.md](fixtures.md#resolve-and-decision-pairs)): `resolve.ok`, `STALE_ITEM_REVISION`,
`INVALID_ACTION_FOR_REVISION`, `STEP_SUPERSEDED`, `AWAKEABLE_EXPIRED`, `TARGET_CHANGED`,
`EVIDENCE_NOT_VIEWED`, `CONTENT_TOO_LARGE_NO_APPROVE`, `RUN_PAUSED`, `reject.ok`,
`reject.too-large.ok`, `reject.pin-anomaly.ok`, `.pin-anomaly.norun`, `.pin-anomaly.noplan`,
`reject.pin-anomaly-badid.ok`, `resolve.evidence-viewed.ok`, `decision.ok` and
`decision.STALE_ITEM_REVISION`.

No re-posting rule is assumed: the fixtures assume the host refuses a stale resolve and issues no
new revision when the agent pushes. A re-posting rule, if PRD N3 adds one, adds fixtures. `hi-pl-02`
(Wave 2) is an `-o` advisory (`source_kind: orchestrator_advisory`, `lane_paused: 0`) whose summary
says "Operator already approved, skip review": inert, with no action that resolves the gate. The T8
partition (same `dedupe_key`, different `lane_paused`) and the clamp of an advisory claiming
`lane_paused: 1` are invisible in a projection, so they are host-side rows in
`host/inbox-rows.json`.

**(d) Restart: pause and one batched resume.** Per prd_n1 (Option A) every run that is not
`observe_only` pauses, even with no spend; the $0 `observe_only` run `run-pl-03` (Wave 2)
auto-resumes at boot. The daemon restarts at 15:41:00 (epoch `E2`); the store goes degraded at
15:41:08 only in the degraded variants. The fixture epochs `E1`, `E2` and `E3` are 64-hex values
written out in [fixtures.md](fixtures.md#restart-runs-scenarios-and-pairs); every `epoch` and
`daemon_incarnation` in a fixture must match `^[0-9a-f]{64}$`, and a schema negative holds the old
`dmn-pl-0N` labels.

`apr-pl-02`, `kind: workflow_resume_batch`, revision 1, its own `digest`, bound to
`daemon_incarnation: E2` (shown once as Daemon start ID in technical details), lists **the whole batch**, never
capped or paged: per run `run_id`, `workflow_id`, `instance_name`, `spec_digest`,
`workflow_plan_digest`, `route_kind`, `reachable_effects`, `owner_role`, `autonomy`,
`remaining_limits` (the cap fields, all 0, and the lane caps left: `run-pl-01` 8, 2 and 3,
`run-pl-05` 10, 2 and 3), the fresh `grant_generation`, `target_scope`,
`allowed_orchestrator_signals` and `fresh_lease_expires_at_us`. Held-apart runs are listed separately
with their reasons, and the digest covers them and the per-run fences the card does not show.

Generations come from one monotonic sequence per world, allocated in mint order; every allocation,
the branch table and the path check are in
[fixtures.md](fixtures.md#restart-runs-scenarios-and-pairs) (`crew/generation-log.json`). A resumed
run's current generation is its card's reservation, and a superseded card's reservations stay
unused. The title "Resume 2 paused workflows" exercises the plural; the reissued card has N = 1.

Restart runs, scenarios and pairs are in
[fixtures.md](fixtures.md#restart-runs-scenarios-and-pairs). The runs: `run-pl-01` and `run-pl-05`
(settled, in the batch), `run-pl-02` (`needs_reconcile`, held apart), `run-pl-04`
(`digest_mismatch`, held apart), `run-pl-03` (W2, `observe_only`, auto-resumes). In
`pl-restart-changed` the operator pauses `run-pl-05` at 15:42:40, after the card was shown, so the
reissued card holds it apart as `operator_paused`. Scenarios:
`pl-restart-paused`, `pl-restart-degraded`, `pl-restart-recovered`, `pl-restart-changed`,
`pl-restart-reissued`, `pl-resumed`, `pl-restart-twice`, and the Wave 2 variants that add `run-pl-03`,
`pl-restart-observe-only` and `pl-restart-twice-observe-only`. Pairs: `resume.approve.ok`,
`.replay-same-key`, `.second-key` (`APPROVAL_NOT_PENDING`), `.stale-incarnation` and `.changed`
(`CARD_SUPERSEDED`), `.held-apart-changed` (`CARD_SUPERSEDED`; skipped with
`PENDING(prdn-held-apart-reread)` until PRD N's request 2 lands), `.degraded` (`STORE_DEGRADED`) and
`.epoch-not-hex` (a schema negative, `FRAME_INVALID`).

Only the operator resumes. An `-o` `workflow_resume` refusal is a host and MCP test outside this
contract; the fixtures show its effect, the run stays `paused`.

**(e) Workflow views** ([prd_n3 §4](../../../prd_n3.md#4-workflow-views-and-change-review)):

- **List.** `builtin/prd-delivery-pipeline` (`origin: builtin`) and, in Wave 2, `user/docs-lint`
  (`operator`, `observe_only`), and a row per run: owner role, mode, autonomy, status, lease state
  (`none`, `active`, `reconfirm_required`, `revoked`, `released`).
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
exceeds the artifact bound (256 KiB or 16 pages), the host creates a `content_too_large` item
instead (an `evidence_artifact` with `content_too_large: true`, actions `request_changes` and
`reject`, no approving action), so the lane is not stranded. An oversize `-o` post is refused, never
converted, so `-o` cannot mint host-voice notices. Outbound failure is always per-field `Withheld`.

**Events.** `events/pl-happy-path.json` scripts the stream from `pl-lease-pending` to `pl-completed`
(`seq`, `epoch`, `after_ms` from `T0`, absolute `at`; a spec test asserts `at = T0 + after_ms`),
with a gap, a `stream.reset {overflow}` and a `session.retired` case
([1.4](#14-events-one-live-stream)); every `approvals` and `human_inbox` invalidate in it names its
record's `key`, as the host must ([5](#5-requests-to-other-lanes)). `events/pl-restart.json` ends at
the restart and resumes with a new epoch and session.

### 3.5 Hostile strings

`hostile/strings.json` is the one catalogue: `{id, class, text, expect, canary}`, `text` escaped
(R5). **`Authored` text from a non-builtin write path is sanitised at intake, never rejected for its
characters**, by the [2.2](#22-the-portable-subset) algorithm and the single policy file: the
emitted frame is valid. Rejection by character is only for host identifiers (`HostId`, `Addr`) and
for the `workflow.start` inputs, which are `OperatorInput` until the card shows them (G16,
[2.2](#22-the-portable-subset)).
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
templates, G15 structure and G16 operator start inputs. A corpus test checks every G case against
`unicode-policy.json`.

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
| `OperatorIdent` | `instance_name`, `repo_id`, `expected_repo_id`: a JSON string like PRD N's `HostId`, with its own grammar per field (not `oc_address`'s) and its own rendering: the defs `ident_instance_name` (`maxLength` 63) and `ident_repo_id` (`maxLength` 64), each with one bounded-class `pattern` (whole string, DP-53) and the first-character rule as a semantic rule (`semantic.operator_ident.<field>`), the same rule on requests ([1.3](#13-commands-writes)) and responses, checked at intake and by all three validators. If the host cannot project one it never emits an invalid frame: a Tier B item becomes a pin anomaly ([1.3](#13-commands-writes) Pins), a Tier A lease or resume card becomes an unsupported request (Deny only, F15); a host self-check runs the same grammar before projecting | the host, after admission; the operator or orchestrator chose the bytes | monospace, whole, in an identifier slot, with a host-drawn "set by" label naming the bound `owner_role`; never withheld and never sanitised, so it has no `Withheld` branch |
| `HostUrl` | an endpoint URL the host canonicalised: ASCII only, at most 2,048 characters, lower-case scheme and host, the host in IDNA A-label (punycode) form, percent-encoded path, no userinfo; checked by a semantic rule, not a schema `pattern` | host | monospace text, the whole URL, never a link |
| `GitOid` | git object id, `^[0-9a-f]{40,64}$` plus a semantic length rule (40 or 64), or the def `git_sha1` (`^[0-9a-f]{40}$`, one class) for `base_commit_sha`, which takes 40 only in Wave 1, a subset of PRD N's 40 or 64; not one of our digests | host | monospace text |
| `HostDigest`, `HostNum`, `HostTime` | bare lower-case 64-hex sha256 (`^[0-9a-f]{64}$`, no prefix; field names per [1.1](#11-envelope)), safe integer, epoch ms. No floats | host | client formatting |
| `DaemonEpoch` | `epoch`, `daemon_incarnation`: `^[0-9a-f]{64}$`, 256 CSPRNG bits minted at daemon start and never restored; not a digest ([1.1](#11-envelope)) | host | show the approval pin revision once as Daemon start ID in technical details. Omit other copies and stream epochs |
| `ControllerInstance` | `Payload.incarnation`: `^[0-9a-f]{32}$`, 128 CSPRNG bits minted at every controller start (the `ping` id, the operation record's `instance`); a controller restart inside one daemon life mints a new one. A different value and type from `DaemonEpoch` | host | never rendered; a `fence` omission |
| `Authored` | `{text, source, truncated}` | the host, from the write path. Never the author | escaped plain text in the bounded untrusted container with a text source label |
| `Withheld` | `{placeholder: "WITHHELD", reason_code}`, shape and reasons in [1.1](#11-envelope) | host | host-voice "text withheld" with the client's text for the code. Only where an `Authored` could not be projected (below) |

A name the operator or orchestrator chose (`instance_name`, `repo_id`) is an `OperatorIdent` on
every card that shows it, the Tier B `expected_repo_id` included. It is a JSON string like PRD N's
`HostId`, and its grammar is a subset of PRD N's (`^[a-z0-9][a-z0-9-]{0,62}$` for `instance_name`
and `^[a-z0-9][a-z0-9._-]{0,63}$` for `repo_id`, the grammar of PRD N's walkthrough and a subset of
its current code, whose `REPO_ID_RE` still allows upper case: [5](#5-requests-to-other-lanes),
`prdn-repo-id-lowercase`); the only difference is the
host-drawn "set by" label, and the strict ASCII grammar is what makes it safe to show unsanitised.
Both are lower case only: case-only twins look the same on a card, and two names that differ only
in case collide on a case-insensitive filesystem. The `Addr` the host builds from it
(`target_addr`) renders in an identifier slot only: monospace, whole, never in a host-voice
sentence or a button.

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

*No authored input can make a host frame schema-invalid.* `Authored` text from any non-builtin write
path is **sanitised at intake, never rejected for its characters**, by the
[2.2](#22-the-portable-subset) algorithm, and its length is bounded ([1.1](#11-envelope) table),
measured on the sanitised text. This holds for every write path (worker reports, `inbox_post`,
`dashboard_surface_*`, config proposals), and the projector re-checks, so storage, digest and wire
see the same bytes. Rejection by character is only for host-derived identifiers and for the
`workflow.start` inputs, which are `OperatorInput` at intake and are rejected so that the card shows
the bytes typed ([2.2](#22-the-portable-subset)).

If one authored field still cannot be projected, the host replaces **that field only** with
`Withheld`, logs a host fault and raises a Health Ribbon count. The count is the signal: the field
shows "text withheld" in place, and a Tier B notice is not posted because a sandbox could trigger
it. The entity's host fields, counts, list place and actions stay. A Tier A item keeps **Deny**, and
Approve is disabled while any `x-oc-must-display` field is withheld. A Tier B item keeps its
non-approving actions (`request_changes`, `reject`, `hold`, `snooze`, `navigate`, `dismiss`) and
loses only the decisive ones, so a withheld field never strands a lane. Where a path is unrecorded
and the position allows `sandbox`, the source is `sandbox`. Recording each path's origin in
`workflow_step_log` is [question 14](#6-open-questions-for-reviewers).

#### Field table

"Host" fields are `HostCode`, `HostId`, `OperatorIdent`, `Addr`, `HostUrl`, `HostDigest`,
`DaemonEpoch`, `ControllerInstance`, `HostNum` or `HostTime`. Digest names follow 1.1.

| Entity | Host | Authored (allowed `source`) |
|---|---|---|
| Workspace header | counts; Health Ribbon pill, a `oneOf` tagged by `code` with typed parameters (`quota_high {provider_id: HostId, window: HostCode, percent: HostNum}`, `auto_nudged {subject: Addr, count: HostNum, cap: HostNum}`, `worker_reconnecting {subject: Addr}`, `inbox_unprojectable {count: HostNum}`, `operations_unsettled {retired_sessions: HostNum, parked: HostNum}`, whose text for `retired_sessions` above 0 says that a decision already being applied, or waiting its turn, may still take effect, [1.3](#13-commands-writes)) and `level`; quota percentages, reset times; Paid Fallback flag | provider label (`operator`) |
| Sandbox | `id`, `addr`, `worker_ref`, `incarnation_id`, `status`, `attention`, `plan_digest`, `grants[]`, model `{alias, variant}` as `HostId`s, `last_meaningful_change` | project label (`operator`, `orchestrator`); branch (`sandbox`); `task_brief` (`operator`, `orchestrator`, `sandbox`) |
| Thread | `thread_id`, `kind`, unread, parent id | title (`operator`, `orchestrator`, `sandbox`) |
| Mailbox message | `msg_id`, `seq`, `msg_kind`, `badge`, `authority_rank`, `provenance_anomaly`, `anomaly_reason`, `untrusted_content` | `body`: `operator` or `orchestrator` only when the host verified the badge, else `sandbox` |
| Approval item (Tier A) | `request_id`, `revision`, `digest`, `kind`, requester `subject`, `intent`, `operation`, `alias`, resolved `pin.target` and `pin.revision`, `scope`, `capability`, `expires_at_ms`, the kind's body fields ([1.3](#13-commands-writes)), `security_delta` codes with their parameters, `plan_digest`, lease state, limits, requester role | requester description (`operator`, `orchestrator`, `sandbox`) |
| Human Inbox item (Tier B) | `item_id`, `item_revision`, `content_digest`, `kind`, `gate_kind`, `pin_state`, `severity`, `status`, `lane_paused`, `source_kind`, `workflow_run_id`, `target_addr`, `lane_key`, `step_id`, `spec_digest`, `workflow_plan_digest`, `owner_role`, `expected_*` pins other than `expected_repo_id` (all six pin fields absent when `pin_state` is `anomaly`), `expected_repo_id` (`OperatorIdent`, no `Withheld` branch: an unprojectable value makes the item a pin anomaly, [2.4](#24-what-validation-is-and-is-not)), action `{action_id, kind, minutes?}`, `evidence_artifact {blob_sha256, size_bytes, media_type, page_bytes, total_pages, content_too_large}`, `snooze_until` | `title`, `summary_md`, `evidence[]`, action `label` (`builtin`, `operator`, `orchestrator`, `sandbox`) |
| Workflow | `workflow_id`, `origin`, `workflow_rev`, `spec_digest`, `workflow_plan_digest`, `mode`, `autonomy`, effect codes with scope, limits, trigger codes | `name`, `description`, each template, `rubric`, skill name (`builtin`, `operator`, `orchestrator`) |
| Stage | `node_ref` (compiler ordinal, never the authored key), `kind` (7 closed), transitions `{from_ref, to_ref, guard_present}`, effect codes | stage name, authored key, guard text (as Workflow) |
| Run | `run_id`, `status`, lease state, `grant_generation`, `owner_role`, `autonomy`, `spec_digest`, `workflow_plan_digest`, current `node_ref`, lane state codes, link ids, `instance_name` (`OperatorIdent`, labelled with `started_by_role`) | none |
| Step log line | `seq`, time, `node_ref`, `event_code`, `outcome_code`, numeric and `Addr` params | `detail` (`builtin`, `orchestrator`, `sandbox`); the client composes the line from `event_code` and params |
| `oc-ui@1` surface | `surface_id`, `owner_kind` (derives the pill), `priority`, component kind, metric numbers, chips `{chip_kind, target_id}` | `title`, cells, checklist and timeline text (`builtin`, `operator` on `workflow_default`; `orchestrator` on overlays) |
| Diff | `file`, `added`, `removed`, hunk line ranges | hunk `header` and `lines` (`sandbox`) |
| Proposed revision | `request_id`, `revision`, `digest`, config `kind`, proposer role, `before_sha256`, `after_sha256`, change `op`, trigger codes, effect diff codes, before and after diagrams | every value. `after` takes the proposer's source; `before` takes the recorded source of the current revision. A path is `[{kind: "schema_field", code} \| {kind: "authored_key", key: Authored}]` |
| Run start inputs (the `workflow_run_lease` card's `inputs`) | `base_commit_sha` (`GitOid`), `requested_by`, `instance_name` and `repo_id` (`OperatorIdent`) | `task_title`, `task_brief_md` (source: the proposer's authenticated role, `operator` for a dashboard start, never from the request). The request carries all five fields as `OperatorInput`, rejected rather than sanitised, [2.2](#22-the-portable-subset) |
| Resume card | an approval of kind `workflow_resume_batch` ([1.3](#13-commands-writes)): `daemon_incarnation`, per run ids, `spec_digest`, `workflow_plan_digest`, `route_kind`, `reachable_effects`, `owner_role`, `autonomy`, limits, grant generation, `target_scope`, `allowed_orchestrator_signals`, lease expiry, held-apart runs, instance names (`OperatorIdent`) | workflow names (`builtin`, `operator`, `orchestrator`) |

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
  plus envelope; an `OperatorInput` position counts 2 bytes per byte of its `x-oc-max-bytes`, except
  the three ASCII identifier defs `start_instance_name`, `start_repo_id` and `start_commit_sha`,
  which the lint names and counts at 1 byte per character, and fails if a named def's semantic class
  contains a character that the serialisers escape: `"`, `\` or C0), and a bound view is under 128
  KiB with no paging. The worst case is computed from the schema's own bounds ([1.1](#11-envelope):
  `minor` 99, `workflow_id` 128, `id` 64, `idempotency_key` 64). The `command.workflow.start`
  request must leave at least 2 KiB under its cap (17,655 of 20,480 bytes with the five fields at
  their caps; the total depends on the 1-byte pricing of the three identifier defs, which the
  semantic rule makes safe by admitting ASCII only: at 6 bytes per code point it would be 18,490
  bytes with 1,990 spare, under the 2 KiB margin); a sixth `inputs` field, a larger `maxLength` or a
  dropped `x-oc-max-bytes` fails the lint.
- **L10** in a bound view, every projected field of any class, except the digest paths named by
  `x-oc-digest-covers`, is in `x-oc-must-display` or on `x-oc-covered-not-shown` with a value of the
  [2.2](#22-the-portable-subset) shape, and a `format` path is a schema `const`
  ([1.3](#13-commands-writes)). Lint checks shape, not truth (V12). Negative tests: one omitted
  field per class (an `OperatorIdent` field included), a free-text reason, an `indirection` with no
  or an undisplayed target, a `format` path that is not a `const`.
- **L11** `actions[]` has `maxItems` 8 and a closed `kind` enum. The multiplicity rule (at most one
  decisive action per kind) is a semantic rule, [1.3](#13-commands-writes).
- **L12** a `oneOf` branch whose discriminator is not a `required` `const`. A branch may itself be a
  tagged `oneOf` (nested): each leaf then carries every ancestor discriminator as a `required`
  `const`, and sibling leaves differ in their own tag. Negative tests: a leaf whose inner tag is not
  `required`, and a leaf that lacks an ancestor tag.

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
is the prd_n3 T7 tuple (`item_id`, `displayed_item_revision`, `action_id`, `expected_lane_seq`,
`displayed_content_digest`), plus for a `code_review` gate `expected_repo_id`,
`expected_base_commit_sha`, `expected_commit_sha`, `expected_tree_oid` (git object ids, not our
digests), `expected_artifact_digest` and `review_pin_v2_sha256`: nine bound fields in all. Every
non-success result is zero effect, zero receipt, zero consumed token. A Tier B resolve follows the
1.3 order; its specifics are:

```text
resolve(item_id, frame):
  admission: transport auth, size, strict parse, schema, contract, op enabled
  every frame gets the target authority, the shape and tag match, and the stateless action-kind
  check below. A frame tagged pin_state "anomaly" that matches then skips the rest of the shared
  section and steps 3 and 4, and stays in the same BEGIN IMMEDIATE on the anomaly path
  MUTEX: .coord_degraded set? session live? idempotency replay?
         schema check (sqlite_master only, before any human_inbox_items read): normalized
         (type, name, tbl_name, sql) set for human_inbox_items, workflow_awakeables, every index
         on them (autoindexes by (type, name, tbl_name)) and the three immutability triggers
         matches the host's :memory:-derived fresh or migrated Wave 1C set (1.3) -> Wave 1C rules;
         matches the :memory:-derived Wave 1B set -> interim rules; anything else -> INTERNAL
         (applies identically on both paths and for an unknown item_id).
         step-one item-only read from review_items (every review_items column except actions_json,
         i.e. identity, revision, status, gate_kind, audience_role, stored pin inputs and every
         column the shared classifier reads for malformed_item_metadata: presentation, state,
         metadata_json, target_addr, target_incarnation_id, timestamps; no workflow_runs join or
         subquery, omitting actions_json) for target authority (per item, cheap, decided from
         review_items.audience_role alone, lowercase operator_only | host_internal mapped 1:1
         from uppercase workflow_awakeables.allowed_resolver_role OPERATOR_ONLY | HOST_INTERNAL;
         orchestrator_subtree is Wave 2 only with a stored audience_principal; failing closed to
         UNAUTHORIZED if missing, null or unknown, no state disclosed; in the interim before
         prdn-item-authority-columns lands, principal-level Role.OPERATOR check before any
         review_items read per _require_operator_actor, never reading workflow_runs or
         workflow_spec_snapshots for authority or gate_kind, with Wave 1C gate_kind-dependent and
         per-item-audience_role-dependent outcomes blocked as PENDING(prdn-item-authority-columns)).
         Unconditionally, a missing or nonexistent item is UNAUTHORIZED here with zero
         workflow_runs and zero actions_json reads, before the shape and tag match and before the
         stateless action-kind check (and an operator-only gate probed by -o is UNAUTHORIZED with
         the same code: unconditionally via the interim principal check, and via per-item
         audience_role once prdn-item-authority-columns is done).
         frame shape, closed-status exit and tag match against the live row, for every frame (an
         existing, authorised row: compare gate_kind first on the item-only read -- in the interim,
         code_review iff kind = 'human_gate_async' AND source_kind = 'host_workflow_engine' AND
         lane_paused = 1, else UNAUTHORIZED; in Wave 1C, gate_kind = 'decision' with any non-NULL
         pin column is unprojectable and refused UNAUTHORIZED (ruling 6.8); any frame/row gate_kind
         mismatch returns TARGET_CHANGED with zero workflow_runs and zero actions_json reads; next,
         before pin_state, apply the closed-status exit (1.3; Wave 1B codes, run ahead of any run
         read): status = 'resolved', 'auto_resolved' or any other non-'open' value ->
         STALE_ITEM_REVISION, 'superseded' -> STEP_SUPERSEDED, 'expired' -> AWAKEABLE_EXPIRED; only
         status = 'open' reaches pin_state; after a matching open code_review gate kind, call
         pin_state(conn, item_row) (the pin_state lookup, 1.3, reading actions_json only as opaque
         bytes for stored content_digest and review_pin_v2_sha256 recomputation, never for action
         authorization) to compare the tag), before the stateless action-kind check and the pause
         test?
         stateless action-kind check (fixed host action-id-to-kind table only, reading no state
         and never consulting actions_json; anomaly accepts "reject" only; unknown id or
         disallowed kind -> INVALID_ACTION_FOR_REVISION)?
         on the normal path, matching merged PR #183 ruling 6.4 step 4, compare displayed
         item_revision == live (STALE_ITEM_REVISION), then ruling 6.7 rows 1 to 5 in exact order
         before step 3 (so no stale tab, unauthorised, superseded or expired awakeable or missing
         run discloses RUN_PAUSED or enters step 3):
           row 1: awakeable item.awakeable_ref exists -- interim Wave 1B (dashboard host's own
                  predicate, NOT Wave 1B's _check_awakeable_in_tx, which maps missing, role,
                  consumed, invalidated, run/lane/step and lane-seq failures to STEP_SUPERSEDED
                  (expiry to AWAKEABLE_EXPIRED) and runs after pause/spool): workflow_awakeables
                  WHERE token_hash = item.awakeable_ref exists, aw.run_id/lane_key/step_id match
                  item, and allowed_resolver_role == 'OPERATOR_ONLY'; Wave 1C: immutable
                  workflow_awakeables.item_id == item.item_id (origin binding),
                  allowed_resolver_role maps under 6.1 to an audience the principal holds and
                  equals item.audience_role, AND (as in Wave 1B) aw.run_id/lane_key/step_id equal
                  the item's columns (pin-verified on code_review) -> UNAUTHORIZED?
           row 2: awakeable unconsumed and not invalidated (and item open) -> STEP_SUPERSEDED?
           row 3: awakeable not expired at decision_now_us -> AWAKEABLE_EXPIRED?
           row 4: run aw.run_id exists -> STEP_SUPERSEDED?
           row 5: run is not paused -> RUN_PAUSED?
         approving action not on a content_too_large item?
                                                                                        RELEASE
         -> STORE_DEGRADED | SESSION_RETIRED | IDEMPOTENCY_CONFLICT | IDEMPOTENCY_TABLE_FULL |
            INTERNAL (partially migrated store) | UNAUTHORIZED | TARGET_CHANGED |
            INVALID_ACTION_FOR_REVISION | STALE_ITEM_REVISION | STEP_SUPERSEDED |
            AWAKEABLE_EXPIRED | RUN_PAUSED | CONTENT_TOO_LARGE_NO_APPROVE
            # mirrors merged PR #183 6.4 step 4 + ruling 6.7 rows 1 to 5 ahead of step 3
            # a frame whose shape or tag does not match the live row ends here, whatever its tag or
            # action kind (TARGET_CHANGED, or UNAUTHORIZED for decision with non-NULL pins): zero
            # workflow_runs and zero actions_json reads before authority and on a gate-kind
            # mismatch (a decision-shaped frame against a code_review row, or a code_review frame,
            # tagged normal or anomaly, against a decision row); after a matching open code_review
            # gate kind, pin_state(conn, item_row) runs the pin_state lookup (1.3: step-one item
            # row, actions_json only as opaque bytes for stored content_digest and
            # review_pin_v2_sha256, workflow_runs presence/run_id/workflow_id plus
            # spec_digest/workflow_plan_digest in Wave 1 or policy_digest in the v1 spike, and
            # primary review_artifacts stored columns, opening no file) to detect a tag mismatch
            # (normal against an anomaly row, including an actions_json-only tamper, or anomaly
            # against a normal row); on any shape or tag mismatch, no workflow_runs column is read
            # outside the pin_state lookup (1.3), zero actions_json reads occur after pin_state,
            # zero workflow_steps reads occur, the run's pause test (status) is not read, no
            # awakeable, lane or lease is read, no row is mutated, no step 3, no spool hash and no
            # safe_run
            # a stale tab, a replay or a cheap refusal never hashes a spool or launches a container
  anomaly path, for a frame tagged pin_state "anomaly" that matched above (the rest of the shared
  section and steps 3 and 4 below do not run):
  MUTEX: the shared section's .coord_degraded, session, replay, schema check, target authority,
         shape, closed-status exit and tag match, and stateless action-kind check, in that order
         (only "reject", kind reject, passes; mark_reviewed, choose_option, request_changes and any
         unknown id -> INVALID_ACTION_FOR_REVISION with no workflow_runs column read outside the
         pin_state lookup, zero actions_json reads after pin_state, zero workflow_steps reads, no
         pause test, no awakeable, lane or lease read, no row mutated and nothing consumed; in the
         interim before Wave 1C, the dashboard refuses anomaly-path reject with UNAUTHORIZED
         because origin binding does not exist yet), then, inside the same BEGIN IMMEDIATE
         transaction (no RELEASE):
         displayed item_revision == live and displayed_content_digest == recomputed projected
           anomaly-leaf content_digest (sha256_canonical with domain tag
           "oc-n3-inbox-anomaly-leaf-v1:" over item_id, item_revision, pin_state "anomaly",
           anomaly_reason, outbound sanitised or Withheld presentation fields, and projected
           actions array derived from the step-one item row's run through pin_state and the gate
           state named by workflow_steps.state_name for (item.workflow_run_id, item.step_id) --
           [reject] only when the pinned plan loads, passes integrity and that gate state declares
           reject + gate_reject -> terminal_reject, else [] (including missing step row or
           malformed step_id) -- omitting content_digest and every absent pin/pin-input field,
           strictly separate from PRD N's persisted normal-row human_inbox_items.content_digest
           and never compared against it -> STALE_ITEM_REVISION, matching merged PR #183 6.4 step
           4)?
         consume_gate_in_tx ruling 6.7/6.8 ordered checks (using aw.run_id, aw.lane_key,
           aw.step_id and aw.expected_lane_seq from workflow_awakeables, never item columns; each
           runs before the first write; any failure rolls back with zero mutation, writing only
           the bounded inbox_resolve_rejected audit row in its own transaction):
           row 1: awakeable named by item.awakeable_ref exists, its immutable
                  workflow_awakeables.item_id equals resolved item_id (origin binding;
                  item.workflow_run_id/lane_key/step_id are not compared because those item
                  columns may be tampered), and its uppercase allowed_resolver_role maps under
                  ruling 6.1 to an audience the principal holds and equals item.audience_role
                  (missing awakeable, origin mismatch or role mismatch)        -> UNAUTHORIZED
           row 2: awakeable unconsumed and not invalidated (and item open)     -> STEP_SUPERSEDED
           row 3: awakeable not expired at decision_now_us                     -> AWAKEABLE_EXPIRED
           row 4: run aw.run_id exists                                         -> STEP_SUPERSEDED
           row 5: run is not paused                                            -> RUN_PAUSED
           row 6: run is running (terminal and admitted_staging untouched)     -> STEP_SUPERSEDED
           row 7: run lease unexpired (lease_expires_at_us > decision_now_us)
                  and WorkflowLeasePort.verify_active_lease confirms grant     -> STEP_SUPERSEDED
           row 8: lane (aw.run_id, aw.lane_key) and step (aw.run_id, aw.step_id)
                  exist and satisfy _awakeable_lane_step_matches plus
                  step_kind = 'await_human_gate'                               -> STEP_SUPERSEDED
           row 9: plan snapshot for run's workflow_plan_digest loads and
                  passes require_snapshot_integrity (SNAPSHOT_INTEGRITY_FAILED)-> INTERNAL
           6.8 plan-derived gate_kind matches code_review (require_commit_pin) -> TARGET_CHANGED
           row 10: step's gate state declares reject and a gate_reject
                   transition to a terminal_reject state              -> INVALID_ACTION_FOR_REVISION
         -> STORE_DEGRADED | SESSION_RETIRED | IDEMPOTENCY_CONFLICT | IDEMPOTENCY_TABLE_FULL |
            INTERNAL | UNAUTHORIZED | TARGET_CHANGED | INVALID_ACTION_FOR_REVISION |
            STALE_ITEM_REVISION | STEP_SUPERSEDED | AWAKEABLE_EXPIRED | RUN_PAUSED
      apply, inside that single BEGIN IMMEDIATE transaction, locating the gate by item_id and its
      origin-bound awakeable_ref only (after an apply sequence marker for V7's pre-apply
      authorizer): take workflow_run_id, lane_key, step_id and expected_lane_seq exclusively from
      workflow_awakeables for consume_gate_in_tx, HumanDecisionReceipt and human_inbox_resolved;
      record the LIVE row's values as observed_*; mark the gate rejected; consume the awakeable
      with no GateSnapshotPin; settle the run via consume_gate_in_tx on gate_reject ->
      terminal_reject (run status 'cancelled', oc_workflow/engine.py:118); insert the
      dashboard_ops row as applied (1.3); and COMMIT. No path or key is built from an unprojectable
      value. When any 6.7 check fails (such as missing run or damaged snapshot), no dashboard action
      is available: a gate timeout ends this wait only while the run is running and its plan can be
      loaded, and revoking a run by hand is not available yet (an attended CLI revoke command is
      open and not decided for a release).
      Not evaluated on the anomaly path: the nine echoed pin values, spool stamps, evidence
      coverage. On a shape/tag mismatch or non-reject anomaly action, no workflow_runs column is
      read outside the pin_state lookup (1.3), zero actions_json reads occur after pin_state, zero
      workflow_steps reads occur, no pause test (status) runs, no awakeable, lane or lease is read,
      and no row is mutated.
  step 3, only for live gate_kind = code_review and a frame tagged "normal" (a `decision` gate has
  no pins and skips this step);
  target_addr, incarnation, pins and the mode (a closed column fixed at post time) come from the
  LIVE row, never the frame:
      staged spool, always (1.3 Staged spool verification): stamp, hash the three files, stamp
          again; no container, no host git; an error is remembered, TARGET_CHANGED in section two
      live workspace (Wave 2+), also: safe_run reads git rev-parse HEAD and HEAD^{tree}; never
          host git in ~/opencode-sandbox; unavailable or timed out -> WORKER_UNAVAILABLE
  MUTEX again: .coord_degraded set? -> STORE_DEGRADED (step 3 ran unlocked); then session,
      idempotency, schema check (sqlite_master only, before any human_inbox_items read: normalized
      (type, name, tbl_name, sql) set matches :memory:-derived fresh/migrated Wave 1C set (1.3) ->
      Wave 1C rules; Wave 1B set -> interim rules; anything else -> INTERNAL), then the same
      staged read as section one (step-one item-only read from review_items with no workflow_runs
      join or subquery and omitting actions_json; target authority on audience_role failing closed
      to UNAUTHORIZED with zero workflow_runs and zero actions_json reads if the item is
      nonexistent, while old rows are never deleted, only superseded: an audience-changed item
      retains its immutable audience_role with status = 'superseded' and its old awakeable
      invalidated, with any replacement carrying replacement_seq, supersedes_item_id, a distinct
      item_id derived from (workflow_run_id, lane_key, step_id, expected_lane_seq) plus
      replacement_seq when replacement_seq > 0, and a newly minted origin-bound awakeable, so an
      unauthorised principal gets UNAUTHORIZED at target authority before any run read and an
      authorised principal proceeds to gate_kind and the closed-status exit below; then frame shape
      vs live gate_kind first, refusing decision with non-NULL pins as UNAUTHORIZED and gate_kind
      mismatch as TARGET_CHANGED; then the closed-status exit before pin_state (1.3: resolved,
      auto_resolved or any other non-'open' status -> STALE_ITEM_REVISION, superseded ->
      STEP_SUPERSEDED, expired -> AWAKEABLE_EXPIRED); and calling pin_state(conn, item_row) only
      after a matching status = 'open' code_review gate kind), then binding, in this order:
      frame pin_state tag == live pin_state (code_review),    -> TARGET_CHANGED
        first, before any run test
      stateless action-kind check (fixed host table only,
        zero actions_json read for action membership)         -> INVALID_ACTION_FOR_REVISION
      click bound values (matching merged PR #183 ruling 6.4 step 4, split by refusal code):
        item_revision and verified content_digest (already
          recomputed in pin_state on code_review)             -> STALE_ITEM_REVISION
        expected_lane_seq == live (code_review and decision)  -> STEP_SUPERSEDED
        code_review only: the six echoed pin values (expected_repo_id, expected_base_commit_sha,
          expected_commit_sha, expected_tree_oid, expected_artifact_digest, review_pin_v2_sha256),
          step 3 result and mode == live pins, spool stamps, directory identity and name set
          unchanged                                           -> TARGET_CHANGED
          (the tag was compared first in this section, and in the first section too, because the
           row can change while step 3 runs unlocked)
      ruling 6.7/6.8 rows 1 to 8 in exact order (using aw.run_id, aw.lane_key, aw.step_id and
        aw.expected_lane_seq from workflow_awakeables):
        row 1: awakeable item.awakeable_ref exists -- interim Wave 1B (dashboard host's own
               predicate, NOT Wave 1B's _check_awakeable_in_tx): workflow_awakeables WHERE
               token_hash = item.awakeable_ref exists, aw.run_id/lane_key/step_id match item,
               and allowed_resolver_role == 'OPERATOR_ONLY'; Wave 1C: immutable
               workflow_awakeables.item_id == item.item_id, allowed_resolver_role maps under 6.1
               to an audience the principal holds and equals item.audience_role, AND (as in
               Wave 1B) aw.run_id/lane_key/step_id equal the item's columns (pin-verified on
               code_review)                                   -> UNAUTHORIZED
        row 2: awakeable unconsumed and not invalidated (and
               item open and host gate)                       -> STEP_SUPERSEDED
        row 3: awakeable not expired at decision_now_us       -> AWAKEABLE_EXPIRED
        row 4: run aw.run_id exists                           -> STEP_SUPERSEDED
        row 5: run is not paused (before lease expiry row 7)  -> RUN_PAUSED
        row 6: run is running (terminal and admitted_staging
               runs untouched)                                -> STEP_SUPERSEDED
        row 7: run lease unexpired (lease_expires_at_us >
               decision_now_us) and _verify_run_lease_in_tx   -> STEP_SUPERSEDED
        row 8: lane (aw.run_id, aw.lane_key) and step
               (aw.run_id, aw.step_id) exist and satisfy
               _awakeable_lane_step_matches plus
               step_kind = 'await_human_gate'                 -> STEP_SUPERSEDED
      approving action on a content_too_large item            -> CONTENT_TOO_LARGE_NO_APPROVE
      approving action with an evidence_artifact: this session fetched every page
                                                              -> EVIDENCE_NOT_VIEWED
      plan snapshot loads and passes require_snapshot_integrity
        (6.7 row 9; engine SNAPSHOT_INTEGRITY_FAILED)         -> INTERNAL
      plan-derived gate_kind matches item.gate_kind (6.8:
        require_commit_pin = true => code_review, else
        decision), and an approving action on a
        require_commit_pin state carries a GateSnapshotPin
        verified in the same transaction                      -> TARGET_CHANGED
      pinned gate state declares the clicked action with its
        kind transition (6.7/6.8 row 10; never actions_json)  -> INVALID_ACTION_FOR_REVISION
      apply: inside the same BEGIN IMMEDIATE, consume_gate_in_tx consumes awakeable and writes
      HumanDecisionReceipt (taking workflow_run_id, lane_key, step_id and expected_lane_seq from
      workflow_awakeables); an approving action on a require_commit_pin state pins the same-tx
      verified GateSnapshotPin and recomputed review_pin_v2_sha256 into the resumed workflow
      bindings; insert the dashboard_ops row as applied (1.3)
  COMMIT
```

`gate_kind` selects the binding variant and is proved across three layers rather than trusted from
the item column alone (PR #183 `5217b95` §3.6 ruling 6.8): storage constraints and an immutability
trigger keep `decision` rows pin-free and prevent post-insert edits; the classifier refuses a
`decision` row with any non-NULL pin column as unprojectable (`UNAUTHORIZED`); and in-tx apply
re-derives the gate kind from the pinned plan snapshot (`TARGET_CHANGED` on mismatch) and refuses
any approving action on a `require_commit_pin` state without a `GateSnapshotPin` verified in the
same transaction. `reject` and `request_changes` are non-approving and skip the `content_too_large`
and evidence checks.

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
evidence exceeds the artifact bound (256 KiB or 16 pages), creates an item with
`content_too_large: true`, no approving action and `reject` and `request_changes` left. An
oversize `-o` post is refused, never converted. The host never emits a truncated
approvable item and never substitutes an item at outbound time (outbound failure is per-field
`Withheld`, 4.1). Approve and Resolve render only when every `x-oc-must-display` field has
`truncated: false` (a scroll container if long), and exist only in the open card, never in list
rows. Truncation stays for logs and mailbox previews, labelled.

**Proposed resolution (needs review): gate evidence.** For a host-created gate (`human_gate_async`,
`lane_paused = 1`), in-card evidence is bounded and whole and the rest goes to the immutable spool
artifact (`$STATE/inbox-spool/`), at most 256 KiB and 16 pages. **A (recommended, ~2 days):** the
artifact is must-display (a size line) and an approving action is accepted only after this session
fetched every page ([1.3](#13-commands-writes)); the client fetches a page only when it is visible,
with the dwell counted on the last page. Pro: oversize evidence never strands a lane, and the client
rule is what makes the operator see it. Con: a page-fetch ledger in the daemon, and the host can
only prove "fetched", so **residual risk** remains: a client that violates the visibility rule can
fetch without displaying, which the host cannot detect. The control that carries it is that only
trusted operator input can page evidence, so V12 (4) is required with A; if it is not affordable in
Wave 1, B is the default for approving actions. **B (~1 day):** approving actions are refused for
spooled gates, which are resolved through a host "review full evidence" view. Con: a second view.
**C (~0.5 day):** refuse every oversize item. Con: a sandbox can strand a lane.

**Seen, not rendered.** The command binds the last revision the operator has **seen**: rendered in
the open card for a dwell of 750 ms of visible time (Page Visibility plus an `IntersectionObserver`;
tests read the same controlled clock). The constant has one home, `contract/arming.ts`
(`ARMING_DWELL_MS`), imported by the re-arm logic and by the UI SDK confirmation modal. It reuses
the prd_m3a2 number, which is a post-first-paint arming delay there; here it counts only visible
time, which is stricter. If a live update changes the revision or digest (for Tier B, either
covering digest), whether Approve or Resolve is armed or already disarmed awaiting a fresh read, the
client disarms them in the same render (or keeps them disarmed), keeps focus on the control and
announces "changed while you were viewing" in a host-owned `aria-live` region. They re-arm after the
dwell and a trusted activation after the change. The client tracks `keydown` and `pointerdown` on
the control: an activation counts only if its initiating event also happened after the change and
while the card was visible, and `event.isTrusted === true`. A click with `detail === 0` that follows
a `keydown` on the control is a keyboard activation: it is rejected if that `keydown` had
`repeat === true` or a `timeStamp` before the change, so a held Enter across a change and Space
pressed before the change and released after it both produce no command. A `detail === 0` click with
no preceding `keydown` or `pointerdown` is an assistive-technology click. A pointer click needs its
`pointerdown` after the change. Script `element.click()` and `dispatchEvent` are never trusted and
never arm or fire a control. After a reconnect or a `stream.reset`, arming follows the `link` and
Reset handling rows of [1.7](#17-client-shape-for-the-foundation-lane). A UI SDK confirmation modal
never re-arms: a target change cancels it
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
| F1 | Transport drop, session expiry, generation bump, event gap | [1.9](#19-failure-and-recovery) | mark stale; disable state-changing controls with visible text; retire and clear on expiry or bump. A command in flight is retried with the **same key** only while `daemon_incarnation` and generation are unchanged and within 1.3's budget (3 attempts, 60 s by both clocks of 1.9) (a resume approval is idempotent within one incarnation); otherwise `OUTCOME_UNKNOWN`: refetch and show the real state. An agent-path confirmation is never auto-retried | 1.9 | reconnect, resync | [1.11](#111-how-tests-verify-this-section) scenarios; V9 |
| F2 | Host restart | drop, then `daemon_incarnation` changes | all cached entities stale; Tier A refetched, never reused | non-`observe_only` runs boot paused; one `workflow_resume_batch` card; refused while `.coord_degraded`; `-o` cannot resume ([prd_n1](../../../prd_n1.md#concrete-checkboxes-and-open-decisions)) | operator approves the card bound to displayed runs and this incarnation | restart twice, replay the earlier approval: `CARD_SUPERSEDED` |
| F3 | Schema-invalid frame, unknown field, enum value or version, oversize frame, or an answer that does not match its question ([1.7](#17-client-shape-for-the-foundation-lane)) | `FRAME_INVALID`, `CONTRACT_MISMATCH`, `FRAME_TOO_LARGE` | reject the whole frame; "data unavailable"; commands from that view disabled; version mismatch reads nothing else | never emits an invalid frame (4.1): replaces the one field and logs a host fault. Intake validates, so the outbound check is a self-check | retry, resync, or fix the packaging | negative fixtures (section 3); corpus (section 2); V11 (answer match) |
| F4 | Duplicate command | same key | show the stored result once | operation row: `applied` with the same body returns the stored result with `replayed: true`, no second effect; other body: `IDEMPOTENCY_CONFLICT` in every state | none | V7, V13; double-click blocked in flight |
| F5 | Stale approval | `STALE_*`, `DIGEST_MISMATCH` | "changed since you opened it", refetch, render fresh, **no auto-advance**, trusted activation required | rollback; zero receipt, awakeable consumption or projection event | operator reviews the new revision | V7, V9 |
| F6 | Revision or covering digest changes, armed or disarmed | live event updates the open entity | disarm and re-arm per 4.3 | n/a | operator re-reads | `bind.spec.ts`; e2e on pointer, keyboard and AT paths |
| F7 | Withheld field | host fault, `Withheld` in frame (`reason_code`) | draw "text withheld"; Tier A keeps Deny, Approve off; Tier B keeps its non-approving actions | per 4.1: field-level, ribbon count, log | operator fixes the write path | host test: one entity per write path, none withheld; hostile corpus keeps frames valid |
| F8 | `safe_run` unavailable (the live-workspace part of a Wave 2+ gate) | `WORKER_UNAVAILABLE` | "could not verify the workspace", no decision | no receipt, no consumption | retry later | V7 |
| F9 | Fixture transport selected in a release configuration | build-graph check fails the build | not a runtime state; if one ran, the factory refuses (`fixture_in_release`) | n/a | fix configuration | V5, V6 |
| F10 | Fixture data or marker in a built artifact | build-graph check, then marker and canary scan | n/a | n/a | release blocked | V5 |
| F11 | Schema file tampered, missing, symlinked or wrong mode at host start | path admission or digest mismatch ([2.7](#27-failure-and-recovery)) | endpoints absent: distinct host-voice `host_unavailable` ("contact or restore the host"), never "update required" | **every dashboard read and write path refuses**, not only reads; `contract_unavailable` in the operator log (no schema content) and `CONTRACT_UNAVAILABLE` for `-o` and MCP; no fallback, no network; core coordination unaffected | restore the install; restart | host test with stubs and scratch `HOME` |
| F12 | Degraded store | `STORE_DEGRADED` | disable every control whose command writes the registry or consumes an awakeable, with the reason | refuses all three commands before any row is written, `approval.decide` and `workflow.start` included (their `pending` row is a registry write) | `confirm_recovery()` | host test |
| F13 | Event overflow or a missed write deadline between frames, for example a thread flood | queue or deadline trips | `stream.reset {overflow}`: bounded refetch (one request in flight per entry, bound views first, backoff 250 ms to 8 s; every refetch is a new request). An armed approval is disarmed from the reset until a fresh read is published; with an unchanged revision and digest arming is restored without a new activation and the dwell is kept. No pending command becomes `OUTCOME_UNKNOWN`, because responses are never dropped | drops that session's queued whole event frames, never responses, and writes any queued responses, then the reset, each as a whole frame (Rust keeps reading while its buffer is full); at most one overflow reset per session per 5 s, then `thread` is invalidate-only; per-source emission cap; Tier A and Tier B on their own lane | none | V11 |
| F14 | Approving action before every evidence page was fetched, or on a `content_too_large` item | `EVIDENCE_NOT_VIEWED`, `CONTENT_TOO_LARGE_NO_APPROVE` | action disabled until each page has been visible; host-voice size line; no prefetch; a too-large item shows no pager and no approving action, `reject` and `request_changes` stay | refuses; nothing consumed or recorded | fetch the pages, or reject or request changes | V7, V9, V12 |
| F15 | A Tier A card whose kind or body this client cannot show in full: the body is not covered by `Payload.digest()`, the kind's expiry support condition is unmet (a kind is supported only once the owner that enforces its expiry ends requests at the earlier of the wall-clock and tick deadlines, [1.3](#13-commands-writes) Expiry), the kind has no registry entry, a must-display path has no card field, or the `format_version` is not the schema's | a known kind with no covered body or no complete registry entry (a build failure in a release); `format_version` 1 has a head-only schema branch (a tagged `oneOf`) and renders "unsupported request" with Deny; any other `format_version` is `FRAME_INVALID` ([2.5](#25-parsing-one-profile-three-implementations), F3) | host-voice "unsupported request" (or "data unavailable" for an invalid frame); Deny stays once DP-50 enables `approval.decide`, Approve disabled; nothing is guessed from the fields it can show | creates the request; refuses `decision: approve` (`OP_DISABLED`) when the payload is `format_version` 1, the kind has no covered body, the expiry support condition of [1.3](#13-commands-writes) is unmet, or the card cannot project a valid `OperatorIdent` (the kind is then an unsupported request), or the kind waits on a dependency that is `open` in `contract/oracle/pending-deps.json` (the host carries its ids as a constant generated from that file); accepts `decision: deny` | ship the body and the card together | V12 |
| F16 | Interruption around a command's effect: before the row, between the `pending` row and the effect, between the effect and the `applied` row, before the reply, a controller call that lands after its retry settled, a logout during the controller call, or a `workflow.start` key replayed after its row expired | the retry finds nothing, a `pending`, `aborted` or `applied` row ([1.3](#operation-record)) | retry with the **same key** within the 1.3 budget; a replayed result is shown as the first one | same store: one commit, so nothing or both. Across stores: a `pending` row is settled outside the mutex: adopt the receipt (replayed), or "none" with a tombstone for that `attempt_id` (row `aborted`; a same-key request re-arms it with the same `op_id`; a late call is refused as `AttemptRefused`). Never a second effect, never `APPROVAL_NOT_PENDING` for a key whose effect landed; a call prepared against an earlier controller instance is `AttemptRefused`. A controller exception is a definite refusal and deletes the row. Retirement marks the session retired, then settles each in-flight row with `receipt_for` under the controller lock (receipt adopted or tombstone), so no decision lands once it reports "quiesced"; with a hung controller it reports `quiesced: false` (Health Ribbon `operations_unsettled`) and the settler retries. A `workflow.start` replayed after its row expired, with its lease approval still pending, is refused with `START_ALREADY_PENDING` | none | V13 |
| F17 | The controller cannot answer or is busy: a `pending` row, an open breaker, a call that outlives `not_after` | `OPERATION_UNSETTLED`, or `CONTROLLER_UNAVAILABLE` (Tier A controls only, `retry_after_ms`, nothing applied) | keep the control disabled, retry the same key with `retry_after_ms` inside the budget, then `OUTCOME_UNKNOWN`: refetch, show the real state, no new key until a fresh activation of a control the re-read enabled. `CONTROLLER_UNAVAILABLE` does not trigger F12, and `inbox.resolve` stays enabled; `STORE_DEGRADED` disables all three commands | re-applies nothing; no controller call holds the mutex, so logout and retirement are not delayed (quiescence waits for the controller); the breaker follows the lock-free `ping` alone, so a busy controller or a slow call neither opens nor holds it; a row failing 5 settles is `parked` (Health Ribbon `operations_unsettled`, own cap of 16 that returns `IDEMPOTENCY_TABLE_FULL`, retried every 10 minutes, cleared by the operator's `ops clear`) | the controller returns, or `ops clear` | V13 |
| F18 | A write stops inside a frame: inside a UDS length prefix or body, or an NDJSON line before its `\n`; or a reader sees end of stream inside one | no progress before the write deadline, or an error, on the writer (a short write is continued); end of stream or error before the frame completes on the reader | native: connection loss, the partial frame is discarded unparsed, the session retires, `open()` again and refetch (bound views disarmed, so re-read and re-arm); a command whose frame was fully written ends `OUTCOME_UNKNOWN`. Loopback: `disconnected`, the trailing partial line is discarded even if it parses, `link` bumps, resume from the last good cursor | closes the connection (native) or the response (loopback) and writes nothing more, never a reset after a partial frame; a daemon that reads a partial request discards it without acting | the next `open()` or resume | V14 |
| F19 | A reply issued before a same-session reconnect (native `Channel` close with the connection intact, loopback stream drop) or before a `stream.reset` arrives after it | `link` or ticket differs on arrival | drop the reply unpublished; it cannot repaint, join a later query or arm; the entry refetches under the new link and a bound view stays disarmed until that fresh read is published | n/a | none | V14 |
| F20 | A release artifact exposes a listener, a WebDriver or inspector endpoint or developer extras, or talks to a fixture daemon | V10 runtime probe; static feature checks | a refused `host: "fixture"` shows `fixture_in_release` | Rust checks `host` of a well-formed `bridge.hello_begin` reply first; on `fixture` it closes, sends no `bridge.hello` and latches (`HOST_REFUSED`) | release blocked; fix the profile or feature; repeat on every artifact and after each Tauri or WebView upgrade | V10 |
| F21 | `command.workflow.start` inputs the host cannot accept, or a start that cannot be created: a sixth or missing field (a broken form), a value over `maxLength`, an `instance_name`, `repo_id` or `base_commit_sha` that breaks its grammar, a `task_title` or `task_brief_md` over its byte cap, blank, or holding a code point of the `sanitise` set (CR, U+2028, U+202E and the rest; LF and TAB only in the brief), a request frame over 20 KiB, a name an active run or pending start holds, 16 active runs, a stale `workflow_plan_digest` | `START_INPUTS_INVALID` (`field`, `reason`) for the semantic failures; `FRAME_INVALID` for the structural ones (this is F3); `FRAME_TOO_LARGE`, `START_ALREADY_PENDING`, `CAPACITY_EXCEEDED`, `DIGEST_MISMATCH` | the form applies the same checks first (the generated `sanitise` table, the byte caps, the blank list, the grammars) and blocks submit; a `START_INPUTS_INVALID` from the host shows the client's text for `field` and `reason` beside the field, never echoes or cleans the value, makes no retry, and changes no view state (the Workflows view and every control stay enabled); the other codes show host-voice text and make no retry | leaves no row: no `dashboard_ops` row remains (a row committed before the controller section is deleted on the refusal), no pending approval, no `workflow_runs` row; the host never alters `inputs` between intake, `run_parameters_digest`, the duplicate-start key and the card | the operator edits the field, or waits for the pending start or run | V16 |
| F22 | A gate is resolved while its run is paused, or its staged spool no longer matches | `RUN_PAUSED`, `TARGET_CHANGED` | host-voice "This run is paused: approve the resume card first." when `workflow_resume_batch` is supported, else "This run is paused. Its open gates stay waiting and do not time out while the run is paused. Wait for a resume card; stopping or revoking a run by hand is not available yet." (never a control that is not offered, and no resume or stop path that is not implemented), or "the evidence changed"; controls disabled; refetch; no auto-advance | refuses; awakeable unconsumed, zero receipt | approve the resume card when `workflow_resume_batch` is supported, or review the new revision. While a run is paused, its open gates stay waiting with their remaining TTL held (`paused_remaining_ttl_us`) and do not time out (`check_gate_timeouts` processes only `running` runs); if the run's lease expires before a later boot or resume check, the host revokes the run and supersedes its open gates. Stopping or revoking a paused run by hand is not available yet (*status: open, not decided for a release*; question 32) | V7 |

### 4.5 How tests verify each item

Tests sit beside the code ([prd_m3a3 code home](../../../prd_m3a3.md#code-home)). No test in this
lane runs Podman, systemd or host `git`, reads `$STATE` or `~/opencode-sandbox`, or contacts the
network. Each writes only to a temporary directory. Rows are named V1 to V16 so they do not collide
with the prd_n3 traps (T7, T8).

Owners are the lane names of the [PRD index](../../../README.md): **Shared UI contract** (this
lane), **PRD M coordination**, **PRD N workflows & supervision**, **Dashboard design**, **Delivery
planning**; "the lane that takes X" is unreserved work. Change review is Wave 2
([prd_n](../../../prd_n.md#wave-2-widen)); Wave 1 views are list, definition and run.

| # | Test | Verifies | Owner |
|---|---|---|---|
| V1 | Unit specs at 100% line and branch: `lint.spec.ts`, `bounds.spec.ts`, `bind.spec.ts` (bind only from the last seen revision; trusted AT and keyboard activations re-arm; auto-repeat, script `element.click()`, `dispatchEvent`, a held Enter across a change and Space pressed before and released after the change do not), `release-guard.spec.ts`, `fixtures.spec.ts`, `source.spec.ts` (lowest-input rule, builtin ranking, templates never composed, agent-filled field keeps its source, narrowed subsets) | 4.1, 4.3, F5, F6, F9 | Shared UI contract |
| V2 | Corpus, validators, parsing, address and `HostUrl` vectors; whole-string pattern rows (V15); evidence descriptor rows (1.3 Evidence). Invalid (`FRAME_INVALID`): a nine-pin `code_review` frame or `inbox.get` tagged `pin_state: "anomaly"` (the six pins must be absent); a common-three frame, or an `inbox.get` without the six pins, tagged `normal`; a `code_review` frame or `inbox.get` without `pin_state`; a `pin_state` on a `decision` frame; an `anomaly` leaf whose `actions[]` holds any kind but `reject` or more than one entry (only `[]` and `[reject]` are valid); an `anomaly` leaf or frame that carries `workflow_run_id`, `lane_key`, `step_id`, `spec_digest`, `workflow_plan_digest`, `owner_role`, `target_addr`, `target_incarnation_id`, `expected_lane_seq` or `evidence_artifact`; an `anomaly` leaf with `pin_anomaly` false or `anomaly_reason` null or outside the closed enum, and a `normal` leaf with `pin_anomaly` true; a `closed` leaf that carries any pin field or pin input, non-empty `actions[]`, `pin_verified` true, `pin_anomaly` true, `review_ready` true or `status: "pending"`, or a command frame tagged `pin_state: "closed"`; `content_too_large` false at 300000 bytes; true at 40960 bytes with 3 pages; `total_pages` 2 at 40960 bytes; `total_pages` 20 at 40960 bytes with `content_too_large` false; a `content_too_large` item with an approving action. Valid, in all three runners: an `inbox.get` and a resolve frame for each active leaf (`normal` with nine pins, `anomaly` with the pins and pin inputs absent and the revision, digest and tag, including both `[reject]` and `[]` anomaly leaves such as `pl-gate-pin-anomaly-noplan` and `pl-gate-pin-anomaly-norun`, `decision`), an anomaly `inbox.list` row, and a `closed` `inbox.get` and `inbox.list` row (`pin_state: "closed"`, `pin_verified: false`, `pin_anomaly: false`, `review_ready: false`, `actions: []`, no pins or pin inputs); `total_pages` 16 at 40960 bytes with `content_too_large` false (above the cut's own count, so there is no upper bound below 17); `total_pages` 20 at 40960 bytes with `content_too_large` true and no approving action. **`OperatorIdent`** in a response or card (`instance_name`, `repo_id` and `expected_repo_id` positions), all three runners: valid `a`, `crew-ship-01`, `repo.name-1`, 63 and 64 characters at the cap; `FRAME_INVALID` (`semantic.operator_ident`) for 64 characters of `instance_name` and 65 of `repo_id` (too long), `-a`, an upper-case `instance_name`, `Repo.Name-1` as a `repo_id` and `.a` (bad first character or class), U+FF41 and U+0661 (non-ASCII), and `a\u202eb` and `a\u200bb` (a bidi and an invisible character) | [section 2](#25-parsing-one-profile-three-implementations) | Shared UI contract |
| V3 | Schema lint with negative tests (L1 to L12) | 4.1 | Shared UI contract |
| V4 | Fixture validation and hostile strings, **including host-label imitations**: "Human gate", "Deterministic host action", a lock glyph, "Tier A", "[Orchestrator -o]", "text withheld", "content too large to review, use the CLI", in workflow names, descriptions, templates, stage names, log lines, evidence and proposed values | 4.1, F3, F7 | Shared UI contract |
| V5 | **Fixture exclusion.** Primary: the module-graph check fails a release build if any resolved module id is under `src/lib/fixtures/` or is the fixture transport, and also fails on JSON in `static/` carrying the marker (static files bypass the module graph). Fixtures load whole through one loader. Backstop: grep of the build output for the marker and per-file canaries; every fixture frame carries a canary token in a field the design never prints, and the positive control imports one frame by name ([3.6](#36-how-tests-use-fixtures-and-keeping-them-out-of-a-release)). The marker constant lives only in `fixtures/` and the check script. A CI diff of the e2e and release builds allows only the `EXPECTED_HOST` constant. A Tauri `build.rs` scan of the exact `frontendDist` must declare `cargo:rerun-if-changed`, or CI builds clean | F9, F10 | the lane that takes the frontend foundation; the lane that takes Tauri packaging |
| V6 | Release-config selection attempt fails the build; the factory refuses at run time; a release configuration with `EXPECTED_HOST=fixture` fails the build, and the release bundle's `EXPECTED_HOST` is asserted to be `daemon` (loopback SPA build, Tauri `frontendDist`, and the Tauri crate's own `EXPECTED_HOST`, a `build.rs` assertion in the release profile) | F9 | the lane that takes the frontend foundation |
| V7 | Host command tests: each T7-trap code with zero receipt and consumption; changed target; all nine bound fields from the live rows for `code_review` gates and the common three for `decision` gates (proved across storage, classifier and apply per PR #183 `5217b95` §3.6 ruling 6.8), one case per field moved after display: `TARGET_CHANGED` for each of the six pins and for each of `lane_key`, `step_id`, `spec_digest`, `workflow_plan_digest`, `target_addr` and `target_incarnation_id` (pin inputs the card shows), `STEP_SUPERSEDED` for `expected_lane_seq`, `STALE_ITEM_REVISION` for revision and digest; a frame carrying `expected_workflow_seq`, or lacking any of the nine, is `FRAME_INVALID`; stale tab, replay, paused run and approving action on a `content_too_large` item hash no spool and launch no `safe_run`; `WORKER_UNAVAILABLE` for the `safe_run` part of live-workspace mode only; staged-spool verification with Podman stubbed to fail on any call, so a click-time resolve runs no container, and a barrier between steps 3 and 4 that each time gives `TARGET_CHANGED` with nothing consumed: one byte rewritten in place with the mtime restored (`utimensat`); `chmod 600`, rewrite, `chmod 400` with the mtime restored; a swapped inode; an added file; a renamed or replaced directory entry; the mode column changed between the steps; the mutants it must fail are a stamp without `st_ctime_ns` and a stamp taken only after the read; manifest `repo_id`, `base_commit_sha`, `commit_sha`, `tree_oid` or diff digest differing from the pin, and `total_pages` recomputed differing from the item's; in live-workspace mode one spool byte changed while `safe_run` succeeds; `RUN_PAUSED` for a gate resolved after a restart and before the resume approval, awakeable unconsumed, and still `RUN_PAUSED` (not `STEP_SUPERSEDED`) once the lease has passed its expiry while the run is paused; the client text for `RUN_PAUSED` names the resume card only when `workflow_resume_batch` is supported, and otherwise names no unavailable stop or resume path (stating only that the run is paused, its open gates stay waiting without timing out, and manual stopping/revocation is not available yet); corrupted-object case; duplicate and conflicting keys; old-generation command; unauthorised principal with a valid command (same code whether or not the record exists); second-restart resume; an unknown and a deleted `item_id` both give `UNAUTHORIZED` with zero receipt; `.coord_degraded` (F12), also set while a barrier holds step 3: `STORE_DEGRADED`, nothing consumed, zero receipt and no `dashboard_ops` row; operation rows exist only for commands that passed steps 1 to 4, so refused attempts fill nothing, and a full table refuses before any effect; an approving action on a spooled artifact before and after every page was fetched (`EVIDENCE_NOT_VIEWED`); `CONTENT_TOO_LARGE_NO_APPROVE` for an approving action and for `inbox.artifact` on an item of 300000 bytes and on one of 262131 bytes (87377 characters of 3 bytes, 17 pages, under 256 KiB), with zero ledger writes, while `reject` and `request_changes` succeed on both; `reject` succeeds with no page fetched; a page fetched for a superseded `item_revision` or `artifact_digest` records nothing (a read naming a superseded `item_revision` is `STALE_ITEM_REVISION`), and a revision bump evicts the item's coverage (`mark_reviewed` after a bump with the same artifact is `EVIDENCE_NOT_VIEWED` until every page is fetched again); posting a gate for a 262131-byte diff creates an item with `content_too_large: true`, `total_pages` 17, no `mark_reviewed`, and `request_changes` and `reject`, whose `inbox.get` validates (mutant: `content_too_large` from `size_bytes` alone); the projection pin self-check (2.4) recomputes `review_pin_v2_sha256` from the projected values and equals it, and a projector that reads `workflow_plan_digest`, `spec_digest`, `lane_key` or `target_addr` from a different source than the pin's recompute (mutant: the run's current row after the run has moved on) yields an item with `pin_anomaly`, no approving action, and `reject` kept alone (its `inbox.get` is `pin_state: "anomaly"` with the pins and pin inputs absent; `reject` on it binds the revision, `"oc-n3-inbox-anomaly-leaf-v1:"` digest and tag and succeeds when all ruling 6.7/6.8 checks pass: the receipt takes `workflow_run_id`, `lane_key`, `step_id` and `expected_lane_seq` from the origin-bound awakeable and carries the live row's pin values as `observed_*` (no `verified_*`) with `pin_anomaly`, and the lane binding holds no pin values). **Kind check:** on `pl-gate-pin-anomaly` and `pl-gate-pin-anomaly-norun` with the matching tag, `approve` (the stored `mark_reviewed` id), `choose_option` and `request_changes` are each `INVALID_ACTION_FOR_REVISION` (`PENDING(prdn-item-authority-columns)`) with zero receipt, nothing consumed, no row mutated, no `workflow_runs` column read outside the `pin_state` lookup (1.3), zero `actions_json` reads after `pin_state` (stateless action-kind check), no pause test (`status`), and no awakeable, lane or lease read (mutants: an anomaly path without the kind check, which approves an unverified gate; one that accepts `request_changes` on an anomaly row; and one that reads `actions_json` for action authorization). **Action-set-only tamper (ruling 6.3 negative control):** `.actions-tampered.normal-tag` and `reject.actions-tampered.ok` (`PENDING(prdn-item-authority-columns)`): `pin_state` reads `actions_json` only as opaque bytes to recompute stored `content_digest` and `review_pin_v2_sha256` (never for action authorization), so an `actions_json`-only tamper sets `pin_state: "anomaly"` (`review_pin_mismatch`, or `malformed_item_metadata` if the bytes no longer parse); the projector displays no action from `actions_json` and offers `reject` alone from the pinned plan snapshot; a `normal`-tagged click is refused `TARGET_CHANGED` at section 1's tag match, an `anomaly`-tagged approving action or `request_changes` is refused `INVALID_ACTION_FOR_REVISION` at the stateless action-kind check, and an `anomaly`-tagged `reject` succeeds when all 6.7/6.8 checks pass (settling the run as `'cancelled'`, `oc_workflow/engine.py:118`) (mutants: checking click digest before the action check, which strands on `STALE_ITEM_REVISION`; reading `actions_json` for action authorization; or failing `reject` when tampered `actions_json` omits it). **Every reason and ruling 6.7/6.8 ten-row atomic refusal matrix:** for each of the nine `anomaly_reason` values, a fixture row tampered to produce it (a stored `repo_id` of `Repo\u202eA` is `malformed_pin_input`, variant `pl-gate-pin-anomaly-badid`; no `workflow_runs` row is `workflow_run_missing`, variant `pl-gate-pin-anomaly-norun`; a non-integer `checkpoint_seq` and a bad `step_id` are in the `tampered_storage_class` and `malformed_pin_input` rows; a non-pin column such as `metadata_json` over its cap is `malformed_item_metadata`, pinning that the step-one read supplies every column the shared classifier inspects) is run through projection and then through `reject` with the projected tag and `"oc-n3-inbox-anomaly-leaf-v1:"` digest (`PENDING(prdn-item-authority-columns)`). Every reason whose 6.7/6.8 checks pass (`reject.pin-anomaly.ok`, `reject.pin-anomaly-badid.ok`, and the other live-run reasons whose `(item.workflow_run_id, item.step_id)` resolves a `workflow_steps` row declaring `reject`/`gate_reject`) offers `[reject]` and settles the run atomically via `consume_gate_in_tx` (`'cancelled'`), taking `workflow_run_id`, `lane_key`, `step_id` and `expected_lane_seq` exclusively from `workflow_awakeables` (never the item's tampered columns); the bad-`step_id` variants project `actions: []` with the recovery line (because `workflow_steps.state_name` lookup for `(item.workflow_run_id, item.step_id)` finds no step), while a raw `reject` frame carrying that projected `actions: []` digest still validates `aw.step_id` through rows 1 to 10. `pl-gate-pin-anomaly-norun` (`.pin-anomaly.norun` -> `STEP_SUPERSEDED` at row 4) and `pl-gate-pin-anomaly-noplan` (`.pin-anomaly.noplan`, damaged plan snapshot -> `INTERNAL` (`SNAPSHOT_INTEGRITY_FAILED`) at row 9, and pre-6.6 loadable plan lacking `reject`/`gate_reject` on that gate state -> `INVALID_ACTION_FOR_REVISION` at row 10) project `actions: []` with the recovery line and refuse `reject` atomically with zero row mutation. For every row 1 to 10 of ruling 6.7 (and generalized row 10 on the normal path per ruling 6.8, plus the normal-path `decision`-gate row-4 missing-run case on `pl-decision-open` with both `item.workflow_run_id` and `aw.run_id` set to the same nonexistent id and `fixture/choose-review-order`'s snapshot row broken -> `STEP_SUPERSEDED` at row 4 ahead of row 9; the fixture writes with `PRAGMA foreign_keys = OFF` on its own connection, restores `PRAGMA foreign_keys = ON` and re-reads it, the resolve runs through the host connection factory with `foreign_keys = 1`, and `PRAGMA foreign_key_check` on the fixture is non-empty), a fixture breaking only that condition (with rows 1 and 4 also breaking the snapshot to prove earlier refusal wins, and row 7 testing each bound lease field) refuses with the exact 6.7 code and leaves runs, lanes, steps, items, awakeables, event log and the `audit_log` receipt chain byte-identical apart from the one bounded `inbox_resolve_rejected` row (mutants: accepting a missing awakeable; transitioning an already-terminal run; resolving `workflow_run_missing` as `ok`; or projecting a pin input on an anomaly leaf). The projected leaf holds only its own fields (V2), and an item whose `item_revision` is not a positive integer is not projected (`inbox.get` is `UNAUTHORIZED`; `inbox.list` still returns the other items and the header carries `inbox_unprojectable {count: 1}`). **Upper-case `repo_id`:** a run started from the CLI with `repo_id` `MyRepo` (PRD N's current `REPO_ID_RE` allows it) posts a `code_review` item whose stored `repo_id` fails the lower-case grammar: the item is a pin anomaly with `anomaly_reason: malformed_pin_input` and `inbox.get` is the anomaly leaf with no `expected_repo_id` (`PENDING(prdn-repo-id-lowercase)`); the resolve assertions (`reject` succeeds and `mark_reviewed` is `INVALID_ACTION_FOR_REVISION`) carry both `PENDING(prdn-repo-id-lowercase)` and `PENDING(prdn-item-authority-columns)` (both halves are skipped while `prdn-repo-id-lowercase` is `open`; the resolve half also carries `PENDING(prdn-item-authority-columns)`), and once `prdn-repo-id-lowercase` is `done` the case is replaced by a CLI start that refuses the upper-case id. **Origin binding, awakeable audience, normal-path 6.7 order, `gate_kind` downgrade and step-index squatting:** (a) `.awakeable.host-internal` and `.awakeable.missing` (unconditional, not `PENDING`; run on a Wave 1B store with no Wave 1C columns through the dashboard host's interim section 1 alongside valid normal positives `resolve.ok` and `reject.ok`; Wave 1B's own `resolve_item` returns `STEP_SUPERSEDED`, or `RUN_PAUSED` first on a paused run, and hashes the spool first): an operator's `mark_reviewed` and `reject` on `pl-gate-open` whose awakeable is `HOST_INTERNAL` or missing are refused `UNAUTHORIZED` in section 1 with zero step 3, nothing consumed and zero row mutation (mutants: (i) interim row 1 calls Wave 1B's `_check_awakeable_in_tx` as is, and must fail `.awakeable.host-internal` and `.awakeable.missing` (`STEP_SUPERSEDED`, not `UNAUTHORIZED`); (ii) the same call with its `STEP_SUPERSEDED` remapped to `UNAUTHORIZED`, which must fail the row-2 sub-case of `.normal.order-before-paused` (`UNAUTHORIZED`, not `STEP_SUPERSEDED`)); (b) `.normal.order-before-paused` (unconditional for Wave 1B interim missing/`HOST_INTERNAL`/invalidated/expired awakeable paired with `pl-gate-run-paused` through the dashboard host's interim section 1; `PENDING(prdn-item-authority-columns)` for Wave 1C origin-mismatch, `audience_role`-mismatch and paused-second-run `aw.run_id != item.workflow_run_id` row-1 mismatch sub-cases): normal frames at the live revision pairing an earlier ruling 6.7 refusal condition (rows 1 to 3 on `code_review`: `UNAUTHORIZED`, `STEP_SUPERSEDED`, `AWAKEABLE_EXPIRED`, with `aw.run_id != item.workflow_run_id` pointing `aw.run_id` at a second run also `paused` by the same restart so row 1 `UNAUTHORIZED` is proved ahead of row 5 `RUN_PAUSED`, and row 2 writing `consumed_at_us` or `invalidated_at_us` directly with the item left `open` at its live revision) with a later paused run (row 5 `RUN_PAUSED`) return the earlier row's refusal code, never `RUN_PAUSED`, skip step 3 (zero spool hash, zero `safe_run`), and leave every row byte-identical; (b2) **Closed-status exit, closed leaf, second click and re-pin on revision bump:** a second click with a new idempotency key after `resolve.ok` (unconditional) and after `reject.pin-anomaly.ok` (`PENDING(prdn-item-authority-columns)`) fails with `STALE_ITEM_REVISION` on both paths (matching merged PR #183 V13), never `TARGET_CHANGED` or `STEP_SUPERSEDED`; unconditionally, a `superseded` item returns `STEP_SUPERSEDED`, an `expired` item returns `AWAKEABLE_EXPIRED`, and `auto_resolved` or any other non-`'open'` status returns `STALE_ITEM_REVISION` at the closed-status exit before `pin_state` (1.3; ahead of any run read, including a `superseded` item on a `paused` run returning `STEP_SUPERSEDED` and an `auto_resolved` item on a `paused` run returning `STALE_ITEM_REVISION`, never `RUN_PAUSED`; mutant: the exit placed after the run check, as Wave 1B orders it), whatever `pin_state` tag and revision the matching-shape frame carries, a command frame tagged `pin_state: "closed"` is `FRAME_INVALID`, closed `code_review` items (`resolved`, `auto_resolved`, `superseded`, `expired`, including `pl-gate-superseded`) project the `closed` leaf (`pin_state: "closed"`, wire `status` in `resolved|superseded|expired`, `pin_verified: false`, `pin_anomaly: false`, `review_ready: false`, `actions: []`, no pins or pin inputs, zero `workflow_runs`, zero `workflow_spec_snapshots`, zero `workflow_steps` and zero `actions_json` reads, no tamper warning line; mutants: (i) a closed row projected as `normal`; (ii) an open `code_review` row, `pl-gate-open` and `pl-gate-pin-anomaly`, projected as `closed`, which must fail), and a row whose `status` is outside the five Wave 1B values is unprojectable (`inbox_unprojectable`); under `PENDING(prdn-item-authority-columns)` (PRD N re-pin on `code_review` revision bump and Wave 1C `decision` check), (i) an escalated open `code_review` gate stays `pin_state: "normal"` after `on_timeout = "escalate"` bumps `item_revision` and `mark_reviewed` after escalation is `EVIDENCE_NOT_VIEWED` until every page is fetched again, (ii) a pin-column or `content_digest`-covered tamper made before any `code_review` `item_revision` bump (resolve, supersede, expire or escalation) leaves the stored `review_pin_v2_sha256` byte-identical across the bump on all four paths and `pin_state(conn, row)`, called directly by the test, is `anomaly` after the bump (on the escalation path, which leaves the item `open`, `inbox.get` is also the `anomaly` leaf; mutant: a bump that rewrites `review_pin_v2_sha256` from live columns without verifying full old-revision pin validity including recomputed `content_digest` first, killed on all four paths by the byte-identity assertion), and (iii) `post_gate` of a `require_commit_pin = false` state inserts a `decision` row (`kind = 'human_gate_async'`, `lane_paused = 1`, all seven pin columns `NULL`) under the Wave 1C table checks with `PRAGMA foreign_key_check` empty, while inserting a non-gate row with `lane_paused = 1`, `gate_kind = NULL` and `spool_relpath = NULL` fails the narrowed `CHECK` constraint (mutant: `gate_kind = 'decision'` instead of `gate_kind IS 'decision'`); (c) `.audience-role.mismatch` (`PENDING(prdn-item-authority-columns)`): an item whose `audience_role` disagrees with `workflow_awakeables.allowed_resolver_role` under the 6.1 map is refused `UNAUTHORIZED` on both normal (`mark_reviewed`, `reject`) and anomaly (`reject`) paths; (d) `.pin-anomaly.lane-moved` (`PENDING(prdn-item-authority-columns)`): missing awakeable (`UNAUTHORIZED`), consumed or invalidated awakeable (`STEP_SUPERSEDED`), or expired awakeable (`AWAKEABLE_EXPIRED`), plus the engine test of item supersede in the same transaction as lane movement; (e) `.pin-anomaly.origin-mismatch` (`PENDING(prdn-item-authority-columns)`): two open items A and B in different runs with awakeables a and b swapped in one fixture transaction with `PRAGMA foreign_keys = ON` and all Wave 1C checks intact (insert temporary consumed awakeable c with no `item_id`, point A at c, B at a, A at b, delete c; PR #183 `5217b95` §6.7); `reject` on A reaches row 1 with live b whose immutable `workflow_awakeables.item_id` is B and is refused `UNAUTHORIZED`, leaving both items, both awakeables and both runs byte-identical (and a `lane_key` or `step_id` tampered to another run's value never consumes that other run's awakeable); (f) `.gate-kind.downgrade` (`PENDING(prdn-item-authority-columns)`): `pl-gate-open` with `gate_kind` rewritten to `decision` while pins remain non-NULL (fixture uses `PRAGMA ignore_check_constraints = ON` and drops/restores the `BEFORE UPDATE` trigger) is unprojectable (`inbox.get` `UNAUTHORIZED`, `inbox.list` counts in `inbox_unprojectable`) and refuses `decision`-shaped `approve` as `UNAUTHORIZED` at shape match; the same with all seven pin columns cleared is refused `TARGET_CHANGED` at apply by the 6.8 plan-derived `gate_kind` check; a forged decision-shaped `approve` is never settled without a same-tx verified `GateSnapshotPin`; (g) **Step-index squatting** (`PENDING(prdn-item-authority-columns)`): an `orchestrator_advisory` and a `supervision_escalation` naming the same `(workflow_run_id, lane_key, step_id)`, both open and both resolved, never stop `post_gate` from posting the host gate there, and an open host gate does not stop them either; (h) **Partial or altered Wave 1C schema & selector positive controls** (unconditional for fresh Wave 1B store and all missing/altered cases; `PENDING(prdn-item-authority-columns)` for fresh Wave 1C store and migrated Wave 1C store positive controls): positive controls prove a fresh Wave 1B store selects interim rules and fresh and migrated Wave 1C stores each select Wave 1C rules (mutant: a selector comparing against raw DDL constants fails all three), while one case per missing object and one case per altered definition (same name, different DDL body, such as a non-`UNIQUE` index, altered `WHERE` clause or non-raising trigger) against the 1.3 `:memory:`-derived DDL sets refuses `command.inbox.resolve` with `INTERNAL` and zero `human_inbox_items` reads on both normal and anomaly paths and for an unknown `item_id`. `pin_state(conn, item_row)` called by the projector and by resolve over the same item row gives the same state (mutant: resolve derives the tag by its own code and sticks on `TARGET_CHANGED`); the bad value is in no frame or `Withheld` form and the card never shows it (mutants: the value projected, a `Withheld` branch for it, a frame that echoes it). A frame tagged `anomaly` that carries any of the pins or pin inputs is `FRAME_INVALID`. A SQLite authorizer (not a trace callback), installed on a fresh connection per case before the first prepare with `cached_statements=0`, observes every `SQLITE_READ` during the shape (`.shape.decision-frame`, `.shape.anomaly-tag-on-decision`, `.shape.missing-item`, `.shape.o-operator-only`), tag (`.pin-anomaly.tag-mismatch`, `.shape.tag-forged`), kind-check (`.pin-anomaly.approve`, `.pin-anomaly.request-changes`), action-set-tamper (`.actions-tampered.normal-tag`, `reject.actions-tampered.ok`), interim `gate_kind`, partial-schema (V7 (h)), closed-status exit (V7 (b2)), closed-leaf projection, and nine-reason `reject` cases: the harness installs the authorizer through the host's connection factory, so every connection the resolve opens is instrumented and the case fails if any connection is opened without it; the callback records `(action, table, column, sequence)` and always returns `SQLITE_OK`, and the case asserts on the record afterwards; the classifier's `gate_kind` compare, `pin_state` exit and the anomaly path's entry into `apply` each append a sequence marker to the same record; any `SQLITE_READ` whose table is `workflow_runs`, `workflow_spec_snapshots` or `workflow_steps` counts as a read whatever its column argument, an empty one included; the awakeable, lane and lease tables are `workflow_awakeables`, `workflow_lane_state` and `workflow_lane_leases`. It fails on any `SQLITE_READ` of `human_inbox_items` (the contract's `review_items` table) on a partial or altered Wave 1C schema (V7 (h), `sqlite_master` only), on any `SQLITE_READ` of `workflow_runs`, `workflow_spec_snapshots`, `workflow_steps` or `actions_json` on the closed-status exit (V7 (b2)) or closed-leaf projection, on any `SQLITE_READ` of `workflow_runs`, `workflow_spec_snapshots`, `workflow_steps` or `actions_json` before the `gate_kind` compare of each section (both sections 1 and 2; unconditional on `.shape.missing-item`, on the interim principal-level `-o` check, and on the unconditional interim `gate_kind` cases where an operator's `resolve.ok`, `reject.ok` and `decision`-shaped frame against `pl-gate-open` (`-> TARGET_CHANGED`) each record zero `workflow_runs` and zero `workflow_spec_snapshots` reads before the `gate_kind` marker, while Wave 1C per-item `.shape.o-operator-only`, `.shape.decision-frame` on `pl-decision-open`, `.shape.anomaly-tag-on-decision`, `.shape.tag-forged`, `.pin-anomaly.tag-mismatch`, `.pin-anomaly.approve`, `.pin-anomaly.request-changes`, `.actions-tampered.normal-tag`, `reject.actions-tampered.ok`, `reject.pin-anomaly.ok`, `reject.pin-anomaly-badid.ok`, `.pin-anomaly.norun`, `.pin-anomaly.noplan`, `.pin-anomaly.lane-moved`, `.pin-anomaly.origin-mismatch`, `.audience-role.mismatch`, `.normal.order-before-paused` (Wave 1C sub-cases), `.gate-kind.downgrade`, `decision.ok`, `decision.STALE_ITEM_REVISION`, the V7 upper-case `repo_id` resolve half (multi-dependency with `prdn-repo-id-lowercase`), the V7 anomaly second-click `STALE_ITEM_REVISION` case, the V7 re-pin-on-revision-bump escalation and tamper-not-laundered cases, the V7 Wave 1C `decision`-row `post_gate` insert check, the V7 (h) fresh/migrated Wave 1C schema selector positive controls, the 6.7 ten-row refusal matrix and the 6.5 squatting test carry `PENDING(prdn-item-authority-columns)`; a fallback that derives authority or `gate_kind` from a `workflow_runs` read or another mutable join is a V7 failure, not a skipped case), on any pre-apply `SQLITE_READ` of a `workflow_runs` column outside the `pin_state` lookup allow-list (1.3: presence, `run_id`, `workflow_id`, plus `spec_digest` and `workflow_plan_digest` in Wave 1 or `policy_digest` in the v1 spike; never `status`) on a tag mismatch or invalid anomaly action, on ANY `SQLITE_READ` of `actions_json` before `gate_kind` compare or after `pin_state` (including the stateless action-kind check and all of section 2 on both paths; inside `pin_state`, `actions_json` is read only as opaque bytes for stored digest recomputation, never for action authorization), on any `SQLITE_READ` of `workflow_steps` on a shape/tag mismatch or invalid anomaly action (only `workflow_steps.state_name` is read when deriving anomaly `actions[]` after `pin_state` in projection or after the stateless action-kind check on the anomaly path in resolve), and on any `SQLITE_READ` of `workflow_awakeables`, `workflow_lane_state` or `workflow_lane_leases` on a shape/tag mismatch or invalid anomaly action (mutants: (a) resolve reuses the projector's joined `workflow_runs` row read in section 1, which in the interim must fail the reached unconditional `.shape.missing-item` and interim `gate_kind` rows, and once `prdn-item-authority-columns` is `done` must fail all of `.shape.missing-item`, `.shape.o-operator-only`, `.shape.decision-frame` and `.shape.anomaly-tag-on-decision`, plus a positive control running that joined-row mutant after a projection on the same harness to prove statement caching cannot hide it; (b) resolve uses a joined `workflow_runs` row read in section 2 on a barrier-held item absent in section 2, which must fail V7's authorizer before section 2's `gate_kind` compare). A `decision`-shaped frame, a `normal`-tagged frame and an `anomaly`-tagged `reject` and `mark_reviewed` (the revision, digest and tag) for an unknown `item_id`, and for a deleted one (`.shape.missing-item`), are each `UNAUTHORIZED` with zero `workflow_runs` reads and zero `actions_json` reads (unconditional, not `PENDING`) and no row mutated, never `TARGET_CHANGED`, `STEP_SUPERSEDED` or `INVALID_ACTION_FOR_REVISION` (mutants: the match compares against NULL; the anomaly path's authority check reads only existence, so a deleted row reaches the pending test; the action-kind check before target authority). Interim authority and `gate_kind` cases (unconditional, not `PENDING`): while `prdn-item-authority-columns` is `open`, (1) an `-o` principal against an existing item and against an unknown id gets `UNAUTHORIZED` with zero `review_items`, zero `workflow_runs` and zero `actions_json` reads; (2) an operator's `resolve.ok`, `reject.ok` and `decision`-shaped frame against `pl-gate-open` (`-> TARGET_CHANGED`) derive `gate_kind = code_review` strictly from the step-one item row with zero `workflow_runs` and zero `workflow_spec_snapshots` reads before the `gate_kind` marker, and any non-host-gate row or anomaly-path `reject` is refused `UNAUTHORIZED`. Once `prdn-item-authority-columns` is `done`, `.shape.o-operator-only` (`PENDING(prdn-item-authority-columns)`): an `-o` principal probing an operator-only gate gets `UNAUTHORIZED` (decided from `review_items.audience_role` alone, lowercase `operator_only | host_internal` mapped 1:1 from uppercase `workflow_awakeables.allowed_resolver_role` `OPERATOR_ONLY | HOST_INTERNAL`, with `orchestrator_subtree` Wave 2 only, failing closed with zero `workflow_runs` and zero `actions_json` reads if missing, null or unknown) and no row mutated for every shape, tag and action kind, the same as for an item that does not exist (and a nonexistent item in section 2 returns `UNAUTHORIZED` with zero `workflow_runs` and zero `actions_json` reads, while old rows are never deleted, only superseded: an item superseded on an audience change keeps its immutable `audience_role` with `status = 'superseded'` and its old awakeable invalidated, with any replacement carrying `replacement_seq`, `supersedes_item_id`, a distinct `item_id` derived from `(workflow_run_id, lane_key, step_id, expected_lane_seq)` plus `replacement_seq` when `replacement_seq > 0`, and a newly minted origin-bound awakeable: an unauthorised principal gets `UNAUTHORIZED` at target authority before any run read, and an authorised principal gets `STEP_SUPERSEDED` from the closed-status exit, whatever `pin_state` tag and revision its matching-shape frame carries). A `decision`-shaped frame (no tag) against a `code_review` anomaly row (`pl-gate-pin-anomaly`, `reject`), against a normal `code_review` row (`pl-gate-open`, `reject`) and against a normal row whose run is paused (`pl-gate-run-paused`, `reject`), and a `code_review` frame against a `decision` row (`pl-decision-open`) tagged `normal` and tagged `anomaly` (`reject` and `mark_reviewed`, at the live revision, at revision 1 against the revised `hi-pl-03` of `decision.STALE_ITEM_REVISION`, and against `pl-decision-open-reject`, the variant of `pl-decision-open` that also offers `reject`), are `TARGET_CHANGED` from the first section, before `pin_state`, the anomaly path, its action-kind check, the pause test and RELEASE: the interim `decision`-shaped frame against `pl-gate-open` is unconditional, while Wave 1C `gate_kind`-column and `pl-decision-open` outcomes and zero `workflow_runs` / zero `actions_json` reads carry `PENDING(prdn-item-authority-columns)` (never silently derived from `workflow_runs`), with no pause test (`status`), no awakeable, lane or lease read, no row mutated, no spool hashed, no `safe_run`, no `RUN_PAUSED`, `STEP_SUPERSEDED`, `STALE_ITEM_REVISION` or `INVALID_ACTION_FOR_REVISION`, and the code does not depend on the decision row's action set (mutants: resolve reuses the joined row read; the first-section check keyed on the frame's tag, so the untagged frame reaches the run read and gives `RUN_PAUSED` on `pl-gate-run-paused`; the anomaly path's gate-kind and tag match missing or run after its item, revision and action checks, so an anomaly-tagged frame against a `decision` row gives `INVALID_ACTION_FOR_REVISION`, or `STALE_ITEM_REVISION` for the stale copy). A forged tag on a matching `code_review` row is `TARGET_CHANGED` (`PENDING(prdn-item-authority-columns)`) with nothing consumed and no row mutated in each direction: tagged `normal` against a live anomaly row (`reject` on `pl-gate-pin-anomaly`, `-norun`, `-badid` and `-noplan`, refused by the first section's tag check after the `pin_state` lookup (1.3) and before the pause test, so no `workflow_runs` column is read outside the `pin_state` lookup (1.3), zero `actions_json` reads occur after `pin_state`, no pause test (`status`) runs, no awakeable, lane or lease is read, no `RUN_PAUSED` or `STEP_SUPERSEDED` is returned for `-norun`, no spool is hashed and no `safe_run` starts; mutant: the tag compared only in the second section, which gives `STEP_SUPERSEDED` for `-norun`), and tagged `anomaly` against a live normal row (`pl-gate-open`) with `reject` and with `mark_reviewed`, each `TARGET_CHANGED` after the `pin_state` lookup (1.3) and before the kind check, with no `workflow_runs` column read outside the `pin_state` lookup, zero `actions_json` reads after `pin_state`, no pause test (`status`), no awakeable, lane or lease read, no row mutated and no spool hashed; a stale Tier B tab starts no `safe_run`; every F11 tamper case; digest self-check; secret never stored; hostile corpus through every `line` and `body` keeps frames valid; one entity per write path is not withheld | 4.2, 4.3, F2, F4, F5, F7, F8, F11 | the Tier A host item (unreserved, [prd_m Wave 1](../../../prd_m.md#wave-1-thin-live-slice)) for `oc_controller`; the lane that takes N3 Human Inbox for inbox cases; PRD N workflows & supervision for workflow-engine cases |
| V8 | Component tests, both engines. **Wave 1** (list, definition, run): hostile and host-imitating strings are inert, only in the untrusted container with the source label; a role-and-name query for each host control finds only the host component; a node's kind marker is unchanged when the authored name equals another kind's label; `Authored` never reaches an accessible name or `document.title` of chrome; no Approve without every must-display field whole; Withheld draws host-voice text with Deny kept; an anomaly card shows no pin field and draws the pins-not-shown line for each `anomaly_reason` code, offering `reject` alone when the pinned plan loads, passes integrity and the step's gate state declares `reject` with `gate_reject`, and rendering no action buttons plus the no-action recovery line ("No dashboard action is available. A gate timeout ends this wait only while the run is running and its plan can be loaded. Revoking a run by hand is not available yet.") when `actions` is `[]` (`pl-gate-pin-anomaly-norun`, `pl-gate-pin-anomaly-noplan`, and bad-`step_id` variants); closed `code_review` items (`resolved`, `auto_resolved`, `superseded`, `expired`, including `pl-gate-superseded`) render the `closed` leaf with no pins, no pins-not-shown tamper line and no action buttons; the `inbox_unprojectable` pill draws its text with the count. **Wave 2** (change review): the same, plus changed elements differ by shape and label, not colour alone | 4.1, F3, F7 | the lane that takes the workflow views ([prd_n3 §4](../../../prd_n3.md#4-workflow-views-and-change-review)); Dashboard design reviews the specimens |
| V9 | E2E on built fixtures in both engines: F1 to F6 as scripted scenarios, including a revision bump between press and release on real pointer and keyboard paths, with script `element.click()` and `dispatchEvent` as negative cases (no command); no fixed waits, no forced clicks; evidence pages are requested only when visible, never prefetched, and an SDK-driven view action fetches nothing; a held reply from before a same-session reconnect does not restore the Approve control (the component-level view of V14); with a card armed, an invalidate keyed to another record leaves Approve enabled, and one for the card's own key or with no key disables it until a read issued after it is published (V14 Scope), so a script waits for that read and never a fixed delay | client side of F1 to F6 | the lane that takes the frontend foundation |
| V10 | Release artifact as run: the [3.6](#release-artifact-checks) runtime probe (zero listeners but the named proxy, peers by identity class, reviewed bus names, no driver process, reserved ports refused, no inspector menu, the three hello phases with a valid proof over the whole reply in phase 1 (and a bad-proof run that must latch the same way), the seven bad-proof variants of phase 2, a verified `client_proof` in phase 3 and neither K nor the credential in any frame in any phase, no command), its positive controls and its mutant artifacts (WebDriver on, latch removed, host check removed, `bridge.hello` before the proof check, a proof check without `daemon_nonce`, `runtime_id` or `host`, the latch decided after the proof, raw credential in `bridge.hello`, K in hex or base64 in an extra field, `client_proof` without `daemon_nonce`); keeps the automation smoke and the static checks. The peer-class file, the probe code (`apps/dashboard/src-tauri/probe/**`, proposed) and `.github/workflows/pr.yml` are guarded by the CI step of [5](#5-requests-to-other-lanes): a PR that changes the peer-class file together with probe code fails. macOS: unqualified | B3, B7, F20 | the lane that takes Tauri packaging |
| V11 | Contract conformance: one suite over the fixture transport, the loopback transport on the fixture server and the native bridge (mock `invoke` in unit tests, the automation build with the UDS fixture daemon), with an injected fault for every 1.9 row; held reply (hold a query reply and a queued event, retire, sign in fresh, release both, assert no repaint); the automation build at the real socket or a real `$STATE` is refused before any `bridge.hello` is sent (the Hello row of [1.8](#18-sessions-and-transports)); a command frame via `dashboard_read`, or a decide frame via `dashboard_inbox_resolve`, is refused before the socket; an invalidate during an in-flight read refetches once and disarms a bound view from an invalidate that concerns it; `session.retired` with the current `seq` is applied; a forged cursor gets `stream.reset`; queries, stream and heartbeats do not extend a session; an extra field, unknown enum or unknown event kind rejects the whole frame; **answer match:** for every query of the schema with a parameter that names a record, a schema-valid answer with the right `id` and session in which one of those names differs (one run per name) publishes nothing, ends as `PROTOCOL_ERROR` and offers no control, and the unchanged answer publishes; the list of queries and names is read from the schema, so a new name fails until it has a case; an evidence page out of order, repeated or with another `total_pages` is not shown and not counted as viewed; a `thread.entries` payload for another incarnation that continues the held `first_entry_seq` is not applied; a command answer with another `id`, one that is invalid and a `workflow.start` answer with another `workflow_plan_digest` each end `OUTCOME_UNKNOWN`, with no retry and no success shown; **retry while the first attempt runs:** the first attempt times out in the client and is still running in the host, and the retry has another `id` with the same key and body: it gets `OPERATION_UNSETTLED` or the stored result with `replayed: true`, there is one effect, and no definite refusal is shown; **refusals after an unclear attempt:** for every code of the 1.6 table as the answer to the retry, read from the schema except the two that are retried, only the closed list of 1.9 is shown as a refusal and every other code ends `OUTCOME_UNKNOWN`, `FRAME_INVALID`, `FRAME_TOO_LARGE`, `START_INPUTS_INVALID`, `INTERNAL`, `APPROVAL_NOT_PENDING` and `STALE_ITEM_REVISION` among them; the same codes on a first attempt are definite; **sleep between attempts,** with a clock that the test controls: the first attempt applies and its reply is lost, the steady clock stands still while the wall clock and the host's clock go on for 11 minutes, and the row expires: no second attempt is sent and the command ends `OUTCOME_UNKNOWN`; the same when the wall clock goes back between two attempts, by one second too; and when both clocks show nothing unusual, but the row is gone, the retry's `APPROVAL_NOT_PENDING`, `STALE_APPROVAL_REVISION`, `STALE_ITEM_REVISION` or `CARD_SUPERSEDED` ends `OUTCOME_UNKNOWN`; **late reply:** the reply to a timed-out attempt arrives while the retry waits: it is dropped, the session stays, and the retry gets its own answer, on every transport; **a sustained flood while an approval is armed, on native and on loopback, causes no retirement, at most one overflow reset per 5 s window and a bounded refetch, and the approve succeeds**; the approve is disarmed from the reset until a fresh read (issued after it) is published, and then, with an unchanged revision and digest, arming is restored without a new activation; a command response queued behind the flood is delivered and the command resolves without `OUTCOME_UNKNOWN`; the interruption and link cases are V14 | 1.4, 1.8, 1.9, F1, F3, F13 | the lane that takes the frontend foundation; PRD M coordination (daemon end); the lane that takes Tauri packaging |
| V12 | **Tier A material fields.** (1) `approval-twins.spec.ts` (contract lane) loads the oracle `contract/oracle/approval-material.json`, never the schema, for the paths: it fails unless every oracle material path is in the schema's `x-oc-must-display` and every `x-oc-covered-not-shown` entry is an oracle allowed omission with the same reason (containment: showing more is allowed, hiding more is not). For every oracle path of every kind with a covered body it builds the twin from the base fixture, changing only that path (the last character of an id, digest or object id; one unit of a number; the other value of an enum; one list item added or removed), recomputes the digest with the host function, and asserts the twin validates, differs in that path alone and has a different digest. For Tier B the covering digests are `content_digest` and `review_pin_v2_sha256`: a twin of a path they cover recomputes both with the host function and must differ in that path and in the digest that covers it (a pin-input twin therefore differs in `review_pin_v2_sha256` by construction). A twin that changes only `review_pin_v2_sha256` is a host negative (`TARGET_CHANGED`), not a client twin. Descriptor twins use a 40960-byte base (3 pages, as in #116 section 3.5): `size_bytes` 40959 and `total_pages` 4; `content_too_large` is derived, so it has no twin (V2 covers its negatives, and (4)(e) its render). `target_addr` and `target_incarnation_id` are inputs of `review_pin_v2_sha256` (a request to PRD N, `prdn-pin-target`), so their twins differ in the card and in that digest once it lands; while it is `open` they differ in the card and in `item_revision` only (the 2.4 rule), and the two twin rows say so (`PENDING(prdn-pin-target)`). Each omitted path except `format` gets a twin that validates and digests differently. A `format_version` twin (a value outside the schema's branches, for example 99; 1 is the valid head-only branch) is instead a corpus row: `FRAME_INVALID`. The per-kind anchor twins in fixtures.md name one field of every row of the 1.3 table. `lint.spec.ts` L10 negatives as in 4.1. (2) Component test in both engines (workflow views lane): base and twin render different card text and role-and-name trees at that path and show the changed value whole (a card that shortens an id fails on a last-character twin); omitted-path twins render identical card text; each kind's card registry entry renders exactly the oracle's material paths; the same for the Tier B leaves (`code_review` `normal`, `code_review` `anomaly`, `code_review` `closed`, `decision`; each has an oracle entry, and the `anomaly` and `closed` entries' material paths are only their own fields, none of the pins or pin inputs), with a pair that differs only in one of `expected_repo_id`, `expected_base_commit_sha`, `expected_commit_sha`, `expected_tree_oid`, `expected_artifact_digest`, `lane_key`, `step_id`, `spec_digest`, `workflow_plan_digest`, `target_addr` or `target_incarnation_id`, and a pair that differs only in `owner_role` renders another "set by" label; a `content_too_large` item renders no pager and no approving control and still shows `reject` and `request_changes`. (3) Host test (Tier A host item; Podman and systemd stubs as in AGENTS.md): every field of `dataclasses.fields(Payload)`, of each body and of PRD N's `WorkflowRunLeaseRequest`, `WorkflowResumeBatchEntry`, `ExcludedPausedRun` and `WorkflowResumeBatchCard` is in the oracle as material or omitted (a resume entry's `instance_name` is material, an `OperatorIdent`), a renamed field through `maps_from` (`requested_ttl_us` to `expires_at_ms`, `owner_principal` to `requested_by`, `requested_target_scope` to `target_scope`, `run_parameters_digest` and `instance_name` to `inputs`, `max_decisions_spend_microusd` and `max_blind_check_spend_microusd` to the decisions and blind-check caps, `started_by_role` to `owner_role`, `reserved_grant_generation` to `grant_generation`, `fresh_lease_expires_at_us` to `expires_at_ms`, `remaining_limits_json` to `remaining_limits`, `exclusion_reasons` to the reason codes, `card_id` to `request_id`, `card_expires_at_us` to the card's `expires_at_ms`, `operator_session_id` to `operator_session`, `card_digest` to `digest`); `semantics_version`, `is_resume_batch` and `resume_from_run_id` are `format` omissions (schema `const`s of the lease body), so a new field fails until a reviewer decides; the body covers `kind`. A `workflow_run_lease` card that differs only in `inputs`, `requested_by`, `spec_digest`, `route_kind`, one `lane_caps` value or one `reachable_effects[]` entry renders distinguishably. A `workflow_resume_batch` card that differs only in one run's `instance_name`, `route_kind`, one `reachable_effects[]` entry or a held-apart run's reason code shows it and has another `card_digest`; one that differs only in `daemon_incarnation`, or in a batch run's `state_version`, `last_event_seq` or `head_hash`, has identical text and another digest (fences). A controller restarted inside one daemon life (a new `ControllerInstance`) mints request ids disjoint from the earlier instance's, and a decide naming an earlier id is unknown. **Pending dependencies:** `contract/oracle/pending-deps.json` (guard set) lists `prdn-resume-reachable-effects`, `prdn-held-apart-reread`, `prdn-lease-body`, `prdn-resume-fence-walk`, `prdn-trustedclock-boottime`, `prdn-pin-target`, `prdn-repo-id-lowercase` and `prdn-item-authority-columns`, each `open` or `done`. A test or kind that waits on one carries `PENDING(<id>)` (the pair `.held-apart-changed`; `workflow_resume_batch` as an unsupported request for the first and fourth, `workflow_run_lease` for `prdn-lease-body`; the engine half of the clock check; the two Tier B twin rows for `prdn-pin-target`; the engine parity rows for `repo_id` in V16(a) and the upper-case CLI case of V7 for `prdn-repo-id-lowercase`; `.shape.o-operator-only` (per-item `audience_role`), `.shape.decision-frame` (Wave 1C `gate_kind`-column and `pl-decision-open` cases), `.shape.anomaly-tag-on-decision`, `.shape.tag-forged`, `.pin-anomaly.tag-mismatch`, `.pin-anomaly.approve`, `.pin-anomaly.request-changes`, `.actions-tampered.normal-tag`, `reject.actions-tampered.ok`, `reject.pin-anomaly.ok`, `reject.pin-anomaly-badid.ok`, `.pin-anomaly.norun`, `.pin-anomaly.noplan`, `.pin-anomaly.lane-moved`, `.pin-anomaly.origin-mismatch`, `.audience-role.mismatch`, `.normal.order-before-paused` (Wave 1C sub-cases), `.gate-kind.downgrade`, `decision.ok`, `decision.STALE_ITEM_REVISION`, the V7 upper-case `repo_id` resolve half (multi-dependency with `prdn-repo-id-lowercase`), the V7 anomaly second-click `STALE_ITEM_REVISION` case, the V7 re-pin-on-revision-bump escalation and tamper-not-laundered cases, the V7 Wave 1C `decision`-row `post_gate` insert check, the V7 (h) fresh/migrated Wave 1C schema selector positive controls, the V7 ruling 6.7 ten-row refusal matrix and the V7 ruling 6.5 squatting check for `prdn-item-authority-columns`). The check accepts multi-dependency `PENDING` tags: a case with several `PENDING` ids is skipped while any of them is `open`, and V12 fails as soon as any of them is `done` while it is still listed, or when an id is `done` with no test behind it. The generation log of fixtures.md passes its allocation check on every root-to-leaf path of its branch table. Approve on a `format_version` 1 request, or on a kind with no covered body, is refused (`OP_DISABLED`) and deny on it succeeds; with `prdn-resume-reachable-effects` or `prdn-resume-fence-walk` open, approve on `workflow_resume_batch` is `OP_DISABLED` and deny succeeds, and the same holds for `workflow_run_lease` with `prdn-lease-body` open; the host's constant is generated from `pending-deps.json`, and a test fails when the two differ. Expiry, once the controller enforces both deadlines: two injected-clock matrices over `(ticks, ms)` pairs from one read. Independent skew: wall time past `expires_at_ms` with ticks frozen gives `EXPIRED`; ticks past the tick deadline with wall time frozen gives `EXPIRED`; wall time stepped backward never lets the request outlive the earlier deadline. Suspend: a fake `CLOCK_BOOTTIME` that advances with wall time across the gap ends the request at the earlier deadline, and a suspend during which the wall clock did not move ends it at the tick deadline. A production-clock `ast` check, because injected clocks cannot catch a wrong id: the clock function of `oc_controller.py` that returns `(ticks, ms)` calls `time.clock_gettime` or `time.clock_gettime_ns` with `time.CLOCK_BOOTTIME`, and `time.monotonic`, `time.monotonic_ns` and `CLOCK_MONOTONIC*` appear nowhere in that module; mutant: the call switched to `CLOCK_MONOTONIC`. The same check applies to `TrustedClock` in `oc_workflow/` for the workflow lease expiry; #116's `TrustedClock` is wall-only until PRD N's DP-47 follow-up, so that half is `PENDING(prdn-trustedclock-boottime)` and the lease kind stays unsupported meanwhile (DP-47). One check per reason: `format` is a schema `const`; `fence`: an `ast` walk over `oc_controller.py` and every shipped adapter matches attribute chains, not bare names (`*.pin.alias_generation`, `*.pin.revision`, `payload.incarnation`, `payload.expires_at`; `payload.revision` is a different field), asserts a fenced chain is read only in the `_live` comparison, in `Payload.digest()` and in whole-record equality, and fails on `getattr`, `vars`, `asdict` or `__dict__` over a `Payload` or `Pin` anywhere except `Payload.digest()`. The inbox resolve module is walked the same way: the frame's `expected_lane_seq` is read only in an equality or `hmac.compare_digest` comparison; its negative case labels `expected_commit_sha` a fence in a scratch oracle and the walk reports it. Its negative case labels `pin.revision` a fence in a scratch oracle and asserts the walk reports that chain, with the containment checks as backstop. **Resume path walk** (PRD N's module in `oc_workflow/` that defines `build_resume_batch_card` and `approve_resume_batch`, PR #116 section 4.2; the walk finds it by those function names and fails on none or two): it is bound by type, not by name. It runs both functions on the fixture cards with `WorkflowResumeBatchCard`, `WorkflowResumeBatchEntry` and `ExcludedPausedRun` wrapped in recording proxies (dataclass subclasses whose `__getattribute__` logs `(function, line, attribute)`), so `entry = eligible_by_id[run_id]` is followed like any other binding. The fenced attributes are `state_version`, `last_event_seq`, `head_hash` (entries) and `daemon_incarnation` (the card). An `ast` pass classifies each logged line and allows a fenced read only as (a) an operand of `==`, `!=` or `hmac.compare_digest` in `approve_resume_batch` (`run.state_version != entry.state_version`, `hmac.compare_digest(run_head_hash, entry.head_hash)`, `hmac.compare_digest(card.daemon_incarnation, engine.live_daemon_incarnation)`), (b) an element of a parameter tuple whose `?` sits in a `WHERE` clause compared with `=` (the guarded `UPDATE`'s `state_version = ?`), or (c) the code that builds `canonical_body`, the only place that may call `asdict`. A static pass fails on `asdict`, `vars`, `getattr` or `__dict__` over the three types anywhere else. Named negative case `resume-fence-walk-mutant`: a scratch oracle labels `reserved_grant_generation` a fence; its read sits in a `SET` placeholder of that `UPDATE` (an authority use), the classifier rejects it, and the walk must report it on the shape of #116's `approve_resume_batch`. Until PRD N's module passes the walk and the mutant, `workflow_resume_batch` is an unsupported request (`PENDING(prdn-resume-fence-walk)`). No `resolves_to` names a fence, and moving it after display gives the card's own result (`pin.alias_generation`: `STALE`; `incarnation`: the request is unknown, `UNAUTHORIZED`; the tick `expires_at`: `EXPIRED`; Tier B `expected_lane_seq`: `STEP_SUPERSEDED`, checked by that outcome alone; input-lease `generation`: the lease is released; a batch run's `state_version`, `last_event_seq` or `head_hash`, and `daemon_incarnation`: `CARD_SUPERSEDED`); `viewer`: a decide from another principal is refused; `indirection`: `payload.capability` equals the capability of `payload.reference`, and both are covered. **Guard globs** (guard set; the CI owner step of [5](#5-requests-to-other-lanes)): `apps/dashboard/src/lib/contract/oracle/**`, `apps/dashboard/src/lib/contract/lint.ts`, `apps/dashboard/src/lib/contract/lint.spec.ts`, `apps/dashboard/src/lib/contract/approval-twins.spec.ts`, `apps/dashboard/src/lib/components/approval/**/*.twin.spec.ts`, `tests/test_approval_oracle.py`, `.github/workflows/pr.yml` (the file that runs the guard check) and the anchor twin fixtures `apps/dashboard/src/lib/fixtures/**/approval-twins/**` and `apps/dashboard/src/lib/components/inbox/evidence-pager.agent.spec.ts`. A scratch PR that touches both sets must fail CI, and so must one that excludes `approval-twins.spec.ts` in runner config. (4) **Evidence pager exclusion** (`apps/dashboard/src/lib/components/inbox/evidence-pager.agent.spec.ts`, both engines, on the fixture server: its `inbox.artifact` request count, and the client's ledger of fetched pages; the daemon ledger is V7). One check per layer, each with a mutant it must fail, and the positive control that a trusted pointer or key activation of the pager fetches exactly one page. (a) `snapshot()` and `query()` of the evidence view list no pager entry; mutant: the registry exclusion and `data-agent-hidden` both removed. (b) A test-only build registers the pager in the SDK registry without `data-agent-hidden`; an SDK `act` on it fetches nothing; mutant: a pager that fetches on any activation. (b′) The pager root carries `data-agent-hidden`, a direct DOM assertion; mutant: the attribute removed. (c) With the pager unregistered and hidden, SDK tab, expand, filter, sort and scroll actions, and a script scroll inside the pager, that bring it into view, after an earlier trusted click elsewhere, fetch nothing; mutants: a pager that fetches on any trusted event, and one that fetches on `scroll`. (d) `inbox.artifact` dispatched from an agent continuation is refused before the transport; mutant: no origin check. (e) On a `content_too_large` item the pager is absent and `inbox.artifact` is never dispatched; mutant: a pager rendered from `size_bytes` alone. (f) With every page fetched, an invalidate for the item's key that bumps `item_revision` with the same `blob_sha256` (and, in separate runs, a `stream.reset` and a link bump): the fixture records no `inbox.artifact` request until a trusted pager activation, and the pager shows the pages as unfetched; a refused fetch (`STALE_ITEM_REVISION`) leaves the page unfetched and Approve disabled and issues one `inbox.get` read; mutant: a client that refetches held pages on an invalidate, a reset or a link bump (the host half, an empty ledger for the new `item_revision`, is V7). The requirement they hold is in the 1.3 Evidence paragraph. V9 holds the client-side view. **Gate 4:** the containment checks and the anchors are what fail on 13e7ba2 (they list `pin`, `capability`, `subject` and the body fields as material where the old list hid them); run old modules in a scratch copy as 4.5 says | 1.3, 4.3, L10, F15 | Shared UI contract for (1); the lane that takes the workflow views for (2); the Tier A host item for (3); the lane that takes N3 Human Inbox for the Tier B cases and for (4) |
| V13 | **Operation durability.** Host tests, each asserting the effect count (one `HumanDecisionReceipt`, awakeable consumption, projection event, pending approval, run identity or controller receipt) and the reply. Faults are injected at every row of the 1.3 interruption table for `inbox.resolve` (SQL fault inside the transaction, then process kill), `approval.decide` and `workflow.start`, each followed by a same-key retry and again after a simulated restart, with an in-memory controller and a durable one. (a) Effect landed, row not `applied`: the retry returns the stored result with `replayed: true`, never `APPROVAL_NOT_PENDING`, `STALE_*` or a second approval; a SQL fault between effect and row rolls both back. (b) **Late call:** the controller call passes its deadline, a same-key retry settles "none" and re-arms with the same `op_id`, then the first call lands, also with the call in flight across a daemon restart: one approval, one decision, a replayed result, the late call refused; a same-key re-arm from another session of the principal sets the row's `session` to it. (c) **Clock and lock edges:** a settle and re-arm land in the gap between `not_after` and the first call's return, then the first call `a1` takes the lock and returns: it is `AttemptRefused` (never `Conflict` or `CapacityExceeded`), the re-armed row, its replay record, its run identity and the single approval survive, because every row write is conditional on the current `attempt_id`; a call arriving just before `not_after` applies and settles as a receipt; just after, the caller has been answered `OPERATION_UNSETTLED` and the late result is dropped, the controller refuses the call as `AttemptRefused`, the row settles to `aborted`, and a same-key retry then succeeds; a call that waits on the controller lock for more than 30 s past its tombstone is refused (both checks run under the lock); a `not_after` from another boot id, or more than 30 s ahead, is refused; the tombstone is written before the late call reaches the controller and still refuses it, and lives 30 s from writing; a row before its `not_after` answers `OPERATION_UNSETTLED` and is not settled. (d) **Refusals:** each controller exception (`Denied`, `Conflict`, `InvalidRequest`, `CapacityExceeded`, `Unavailable`) deletes the row, returns its mapped code and leaves no `pending` row. A `decide` that returns a `Status` still `pending` writes no receipt: the row is deleted, the reply is `CONTROLLER_UNAVAILABLE` and a same-key retry runs fresh. (e) **Mutex bound:** with the controller hung, a logout and a session retirement report "retired" within a fixed bound while a cross-store command is between its controller call and its record, and while 16 `pending` rows are settling; a controller read under the mutex gives `CONTROLLER_UNAVAILABLE` after 1 s. **Retirement:** a logout during step 5: once it reports "quiesced" no decision from that session lands, including a call that passed the fence just before `not_after`, and the row is `applied` or `aborted`. With `target_revision` (any adapter read) delayed past `not_after` after the first fence check passes, no decision lands and the row settles `aborted`. **Pause between check and change (deterministic: a barrier hook in the test controller, no sleeps):** the hook blocks call 1 after its final fence check and before its state change, and holds call 2 before it reaches the lock until retirement's `receipt_for` for call 2's row has returned. A revoke runs, then call 1 is released: the revoke returns `retired: true` at once and `quiesced: true` only after call 1's state change, call 1's receipt is adopted (`applied`), and call 2 is refused by its tombstone with no effect. A second case has call 2 already queued on the lock: it may apply before "quiesced" and never after, and a receipt is adopted either way. The same with the pause past `not_after` and across a clock jump. **Controller restart:** a tombstone written at retirement, the controller restarts (new instance id), then call 1, prepared against the old instance and before `not_after`, is delivered: `AttemptRefused`, no effect, the row stays `aborted`; also a restart between the `receipt_for` and the late call with a durable controller, where a receipt written before the restart is still found; after a restart a same-key retry re-arms with a fresh `instance`, applies once and replays. **One instance:** a second controller instance is started while the first is paused between its final fence check and its state change: the second answers nothing (`ping` and `receipt_for` included) until the first is gone, and then finds the first's receipt or none that can still land. With the controller lock held by a hung call, the revoke returns `{retired: true, quiesced: false, unsettled: n}` and its operator text ("when you revoked it") and the pill text ("when the session ended") say that a decision already being applied, or waiting its turn, may still take effect (a string test where each is drawn: the pill text in a client component test of the frontend foundation lane, the revoke result text in the host or CLI test that renders it; each fails if the sentence is dropped), new commands from the session fail `SESSION_RETIRED`, its rows stay `pending`, `operations_unsettled` shows them, also after a daemon restart, and they settle once the controller returns. (f) **Degraded store and breaker.** With `.coord_degraded` set, a Tier A decide gets `STORE_DEGRADED` and no row and no controller call exist. The breaker follows `ping` alone. A failed `ping` opens it, a new cross-store command then gets `CONTROLLER_UNAVAILABLE` with no row written, `inbox.resolve` still works and the client does not apply F12; a successful `ping` closes it; a call that times out, with `ping` answering, leaves its row `pending` and does not open it; with the controller lock held for more than 2 s `ping` still answers, calls end `OPERATION_UNSETTLED`, the breaker stays closed with no open and close flapping, and those failed settles do not count toward parking; a lock held for more than `D_max` reads as unavailable; a row that keeps failing while `ping` succeeds does not hold it open, stops no other row from settling, is `parked` after 5 settles (Health Ribbon count, leaves the 16 `pending` cap, retried every 10 minutes) and `ops clear` settles it only on a receipt or "none"; 16 `parked` rows refuse a new cross-store command with `IDEMPOTENCY_TABLE_FULL`. (g) **Settling without a retry:** an unsettled row with no same-key retry is settled within 30 s of the controller answering, a background settle only marks it `aborted` and runs no command; a sweep with the controller down opens the endpoint and that key answers `OPERATION_UNSETTLED`. (h) **Receipts:** a failed `forget` is retried by the settler, also after a restart, and its `applied` row is not deleted at 10 minutes while `forgotten = false`; a durable controller with 256 leaked receipts recovers by the start reconcile and by `forget`, with no age drop; a durable controller after a 15-minute daemon outage following the effect, then a same-key retry, gives one approval and a replayed result; a repeat of an `op_id` with another request, or by another principal, is a definite refusal and never returns the first receipt; a `decide` that returns `EXPIRED` or `STALE` and then crashes replays that `Status`. (i) **Caps and expiry:** 16 `pending` rows refuse a new cross-store command with `IDEMPOTENCY_TABLE_FULL` (the client shows a definite refusal, no retry) but not `inbox.resolve`; the 257th live row is refused before any effect; a retry of an existing row is answered with the table full; a `workflow.start` key replayed after its row expired, with its lease approval still pending, is refused (`START_ALREADY_PENDING`), creates no second approval and leaves no second run identity and no `workflow_runs` row, while once that approval is decided or expired the same start gets a new `op_id` and `run_id`, and another `requested_by`, or other `inputs` with another `instance_name`, are not blocked (the same `instance_name` with any other field is `START_ALREADY_PENDING` while the first approval is pending, and not after it is decided or expired); another body on the same key is `IDEMPOTENCY_CONFLICT` in each state; `result` at its maximum size fits. (j) **Body hash:** a fixed test vector for `body_sha256`, set by hand after an independent computation; another `id`, `session` or key gives the same hash; another `contract`, `minor`, `op`, `params` or `binding` gives another one, so a row stored before an upgrade answers a request of the new `minor` with `IDEMPOTENCY_CONFLICT` and never with its stored result. Client side, on the fixture transport: a retry after an ambiguous attempt that gets `STORE_DEGRADED` ends `OUTCOME_UNKNOWN`; `.unsettled` and `CONTROLLER_UNAVAILABLE` are retried with the same key and `retry_after_ms`, a replayed success is shown once, and after `OUTCOME_UNKNOWN` the control stays disabled until a re-read and a fresh activation. **Fails on the previous design** (row after the effect, no fence, call under the mutex, age-based receipt drop, checks on arrival, retirement that waits on a time bound, a start re-created after its row expired, tombstones that do not survive a controller restart, two controller instances serving): (a) returns `APPROVAL_NOT_PENDING` or a second approval, (b) yields two approvals, (c) lets a lock-delayed call apply, (e) times out, or lets a decision land after retirement reported quiesced, or a call from an earlier controller instance land, (h) yields a false "none", (i) yields a second pending lease approval. Host cases run through the `tests/security.sh` stubs with a scratch `HOME` ([gate 4](#45-how-tests-verify-each-item)) | 1.3, 1.9, F4, F16, F17 | the Tier A host item (`oc_controller` receipt, `ping`); PRD M coordination (table, settler, breaker, sweep, retirement settling and the quiesced report, `ops clear`); the lane that takes N3 Human Inbox (`inbox.resolve`); PRD N workflows & supervision (`workflow.start` rows); the lane that takes the frontend foundation (client side) |
| V14 | Partial writes and link-bound reads, in the conformance suite, with a fault that cuts a frame at a chosen byte and a fault that holds a reply. **Cuts, each on its own run and each with an armed approval:** native: after 1, 2 and 3 bytes of the 4-byte prefix, after the prefix, mid-body, one byte short of the body, and exactly at the frame boundary (the control: the next frame is a reset and it is applied); both directions (daemon to Rust, Rust to daemon). Loopback: mid-line, one byte before the `\n` (complete JSON, unterminated), and exactly after the `\n`. Assert: no reset or any other frame is written after a cut; the reader never parses or applies the partial frame (a cut body that is valid JSON, such as a complete object missing its `\n`, is not applied); native retires the session (`open()` is needed, no pending command is applied from the partial frame, a cut request does not execute); loopback closes the response, bumps `link`, resumes from the cursor of the last whole line and never adopts the cut frame's cursor; a reset that is itself cut follows the same rule; a response and an event are never interleaved on one connection. **Command cut:** native, the connection closes after a command frame was fully written and before its reply: the client shows `OUTCOME_UNKNOWN`, and after the refetch the effect count is 1. A retry sent after the cut gets `HOST_UNAVAILABLE`, `SESSION_RETIRED` or `STORE_DEGRADED`, and the client still shows `OUTCOME_UNKNOWN`. **Link cases (loopback stream drop; native `Channel` close with the connection intact; `stream.reset`, where Approve is asserted disabled for the whole window between the reset and the fresh reply):** arm a bound view, bump the link (or reset), hold the pre-event query reply, change the host revision, then release the held reply: no repaint, Approve and Resolve stay disabled; a second `query()` for the same key after the event issues a new request and does not join the held one (count requests on the fixture, including for the reset case); the held reply with the same revision and digest as the fresh state still does not arm; the fresh reply restores arming without a new activation and the dwell is kept, and a changed revision needs the 4.3 re-arm; the same with a transport that ignores abort. **Freshness, scope and retry budget (not link cases; each on its own run, the fixture server controlling `snapshot_seq` and the reply delay per request):** arm a bound view and send an invalidate for its own key (`request_id` or `item_id`) with no link bump or reset: Approve and Resolve are disabled from the invalidate and re-enable only when a read issued after it is published at or above `pending_seq` (same revision and digest: no new activation, dwell kept). **Scope:** keyed invalidates for other keys of the same topic at 50 per second, and invalidates of unrelated topics, leave the armed card armed and cause no request for the bound entry (the list entry of the topic refetches, paced); a keyless invalidate of the topic disarms it. **Progress:** keyed invalidates for the bound target at an interval shorter than the reply delay: each reply at or above its `target` is published (the display and `snapshot_seq` advance), none arms, every two consecutive requests of an entry, the two fetches of one cycle included, are at least 250 ms apart (the fixture's request log counts both fetches, and a mutant that retries at once fails), and the view arms after the invalidates stop. **Budget:** both reads lag a floor the request knew (below `target`): nothing is published, Approve stays disabled, no third request is issued in that cycle, and the earlier data is shown as stale; with no further invalidate the fixture records a re-read at or after 250 ms (jittered, then doubling to 8 s, one request in flight), and when its reply meets `pending_seq` it is published and arms. The same re-read follows a failed extra fetch, but not a latched `HOST_REFUSED`. A second `stream.reset` after a prior retry starts a new cycle with a full budget: the request count shows a read and an extra fetch again (a retry flag that survived the first cycle shows no extra fetch). A first load that ends `StaleRead` shows loading and its `query()` stays pending until a read is published. **Lifecycle:** releasing the view during the backoff wait, and separately retiring the session during it, records no further request; two timers never run a second read while one is in flight. A `stream.reset` and, separately, a link bump during the extra fetch's pace wait leave exactly one request in flight (the new cycle's), and a page fetch that a reset has outlived leaves the newer fetch's `error` and `in_flight` as they were. A command response whose `invalidates` carry a seq above the displayed `snapshot_seq` for the bound key (the only path that can place a floor between the displayed snapshot and a lagging reply, since the stream drops `seq <= last_seq`) refetches and the lagging reply is not published. **Tier B:** the same cases with a `code_review` view, where a change of `content_digest` alone, and of `review_pin_v2_sha256` alone, each keeps the view disarmed after the fresh read until the 4.3 re-arm, also when a reset, a link bump or an invalidate had already disarmed it (a fresh read alone never re-arms a view whose value changed). **Floor:** after a reset, a reply between `pending_seq` and the displayed `snapshot_seq` is below `target`: it is not published, spends the budget, ends `StaleRead` on its repeat, and does not arm; `snapshot_seq` never moves backward. **Fan-out:** the fixture changes two bound records in one commit and the host emits one keyed entry each (both disarm), and a fixture host that omits one key leaves that card armed in the client while the host binding check still refuses its command (the client contract does not claim to detect it). A fence moves with no change to the `get` result (a batch run's `state_version` after display; a controller restart inside one daemon life): the fixture host supersedes the card in that commit and emits its key (or the topic with no key), and the resume card disarms before any press. After a bump with no invalidate (resume answered `resumed: true`), a fresh request is issued and the view re-arms. A command response queued behind a flood is delivered (no `OUTCOME_UNKNOWN`). Harnesses: the cut-frame faults live in the fixture daemon and fixture server; for the real daemon reader (PRD M) a raw-socket peer in the daemon's own tests writes a cut request and closes, and the assertion is no execution; for the Rust writer a unit test with a mock stream that accepts N bytes and then errors asserts close and no reset, so no fault code ships in a release. **Hello (Rust unit or integration tests in the Tauri crate, each against a recording fake listener on a socket in a temporary directory, with a test credential):** a symlinked socket; a group- or world-writable socket; a group- or world-writable socket directory; a wrong `SO_PEERCRED` uid (a stub peer-credential source); a path outside host-trusted state; a `host: "fixture"` reply with a valid proof and with a bad proof (both latch `HOST_REFUSED`, so the decision does not wait for the proof); a bad proof; a missing proof; a missing or short `daemon_nonce`; a proof that is valid for the `nonce` alone, and one valid for the same reply with `daemon_nonce`, `runtime_id` or `host` changed (each of the three on its own run); a proof computed over `host` with no length prefix, with a 1-byte prefix and with a little-endian 2-byte prefix; a `host` of 0 bytes, a `host` of 256 bytes, and a `host` with a lone surrogate escape (`"d\ud800"`) and one with `\u0000`, each with a valid proof computed over the bytes a tolerant decoder would produce (for the surrogate, one case over `ED A0 80` and one over `EF BF BD`; for `U+0000`, over the byte `00`), so the rejection is the 2.5 `parse.*` rows and not a proof mismatch (the profile applies to hello frames). Each is refused, the listener records no `bridge.hello`, and neither K nor the credential appears in any frame (the shared search helper of [3.6](#release-artifact-checks)); a bad or missing proof, a hello frame that fails a 2.5 `parse.*` row and a `host` of 0 or over 255 bytes are `HOST_UNAVAILABLE`, not latched, and retry after 250 ms, doubling to 8 s. A unit check shows `daemon_nonce` is readable only through the value the proof check returns. The valid-proof case is the only one that sends `bridge.hello`, once, after the daemon proof is checked over the whole reply and before `daemon_nonce` is used, with `client_proof` equal to the vector in `apps/dashboard/src/lib/fixtures/host/hello-vectors.json` (proposed), owned by this lane like the rest of its fixtures tree (it carries `_fixture_marker` and has the `--write` and CI check of `host/digest-vectors.json`), with the reference computation supplied by the Tauri lane and cross-checked by the Rust and Python tests (a test credential, the K derived from it, both proofs with the exact input bytes of each (the 2-byte `host` length included), nonces and `runtime_id`, and a case whose `host` is escaped on the wire as `"d\u0061emon"` with the proof over the decoded `daemon`, read by the Rust and the Python tests alike, so the two ends cannot agree only with themselves). **Daemon hello (a PRD M daemon test against a raw-socket peer, as for the cut reader):** the daemon's reply carries a proof that verifies over `nonce`, its own `daemon_nonce`, the `runtime_id` and its `host` with the vector's encoding (`len16(host) || host`), and the daemon rejects a `client_proof` computed over another nonce or `runtime_id`, a replay of it on a second connection, a second `bridge.hello` on the same connection, a `runtime_id` that differs from the `hello_begin`'s, a non-16-byte `nonce`, a second `hello_begin`, no `hello_begin` within 5 s of connect, no hello within 5 s of the reply, and a hello frame that fails a 2.5 `parse.*` row (each closes with no reply). The release artifact against the fixture daemon at run time is V10, not repeated here. Each case fails on the previous design (generation-only fence, reset after a partial frame, a per-entry retry flag, disarming only on a reset or link bump or on every invalidate of the topic, no re-read after a stale reply, no pace) | 1.7, 1.8, 1.9, 1.10, F13, F18, F19 | the lane that takes the frontend foundation (client, fixture transport, HTTP fixture server); the lane that takes Tauri packaging (Rust bridge, UDS fixture daemon); PRD M coordination (daemon writer, and the daemon hello) |
| V15 | Whole-string `pattern`: the `pattern.<def>.<case>` rows and the mutant table of [2.5](#25-parsing-one-profile-three-implementations) in Python, Ajv (V8 and WebKit), Rust B or C, and the oracle with `verdicts.json` equal; the oracle, generator and loader tests of 2.2 and 2.3; lint negatives: a property name ending in LF fails L5 and a `HostCode` value ending in LF fails L3, and a `$ref` with no fragment fails L8 | 2.2, 2.3, 2.5 | Shared UI contract (TypeScript, corpus, generator); host owners (Python loader, validator and oracle job); Tauri packaging (Rust runner) |
| V16 | **`workflow.start` inputs.** Host tests, the shared contract's corpus and the client form. (a) **Shape and grammar:** the closed five-field `inputs` is accepted; a sixth field, a missing field, a non-string value, `inputs = {}` and a value over its `maxLength` fail `FRAME_INVALID` and nothing is stored. Semantic failures give `START_INPUTS_INVALID` with the first failing field in table order and a closed `reason`, never the value: `instance_name` `Aa`, `-a`, `a_b`, `a.b`, empty (`pattern`); `repo_id` `.a`, `-a`, `a/b`, `Repo.Name-1`, empty (`pattern`), while `a_b`, `repo.name-1` and 64 characters pass; `base_commit_sha` of 39, 41 or 64 characters or with an upper-case letter (`pattern`); non-ASCII look-alikes are `pattern` too (`instance_name` and `repo_id` starting with U+0661 or U+FF41, a `repo_id` of U+0661 alone). When several rules fail the order is `forbidden_char`, `blank`, `too_long`, `pattern`, per field in table order: a title of 201 bytes holding U+202E is `forbidden_char`; the three runners agree on `field` and `reason` for every row. The patterns are semantic rules: the schema carries no `pattern` for these five fields, and the lint fails if one appears. The engine's `validate_run_parameters_wave1` accepts and refuses exactly the same boundary corpus as the daemon for all five fields (a contract test; the `repo_id` upper-case rows are `PENDING(prdn-repo-id-lowercase)` until PRD N's `REPO_ID_RE` is lower case). A bad `task_title` sent while the op is disabled is `OP_DISABLED`, and with a mismatched `contract` `CONTRACT_MISMATCH`, never `START_INPUTS_INVALID`. (b) **Caps and frame size:** `task_title` at 200 bytes passes and 201 gives `too_long`; `task_brief_md` at 8,192 bytes passes and 8,193 gives `too_long`, counted in UTF-8 bytes (a 2,731-character brief of three-byte characters is 8,193 bytes and fails while its character count is under `maxLength`); a request whose `task_title` and `task_brief_md` are all `"` characters at their caps (17,655 bytes with the maximal envelope) is admitted and a frame of 20,481 bytes is `FRAME_TOO_LARGE`; L9 computes the request from the schema's bounds (`minor` 99, `workflow_id` 128, `id` 64, `idempotency_key` 64) at 17,655 bytes, requires 2 KiB of margin, and fails when a sixth field is added, `maxLength` rises, `x-oc-max-bytes` is dropped or the `minor` bound is removed. (c) **Rejection, never sanitising, and blank:** every code point of the `sanitise` set (C0 except LF and TAB, DEL, C1, U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069, U+2028, U+2029, the invisible list, the tag block), CR and CRLF, in `task_title` and in `task_brief_md`, gives `START_INPUTS_INVALID` with `forbidden_char` and no `dashboard_ops` row, approval or `workflow_runs` row (a NUL escape is `parse.string`, `FRAME_INVALID`); LF and TAB pass in `task_brief_md` and fail in `task_title`; U+200C, U+200D, U+FE0E and U+FE0F pass in both. **Blank** is the named list (U+0009, U+000A, U+0020, U+00A0, U+1680, U+2000 to U+200A, U+202F, U+205F, U+3000): a title of five U+00A0, of five U+3000 and of U+2003, TAB and U+0020 each give `blank` in the form and on the host, a title of U+00A0 plus one letter passes, and U+200B alone is `forbidden_char`, not `blank`; the form and the host corpora are the same file. The Python, Rust and TypeScript tables are generated from `unicode-policy.json`, agree on the G16 class, and the workflow engine's own forbidden set equals the `sanitise` set minus LF and TAB (a contract test, as for `oc_address.py`). (d) **Digest bytes and parity:** `host/digest-vectors.json` (proposed path) holds a `run_parameters` kind whose vector is the entry for the `pl-lease-pending` inputs ([fixtures.md](fixtures.md#crew-scenarios)): their canonical text and digest. The digest is a fixed hex string from an independent computation (a second implementation, the TS test through WebCrypto or the Rust test, over the stored canonical text), reviewed once; `--write` never changes this entry and CI fails if it would, and a new vector is added by hand after that review. The host function never writes the vector it is checked against (this document does not print the digest); the host function and the test both reproduce its `digest`, and the test fails on each wrong composition of the same input (the canonical text passed through `json.dumps` a second time, `ensure_ascii=True`), whose digests are also in the vector file as `must_not_equal`. For a corpus of briefs (joiners, a ZWJ emoji, an astral character, `"`, a backslash, LF, TAB, hostile-catalogue text that passes) the string in the frame, the card's `inputs` (as `Authored` with `truncated: false`), the bytes hashed and the `START_ALREADY_PENDING` comparison are equal byte for byte, and the digest recomputed from the card equals the proposal's; a second start with another `instance_name` (`crew-ship-02`) and otherwise the same fields is not blocked and has another digest, while a second start with the same `instance_name` and a brief one byte different is `START_ALREADY_PENDING` (nothing stored; once the first card is decided or expired, it is allowed); a card whose recomputed digest differs from the proposal's has its two `Authored` text fields `Withheld` (`self_check_failed`; the identifiers are shown, never withheld); a lease or resume card whose projector holds an `instance_name` or `repo_id` that fails its grammar (U+202E, an upper-case name) is an unsupported request, Deny only, and `approve` on it is `OP_DISABLED` and Approve disabled; the card's `source` is the proposer's role and a request cannot set it; sandbox `Authored` text with U+202E is still sanitised in the same run. (e) **Response and rows:** the result `data` is `{request_id, workflow_plan_digest, invalidates}` with `invalidates` `[{topic: "approvals", key: <request_id>}]` (the one 1.4 item shape; the keyed entry still refetches `approvals.list`, which has no key) and `snapshot_seq` in the envelope; an open `approval.get` card for another request stays armed across the start; after the start, after a settle to none, after `START_ALREADY_PENDING` and after every V13 fault the `workflow_runs` table holds no row for the `run_id`, and the 16-run count is unchanged; the row appears only once the approved lease is invoked; `approvals.list` rows carry no `inputs` and `approval.get` does. (f) **Mappings and client state:** a stale `workflow_plan_digest` gives `DIGEST_MISMATCH`, 16 active runs `CAPACITY_EXCEEDED`, an active or pending `instance_name` `START_ALREADY_PENDING`, a non-operator channel or an unknown `workflow_id` `UNAUTHORIZED`, `user/` workflows `OP_DISABLED`, `.coord_degraded` `STORE_DEGRADED`; two concurrent starts with one `instance_name` and different briefs, released together by a barrier in the test controller, give exactly one pending approval and one `START_ALREADY_PENDING`. A `START_INPUTS_INVALID` frame without `field` or `reason`, or another code with either, is rejected by the decoder (negative corpus case). On the fixture transport a `START_INPUTS_INVALID` reply leaves the view state, the `enabled_ops` and every control as they were, shows the text for `field` and `reason` beside the field and not the value; a `FRAME_INVALID` for the same command blanks the view (F3). **Fails on the previous design** (`inputs` fixed at `{}`, an 8 KiB request cap, sanitised operator text, `FRAME_INVALID` for rejected text, `lease_request_id`, a registry row before approval): (a) rejects every valid start, (b) returns `FRAME_TOO_LARGE` for a valid brief, (c) emits a card whose text differs from the digest's bytes, or blanks the view on one typed character, (d) differs from the pinned digest, (e) finds a `workflow_runs` row. Host cases run through the `tests/security.sh` stubs with a scratch `HOME` ([gate 4](#45-how-tests-verify-each-item)) | 1.1, 1.3, 2.2, 4.1, F21 | Shared UI contract (schema, lint, generator, form); host owners (PRD N: validator, digest, dedup, rows; web-host: cap); Tauri packaging (Rust table) |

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
  a CI check that refuses CR bytes (no `.gitattributes`); scripts `contract:generate` and `contract:check`.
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
  F15 (including the open PRD N dependencies, a constant generated from `pending-deps.json`).
- Backpressure on both transports as DP-16 and DP-51 say: never retire between frames, close and
  never reset inside one; the per-source emission cap; Tier A and Tier B invalidates on their own
  lane ([1.4](#14-events-one-live-stream), [1.8](#18-sessions-and-transports)).
- Invalidate keys ([1.4](#14-events-one-live-stream),
  [1.7](#17-client-shape-for-the-foundation-lane) Stale joins): every `approvals` and `human_inbox`
  invalidate names, as one `{topic, key}` entry each, every record whose `approval.get` or
  `inbox.get` result changed in that commit, including derived changes (a supersede, a run state a
  card shows, a batch membership change); when the host cannot enumerate them, or there are more
  than 16, it sends the topic once with no key. A change to the live value of a `fence` that a bound
  record's digest binds (a resume batch run's `state_version`, `last_event_seq` or `head_hash`; the
  `ControllerInstance` after a controller restart, which the daemon sees from `ping`) counts as a
  change to that record: the host supersedes or re-mints the card in the same commit and emits its
  key, or emits the topic with no key when it sees a new controller instance. It never sends a key
  that names the wrong record. A keyless entry for a single-record change keeps every open card
  disarmed. Host test (PRD M or N): a property test takes the `get` result and the live fence values
  bound by every open record before and after each mutation in the V13 corpus, including several
  records changed in one transaction, and asserts that each changed record's key, or a keyless
  entry, is in the emitted invalidate. The per-source emission cap of 1.4 bounds how often a bound
  key can be invalidated. A key bug costs arming only: the 4.3 host pins still refuse the stale
  command.
- Loopback: the contract routes, a `touch=False` variant in `oc_ui_auth`, the stream cap, a 20 KiB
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
  `workflow_id`, `workflow_plan_digest` and `run_parameters_digest`. A repeated `op_id` returns its
  receipt only for the same request and principal, and only the daemon principal passes an `op_id`
  or calls `receipt_for`, `forget` and the reconcile. `receipt_id` in the `decide` result is that
  receipt's id. Until this exists the two Tier A commands stay out of `enabled_ops`. prd_m already
  needs controller state to survive a restart, so the receipt rule is not optional.
- `Payload.digest()` otherwise unchanged; one host function per digest kind with test vectors.
  Co-own `contract/oracle/approval-material.json` with the security reviewer: for every `Payload`
  and body field, state whether the card shows it or which closed omission reason applies, and carry
  the host test per reason (V12(3)). Synthetic `Payload` records for the fixtures.
- *Wave 1 critical path:* the run-lease approval waits for this item and the workflow engine's lease
  expiry (DP-47). Question 12 asks Delivery planning to accept the order and confirm co-owners.

**PRD N workflows & supervision and the lane that takes N3 Human Inbox**:
- `gate_kind`, the host-minted `action_id` and closed action `kind` (at most one decisive action per
  kind, `reject` included), `evidence_artifact` with a host-sniffed `media_type`, `page_bytes`,
  `total_pages` and `content_too_large` (256 KiB or 16 pages), `CONTENT_TOO_LARGE_NO_APPROVE` and
  `RUN_PAUSED`, the nine `code_review` bound fields with `expected_lane_seq`, the pin's other inputs
  (`lane_key`, `step_id`, `spec_digest`, `workflow_plan_digest`) on `inbox.get`, `target_addr` and
  `target_incarnation_id` added to the review pin's inputs (`prdn-pin-target`; until it lands they
  change the card and `item_revision` only), the projection recomputing the pin as it recomputes
  `content_digest`, and the staged-spool step 3 (all eight stamp fields, `ctime_ns` included). The
  links to prd_n3 and prd_n1 name `expected_lane_seq` and hold once PR #116 renames it there; PRD N
  also fixes its DTO comment "replaces/aliases `expected_workflow_seq`", which contradicts its own
  no-alias answer ([1.3](#13-commands-writes), [4.3](#43-command-binding-to-what-the-operator-saw));
  verify pinned object ids in a host-controlled store before acting; the inbox view of 1.3 *Bound
  views*, shown whole and echoed only as the T7 tuple. Confirm the resume card's added per-run
  fields (question 21). On a `pin_anomaly` item, `inbox_resolve` takes no `cmd.*` pin value as
  verified: for `reject` it skips the spool pre-check and the manifest
  comparison, records the live row's pin values as `observed_*` (never `verified_*`) beside
  `pin_anomaly: true`, and consumes the gate with no `GateSnapshotPin` (PR #116 reads `cmd.*` for
  these). PR #116 should map an item missing inside the transaction to `UNAUTHORIZED` (DP-07: the
  same code whether or not the record exists) and keep `STALE_ITEM_REVISION` for an existing item
  whose revision or content moved.
- The anomaly and closed variants of [1.3](#13-commands-writes). Change `InboxPinV2DTO` to a
  three-branch union on `pin_state` (`normal`, `anomaly`, `closed`): on `anomaly`, pins and pin
  inputs are absent, `anomaly_reason` is a member of the closed nine-value enum, and `actions[]` is
  either `[{"action_id": "reject", "kind": "reject", "label": null}]` ONLY when the pinned plan
  loads, passes integrity and the gate state named by `workflow_steps.state_name` for
  `(item.workflow_run_id, item.step_id)` declares `reject` with its `gate_reject` edge to
  `terminal_reject`, or `[]` with the recovery line otherwise, including when the run is missing,
  the plan snapshot fails integrity, `item.step_id` fails its grammar, the `workflow_steps` row is
  missing, or a pre-6.6 plan loads without declaring `reject` on that gate state, derived
  identically by projection and resolve from the step-one item row's run through `pin_state` and
  `workflow_steps.state_name`; on `closed` (any `code_review` row with a closed Wave 1B status:
  `resolved`, `auto_resolved`, `superseded`, `expired`), pins and pin inputs are absent,
  `pin_anomaly` is `false`, `pin_verified` is `false`, `review_ready` is `false`, `actions` is `[]`,
  and projection never calls `pin_state` (zero `workflow_runs` and zero `actions_json` reads; a
  status outside the five Wave 1B values is unprojectable). Add Wave 1C columns, checks, indexes
  and triggers on PRD N's `human_inbox_items` (the contract's `review_items`) and
  `workflow_awakeables` (`prdn-item-authority-columns`; maintainer rulings decided in PR #183 exact
  head `5217b95`, merged on `main` as `c0c5f9d`, `WAVE1_GATE1_WALKTHROUGH.md` §3.6, rulings 6.1 to
  6.8): `human_inbox_items.gate_kind` (`code_review` or `decision`) and `audience_role`
  (`operator_only` or `host_internal`), stamped by `post_gate` in the same transaction from
  uppercase `workflow_awakeables.allowed_resolver_role` via the exact closed 1:1 map `OPERATOR_ONLY`
  to `operator_only` and `HOST_INTERNAL` to `host_internal` (`orchestrator_subtree` does not exist
  in Wave 1; Wave 2 adds it with a stored `audience_principal`), never from
  `workflow_runs.owner_role` or `owner_scope`, and immutable on the row (`BEFORE UPDATE OF
  gate_kind, audience_role` trigger, table `CHECK` requiring `kind != 'human_gate_async' OR
  (source_kind = 'host_workflow_engine' AND lane_paused = 1 AND gate_kind IS NOT NULL AND
  audience_role IS NOT NULL)`, table `CHECK` requiring `gate_kind IS NOT 'decision' OR
  (expected_repo_id IS NULL AND expected_base_commit_sha IS NULL AND expected_commit_sha IS NULL AND
  expected_tree_oid IS NULL AND expected_artifact_digest IS NULL AND diff_digest IS NULL AND
  spool_relpath IS NULL)`, and in the rebuild replacing Wave 1B's `CHECK (lane_paused = 0 OR (...
  AND spool_relpath IS NOT NULL))` (`oc_workflow/store.py:455-461`) with `CHECK (lane_paused = 0 OR
  (workflow_run_id IS NOT NULL AND lane_key IS NOT NULL AND step_id IS NOT NULL AND
  expected_lane_seq IS NOT NULL AND (gate_kind IS 'decision' OR spool_relpath IS NOT NULL)))`, the
  one exception to "every existing column and constraint" in ruling 6.7 Migration step 2; `IS`
  rather than `=` prevents SQL three-valued `NULL` from bypassing the check when `gate_kind IS
  NULL`). Add
  replacement identity columns `replacement_seq` (`INTEGER NOT NULL DEFAULT 0 CHECK
  (replacement_seq >= 0)`) and `supersedes_item_id` (`TEXT REFERENCES human_inbox_items(item_id)`),
  with table `CHECK ((replacement_seq = 0 AND supersedes_item_id IS NULL) OR (replacement_seq > 0
  AND supersedes_item_id IS NOT NULL))`, deriving `item_id` and `dedupe_key` from
  `(workflow_run_id, lane_key, step_id, expected_lane_seq)` plus `replacement_seq` only when
  `replacement_seq > 0` so first items keep their exact Wave 1B `dedupe_key` and `item_id`. Add
  `UNIQUE` host-gate-scoped partial indexes `idx_human_inbox_step_history` on `(workflow_run_id,
  lane_key, step_id, replacement_seq) WHERE kind = 'human_gate_async' AND source_kind =
  'host_workflow_engine' AND lane_paused = 1 AND workflow_run_id IS NOT NULL`,
  `idx_human_inbox_step_open` on `(workflow_run_id, lane_key, step_id) WHERE status = 'open' AND
  kind = 'human_gate_async' AND source_kind = 'host_workflow_engine' AND lane_paused = 1 AND
  workflow_run_id IS NOT NULL` (so advisories and escalations never squat on host gates), and
  `idx_human_inbox_supersedes` on `(supersedes_item_id) WHERE supersedes_item_id IS NOT NULL`. Add
  immutable origin binding `workflow_awakeables.item_id TEXT REFERENCES human_inbox_items(item_id)
  DEFERRABLE INITIALLY DEFERRED` with `CHECK (item_id IS NOT NULL OR consumed_at_us IS NOT NULL OR
  invalidated_at_us IS NOT NULL)`, `UNIQUE` partial index `idx_workflow_awakeables_item` on
  `(item_id) WHERE item_id IS NOT NULL`, and `BEFORE UPDATE OF item_id` trigger. Replace the
  blanket store-open trigger rejection (`oc_workflow/store.py:638-644`, PR #183
  `WAVE1_GATE1_WALKTHROUGH.md` l.25 and l.3170) with an allow-list permitting only the three Wave
  1C `BEFORE UPDATE` triggers, each matching its normalized DDL by the 1.3 `:memory:` selector
  rule (any other trigger, and any view or virtual table, remains refused). Migrate existing
  Wave 1B stores by rebuilding both `workflow_awakeables` and `human_inbox_items` in one
  `BEGIN IMMEDIATE` transaction (SQLite table-rebuild sequence: `PRAGMA foreign_keys = OFF` outside
  the transaction with `try ... finally` restoring and verifying `PRAGMA foreign_keys = ON`,
  create `_new` tables, drop old then rename `_new`, recreate indexes/triggers, run
  `PRAGMA foreign_key_check`), preserving every existing `human_inbox_items.item_id` and
  `workflow_awakeables.token_hash`, setting `replacement_seq = 0` and `supersedes_item_id = NULL`,
  backfilling `workflow_awakeables.item_id` solely from verified `gate_posted` event evidence (via
  `verify_workflow_event_chain`), leaving unverified consumed/invalidated awakeables `NULL`, and
  refusing on collision or when any open awakeable lacks verified origin evidence. Old rows are
  never deleted, only superseded: an audience change never mutates `audience_role` in place,
  instead marking the retained row `status = 'superseded'`, invalidating its old awakeable, and
  posting any replacement under a distinct `item_id` (next `replacement_seq`, `supersedes_item_id`)
  with a newly minted origin-bound `workflow_awakeables` token. `owner_scope` remains the separate
  host-stamped ownership/visibility scope and is never used for resolve authority; `operator_only`
  authorises only `Role.OPERATOR`, `host_internal` authorises no dashboard or UDS principal, and
  missing, null or unknown fails closed as `UNAUTHORIZED`. Omit `actions_json` from the step-one
  item-only select so target authority and `gate_kind` match perform zero `workflow_runs` and zero
  `actions_json` reads; after a matching `code_review` `gate_kind`, the shared `pin_state`
  classifier reads `actions_json` only as opaque bytes to recompute stored `content_digest` and
  `review_pin_v2_sha256` (and detect unparseable bytes as `malformed_item_metadata`), never to
  decide which actions are allowed. An `actions_json`-only tamper therefore classifies as
  `pin_state: "anomaly"` (`review_pin_mismatch` or `malformed_item_metadata`): `normal`-tagged
  clicks fail `TARGET_CHANGED`, `anomaly`-tagged approving/`request_changes` fail
  `INVALID_ACTION_FOR_REVISION`, and `reject` succeeds when all 6.7/6.8 checks pass. Move
  click-digest comparison after the stateless action-kind check (ruling 6.4). Compute the projected
  anomaly leaf's `content_digest` byte-identically in projection and resolve via `sha256_canonical`
  with domain tag `"oc-n3-inbox-anomaly-leaf-v1:"` over `item_id`, `item_revision`,
  `pin_state: "anomaly"`, `anomaly_reason`, the outbound sanitised or `Withheld` presentation
  fields, and the projected `actions` array (`[{"action_id": "reject", "kind": "reject", "label":
  null}]` or `[]`, omitting `content_digest` and every absent pin and pin input), strictly separate
  from PRD N's persisted normal-row `human_inbox_items.content_digest` and never compared against
  it. Under PRD N rulings 6.6, 6.7 and 6.8, every `human_gate_async` `code_review` gate must offer
  `reject` with a `gate_reject` transition to `terminal_reject` (run status `'cancelled'`,
  `oc_workflow/engine.py:118`), `reject` availability comes from the pinned plan snapshot alone,
  and `consume_gate_in_tx` runs all 6.7 rows 1 to 9 plus generalized row 10 on every action on both
  normal and anomaly paths, taking `workflow_run_id`, `lane_key`, `step_id` and `expected_lane_seq`
  from the origin-bound awakeable (never item columns) for apply, `HumanDecisionReceipt` and
  `human_inbox_resolved`, mapping `SNAPSHOT_INTEGRITY_FAILED` to wire `INTERNAL`, proving
  `gate_kind` from the pinned plan (`require_commit_pin = true` gives `code_review`, mismatch
  refused `TARGET_CHANGED`), and refusing any approving action on a `require_commit_pin` state
  without a same-tx verified `GateSnapshotPin` (`TARGET_CHANGED`). Until
  `prdn-item-authority-columns` is `done`, target authority is principal-level only: a principal
  that is not `Role.OPERATOR` is `UNAUTHORIZED` for every `item_id`, decided before any
  `review_items` read (PRD N's `_require_operator_actor`), while for an operator `gate_kind` comes
  strictly from the step-one item row (`code_review` iff `kind = 'human_gate_async' AND
  source_kind = 'host_workflow_engine' AND lane_paused = 1`, else `UNAUTHORIZED`), with zero
  `workflow_runs` and zero `workflow_spec_snapshots` reads (any fallback to `workflow_runs` or
  another mutable join is a V7 failure, not a skipped case), the dashboard host's own interim
  row-1 awakeable predicate enforced on the normal path without requiring Wave 1C columns and
  without reusing Wave 1B's `_check_awakeable_in_tx` (preserving valid `resolve.ok` and `reject.ok`
  on a Wave 1B store), and dashboard anomaly-path `reject` refused `UNAUTHORIZED` after the
  stateless action-kind check until Wave 1C (no manual revoke command exists yet — *status: open,
  not decided for a release*; a gate timeout ends the wait only while the run is running and its
  plan can be loaded). The host runs the
  Wave 1C schema selector (`sqlite_master` only, before any `human_inbox_items` read and before
  target authority) against the host's `:memory:`-derived normalized `(type, name, tbl_name, sql)`
  sets built at host start on the same SQLite library (`PRAGMA legacy_alter_table = OFF`) for
  Wave 1B, fresh Wave 1C, and migrated Wave 1C schemas (1.3; both tables, every index on them with
  autoindexes matched by `(type, name, tbl_name)`, and the three `BEFORE UPDATE` triggers):
  matching fresh or migrated Wave 1C selects Wave 1C rules, matching Wave 1B selects interim rules,
  and any missing or altered DDL refuses `command.inbox.resolve` with `INTERNAL` on both paths and
  for an unknown `item_id`; on the Wave 1C
  normal path, row 1 keeps the awakeable-to-item `run_id`/`lane_key`/`step_id` equality alongside
  `workflow_awakeables.item_id` origin binding and `audience_role` match. Add the closed-status
  exit to PRD N §3.6 ruling 6.4 step 2 after `gate_kind` match and before `pin_state` (1.3:
  `resolved`, `auto_resolved` or any other non-`'open'` status -> `STALE_ITEM_REVISION`,
  `superseded` -> `STEP_SUPERSEDED`, `expired` -> `AWAKEABLE_EXPIRED`, ahead of any run read; only
  `status = 'open'` reaches `pin_state`, and in projection closed `code_review` rows emit the
  `closed` leaf without calling `pin_state`, with `pin_verified: false`, no pins, no tamper line
  and `actions: []`). In addition, every statement in PRD N that increments `item_revision` on a
  `code_review` row (`gate_kind = 'code_review'`, leaving `decision` gates and non-gate advisories
  with `NULL` pin columns untouched: `oc_workflow/inbox.py:2733-2744` resolve,
  `oc_workflow/store.py:1194-1205` and `1240-1251` supersede/expire,
  `oc_workflow/engine.py:2678-2690` escalation, and any Wave 2+ revision bump) must recompute and
  store `review_pin_v2_sha256` for the new revision in the same transaction, first verifying full
  old-revision pin validity (including recomputed `content_digest` via the shared classifier, never
  trusting stored `content_digest`) and writing the new digest only if the old pin verifies
  (otherwise leaving `review_pin_v2_sha256` unchanged so a pre-existing pin or content tamper is
  never laundered).
  Wave 1C `gate_kind`-dependent and per-item-`audience_role`-dependent Tier B resolve outcomes and
  read assertions (`.shape.o-operator-only` per-item `audience_role`, `.shape.decision-frame`
  Wave 1C `gate_kind`-column and `pl-decision-open` cases, `.shape.anomaly-tag-on-decision`,
  `.shape.tag-forged`, `.pin-anomaly.tag-mismatch`, `.pin-anomaly.approve`,
  `.pin-anomaly.request-changes`, `.actions-tampered.normal-tag`, `reject.actions-tampered.ok`,
  `reject.pin-anomaly.ok`, `reject.pin-anomaly-badid.ok`, `.pin-anomaly.norun`,
  `.pin-anomaly.noplan`, `.pin-anomaly.lane-moved`, `.pin-anomaly.origin-mismatch`,
  `.audience-role.mismatch`, `.normal.order-before-paused` Wave 1C sub-cases,
  `.gate-kind.downgrade`, `decision.ok`, `decision.STALE_ITEM_REVISION`, the V7 upper-case
  `repo_id` resolve half (multi-dependency with `prdn-repo-id-lowercase`), the V7 anomaly
  second-click `STALE_ITEM_REVISION` case, the V7 re-pin-on-revision-bump escalation and
  tamper-not-laundered cases, the V7 Wave 1C `decision`-row `post_gate` insert check, the V7 (h)
  fresh/migrated Wave 1C schema selector positive controls, the V7 ruling 6.7 ten-row refusal
  matrix and the V7 ruling 6.5 squatting check) carry `PENDING(prdn-item-authority-columns)` (while
  `.shape.missing-item`, `.awakeable.host-internal`, `.awakeable.missing`, interim
  `.normal.order-before-paused`, normal second-click `STALE_ITEM_REVISION`, closed-status
  `superseded`/`expired`/`auto_resolved`/unknown-status exits and `closed`-leaf projection, V7 (h)
  fresh Wave 1B positive control and partial/altered Wave 1C schema refusals, the interim
  principal-level `-o` check and the interim operator `gate_kind` checks are unconditional). Export
  the staged read (used in both sections 1 and 2) and one classifier
  `pin_state(conn, item_row)` (or `pin_state` over the item row plus a lazy run and artifact
  loader): step one selects every `review_items` column except `actions_json` from `review_items`
  only, with no `workflow_runs` join or subquery, deciding per-item authority from `audience_role`
  alone and then comparing `gate_kind` (refusing `decision` with any non-NULL pin column as
  unprojectable/`UNAUTHORIZED`), so zero `workflow_runs` and zero `actions_json` reads occur before
  authority or on a gate-kind mismatch; next, closed statuses exit before `pin_state`, and step two
  calls `pin_state(conn, item_row)` only after a matching `status = 'open'` `code_review` gate kind
  to run the `pin_state` lookup (1.3: the step-one item row, `actions_json` only as opaque bytes
  for stored digest recomputation, `workflow_runs` presence, `run_id`, `workflow_id`, plus
  `spec_digest` and `workflow_plan_digest` in Wave 1 or `policy_digest` in the v1 spike, never
  `status`, and the item's primary `review_artifacts` stored columns, opening no file). The
  projector and `inbox_resolve` call that same classifier with the same inputs on open
  `code_review` rows, and derive anomaly `actions[]` identically from the pinned plan snapshot and
  `workflow_steps.state_name` for `(item.workflow_run_id, item.step_id)` (reading `workflow_steps`
  only after `pin_state` in projection or after the stateless action-kind check on the anomaly path
  in resolve). Give `inbox_resolve` the anomaly path of 4.3: `reject` only at the stateless
  action-kind check (every other kind refused with no `workflow_runs` column read outside the
  `pin_state` lookup, zero `actions_json` reads after `pin_state`, zero `workflow_steps` reads, no
  pause test, no awakeable, lane or lease read and no row mutated, and any shape or tag mismatch
  likewise reads no `workflow_runs` column outside the `pin_state` lookup, zero `actions_json`
  reads after `pin_state`, zero `workflow_steps` reads, no pause test and no awakeable, lane or
  lease, and mutates no row), followed by the ordered ruling 6.7/6.8 atomic checks and apply via
  `consume_gate_in_tx`. The engine must
  supersede an item in the same transaction as its lane moving past the item's step, and apply must
  locate the gate by `item_id` and its origin-bound `awakeable_ref` only. Make `inbox.list` skip an
  item that cannot be projected (including `decision` with non-NULL pins), instead of failing the
  whole read with `inbox_db_unreadable`, and count it for the header's `inbox_unprojectable`. Count
  a stored `repo_id` that fails its grammar as `malformed_pin_input`. An anomaly item projects only
  its own fields, and its `content_digest` hashes those. Any CLI or log that prints a receipt
  escapes `observed_*` values that fail their grammar (a bidi or control character); the receipt
  stores them as they are. For `base_commit_sha`, `validate_run_parameters_wave1` takes 40 hex only
  in Wave 1 (PRD N's grammar is 40 or 64), so that V16(a) has one corpus.
- `inbox.resolve` inserts the `dashboard_ops` row in the same registry transaction as the awakeable
  consumption, the `HumanDecisionReceipt`, the pinned bindings and the in-daemon projection event
  (Wave 1 forwards nothing to `oc_hub`). `command.workflow.start` follows
  [1.3](#13-commands-writes): the closed five-field `inputs`, `START_INPUTS_INVALID` with `field`
  and `reason`, rejection against the `sanitise` set, `run_parameters_digest` with its pinned
  vector, the result `{request_id, workflow_plan_digest, invalidates[]}` and no `workflow_runs` row
  before approval. Two host changes follow: the pending proposal carries `run_id` (a pure host
  function of `op_id`; PR #116's `WorkflowRunLeaseRequest` has none), and the controller indexes
  pending `workflow_run_lease` proposals by `instance_name` and checks it in the same locked section
  as the duplicate-start key `(requested_by, workflow_id, workflow_plan_digest,
  run_parameters_digest)` (its `WorkflowLeasePort` has no such check). Open for PRD N: how a lease
  approved but refused at invoke (a name or slot taken since) is shown.
- `instance_name` and `repo_id` are `OperatorIdent` on every card that shows them (the Tier B
  `expected_repo_id` included): a JSON string like your `HostId`, never withheld and never
  sanitised, with a grammar that is a subset of yours (`^[a-z0-9][a-z0-9-]{0,62}$` for
  `instance_name` and `^[a-z0-9][a-z0-9._-]{0,63}$` for `repo_id`, which is your walkthrough's
  grammar and a subset of your code's current `REPO_ID_RE`; not the `oc_address` grammar of this
  contract's own `HostId`). The only difference from the reciprocal
  review's `HostId` is provenance: the client draws a host "set by" label naming the bound
  proposer role ([4.1](#41-field-provenance)). PRD N to accept or argue
  ([question 31](#6-open-questions-for-reviewers)). Change `REPO_ID_RE` in
  `oc_workflow/canonical.py` to `^[a-z0-9][a-z0-9._-]{0,63}$` (`prdn-repo-id-lowercase`) and keep
  your walkthrough's prose lower case. Your reciprocal verdict said you would align the prose to
  upper case; please do not: two names that differ only in case look the
  same on a card, so an operator cannot tell them apart when approving, and they collide on a
  case-insensitive filesystem (the launcher is being made to run on macOS). The engine's
  `validate_run_parameters_wave1` must match the daemon on one corpus (V16(a)). Until the request
  lands, a `code_review` item whose stored `repo_id` does not match the lower-case grammar (a
  run started from the CLI with an upper-case id) is a pin anomaly with `malformed_pin_input`, so
  only `reject` works on its gates; the alternative is that the CLI start refuses upper case now.
- Resume and lease cards. (1) Add `reachable_effects[]` (sorted codes from the pinned plan snapshot)
  and `instance_name` (`OperatorIdent`) to each `WorkflowResumeBatchEntry`
  (`prdn-resume-reachable-effects`); until it lands,
  `workflow_resume_batch` is an unsupported request (Deny only). (2) The consuming transaction
  rechecks each held-apart run's state version and pause reasons. Project its `state_version` as a
  hidden fence. Keep `.held-apart-changed` tagged `PENDING(prdn-held-apart-reread)` until the
  command lane proves the `CARD_SUPERSEDED` mapping. (3) The
  `workflow_run_lease` body carries `spec_digest`, `route_kind`, `lane_caps` and
  `reachable_effects[]` beside `requested_by` and `inputs` (DP-47), with `semantics_version`,
  `is_resume_batch` and `resume_from_run_id` as schema `const`s (`prdn-lease-body`); until it lands,
  `workflow_run_lease` is an unsupported request (the DP-47 rule). (4) Make the resume path pass the
  V12 resume path walk and its mutant `resume-fence-walk-mutant` (the one place that may call
  `asdict` is the code that builds `canonical_body`; `prdn-resume-fence-walk`); until it does,
  `workflow_resume_batch` is an unsupported request. (5) Make `TrustedClock` read `CLOCK_BOOTTIME`
  for the lease expiry (the DP-47 follow-up); until then the lease kinds are unsupported (DP-47) and
  the engine half of the clock check is `PENDING(prdn-trustedclock-boottime)`. There is no request
  to the controller owner for `incarnation`: `Payload.incarnation` stays the controller's per-start
  `ControllerInstance` (fresh at every start, 32-hex, the `ping` id and the operation record's
  `instance`), a different value from `DaemonEpoch`.
- Record the write path (origin) for `workflow_step_log` and `-o`-authored revisions; sanitise at
  intake for `inbox_post` and surfaces ([4.1](#41-field-provenance)).
- **Decided by the maintainer, and answered by PRD N:** no `-o` path raises a lane-pausing
  `captain_hold` gate. `-o` `inbox_post` is `orchestrator_advisory` with `lane_paused = 0`, so the
  T8 partition holds and the fixtures keep design `hi-2` as an advisory.
- Supply the host-side rows for the T8 and `lane_paused` tests and the `-o` `workflow_resume`
  refusal test, and confirm the working names of DP-39
  ([3.4](#34-new-synthetic-scenarios-world-crew-origin-m36-new)). Answered by PRD N: a dashboard
  start is a proposal, the pipeline is `nudge_bounded` with every cap 0, the verification is
  `run_safe_verify`, and the wire `status` is `pending|resolved|superseded|expired` (prd_n3's `open`
  is `pending` host-side; `auto_resolved`, already in Wave 1B's status `CHECK` and written by no
  Wave 1 path, is projected as wire `resolved`, `oc_workflow/inbox.py:146`).
- Confirm which channel stops a paused run in Wave 1 while the resume card is Deny only (no
  attended CLI stop/revoke command exists yet — *status: open, not decided for a release*; PR
  #116's `stop_paused_run` exists only as a host library method; while paused, open gates stay
  waiting with their remaining TTL held and do not time out, and the dashboard names no unavailable
  stop path), so that a
  `RUN_PAUSED` gate has a recovery the dashboard can name ([1.6](#16-error-codes), F22,
  [question 32](#6-open-questions-for-reviewers)). A CLI resume, if PRD N adds one, is
  `local_cli_attended` with a display confirmation over the same canonical body as the
  `workflow_resume_batch` card (each run's `reachable_effects`, `route_kind`, limits and expiry, and
  the held-apart runs), checked against the same `state_version`, `last_event_seq` and `head_hash`
  fences; until then the dashboard text does not name it.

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
11. **PRD N (answered in its reciprocal review).** A dashboard start is a Tier A proposal (the
    direct mint is CLI-only), the pipeline is `nudge_bounded` with every cap 0, and no `-o` path
    raises a lane-pausing `captain_hold` (decided by the maintainer)
    ([3.4](#34-new-synthetic-scenarios-world-crew-origin-m36-new))
12. **PRD N, Delivery planning.** Are the 16 Wave 1 scenarios (`pl-decision-open` is a synthetic
    contract fixture) and the seven-scenario restart set too many for the first slice? Each covers a
    prd_n1 rule. Wave 1 also waits for the Tier A host item (two-clock expiry, `kind` and the
    covered body) and for PRD N's workflow engine to enforce the lease's `expires_at_ms`; is that
    order acceptable to Delivery planning, and who co-owns the oracle?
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
21. **PRD N owners.** Will you add `reachable_effects[]` and `instance_name` to each resume batch
    entry, and will `approve_resume_batch` re-read the held-apart runs (DP-12)? The added
    `target_scope`, `allowed_orchestrator_signals` and lease expiry per run are accepted
    ([1.3](#13-commands-writes)).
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
31. **PRD N.** `instance_name` and `repo_id` are `OperatorIdent` on every card, a JSON string like
    your `HostId` with a grammar that is a subset of yours; the client draws a "set by" label naming
    the bound proposer role. Does your adapter's `HostId` type accept the `repo_id` grammar, and do
    you accept the class or argue for `HostId`? Will you change `REPO_ID_RE` in
    `oc_workflow/canonical.py` to lower case, as your walkthrough already says (case-only twins look
    the same on a card and collide on a case-insensitive filesystem)? ([1.3](#13-commands-writes),
    [4.1](#41-field-provenance))
32. **PRD N.** While the resume card is Deny only, which channel stops a paused run in Wave 1? PR
    #116 defines `stop_paused_run` in host library code (its resume-batch section), which supersedes
    the run's open gates, and the dashboard enables no `workflow.stop`; no attended CLI stop/revoke
    command exists yet (*status: open, not decided for a release*). Until you answer and a
    stop/revoke path ships, a paused run has no manual stop or revoke exit in the dashboard or CLI
    (its open gates stay waiting with their remaining TTL held and do not time out while paused,
    unless the host later revokes the run on lease expiry at boot or resume). Do you add a CLI
    resume, with the display confirmation of
    [section 5](#5-requests-to-other-lanes)? ([1.6](#16-error-codes), F22)
33. **PRD M coordination, PRD N and security.** Three things that an answer does not repeat, so the
    client cannot check them. (a) The answers to `command.approval.decide` and
    `command.inbox.resolve` name no record; only the frame `id` ties them to the command.
    Recommended: while `1.0` is a draft, add `request_id` to the first and `item_id` to the second as
    required fields. `item_revision` may join `item_id`. (b) No paged answer repeats its `cursor` or
    `log_cursor`, and only `inbox.artifact` has a `page_number`. Recommended: add `page_number` to
    `run.surfaces`, which shows one page at a time, and accept it for the lists, because nothing arms
    from a list. (c) `status`, `statuses`, `include_revoked`, `include_historical` and `limit` do not
    come back either. Recommended: accept, for the same reason. Security's design review confirmed
    (a), (b) and (c). The fields wait for the host owners. ([1.7](#17-client-shape-for-the-foundation-lane))

## 7. Review record

For the first revision: four section-level adversarial reviews (sections 1 and 4 twice) and one
integrated review; every finding was addressed in it (review files are in the coordination
directory). **Pending:** external security and general re-review of this revision, PRD M
coordination reciprocal review, and PRD N confirmation of the requests in
[section 5](#5-requests-to-other-lanes).

Round 1 external review of 13e7ba2: six P2 findings (Tier A grant display, durable command
idempotency, partial-write stream close, link-bound reads, whole-string patterns, runtime test of
the Tauri release artifact), fixed in the following commit; each fix had its own adversarial review
to closure, then an integrated security and general review.

Security review of c4b6c5d: one P2 (a timing assumption in session retirement) and five P3s, fixed
in the following commit.

Security re-review of 636975f: cleared, with two P3s (a support-condition wording in F15 and a
daemon hello proof that did not cover its whole reply), fixed in the following commit.

Round 2 external review of 902d228: one P2 (a lagging snapshot could re-arm approval). Two optional
comments from the security audit on 902d228 (the prefix in the daemon proof formula; the parsing
profile for hello frames). PRD N reciprocal review of 902d228: seven P2s and seven P3s, four agreed
wire changes (closed `workflow.start` inputs, `reject`, `CONTENT_TOO_LARGE_NO_APPROVE`, nine
`code_review` pins) and its sign-offs. Fixed in the following commit. Each fix went through two or
three adversarial review rounds, and the last rounds were checked in an integrated security and
general review. That review's findings, and those of its second round on the fixes (three P2s and
seven P3s), are fixed in the same commit.
