# Shared UI contract: wave 1 implementation notes

- Parent: [Gap M3.6](../../../prd_m3.md#concrete-gaps-and-checkboxes). Design:
  [WALKTHROUGH.md](WALKTHROUGH.md) (Gate 1 reviewed, merged in PR #163) and [fixtures.md](fixtures.md).
- Branch: `ui-contract`, a draft branch from `main` at `5de8cf9`. It merges into
  `apps/dashboard/` only after the foundation lane seeds the base
  ([prd_m3a3 order of work](../../../prd_m3a3.md#order-of-work)).
- State: **draft, not for merge.** Gate 2 (review of the actual diff) is pending, and so are the
  design questions below.

Line numbers below are lines of WALKTHROUGH.md unless another file is named.

## What wave 1 contains

All under `apps/dashboard/src/lib/`. Every TypeScript module has a `*.spec.ts` beside it, and the
lane's modules are at 100% line, branch, function and statement coverage.

| Area | Files | Design |
|---|---|---|
| Schema core | `contract/schema/common.schema.json`, `envelope.schema.json`, `queries.schema.json`, `events.schema.json`, `surface.schema.json`, `index.json`, `DIGEST`; `contract/schema-index.ts` and its CLI | 1.1, 1.2, 1.4 to 1.6, 2.1, 2.2, 4.1 |
| Commands | `contract/schema/commands.schema.json` | 1.3, 4.3 |
| Parsing and text | `contract/parse.ts`, `contract/unicode.ts`, `contract/schema/unicode-policy.json` | 2.2, 2.5, 4.1 |
| Fixtures | `fixtures/**`: 148 JSON files, 43 scenarios, 65 negatives, a deterministic generator (`fixtures/generate/`), canary, digest and hello helpers, and a conformance spec that validates every frame against the schema (the Wave 1 snapshot; wave 2 brings it to 157 files from `write-fixtures` and 45 scenarios) | 3, DP-35 to DP-40 |

Not in wave 1: the lint (`contract/lint.ts`, L1 to L12), the generated TypeScript validators and
types (`contract/generated/`), the conformance corpus (`fixtures/conformance/`), `contract/arming.ts`,
the semantic-rule layer, and the approval-material oracle. The oracle is a guard file and lands in
its own PR (DP-48).

The draft harness in [harness/](harness/README.md) runs the specs until the foundation lane owns
`package.json`. Run everything with:

```bash
docs/prds/spikes/m/ui-contract/harness/run.sh cover
```

## Review record (wave 1)

Each stream had an implementor and its own independent adversarial reviewer. Reviewers reproduced
every finding before reporting it.

| Stream | Rounds | Outcome |
|---|---|---|
| Schema core | 5 | Round 1 HOLD (9 P2); round 4 HOLD (1 P2, a dropped `revoked` sandbox status); round 5 CLEAR |
| Commands | 2 | Round 1 HOLD (1 P2: local copies of shared defs); round 2 CLEAR |
| Parsing and Unicode | 2 | Round 1 HOLD (3 P2: number-token reasons, multi-defect ordering, missing `reject` list); round 2 CLEAR. 58,849 number tokens agree with a Python `json.loads` reference |
| Fixtures | 3 | Round 1 HOLD (7 P2, `snapshot_seq` the main one); round 2 HOLD (1 P2: a fixture workflow renamed to `builtin/`); round 3 CLEAR. Digests agree with `oc_controller.Payload.digest()` on 56 adversarial cases |

## Deviations from the walkthrough

1. `index.json` carries `minor`, and `dispatch` is `{requests, responses, events, errors}`. 2.1
   (1446-1449) lists neither.
2. The Tier A kind-specific object is `kind_body`, not `body`, because lint L4 reserves `body` for
   authored text.
3. `inbox.get` selects its leaf on `source_kind` first and `gate_kind` second. Line 1530 names
   `gate_kind` as the tag. Host-gate leaves have `source_kind` `host_workflow_engine` and
   `lane_paused` true as constants, and normal leaves have status `pending`.
4. Advisory (`-o`) inbox posts have their own working leaf (`kind: advisory`, no digest, actions
   `snooze`, `navigate`, `dismiss` only). Design item `hi-2` loses its three `choose_option` buttons
   and carries the option text as evidence lines (PENDING `design-advisory-leaf`, against DP-36).
5. Overlay status cards and lane states are orchestrator-sourced `Authored`, not host status enums
   (prd_n3 §2, "`-o` can never spoof host telemetry").
6. Lint L9 prices a single-class pattern string at 1 byte per character, with a test that no class
   holds `"`, `\` or a control character. That is the only reading under which the design's own
   17,655-byte `workflow.start` figure holds. DP-03 says 6 bytes per code point.
7. The `inbox.get` action union is tagged by `kind`: `ordinal` (1 to 8) is required on
   `choose_option`, and `minutes` exists only on `snooze` and is optional (line 659).
8. Self-chosen bounds where the design is silent: tree 3 projects × 6 sandboxes × 4 threads,
   `approvals.list` 16 rows, `allowed_models` 4, `security_delta` 4, `target_scope` 4, `held_apart` 8,
   thread events and mailbox 16, and others. Each is a `$comment` in the schema.
9. `*` marks "any array index" in must-display and omission paths, registered as `path_notation`.
   RFC 6901 has no wildcard.
10. Fixtures keep the design's `fixture/choose-review-order` workflow with `origin: fixture`, which
    is not in the release schema. The conformance spec maps it to `builtin` only to validate the
    rest of the frame, and fails if `fixture` ever enters the schema enum.
11. Walkthrough amendment, not a deviation: there is no `.gitattributes` with `-text` (2.1 and the
    shared-config list named one, and WALKTHROUGH.md now says otherwise). The dashboard gate refuses
    every `.gitattributes` but the root one, and refuses `text` in any form there. A CRLF checkout
    fails loudly without it:
    - `contract/line-endings.spec.ts` reads every file under `contract/` and `fixtures/` as raw bytes
      and refuses a CR byte. This is the only check on the `.ts` and `.mjs` files.
    - `fixtures.spec.ts:43` refuses a CR in each fixture JSON file. Fixture digests are over
      canonical JSON, so they would not notice one.
    - `validateFiles` refuses a CR in `schema/` and `DIGEST`. It runs through
      `write-schema-index --check`, not in the test suite.

## Open questions

### For the design owner

1. **Resolved:** where `replayed: true` goes on a replayed command result (788, 937, 1361;
   fixtures.md 85). The three command success `data` objects now carry an optional
   `replayed` whose only value is `true`, and a first answer omits it. The host-side
   reciprocal review confirmed this, and the `replayed-flag` gap is closed.
2. `Authored | Withheld` has no `const` tag, against L12 (144 against 2524-2527). Proposal: a named
   L12 exception that selects on the presence of `placeholder`.
3. Nullable values use `type: [T, "null"]`, which 2.2 does not describe. Today only the action label
   uses it, and that label has no `Withheld` branch.
4. The `*` element notation for per-element omissions (DP-12, 757-759).
5. Templated inbox titles (code plus parameters, 2428-2433) have no wire shape: the `text-template`
   gap. The `workflow-entry-body-source` gap (the `[Workflow:]` badge text) waits on the same shape.
6. A host escalation that pauses no lane (design `hi-3`) has no leaf: the
   `supervision-escalation-leaf` gap.
7. Terminal pipeline stages (2031-2033) have no `stage_kind`: the `stage-kind-terminal` gap.
8. Surfaces without a title (`surface-title-required` gap): prd_n3 §2 gives every surface row a
   title column.
9. The fixture workflow id: line 1995 (`(builtin|user)/<slug>`) against line 2041
   (`fixture/...`), and which origin and provenance a fixture-only workflow carries.
10. A TAB-only `task_title`: V16(c) (2957) says `blank`, but fixtures.md 240 and the stated check
    order give `forbidden_char`. The implementation returns `forbidden_char`.
11. `action_id`: 1.3 (210) puts it in `params`, and 4.3 (2569) lists it in the binding tuple. The
    implementation follows 1.3.
12. The depth pre-scan's treatment of stray closing brackets is unspecified. Some invisible
    characters outside the 2.2 list pass through: U+034F, U+17B4, U+17B5, U+180B to U+180D,
    U+180F, U+2065, U+206A to U+206F, U+1D173 to U+1D17A, U+FFF9 to U+FFFB, U+E0000, U+E0080 and
    U+E0100 to U+E01EF. U+2800 (the Braille blank) is neither blank nor replaced, so a title made of
    it looks empty. The security review suggests replacing the whole format category (Cf) except
    the joiners, instead of keeping a list.
13. Which `Authored` positions are single-line and which multi-line. The proposal: multi-line
    exactly where `x-oc-format` is `md_inert`.
14. Line 1758 says "any U+0000" is `parse.string`. A raw NUL byte is `parse.syntax`, and only a
    `\u0000` escape is `parse.string`.
15. A code-review gate whose evidence is not spooled: `expected_artifact_digest` still binds a diff
    the operator has no pager for (708-713).
16. Whether `sandbox.mailbox` rows carry a badge (4.1's mailbox-message row at 2472).
17. The shape of a closed decision row, and a resolve binding for advisory actions. Today advisory
    actions cannot be sent, which fails closed.
18. **Answered by the design:** the `inbox.resolve` `note` is operator text, sanitised at intake
    like stored `Authored` text. It is at most 2 KiB measured on the sanitised UTF-8 bytes (1.3,
    line 210; recorded on `inbox_resolve_note` in `common.schema.json`). The byte limit after
    sanitising is a check for the host semantic layer, because the schema's `maxLength` counts
    code points before sanitising.
19. May a Wave 1 `code_review` gate offer Snooze? Its actions are now closed to the three
    fixed pairs (`approve`/`mark_reviewed`, `request_changes`, `reject`, 1.3 line 689). The
    locked design item `hi-1` offers Snooze, which the fixtures carry as a gap.

### For the host owners (PRD M coordination, PRD N)

1. The host must serialise with compact separators (`separators=(",", ":")`,
   `ensure_ascii=False`). The 17,655-byte figure and the 990-byte spare on the largest inbox view
   both assume it.
2. Projected fields that no digest covers:
   - Tier A: `status` and `requester_role`.
   - Tier B: `kind`, `status`, `lane_paused`, `source_kind`, `owner_role` and the tags.
   - On a `decision` leaf, `snooze_until`. **Decided 2026-12-01:** the decision leaf's
     `content_digest` now covers `target_addr`, `target_incarnation_id` and `workflow_run_id`
     (WALKTHROUGH 1.3), so the host's `content_digest` for a decision gate must include them.
   - On a code-review leaf, `review_ready`.

   That conflicts with DP-30's self-check, so either extend the digests or accept the
   `item_revision` bump as their cover. The `item_revision` bump covers them only while every write
   path bumps it. The security review recommends putting the three target fields into the decision
   leaf's `content_digest`.
3. The `approval.decide` and `inbox.resolve` result shapes. `approval.decide` returns a status from
   `oc_controller.State` (`approved | rejected | stale | expired`) and `receipt_id`, and
   `inbox.resolve` returns `receipt_id`. Neither is confirmed.
4. Working vocabularies, marked `working` in the schema: sandbox status, grant kind, badge, health
   codes, lane state, event and outcome codes, operation, capability, channel, mailbox status, and
   `advisory`.
5. A format-version-1 approval has no `approvals.list` row. `requested_by` is typed as a role, not a
   principal.
6. `needs_reconcile` is a held-apart reason, and the run view has no field for a paused run's
   reasons.
7. Lists without paging: threads are capped at 4 per sandbox with no truncation flag, and
   `targets.list` and `workflows.list` have no cursor. Tree paging is needed beyond 6 sandboxes in
   one project.
8. Rules the schema cannot express, which the semantic layer must enforce: distinct `choose_option`
   ordinals, each action kind at most once, distinct `action_id` values within an item, a
   decision gate's `action_id` matching the pinned plan's own id-to-kind map (else
   `INVALID_ACTION_FOR_REVISION`), `Addr` and `HostUrl` grammar, the `workflow.start`
   invalidate key equal to `request_id`, the `repo_id` first-character rule on `expected_repo_id`,
   and refusing `-0` (Ajv accepts it).

### Answers from the host-side reciprocal review, pending adoption

These come from the host-side reciprocal review of `c2183a9`. They are recorded here, not yet
applied.

1. **Compact separators:** confirmed. The host spikes already serialise wire frames with
   `separators=(",", ":")` and `ensure_ascii=False`. `oc_controller.Payload.digest()` stays at
   `ensure_ascii=True` for Tier A compatibility.
2. **Uncovered fields:**
   - Put the three decision target fields into `content_digest`.
   - Keep Tier B `status` and `snooze_until` out of digests as lifecycle state.
   - Treat the const tags and the derived `review_ready` as explicit exclusions in the DP-30
     self-check.
   - Tier A `requester_role`: either carry it in the v2 `Payload` body or record it as an
     `indirection`.
3. **Result shapes:** confirmed as implemented. Applied: an optional `replayed` (only `true`) on
   the three command success `data` schemas.
4. **Working vocabularies diverge from the host spikes on `main`:**
   - `stage_kind` lacks `observe`.
   - `effect_code` has the design's 8 Wave 1 codes, while `oc_workflow_schema.py` `ALLOWED_EFFECTS`
     has 13.
   - `trigger_code` lacks 7 of `SECURITY_DELTA_TRIGGERS`.
   - `severity` lacks `low` and `critical`.
   - `source_kind` lacks `supervision_escalation` and `calibration_drift`. That last gap is why
     `hi-3` has no leaf.

   Reconcile these with the PRD M and PRD N owners before wave 2 freezes the vocabularies.
5. **v1 approvals and `requested_by`:**
   - Add a minimal, Deny-only `format_version` 1 row to `approvals.list` if the controller can still
     return v1 records.
   - `requested_by` should carry `{role, id}`, because `START_ALREADY_PENDING` deduplicates per
     principal. Otherwise rename it `requested_by_role`.
6. **Paused runs:** keep `needs_reconcile` as a held-apart reason, and add a `pause_reason` host code
   on `workflow.run`.
7. **Lists:**
   - Add `threads_truncated` (or a total) to sandbox summaries.
   - Reserve optional cursors on `targets.list` and `workflows.list` while the minor version is 0.
   - Check `workspace.tree` paging.
8. **Semantic rules:** every listed rule is a release blocker for wave 1 validation.

### For the Tauri lane

1. The number tokens `-01`, `1.5e`, `1.5e+`, `1.5.2` and `1e5.2` have two defects. `serde_json`
   rejects them while lexing (`parse.syntax`, per the reciprocal review), and TypeScript and Python say
   `parse.number`. They stay out of the shared corpus. A lone surrogate followed by a syntax
   error in a later string is the same kind of case.
2. Compare `fixtures/host/hello-vectors.json` with an independent computation.

### For the owner of `tests/`

1. A Python test that loads `unicode-policy.json` and compares its `reject` copy with
   `has_forbidden_control_or_bidi` in `oc_address.py` over every code point. Today
   `unicode.spec.ts` compares the copy with ranges typed into the spec. They match, but a later
   change to `oc_address.py` would leave that test green.

### For the foundation lane

1. Dev dependencies: `ajv` 8.20.0, `vitest` and `@vitest/coverage-v8`, `typescript`, `tsx` and
   `@types/node`, pinned as in the harness lockfile and reviewed under prd_f.
2. The fixture import lint rule (3.6), and `resolveJsonModule` in the project tsconfig.
3. The fixture server stamps only the response `id` and the event `session.read_session_id`.
4. The client treats `replayed: true` as display only, such as showing the stored result once.
   It never bases an authority or refresh decision on it: it still applies the invalidates, and
   it never suppresses or re-arms a control because of it. A client test should check this.

## Validation is not complete without the semantic layer

Wave 1 validates shape only. `Addr` and `HostUrl` have no schema character rule (`common.schema.json`),
so a `target_addr` holding U+202E passes the schema. No consumer may treat wave 1 validation as
complete until the semantic layer enforces the rules listed under host question 8.

## Exceptions of the schema lint

The operator approved these exceptions, on December 24 and 26, 2026, and no others. Each one names one
exact field or definition and gives a reason; there are no wildcards. The two rows without a place of
their own (the ASCII identifiers and `Authored | Withheld`) are limited by what they match.

| Rule | What | Why |
|---|---|---|
| L1, L4 | `inbox.resolve` `note` | operator text, cleaned at intake, in no digest, key or card |
| L3 | `error_code`, `enabled_op` | fixed vocabularies with their own spelling |
| L4 | `grant.name` | an identifier made by the host |
| L9 | `start_instance_name`, `start_repo_id`, `start_commit_sha` | counted as one byte per character; a test proves that they allow only plain characters |
| L12 | `Authored \| Withheld` | told apart by `placeholder`, for that shape only |
| L2 | six labels: project, quota row, and the metric and sparkline labels of both surfaces | they name a thing, so they have the size of a name |
| L2 | two timeline texts, one for each surface | they describe a step, so they have the size of a detail |
| L1 | `Authored`, `OperatorIdent`, `source` in `common.schema.json` | no other schema uses them yet |

- **When one of the three unused definitions comes into use,** its exception is reviewed again or
  removed. The lint reports an exception that matches nothing as an error, so this cannot be forgotten.
  The schema and its lint never change in one pull request: first the exception is marked as retiring,
  then the schema changes, then the exception is deleted. Removing the definition works the same way.
- **Any further exception** needs the operator's decision before the merge.
- **Approvals stay Deny-only** in the dashboard until the host enforces the expiry that the card shows.
- [ ] Follow-up of its own: a basic view of the approval card with collapsible technical details. Risks,
      cost, access, target and expiry always stay visible.

## Wave 2

- `contract/lint.ts` (L1 to L12), with the closed list of exceptions under
  [Exceptions of the schema lint](#exceptions-of-the-schema-lint).
- Generated validators (Ajv standalone, the vendored `ucs2length`) and the types generator, with
  `--check` modes.
- The conformance corpus (`fixtures/conformance/`), including a depth-17 parse case.
- The semantic-rule layer. Nine semantic-stage negatives wait on it and are reported as pending.
- done: `contract/arming.ts` (DP-45), with its spec: `ARMING_DWELL_MS`, the trusted-activation rule, and the
  restore-without-new-activation rule. The foundation lane wires the DOM events (`keydown`, `keyup`, `pointerdown`,
  `blur`, `click`) and the read cycle to it. It must also listen for `keyup` on `window`, so that a release after
  a blur is seen. **Deviation for the DP-45 owners to confirm (S-P3-1):** DP-45 asks only that the initiating
  `keydown` or `pointerdown` came after the change. The module also requires that the press's own `timeStamp` is at
  or after the moment the view became armed (fresh, visible, the 750 ms dwell met) and that the view was armed when
  it was noted, so a press stamped during the dwell does not fire when the dwell ends, even if it was handled late,
  and the operator starts a new press; an assistive-technology click needs its own timestamp at or after arming. A
  press that began while armed survives a disarm and a fresh read of the same value. Known residual of
  the assistive-technology path, by the spec: repeating `detail 0` clicks with no key event at all are allowed
  from arming. Keys are tracked by `code`, or by `key` where `code` is empty or `Unidentified`. A trusted keydown that names nothing (no `code`, and a `key` that is empty or `Unidentified`) is tracked as one nameless press, judged like an Enter: while it is held an AT click is judged against it, and a repeat of it is refused. A `keyup` with no `code`, and blur, end it; a device that pairs nameless keydowns with named keyups strands it until a blur or a nameless `keyup`, and clicks meanwhile are refused (fail closed). Second accepted
  residual: a `keyup` with an empty or `Unidentified` `code` and `key: 'Enter'` (or `' '`) ends a physical Enter (or
  Space) press, because such a keyup can only be matched by its `key`. It matters only when all three hold: a second
  device sends the code-less keyup, Enter is held across a change, and the platform sets no `repeat` on
  auto-repeat, so the next auto-repeat then counts as a fresh press. It is accepted because closing it would strand
  devices that send named keydowns with code-less keyups (the press would never end). A named `keyup` never ends a
  different named key, and a change or arming moment left undated by a bad clock reading is dated by the next good
  reading.
- Fixture follow-ups:
  - done: each gap declares the operations and paths it may touch (`touches` in `schema-gaps.json`,
    written in `generate/gaps.mjs`). `patch.ts` refuses a step outside them, and also pins values: a
    `map`'s rewrites, a `relabel`'s old and new value (checked as a pair), a `delete`'s dropped value, a
    `truncate`'s length and dropped elements, and the values a `set` or `default` may write;
  - done: `clean.ts` refuses any path under `conformance/`, which is written by hand,
    including through symlinks; its regression tests stay;
  - done: `copy_back.py` requires that its inherited fd 9 is the stage's `.lock` and is the descriptor
    that holds the lock (same device and inode, and a `LOCK_EX|LOCK_NB` that only that descriptor
    passes), so it runs only for the `run.sh` that holds the stage. `run.sh` checks only that fd 9 is the
    same file (`-ef`) before it calls it; that it holds the lock is `copy_back.py`'s check;
  - done: `patch.ts` refuses a `set` or `default` at an array index past the end, and a `delete` of
    an array element, which would leave `null` holes;
  - a separate PENDING pair for `resolve.shape.decision-frame`;
  - done: the `run-pl-03` restart scenario, as the Wave 2 variants `pl-restart-observe-only` (generation
    6) and `pl-restart-twice-observe-only` (generation 9);
  - the approval-twin anchors, once the oracle PR lands.

## Owner decisions pending (semantic-rule stream)

Found while writing the semantic layer and its corpus (`contract/semantic.ts`, `fixtures/conformance/`). None changes the schema
yet.

1. **Approval `pin.target` is typed `Addr` for every kind** (`queries.schema.json`: the `pin` object of the approval head and of
   each inline approval def). The controller's pin target is often not an address, and these are different examples: a
   `config_store_target` (the literal target in `oc_store.py`), or a 64-hex `request_id`. The fixture's `user/docs-lint` is
   a third kind, a workflow id (the config revision's own alias), and no one of the three is an `Addr`. Such a row fails
   `semantic.addr` at its `pin/target`, and a frame that holds one is invalid as a whole, so one row blanks the whole approvals
   list. The fixture `crew/pl-change-review.json` holds two frames with the workflow id. The spec keeps them as a declared gap (`SEMANTIC_GAPS` in `contract-conformance.spec.ts`, which fails the day a frame
   starts to pass) and the corpus keeps the provisional case `semantic.addr.approval_pin_target`.
   **Recommendation:** type `pin.target` per kind, as the leaf unions already do: `Addr` only for the sandbox kinds
   (`sandbox_launch_plan`, `input_lease`), and `HostId` for every other kind. Decision needed from the schema owner (PRD N and
   the controller owner for the list of kinds).
2. **Walkthrough errors, with the corpus following the schema.**
   - V2 lists `FRAME_INVALID (semantic.operator_ident)` for a 64-character `instance_name`, a 65-character `repo_id`, an
     upper-case name, `Repo.Name-1`, U+FF41, U+0661, and a name holding U+202E or U+200B. The schema stops all of them first
     (`maxLength` or the class), so their stage is `schema`. Only `-a` (instance name) and `.a` (repo id) reach
     `semantic.operator_ident.<field>`.
   - V16(a) lists a `base_commit_sha` of 41 or 64 characters as `pattern`, and V16(b) says a 201-byte `task_title` gives
     `too_long`. The 1.3 table gives `maxLength` 40 for the commit and 200 for the title, and a value over `maxLength` is a broken
     form (`FRAME_INVALID`). Those inputs never reach `START_INPUTS_INVALID`; `too_long` is reachable for a title only through
     multi-byte characters (101 U+00E9 are 202 bytes). Either the table's `maxLength` (PRD N allows 40 or 64 for a commit) or
     the V16 rows change; today the corpus follows the schema.
3. **Foundation lane (pending).** A `START_INPUTS_INVALID` reply to any op but `command.workflow.start` is a host fault
   (`semantic.error_op`, needs the op of the request that the reply answers). The client must treat it like any `FRAME_INVALID`
   (F3): blank the view and enable no control. It must not take it for the form refusal of F21. No client code exists yet.
   **The decoder calls `validateFrame(frame, ref, op, schemaStep)`**, the one entry point that runs the schema step and then the rules
   (`checkSemanticAfterSchema` alone is the shape pass and the rules, for a caller that has run the schema itself; it answers
   `semantic.unchecked` for a frame of the wrong shape, a missing `required` property or a leaf outside its `enum` or `const`, but
   does not check the schema's bounds). **The decoder must pass the op of the pending request** to the semantic layer for every error reply (`check(ref, frame, op)`):
   the layer throws `SemanticSchemaError` for an error reply without one, never passes it, because a reply carries no op of its
   own and the rule cannot be applied without it. The same holds for the Python and Rust layers.
   **An error reply that matches no pending request** (an unparseable `id`, a late reply, a duplicate) has no op to pass. The
   decoder drops it, or handles it as `FRAME_INVALID`, before the semantic step; it never reaches `check` without an op. Any throw
   out of `validateFrame` (a `SemanticSchemaError`, or anything else) counts as a rejection of the frame, never as an acceptance
   and never as a crash that leaves the view as it was. There is no decoder in this repository yet, so nothing here wraps
   `validateFrame` in a try and catch; the contract for the wrapper is this note, to be held by the foundation lane's decoder and
   its tests.
