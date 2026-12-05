# Wave 1 Tier B Human Inbox drawer

**Gate 1 draft.** Baseline `6b6b3dfd`. Proposed repository home `docs/prds/spikes/m/WAVE1_TIER_B_DRAWER_GATE1.md`.

## Scope and ownership

In the shared dashboard, the operator opens the Human Inbox, reviews the built-in crew pipeline's commit-pinned `code_review` gate and records a decision. The success case is the Wave 1 finish-line step from passed verification through a recorded Tier B decision and host-confirmed run completion. Include the drawer's safe refusal and recovery states. Workflow start, the Tier A lease and resume, and the workflow run view are inputs to the end-to-end acceptance check and are tracked separately. The synthetic `decision` gate used in contract conformance, Wave 2 advisories and change review, extensions, other dashboard actions, and live routes are outside this slice. [Wave 1 finish line](../../prd_m.md#wave-1-thin-live-slice), [N3 Human Inbox](../../prd_n3.md#1-three-tier-human-inbox-strict-separation-from-oc_controller-approvals), [crew scenarios](ui-contract/fixtures.md#crew-scenarios).

The [reservation index](../../README.md#workstream-reservations) lists N3 drawer implementation as open. **Dashboard design** owns the visual design, including the supplement. **PRD N workflows & supervision** owns the Inbox store, projection, resolution and restart backends. **Shared UI contract** owns `apps/dashboard/src/lib/{contract,fixtures}/`. **Frontend foundation Wave 0** owns scaffolding and the shared typed client. **PRD M coordination** owns the daemon and local worker transport ports. This handoff proposes only the drawer view and its fixture-backed UI tests on the shared interfaces. The paired Wave 1 scheduling edits in M and N are an open Delivery planning item in the index. Leave the reservation and review checkboxes to their existing process.

## Frontend walkthrough

Use the locked Human Inbox header, rounded blue tray and drawer, and its in-place wide and narrow behavior. Keep the thread selection and preserve keyboard focus through opening, updates and closing. Put host action labels, status and review facts in trusted chrome. Render authored title, summary and evidence in the shared inert text well. Mark the drawer and pager `data-agent-hidden` and exclude them from the UI SDK registry. Reuse the contract's must-display fields, reading-time rules and error mapping and the locked design's component tokens and accessibility behavior. Any visual state or interactive primitive that needs a design decision goes to Dashboard design. [Locked reference](dashboard-design/README.md), [design components and trust vocabulary](dashboard-design/DESIGN.md#trust-vocabulary), [decision binding](ui-contract/WALKTHROUGH.md#43-command-binding-to-what-the-operator-saw).

```text
Open drawer:
    Read header count and inbox.list through the shared client.
    On selection use the host item_id for a keyed inbox.get.
    Render verified host facts, material fields, and authored text in their own components.
    Keep resolve disabled until the bound detail is fresh, the op is enabled and
    an action is offered by that detail. Use only its typed action descriptor.
    Use the shared visible dwell and trusted-activation rules for Resolve.

Show paged evidence:
    Only the visible pager's own trusted pointer or key activation fetches its page
    for this item, revision and artifact digest. Count each page once its current reply
    is published and its rendered evidence is in a visible document and intersects
    the viewport. Keep the approving action disabled until every page meets that
    condition and the final page accumulates 750 ms of visible dwell.
    Render the host's too-large status and its remaining actions. An anomaly
    offers only a projected Reject or the recovery line. A closed item has no actions.

Record decision:
    Submit from the still-current displayed view through the typed command client.
    Reuse its session fence, idempotency, shape-specific binding and armed-view checks.
    While the outcome is pending hold off duplicate submission.
    Process validated response invalidations through the shared client. Read back the
    item, header and run from the host before presenting their changed states.
    A receipt ID is a command result. Run completion comes from a fresh run projection.

Recover:
    On a concerning invalidate, stream reset or link bump disarm until a qualifying
    post-event read is published. Use the shared ticket and sequence fence.
    A changed revision, pin state or covering digest requires a fresh trusted activation
    and visible dwell. An unchanged binding can regain arming after a qualifying read.
    Drop held pages and coverage on the applicable invalidate, reset or link bump.
    Fetch pages again only from trusted pager input. Session retirement clears the
    view and previous authority. A late reply cannot republish it.
    On stale or changed-target refusal, show the host message and reread. Use an
    existing fresh trusted status for the same run, if available, or the validated
    RUN_PAUSED response for pause recovery. The awakeable's lane_paused flag and
    the offered actions do not determine the run status. On STORE_DEGRADED follow
    the client's recovery state; keep registry writes disabled. Resume and recovery
    use the separate attended host path.
    For an eligible ambiguous transport outcome, retry with the same key and body
    only within the client budget and while daemon incarnation and session generation
    still match. Once the client returns terminal OUTCOME_UNKNOWN, stop command retries,
    refetch, and keep the control disabled until a fresh read enables the action and
    the operator activates it again through trusted input. A rejected or invalid
    response creates no local receipt.
```

The list selects an item but supplies no command authority. The normal command echoes the item ID, displayed revision and content digest, `gate_kind: code_review`, `pin_state: normal`, the displayed lane sequence and all six pin fields in `resolve.ok`: `expected_repo_id`, `expected_base_commit_sha`, `expected_commit_sha`, `expected_tree_oid`, `expected_artifact_digest` and `review_pin_v2_sha256`. An anomaly Reject echoes only the item ID, displayed revision and projected anomaly digest, `gate_kind: code_review` and `pin_state: anomaly`, as in `reject.pin-anomaly.ok`. Its binding omits the lane sequence and all six pins. A closed item produces neither a binding nor a command. The 750 ms constant lives in the [shared arming rule](../../../../apps/dashboard/src/lib/contract/arming.ts). The host is responsible for authority, live pin and awakeable checks, the page-fetch ledger and atomic application. The UI is responsible for visible evidence, trusted activation and freshness before dispatch. [Shared client](ui-contract/WALKTHROUGH.md#17-client-shape-for-the-foundation-lane), [writes and evidence](ui-contract/WALKTHROUGH.md#13-commands-writes), [failure and recovery](ui-contract/WALKTHROUGH.md#44-failure-and-recovery-catalogue), [host failure and verification matrix](../n/WAVE1_GATE1_WALKTHROUGH.md#53-failure--recovery-paths).

## Acceptance evidence

Use the merged [crew fixtures](../../../../apps/dashboard/src/lib/fixtures/crew) and [resolve pairs](../../../../apps/dashboard/src/lib/fixtures/commands/resolve.pairs.json) from the shared fixture transport. For authored-content coverage, exercise the shared inert text well or reuse authored payload from the [hostile fixture](../../../../apps/dashboard/src/lib/fixtures/hostile/inbox.hostile.json) in a test-local code-review specimen. The advisory item itself is outside this slice. Record the candidate SHA, case, shell or browser, visible state, request and response observations, and resulting readback without logging credentials or raw operator notes.

| Case | What the candidate must show |
| --- | --- |
| Positive | Follow `pl-gate-open` → `resolve.ok` → `pl-completed`. One trusted action on the pinned item sends its projected ID (`approve` for kind `mark_reviewed` in this fixture). Assert the command echoes the displayed lane sequence and all six pins in the normal binding above. Replayed delivery has one effect. Expect a receipt ID and invalidation of this Inbox item, its run and header. The next projections show the item resolved, the open count reduced and the run completed, with the lane lease released in host readback. |
| Verification failure, stale target and closed item | `pl-verify-failed` shows no pending crew gate. With `pl-gate-revised`, `pl-gate-expired` and `pl-gate-superseded`, show the applicable stale or closed state. Assert zero binding and zero dispatch on closed items. A late or held press cannot submit against the replacement card. Use `pl-gate-target-changed` for the scripted C1/C2 fixture response. The real live-workspace HEAD comparison starts in Wave 2+. A stale or changed binding refused by the host yields no receipt and no progress. A newly published, changed detail needs a new eligible activation after the visible dwell. |
| Evidence visibility and limits | With `pl-gate-evidence-spooled` and the evidence-viewed success and refusal pairs, assert that a fetched offscreen page and a discarded reply contribute zero viewing coverage. An instant press on the final page and a press just before 750 ms of visible dwell cannot resolve. At 750 ms the action can accept a fresh eligible activation once all pages have been visible. Hidden time contributes zero dwell. Both too-large cases, including the 17-page case, omit pager and approving control and keep the projected non-approving actions. |
| Pager isolation and reset | Apply contract V12(4) in both engines. Assert `data-agent-hidden` on the pager root directly in the DOM. Separately assert no pager entry in SDK `snapshot()` and `query()`, and zero fetches from SDK `act` even with the pager registered and unhidden through the test-only seam. SDK navigation and scripted scroll or click have zero `inbox.artifact` requests and zero coverage changes, including after a trusted click elsewhere. Assert an agent continuation's artifact call is refused before transport, with a trusted pager activation as the one-page positive control. After revision invalidation with the same digest, reset or link bump, assert coverage is dropped and no page is fetched again until trusted pager input. A stale-page refusal leaves that page unfetched and requests the keyed detail again. |
| Pin anomaly and authored content | For `pl-gate-pin-anomaly` use `reject.pin-anomaly.ok` to assert the anomaly binding above and its projected Reject. The `-norun` and `-noplan` variants show the recovery line with no dispatch. Authored text stays inert and cannot impersonate host chrome or controls. |
| Failure and recovery | `pl-gate-run-paused` still projects offered actions. Exercise pause through the fresh trusted same-run status if available, and the `resolve.RUN_PAUSED` refusal with the gate still pending. Verify an ordinary open gate can have `lane_paused` too. Use Step 5 test-local transport faults attached to `pl-gate-open` for `STORE_DEGRADED` and a lost response that reaches `OUTCOME_UNKNOWN`. `pl-restart-degraded` supplies restart context with an empty Inbox. Assert that a pre-reset reply cannot re-arm and that a read below the pending sequence keeps controls disabled. Definitive refusals leave receipt and awakeable unchanged. For a lost response, assert only bounded same-key, same-body retries while daemon incarnation and session generation match. After terminal `OUTCOME_UNKNOWN`, assert zero further command sends for that attempt, a refetch, and the control stays disabled pending a fresh read and new trusted activation. Verify the eventual state by readback. Reread the gate under the current session after attended recovery. |

Use the [frontend test pyramid](../../prd_m3a3.md#test-pyramid) and [contract verification matrix](ui-contract/WALKTHROUGH.md#45-how-tests-verify-each-item) for controlled-clock logic tests, browser Storybook states and accessibility, and keyboard and pointer end-to-end tests in Chromium and WebKit. Exercise early action and the before/after re-arm boundary without forced clicks or fixed waits. Compare both themes and 320 px behavior with the locked reference. These fixture checks establish client behavior. For actual authority, repeat the positive path and a refusal/recovery path against a scratch synthetic crew run through the qualified shell and real host adapter. For the Wave 1 host refusal use a stale displayed revision or the staged-evidence mismatch represented by `resolve.TARGET_CHANGED.spool`. Read the host receipt for the accepted item, revision, digest and commit, the matching awakeable consumption and final run state, and verify a definitive refusal adds neither receipt nor consumption. The command response carries a receipt ID, so the bound values need readback from the host audit or registry. Existing host references are the [Wave 1C adapter and atomic refusal tests](../../../../tests/test_oc_workflow_wave1c.py) and [Inbox fence, evidence and degradation tests](../../../../tests/test_oc_workflow_inbox.py). Coordinate that acceptance with the host owners.

## Prerequisites and review

Presentational work waits for shared frontend qualification and Wave 0 Step 4. Anything reading data or dispatching a command waits for the Step 5 typed client and reviewed contract integration. Wave 0's networked steps use the operator-selected registries-only relay path. Actual host acceptance additionally needs the agreed daemon and local worker ports, the application-facing host contract operations and the qualified shell (Tauri if qualified, otherwise qualified authenticated loopback). The end-to-end finish line also needs the Tier A lease and the workflow views. [Wave order](../../prd_m.md#delivery-order), [shared frontend qualification](../../prd_m3a3.md#shared-frontend-qualification), [shell decision](../../prd_m.md#control-plane-decision).

Send this bounded walkthrough for Gate 1 security and general review before implementation. Review any open implementation choice with the relevant owner. Gate 2 needs both reviews on the eventual exact code revision and its evidence. Product Human review remains with the operator. [Implementation review gates](../../README.md#implementation-review-gates).
