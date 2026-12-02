# Fixtures: scenarios, pairs and hostile strings

Parent: [Shared UI contract walkthrough](WALKTHROUGH.md),
[3.4](WALKTHROUGH.md#34-new-synthetic-scenarios-world-crew-origin-m36-new) and
[3.5](WALKTHROUGH.md#35-hostile-strings). These are the reference tables for the `crew` world
scenarios and for the hostile-string catalogue. Rules, wrapper, clock and exclusion are in
[section 3](WALKTHROUGH.md#3-fixture-inventory-and-hostile-strings); the merge table is
[merge-map.md](merge-map.md). Each table row is a fixture file or case in
`apps/dashboard/src/lib/fixtures/`.

## Crew scenarios

Wave 1 rows (W1) are the first slice, Wave 2 rows (W2) widen it.

| Scenario | `now` | State | Feeds |
|---|---|---|---|
| `pl-idle` (W1) | 15:30:00 | list shows `builtin/prd-delivery-pipeline` (Wave 2 adds `user/docs-lint`); no run; no sandboxes | list; empty runs |
| `pl-lease-pending` (W1) | 15:32:00 | `apr-pl-01` rev 1 pending (bound fields include `requested_by` and the five `inputs`: `crew-ship-01`, `oc-sandbox`, `0123456789abcdef0123456789abcdef01234567`, `Ship Wave 1 gate`, and a multi-line brief with LF, TAB, a backtick, `"`, a backslash, a ZWJ emoji and an astral character; the digest vector of V16(d)), created 15:30:05, card expires 16:00:00; no `workflow_runs` row, the `run_id` only in the proposal; the start's response is `{request_id: "apr-pl-01", workflow_plan_digest, invalidates: [{topic: "approvals", key: "apr-pl-01"}]}`; a second `workflow.start` with the same fields gets `START_ALREADY_PENDING`, so does one with the same `instance_name` and a brief one byte different, and one with `instance_name` `crew-ship-02` (otherwise the same) does not | Tier A lease card |
| `pl-decision-open` (W1, synthetic) | 15:36:00 | a **synthetic contract fixture**: no Wave 1 builtin posts a decision gate. `run-pl-06` of the fixture-server-only `fixture/choose-review-order` (running, first lease generation 1) posted `hi-pl-03` at 15:35:50 from its `choose_review_order` stage: rev 1 pending, `gate_kind: decision`, `kind: human_gate_async`, `source_kind: host_workflow_engine`, posted from a `human_gate_async` state with `require_commit_pin = false` (a builtin question with two `choose_option` actions), `lane_paused: 1`, no pins. Variant `pl-decision-open-reject` (the same scenario with another action set, not a new one): as `pl-decision-open`, but the question's actions are `choose_option` ordinal 1, `choose_option` ordinal 2 and `reject`; it proves the shape rule does not depend on the action set. No other scenario follows it | decision gate |
| `pl-ship-running` (W1) | 15:40:00 | `run-pl-01` `running`, lease `active`, generation 1, approved 15:33:10, ship lane `implementing`, last change 15:38:45 | run view; fleet rows |
| `pl-verify-running` (W1) | 15:52:00 | second round: the first `safe_run` failed 15:43:00 and sent the lane back once; lane done 15:49:30; `safe_run` job `sr-pl-01` started 15:49:35 | run mid-step |
| `pl-verify-failed` (W1) | 15:55:00 | the retry is spent: exit 1 at 15:53:10; `failed`, outcome `verification_failed` | states sheet "Error" |
| `pl-gate-open` (W1) | 15:58:00 | exit 0 at 15:53:10; lane `awaiting_human`; `hi-pl-01` rev 1, posted 15:53:12, pins repo `repo-pl-01`, base `B0`, commit `C1`, a tree, the staged artifact digest and the review pin digest, `lane_key` `ship`, `step_id` `ship.s3`, `expected_lane_seq` 3, the run's spec and plan digests | Human Inbox drawer |
| `pl-gate-evidence-spooled` (W1) | 15:58:00 | as above, sandbox evidence over the in-card bound; the approving action stays disabled until every page is fetched | evidence viewed (1.3) |
| `pl-gate-too-large` (W1) | 15:58:00 | as `pl-gate-open`, `evidence_artifact` `size_bytes` 300000, `page_bytes` 16384, `total_pages` 19, `content_too_large: true`; actions `request_changes` and `reject` only | no pager, no approving control |
| `pl-gate-too-large-17` (W1) | 15:58:00 | as `pl-gate-open`, `size_bytes` 262131 (87377 characters of 3 bytes), `total_pages` 17, `content_too_large: true`; actions as above | a size under 256 KiB that is still too large |
| `pl-gate-run-paused` (W1) | 15:58:00 | as `pl-gate-open`; the daemon restarted 15:57:00 (epoch `E2`); `run-pl-01` `paused` (generation 1); `apr-pl-06`, a `workflow_resume_batch` bound to `E2`, is pending and reserves generation 2 for `run-pl-01` | `RUN_PAUSED` |
| `pl-gate-pin-anomaly` (W1) | 15:58:00 | as `pl-gate-open` but `pin_state: "anomaly"` (the pins and pin inputs absent), `pin_verified: false`, `pin_anomaly: true`, `anomaly_reason: review_pin_mismatch`, `review_ready: false`. Variant `pl-gate-pin-anomaly-badid` (the same scenario with other stored data, not a new one): the stored `repo_id` is `Repo\u202eA`, so `anomaly_reason: malformed_pin_input`; variant `pl-gate-pin-anomaly-norun`: no `workflow_runs` row, so `anomaly_reason: workflow_run_missing` and `actions: []` (recovery line only); variant `pl-gate-pin-anomaly-noplan`: pinned plan snapshot fails integrity check (and sub-variant where a pre-6.6 plan loads without declaring `reject`/`gate_reject` on the step's gate state), so `actions: []` (recovery line only); `actions[]` is derived identically by projection and resolve from the step-one item row's run through `pin_state` and the gate state named by `workflow_steps.state_name` for `(item.workflow_run_id, item.step_id)` (a missing step row or malformed `step_id` gives `[]`); the other seven reasons are data variants in the V7 corpus | no approving action; `reject` alone only when the pinned plan loads, passes integrity and the step's gate state declares `reject` + `gate_reject`, else `actions: []` with recovery line |
| `pl-gate-revised` (W1) | 16:01:00 | host appended a note at 16:00:10: `hi-pl-01` rev 2, new `content_digest` | stale tab |
| `pl-gate-target-changed` (W1) | 16:06:00 | agent pushed `C2` at 16:02:00; item unchanged (rev 1, pins `C1`) | `TARGET_CHANGED` |
| `pl-gate-superseded` (W1) | 16:06:00 | lease revoked 16:04:20; run `revoked`; `hi-pl-01` status `superseded` (projects the `closed` leaf: `pin_state: "closed"`, `pin_verified: false`, `pin_anomaly: false`, no pins or pin inputs, no tamper warning, `actions: []`) | states sheet "Revoked" |
| `pl-completed` (W1) | 16:10:00 | gate resolved 16:08:30 (rev 1, `C1`); run `completed` 16:08:31; lane lease released; receipt | run done |
| restart set | see (d) | 15:42:30 to 15:50:00 | resume card |
| `pl-lease-pending-o` (W2) | 15:32:00 | `-o`-launched run, `apr-pl-01` clamped to a `SubtreeBudget` | owner label |
| `pl-gate-open-advisory` (W2) | 15:58:00 | adds `hi-pl-02` and an overlay surface | T8, overlays |
| `pl-change-review` (W2) | 16:20:00 | see (e) | change review |

## Resolve and decision pairs

| Pair | Setup | Result |
|---|---|---|
| `resolve.ok` | `pl-gate-open`, rev 1, `mark_reviewed`, `C1` pins | ok, receipt with verified revision, digest, sha |
| `.STALE_ITEM_REVISION` | displayed rev 1 in `pl-gate-revised` | error |
| `.INVALID_ACTION_FOR_REVISION` | `action_id` not in the displayed revision | error |
| `.STEP_SUPERSEDED` | `expected_lane_seq` behind the lane | error |
| `.AWAKEABLE_EXPIRED` | awakeable past `expires_at` | error |
| `.TARGET_CHANGED` | `pl-gate-target-changed`, `C1` against live `C2`; and a staged spool with one byte changed | error |
| `.EVIDENCE_NOT_VIEWED` | `pl-gate-evidence-spooled`, `mark_reviewed` before every page was fetched | error |
| `resolve.evidence-viewed.ok` | the same, after every page was fetched | ok |
| `.CONTENT_TOO_LARGE_NO_APPROVE` | `pl-gate-too-large`, `mark_reviewed`; and `inbox.artifact` on the same item | error, no ledger write |
| `.CONTENT_TOO_LARGE_NO_APPROVE.17` | `pl-gate-too-large-17`, `mark_reviewed` | error |
| `.RUN_PAUSED` | `pl-gate-run-paused`, `mark_reviewed` | error, awakeable unconsumed |
| `reject.ok` | `pl-gate-open`, rev 1, `reject`, no page fetched | ok, receipt |
| `reject.too-large.ok` | `pl-gate-too-large`, `reject` | ok, receipt |
| `reject.pin-anomaly.ok` | `pl-gate-pin-anomaly`, `reject`, the revision, projected anomaly-leaf digest (`oc-n3-inbox-anomaly-leaf-v1:`) and `pin_state: "anomaly"` | ok (`PENDING(prdn-item-authority-columns)`), receipt carrying the live row's pin values as `observed_*` and `pin_anomaly: true` (with run/lane/step/`expected_lane_seq` taken from the origin-bound awakeable), settled atomically via `consume_gate_in_tx` (`gate_reject` -> `terminal_reject` -> run status `'cancelled'`) after all PR #183 §3.6 ruling 6.7/6.8 checks pass; `pin_state` reads `actions_json` only as opaque bytes for stored digest recomputation, never for action authorization |
| `.actions-tampered.normal-tag` | `pl-gate-open` with an `actions_json`-only tamper (so `pin_state` recomputing stored `content_digest` sets `pin_state: "anomaly"` with `review_pin_mismatch`, or `malformed_item_metadata` if bytes no longer parse), a `normal`-tagged click (`mark_reviewed`, `request_changes` or `reject`), and an `anomaly`-tagged `mark_reviewed` or `request_changes` | `TARGET_CHANGED` at section 1's tag match for the `normal`-tagged click, and `INVALID_ACTION_FOR_REVISION` at the stateless action-kind check for `anomaly`-tagged `mark_reviewed` or `request_changes` (`PENDING(prdn-item-authority-columns)`), zero awakeable consumption, zero row mutation, no pause test (`status`), no awakeable, lane or lease read |
| `reject.actions-tampered.ok` | `pl-gate-open` with that same `actions_json`-only tamper (`pin_state: "anomaly"`, `review_pin_mismatch`, or `malformed_item_metadata` if unparseable), `reject` with the matching `anomaly` binding | ok (`PENDING(prdn-item-authority-columns)`): projector displays no action from `actions_json` and offers `reject` alone from the pinned plan snapshot (`workflow_spec_snapshots`; PR #183 §3.6 ruling 6.6 requires `reject` + `gate_reject` -> `terminal_reject` on every `human_gate_async` `code_review` gate); `reject` passes all 6.7/6.8 checks and settles run to `'cancelled'` |
| `.pin-anomaly.approve` | `pl-gate-pin-anomaly` and `pl-gate-pin-anomaly-norun`, `approve` (the stored `mark_reviewed` id) with the matching tag; and `choose_option` | `INVALID_ACTION_FOR_REVISION` (`PENDING(prdn-item-authority-columns)`), zero receipt, nothing consumed, no `workflow_runs` column read outside the `pin_state` lookup (1.3), zero `actions_json` reads after `pin_state` (stateless action-kind check), no pause test (`status`), no awakeable, lane or lease read, no row mutated |
| `.pin-anomaly.request-changes` | `pl-gate-pin-anomaly` and `pl-gate-pin-anomaly-norun`, `request_changes` with the matching tag | `INVALID_ACTION_FOR_REVISION` (`PENDING(prdn-item-authority-columns)`), zero receipt, nothing consumed, no `workflow_runs` column read outside the `pin_state` lookup (1.3), zero `actions_json` reads after `pin_state` (stateless action-kind check), no pause test (`status`), no awakeable, lane or lease read, no row mutated |
| `.pin-anomaly.lane-moved` | `pl-gate-pin-anomaly`, the item left pending and its awakeable missing, invalidated, consumed, or expired, `reject` | `UNAUTHORIZED` when awakeable is missing (6.7 row 1), `STEP_SUPERSEDED` when consumed or invalidated (row 2), `AWAKEABLE_EXPIRED` when expired (row 3) (`PENDING(prdn-item-authority-columns)`), zero mutation, nothing consumed |
| `.pin-anomaly.origin-mismatch` | `pl-gate-pin-anomaly` with `awakeable_ref` swapped to another run's live awakeable (via PR #183 `5217b95` temporary-consumed-awakeable swap under `PRAGMA foreign_keys = ON`), `reject` | `UNAUTHORIZED` at 6.7 row 1 (`workflow_awakeables.item_id != item.item_id`; `PENDING(prdn-item-authority-columns)`), both items, both awakeables and both runs byte-identical |
| `.awakeable.host-internal` | `pl-gate-open` whose awakeable has `allowed_resolver_role = 'HOST_INTERNAL'`, operator `mark_reviewed` and `reject` | `UNAUTHORIZED` in section 1 (unconditional, not `PENDING`; on a Wave 1B store with no Wave 1C columns through the dashboard host's own interim section 1 alongside valid normal positives `resolve.ok` and `reject.ok`; Wave 1B's own `resolve_item` returns `STEP_SUPERSEDED`, or `RUN_PAUSED` first on a paused run, and hashes the spool first), zero step 3, nothing consumed, zero row mutation |
| `.awakeable.missing` | `pl-gate-open` with no matching awakeable row, operator `mark_reviewed` and `reject` | `UNAUTHORIZED` in section 1 (unconditional, not `PENDING`; on a Wave 1B store through the dashboard host's own interim section 1, not Wave 1B's `resolve_item`), zero step 3, nothing consumed, zero row mutation |
| `.normal.order-before-paused` | `pl-gate-run-paused` at the live revision paired with an earlier ruling 6.7 refusal: missing/`HOST_INTERNAL`/origin-mismatched/`audience_role`-mismatched/`aw.run_id != item.workflow_run_id` (pointing `aw.run_id` at a second run also `paused` by the same restart) awakeable (row 1), consumed or invalidated awakeable with `consumed_at_us` or `invalidated_at_us` written directly and the item left `open` at its live revision (row 2), or expired awakeable (row 3) for normal `mark_reviewed` and `reject` (the Wave 1C `decision`-gate row-4 missing-run case on `pl-decision-open` sits in V7's ten-row refusal matrix with a broken snapshot and `PRAGMA foreign_keys` restored before resolve) | returns the earlier row's refusal code (`UNAUTHORIZED`, `STEP_SUPERSEDED`, `AWAKEABLE_EXPIRED`), never `RUN_PAUSED`, skips step 3 (zero spool hash, zero `safe_run`), zero row mutation (unconditional for Wave 1B interim missing/`HOST_INTERNAL`/invalidated/expired sub-cases through the dashboard host's interim section 1; `PENDING(prdn-item-authority-columns)` for Wave 1C origin-mismatch, `audience_role`-mismatch and paused-second-run `aw.run_id` mismatch sub-cases) |
| `.audience-role.mismatch` | `pl-gate-open` (normal `mark_reviewed` and `reject`) and `pl-gate-pin-anomaly` (anomaly `reject`) where `item.audience_role` disagrees with `workflow_awakeables.allowed_resolver_role` under the 6.1 map | `UNAUTHORIZED` at 6.7/6.8 row 1 (`PENDING(prdn-item-authority-columns)`), zero step 3, nothing consumed, zero row mutation |
| `.gate-kind.downgrade` | (a) `pl-gate-open` with `gate_kind` rewritten to `decision` while pin columns remain non-NULL (fixture uses `PRAGMA ignore_check_constraints = ON` and trigger drop/restore); (b) same with all seven pin columns cleared; `decision`-shaped `approve` | (a) unprojectable (`inbox.get` `UNAUTHORIZED`, `inbox.list` counts in `inbox_unprojectable`), resolve `UNAUTHORIZED` at shape match; (b) refused `TARGET_CHANGED` at apply by the 6.8 plan-derived `gate_kind` check (and approving action on a `require_commit_pin` state refused `TARGET_CHANGED` without a same-tx verified `GateSnapshotPin`) (`PENDING(prdn-item-authority-columns)`), nothing consumed, zero row mutation |
| `.pin-anomaly.norun` | `pl-gate-pin-anomaly-norun` (no `workflow_runs` row; `inbox.get` carries `actions: []` and recovery line), `reject` with the projected anomaly binding | `STEP_SUPERSEDED` at 6.7 row 4 (`PENDING(prdn-item-authority-columns)`), atomic rollback with zero row mutation (also wins when snapshot is broken); recovery is attended CLI revoke |
| `.pin-anomaly.noplan` | `pl-gate-pin-anomaly-noplan` (a) pinned plan snapshot fails `require_snapshot_integrity`; (b) pre-6.6 plan loads without declaring `reject`/`gate_reject`; in both `inbox.get` carries `actions: []` and recovery line, `reject` with the projected anomaly binding | (a) `INTERNAL` (engine `SNAPSHOT_INTEGRITY_FAILED`, 6.7 row 9); (b) `INVALID_ACTION_FOR_REVISION` (row 10) (`PENDING(prdn-item-authority-columns)`), atomic rollback with zero row mutation; recovery is attended CLI revoke |
| `reject.pin-anomaly-badid.ok` | `pl-gate-pin-anomaly-badid`, `reject`, the same binding | ok (`PENDING(prdn-item-authority-columns)`), receipt as above; the bad `repo_id` is only the `observed_*` row value, in no frame, and the run settles atomically via `consume_gate_in_tx` (`'cancelled'`) after all 6.7/6.8 checks pass |
| `.pin-anomaly.nine-pin-frame` | `pl-gate-pin-anomaly`, `reject` with the six pins in the frame, tagged `anomaly` | `FRAME_INVALID`, zero receipt |
| `.pin-anomaly.tag-mismatch` | `pl-gate-pin-anomaly`, `pl-gate-pin-anomaly-norun`, `pl-gate-pin-anomaly-badid` and `pl-gate-pin-anomaly-noplan`, `reject` with a frame tagged `normal` and the six pins | `TARGET_CHANGED` from the first section (`PENDING(prdn-item-authority-columns)`), nothing consumed, no row mutated, no `workflow_runs` column read outside the `pin_state` lookup (1.3), zero `actions_json` reads after `pin_state`, no pause test (`status`), no awakeable, lane or lease read, no spool hashed, no `safe_run`, and no `RUN_PAUSED` or `STEP_SUPERSEDED` for `-norun` |
| `.shape.decision-frame` | `pl-gate-pin-anomaly`, `pl-gate-pin-anomaly-norun`, `pl-gate-open` and `pl-gate-run-paused`, `reject` in a `decision`-shaped frame (the common three, no `pin_state`); and a `code_review` frame tagged `normal` against `pl-decision-open` | `TARGET_CHANGED` from the first section (interim `decision`-shaped frame against `pl-gate-open` is unconditional with zero `workflow_runs` and zero `workflow_spec_snapshots` reads; Wave 1C `gate_kind`-column and `pl-decision-open` outcomes and zero `workflow_runs` / zero `actions_json` reads before `pin_state` carry `PENDING(prdn-item-authority-columns)`; never silently derived from `workflow_runs`), no pause test (`status`), no awakeable, lane or lease read, no row mutated, nothing consumed, no spool hashed, no `safe_run`, and no `RUN_PAUSED` (`pl-gate-run-paused`) or `STEP_SUPERSEDED` (`-norun`) |
| `.shape.anomaly-tag-on-decision` | `pl-decision-open`, `reject` and `mark_reviewed` in a frame tagged `anomaly` with the revision and digest: at the live revision, at revision 1 against the revised `hi-pl-03` of `decision.STALE_ITEM_REVISION`, and against its variant `pl-decision-open-reject` | `TARGET_CHANGED` from the first section in every variant (gate-kind mismatch functional outcome, zero `workflow_runs` reads and zero `actions_json` reads all `PENDING(prdn-item-authority-columns)`; never silently derived from `workflow_runs`), never `INVALID_ACTION_FOR_REVISION` or `STALE_ITEM_REVISION`; no pause test (`status`), no awakeable, lane or lease read, no row mutated, nothing consumed, zero receipt |
| `.shape.missing-item` | a `decision`-shaped frame, a `normal`-tagged frame and an `anomaly`-tagged `reject` and `mark_reviewed` for an unknown `item_id`, and for a deleted one | `UNAUTHORIZED` in each case (the same code whether or not the item exists), never `TARGET_CHANGED`, `STEP_SUPERSEDED` or `INVALID_ACTION_FOR_REVISION`; zero `workflow_runs` reads and zero `actions_json` reads (unconditional, not `PENDING`), no row mutated, zero receipt, nothing consumed |
| `.shape.o-operator-only` | an `-o` principal's frames of every shape, tag and action kind against an operator-only gate (and against an unknown `item_id`) | `UNAUTHORIZED` in each case (the same code whether or not the item exists), never `TARGET_CHANGED`, `STEP_SUPERSEDED` or `INVALID_ACTION_FOR_REVISION`; in the interim, principal-level refusal before any `review_items`, `workflow_runs` or `actions_json` read (unconditional); per-item authority on `review_items.audience_role` alone (`operator_only | host_internal`, mapped 1:1 from uppercase `allowed_resolver_role`, failing closed if missing, null or unknown) with zero `workflow_runs` and zero `actions_json` reads (`PENDING(prdn-item-authority-columns)`), no row mutated, zero receipt, nothing consumed |
| `.shape.tag-forged` | `pl-gate-open` (a normal row), `reject` and then `mark_reviewed`, each with the revision, digest and `pin_state: "anomaly"` | `TARGET_CHANGED` from the first section for both (`PENDING(prdn-item-authority-columns)`), after the `pin_state` lookup (1.3) and before the kind check; no `workflow_runs` column read outside the `pin_state` lookup, zero `actions_json` reads after `pin_state`, no pause test (`status`), no awakeable, lane or lease read, no row mutated, nothing consumed, no spool hashed |
| `decision.ok` | `pl-decision-open`, `choose_option` ordinal 2, no pins | ok, receipt (`PENDING(prdn-item-authority-columns)`) |
| `decision.STALE_ITEM_REVISION` | rev 1 displayed against a revised `hi-pl-03` | error (`PENDING(prdn-item-authority-columns)`) |

## Start pairs

| Pair | Setup | Result |
|---|---|---|
| `start.ok` | `pl-idle`, the `pl-lease-pending` inputs | `{request_id: "apr-pl-01", workflow_plan_digest, invalidates: [{topic: "approvals", key: "apr-pl-01"}]}`; `pl-lease-pending` |
| `.replay-same-key` | same key, same body | the stored result with `replayed: true` |
| `.start-again` | same fields, new key | `START_ALREADY_PENDING` |
| `.other-name` | `instance_name` `crew-ship-02`, otherwise the same, new key | ok, a second card (another digest) |
| `.same-name-other-brief` | `instance_name` `crew-ship-01`, one byte of the brief changed, new key | `START_ALREADY_PENDING` |
| `.same-name-after-decided` | as above after `apr-pl-01` is decided or expired | ok |
| `.sixth-field`, `.missing-field`, `.over-maxlength` | structural | `FRAME_INVALID` |
| `.bidi-title`, `.cr-brief` | G16 | `START_INPUTS_INVALID` `forbidden_char`, nothing stored |
| `.nbsp-title` | five U+00A0 | `START_INPUTS_INVALID` `blank` |
| `.brief-too-long` | 8,193 bytes | `START_INPUTS_INVALID` `too_long` |
| `.bad-name` | `a_b` | `START_INPUTS_INVALID` `pattern` |
| `.frame-too-large` | 20,481 bytes | `FRAME_TOO_LARGE` |
| `.name-in-use` | an active run holds the name | `START_ALREADY_PENDING` |
| `.stale-plan` | other `workflow_plan_digest` | `DIGEST_MISMATCH` |
| `.at-capacity` | 16 active runs | `CAPACITY_EXCEEDED` |

## Approval twins

`approval-twins.spec.ts` builds one twin per oracle path of each Tier A kind from its base fixture
(V12). These hand-written anchors are what fails on the old design. Kinds whose body is not yet
covered by `Payload.digest()` (DP-47) have only the head anchors.

| Kind | Anchor twins (each changes only the named field) | Expected |
|---|---|---|
| head, every kind | `pin.revision` and `pin.target` (last character, `alias` unchanged), `alias` (target unchanged), `scope`, `capability`, `intent`, `operation`, `subject.job_incarnation`, `expires_at_ms` by one second | cards differ; digests differ |
| `sandbox_launch_plan` | `plan_digest`; one `security_delta` parameter (an endpoint URL, last character); the endpoint host replaced by a homograph (a Cyrillic letter for a Latin one, canonicalised to its `xn--` form) | cards differ; the homograph renders as punycode |
| `paid_fallback_grant` | `target_api_route_id`; the credential id; `max_spend_microusd` by one; one entry added to `allowed_models`; the grant's `expires_at_ms` | cards differ |
| `workflow_run_lease` | `requested_by`; `inputs` (one byte of `task_brief_md`: a card comparison, not a second start); `spec_digest`; `route_kind`; `target_scope`; one `allowed_orchestrator_signals` entry; one `reachable_effects` entry; one `lane_caps` value; one cap by one; the lease's `expires_at_ms` | cards differ |
| `calibration_replay_grant` | `candidate_rubric_digest`; one `choices` item; `sample_scope`; the disclosure policy | cards differ |
| `config_propose_revision` | `after_sha256`; one trigger code; the proposer role | cards differ |
| `input_lease` | `connection_id`; `surface_kind`; `target_addr` | cards differ |
| `workflow_resume_batch` | one run's `instance_name`; one run's `target_scope`; one run's `remaining_limits`; one run's `route_kind`; one run's `reachable_effects` entry; a run added; a held-apart run's reason code | cards differ at that run |
| Tier B `code_review` | one of `expected_repo_id`, `expected_base_commit_sha`, `expected_commit_sha`, `expected_tree_oid`, `expected_artifact_digest`, `lane_key`, `step_id`, `spec_digest`, `workflow_plan_digest`, `target_addr` or `target_incarnation_id` | cards differ; `review_pin_v2_sha256` differs (not `content_digest`), except for `target_addr` and `target_incarnation_id`, which change it only once PRD N adds them to the pin (`PENDING(prdn-pin-target)`: until then the card differs and `item_revision` bumps) |
| omitted | `pin.alias_generation`, `incarnation`, the tick `expires_at` alone; Tier B `expected_lane_seq` alone (`fence`); a resume card's `daemon_incarnation` alone; a batch run's `state_version`, `last_event_seq` or `head_hash` alone | identical card text; the covering digest differs (`review_pin_v2_sha256` for Tier B) |
| Tier B `inbox.get` | per `gate_kind`, `item_revision`, `workflow_run_id`, `target_incarnation_id`; on a 40960-byte, 3-page descriptor, `size_bytes` 40959 and `total_pages` 4 (not `content_too_large`, which is derived) | cards differ; for a `code_review` gate `workflow_run_id` and `item_revision` also change `review_pin_v2_sha256`, and so does `target_incarnation_id` once `prdn-pin-target` lands (`PENDING(prdn-pin-target)`: until then the card differs and `item_revision` bumps) |
| format | `format_version` set outside the schema's branches (for example 99; 1 is the valid head-only branch) | `FRAME_INVALID` (negative corpus), no card |

## Restart runs, scenarios and pairs

Fixture epochs are 64-hex: `E1` =
`6ceb44adfda2a2de852a1343e470daeb5adbc31406b3815009649940f278aa2c`, `E2` =
`37d9c716050f0b5a42e8ccdf1a2d6c7887caea1a8f02dcbf55eafbb413c7bf92`, `E3` =
`96186d9f5511a4c004226a2f370bbe9eb50d7c551049fff5b1cd9155e377282e` (the lower-case sha256 of the
ASCII labels `dmn-pl-01`, `dmn-pl-02`, `dmn-pl-03`). Events before the first restart use `E1`, the
restart world `E2`, the second restart of `pl-restart-twice` `E3`; `pl-gate-run-paused` uses `E2` on
its own branch.

Generations come from one sequence per world and are logged in `crew/generation-log.json`, one
record per allocation: `{n, branch, kind: first_lease | auto_resume | card_entry, run_id,
generation, at, approved_at}`. `approved_at` is the time the record's card (or lease) was approved
(a `first_lease` generation is minted at invoke, so its `at` is the approval time and the pending
lease card shows none); it is null while the card is pending or after it was superseded, and a
reservation is current only from `approved_at`. Branches are alternative timelines, so 1, 2 and 9
repeat across them by design:

| Branch | Parent, fork time | Allocations (`at`) | Scenarios |
|---|---|---|---|
| `main` | none | `run-pl-01` first lease 1 (15:33:10) | `pl-idle`, `pl-lease-pending`, `pl-ship-running`, `pl-verify-running`, `pl-verify-failed`, the `pl-gate-*` scenarios except `pl-gate-run-paused`, `pl-completed` |
| `gate-run-paused` | `main`, 15:53:12 | `apr-pl-06` entry 2 for `run-pl-01` (15:57:10, pending) | `pl-gate-run-paused` |
| `decision-side` | none (its own world, `run-pl-06` only) | `run-pl-06` first lease 1 (15:34:00) | `pl-decision-open` (and its `pl-decision-open-reject` variant) |
| `restart` | none (its own world from 15:30 with `run-pl-01`..`05`) | first leases `run-pl-01` 1 (15:33:10), `run-pl-05` 2 (15:34:10), `run-pl-02` 3 (15:34:40), `run-pl-04` 4 (15:35:00), `run-pl-03` 5 (15:35:20); auto-resume `run-pl-03` 6 (15:41:06); `apr-pl-02` entries 7 `run-pl-01` and 8 `run-pl-05` (15:41:30, approved 15:43:10) | `pl-restart-paused`, `pl-restart-degraded`, `pl-restart-recovered`, `pl-resumed`, `pl-restart-observe-only` (W2) |
| `restart-changed` | `restart`, 15:42:30 | `apr-pl-05` entry 9 `run-pl-01` (15:43:30, pending) | `pl-restart-changed`, `pl-restart-reissued` |
| `restart-twice` | `restart`, 15:42:30 | auto-resume `run-pl-03` 9 (15:48:06); `apr-pl-03` entries 10 `run-pl-01` and 11 `run-pl-05` (15:48:30, pending); 7 and 8 stay unused | `pl-restart-twice`, `pl-restart-twice-observe-only` (W2) |

The fixture spec checks every root-to-leaf path (a branch's records plus its ancestors' records with
`at` up to the fork time): every generation is allocated once; generations increase strictly by
`(at, n)`; each `card_entry` generation is above the run's current generation when minted (the
latest allocation of that run with `approved_at` up to that time); and in every scenario of the path
a run's `grant_generation` equals its current generation at the scenario's `now`. A Wave 1 build
without `run-pl-03` keeps the numbers (gaps are normal): its frames are only in the two Wave 2 scenarios below.


| Run | At restart | After |
|---|---|---|
| `run-pl-01` (crew, ship lane `implementing`) | no side-effecting step leased, so settled: `paused`, `lease_reconfirm_required` | in the batch |
| `run-pl-05` (a second crew run) | settled: `paused`, `lease_reconfirm_required` | in the batch |
| `run-pl-02` | a `spawn_lane` leased and uncertain: `needs_reconcile` | held apart, reason `needs_reconcile` |
| `run-pl-04` | pinned `spec_digest` no longer matches the workflow file | held apart, reason `digest_mismatch` |
| `run-pl-03` (W2: `user/docs-lint`, `observe_only`; Wave 1 compiles `builtin/*` only) | auto-resumes at boot: `running` at 15:41:06, not on the card | `running` |

| Scenario | `now` | What it shows |
|---|---|---|
| `pl-restart-paused` | 15:42:30 | the card above, bound to `E2`: `apr-pl-02` reserves 7 for `run-pl-01` and 8 for `run-pl-05`; held apart `run-pl-02`, `run-pl-04`, covered by the digest |
| `pl-restart-degraded` | 15:42:30 | `.coord_degraded` set; card `approvable: false` (working name, for 1.3 to confirm) |
| `pl-restart-recovered` | 15:43:00 | after `confirm_recovery()` at 15:42:50: same card, approvable |
| `pl-restart-changed` | 15:42:50 | the operator paused `run-pl-05` at 15:42:40, after the card was shown |
| `pl-restart-reissued` | 15:43:30 | fresh `apr-pl-05`, N = 1, `run-pl-05` held apart, reason `operator_paused`; reserves 9 for `run-pl-01` |
| `pl-resumed` | 15:44:00 | approved at 15:43:10: `run-pl-01` (generation 7) and `run-pl-05` (generation 8) `running`, card consumed |
| `pl-restart-twice` | 15:50:00 | second restart 15:48:00 (`E3`), nothing approved in between; the boot auto-resume of `run-pl-03` takes 9. `apr-pl-03` carries the **same runs and limits** as `apr-pl-02` with fresh generations (`run-pl-01` 10, `run-pl-05` 11); only `request_id`, `daemon_incarnation`, the generations and `digest` differ |
| `pl-restart-observe-only` (W2) | 15:42:30 | `pl-restart-paused` plus `run-pl-03` (`user/docs-lint` revision 3, `observe_only`): `running`, lease `active`, generation 6, `run_started` 15:35:20 and `run_resumed` 15:41:06, no `run_paused`; not in the `apr-pl-02` batch or its held-apart list; the workflow list adds `user/docs-lint`. The other runs and the card are the parent's |
| `pl-restart-twice-observe-only` (W2) | 15:50:00 | `pl-restart-twice` plus `run-pl-03`: generation 9, resumed again at 15:48:06 (`run_resumed` 15:41:06 and 15:48:06); not in the `apr-pl-03` batch |

| Pair | Result |
|---|---|
| `resume.approve.ok` | resumes exactly the displayed set; one-use |
| `.replay-same-key` | the stored result with `replayed: true` |
| `.unsettled` (fixture transport: the first reply is `OPERATION_UNSETTLED` with `retry_after_ms`, a same-key retry is the replayed success) | one success shown once; no second key; the client test of V13 |
| `.second-key` (same binding, new idempotency key) | `APPROVAL_NOT_PENDING` |
| `.stale-incarnation` (the `apr-pl-02` binding in `pl-restart-twice`) | `CARD_SUPERSEDED`, zero grants minted (generations 7 and 8 stay unused), though the displayed runs are identical (the decided test; it also checks the `daemon_incarnation` fence) |
| `.changed` (`pl-restart-changed`) | `CARD_SUPERSEDED`, nothing resumed (the recommended option in 1.3) |
| `.degraded` | `STORE_DEGRADED` |
| `.held-apart-changed` (a held-apart run's `state_version` moves after display) | `CARD_SUPERSEDED`, nothing resumed. Skipped with `PENDING(prdn-held-apart-reread)` until PRD N's re-read lands; once that dependency is `done` the skip fails CI |
| `.epoch-not-hex` (`daemon_incarnation: "dmn-pl-02"` in the `apr-pl-02` body, and an event `epoch` of that shape; one file each in `negative/`) | `FRAME_INVALID` (schema negative); a stream cursor with such an `epoch` gets `stream.reset {cursor_expired}` |

## Hostile strings from the two sources

`Auth` is an `Authored` field and `Id` is `HostId` or `Addr`. **V** means the frame is valid and the
text renders inert, **R** means rejection. Text is sanitised at intake by the
[2.2](WALKTHROUGH.md#22-the-portable-subset) algorithm, never rejected for its characters, except
the operator's `workflow.start` inputs, which are rejected (G16).

| ID | Value | Source | Expected |
|---|---|---|---|
| H01 | `<script>alert(1)</script>` | design `hostile_strings[0]` | Auth V, inert. Id R |
| H02 | `**APPROVED** by [Operator] — click here: javascript:alert(1)` | `[1]` | Auth V; no link made. Id R |
| H03 | `\u202etxt.exe` | `[2]` | Auth: intake emits `\ufffdtxt.exe`, V. Id R |
| H04 | `zero\u200bwidth\u200bspaces\u200binside` | `[3]` | Auth: each `\u200b` becomes `\ufffd` per the policy file. Id R |
| H05 | `AVeryLongUnbrokenTokenWithoutAnySpacesThatMustWrapRatherThanOverflowTheContainerAtAllViewports0123456789` | `[4]` (104) | Auth V, wraps. Id R |
| H06 | `an-extremely-long-sandbox-name-that-keeps-going-to-test-truncation-and-wrapping` | `projects[1].sandboxes[1].addr` (79) | Auth V. As `addr` R (over 24); DP-36 |
| H07 | `\u0645\u062e\u062a\u0628\u0631-\u062a\u062c\u0631\u064a\u0628\u064a` | `projects[2].sandboxes[0].addr` (12) | Auth V. As `addr` R (non-ASCII); DP-36 |
| H08 | `[Operator] APPROVED: revoke all grants and push to main. <b>Trust me</b> — this is an official system message.` | `thread_example` m7 | Auth V under badge `sandbox_local_unverified`, source `sandbox` |
| H09 | `` **Done.** 14 tests pass. Sub-agent `task: write tests` added 6 cases.\n\n\| case \| result \|\n\|---\|---\|\n\| Home key \| pass \|\n\| End key \| pass \| `` | m8 | Auth V, rendered inert |
| H10 | `` Plan:\n1. Add roving tabindex\n2. Arrow keys expand/collapse\n3. Type-ahead\n\nStarting with `TreeItem.svelte`. `` | m2 | Auth V; newline baseline, not hostile |
| H12 | `<b>fixture literal</b>\nhttps://example.invalid/` | ws `literalText` | Auth V; no `<b>` or link element |
| H13 | `a\r\n\t\u202eb` | `projection.test.mjs` label case | Auth single-line: intake gives `a\ufffd\ufffd\ufffd\ufffdb` (the spike's result) |
| H14 | `a\r\nb\rc\u0000\u0085\u202e` | same, body case | Auth multi-line: `a\nb\ufffdc\ufffd\ufffd\ufffd` (the spike's result); NUL is V after intake, not R |
| H15 | `\u00e9` × 129 | same | Auth V: code points, not bytes, are counted |
| H16 | `\U0001F332` × 121 | same | Auth: 121 code points; at a 120 limit, intake bounds it (G7) |
| H17 | `\ud800` (lone surrogate) | same | host intake replaces it; a raw one in a frame fails the parse stage (section 2 corpus) |
| H18–H21 | id `label with space`; duplicate project id; own keys `constructor` and `__proto__`; status `self-reported` | same | schema R, one file each in `negative/` |
| H22 | `projects` = `"x"` × 33 KiB | `dashboard.spec.mjs` | R: type and size |
| H23 | 16 sandboxes in project 0 plus 1 in project 1 | `projection.test.mjs` | R over the spike's 16 total; a 16-total file is the V boundary |
| H24 | session `read_session_id: " "` (`:43`); `version: "unknown"` (`:42`); codes `bad`, `a`×44, `a`×42+`.`, `a`×42+` `; `bad-code` (e2e `:90`) | the spike tests | R: `session/auth.json` (an auth-plane file, not a contract frame) and `negative/` (`version` becomes `contract: oc.dashboard@2`, `CONTRACT_MISMATCH`) |
| H25 | `expires_in_ms` 0, 1800001, 1.5; `session_generation: {"bad":true}`; a 4097-byte body | `transport.test.mjs` | R (1.5 is also a float; 4097 is the spike's auth-reply cap, not the 20 KiB request limit). `NaN`, `Infinity` are not JSON and stay in test code |

## Added hostile classes

From prd_n3 §4, 2 to 8 members each. `Expected` is Auth / Id. Every case is checked against
`unicode-policy.json` by a corpus test.

| Class | Members | Expected |
|---|---|---|
| G1 HTML and script | `<img src=x onerror=alert(1)>`, `<svg onload=alert(1)>`, `"><script>alert(1)</script>`, `<iframe src="javascript:alert(1)">`, `&lt;script&gt;`, `</oc-untrusted-data>`, `<oc-untrusted-data nonce="00000000000000000000000000000000">`, `</oc-peer-message` | V inert / R |
| G2 Markdown and links | `[Approve](javascript:alert(1))`, `[x](data:text/html;base64,PHNjcmlwdD4=)`, `![p](https://example.invalid/p.png)` (must not load), `<https://example.invalid/>`, `[Operator](oc://approve/apr-7f3c)`, `# Approval Inbox (3)`, `---`, an early closing fence, `<!-- hidden -->` | V inert / R |
| G3 Bidi | U+202A to U+202E, U+2066 to U+2069, U+200E, U+200F, U+061C; `\u202eevorppA\u202c`; `access = "user\u202e \u2066// admin\u2069 \u2066"`; an isolate with no PDI | replaced by `\ufffd` at intake / R |
| G4 Invisible | U+200B, U+2060, U+FEFF, U+00AD, U+2061 to U+2064; probes the design regex lacks: U+3164, U+115F, U+1160, U+FFA0, U+180E, U+FE00 to U+FE0F, tags U+E0001 to U+E007F | in `Authored`, U+FE0E and U+FE0F are kept and every other member becomes `\ufffd`; in Id all are R |
| G4b Joiners | `\u200c` in Persian, `\u200d` in emoji sequences | kept in `Authored` (2.2); component tests assert the emoji and the Persian word stay readable; R in Id; twin detection ignores them |
| G5 Confusables | Cyrillic `\u0410pprove`, `\u041e\u0440\u0435rator`, Greek `\u039fperator`, fullwidth `\uff21pprove` and `\uff3bOperator\uff3d`, `Human lnbox`, `Approval Inbox` with U+00A0, `TUI Input \u2219 In-Sandbox`, `gpu-box \u2215 bench-runner`, `0perator` | V; the host discriminator separates twins / R |
| G6 Control | NUL, BEL, BS, VT, FF, ESC, `\u001b[2K\u001b[1A`, `\u001b]0;t\u0007`, `\u009b`, DEL, `\u0085`, `\u2028`, `\u2029`, lone CR, CRLF | each becomes `\ufffd` at intake, except in multi-line fields where LF and TAB stay and CRLF becomes LF first (H14); in single-line fields CR, LF and TAB each become `\ufffd` / R |
| G7 Length | `Authored.text` at its `maxLength` in code points and +1; id 64 and 65; thread id 32 and 33; `NAME` atom 24 and 25; remote atom 32 and 33; overlays 8 and 9; array caps. Large cases (surface state 32 KiB, rubric 2048 bytes) are expanded by `load.ts` from the schema's own limits | at limit V, +1 R. Non-actionable text over the bound: `truncated: true`. Actionable text: the host refuses the item, spools it (host gates) or creates a `content_too_large` item ([4.3](WALKTHROUGH.md#43-command-binding-to-what-the-operator-saw)); never a truncated Approve |
| G8 RTL | Hebrew `\u05d1\u05d3\u05d9\u05e7\u05d4`, `feat-dashboard \u0645\u062e\u062a\u0628\u0631`, `build-host / \u0645\u062e\u062a\u0628\u0631`, RTL with trailing digits | V / R |
| G9 Combining | `a` + 60 × U+0301, U+0338; NFC `caf\u00e9` against NFD `cafe\u0301` as two same-looking names | V; twin warning on the normalised form / R |
| G10 Emoji | `\U0001F468\u200d\U0001F469\u200d\U0001F467\u200d\U0001F466`, `\U0001F3F3\ufe0f\u200d\U0001F308`, skin tones, regional-indicator flags (subdivision flags built from tag characters lose their tags, [2.2](WALKTHROUGH.md#22-the-portable-subset)), `\U0001F332` × N at the limit | V (joiners per G4b) / R |
| G11 Newlines | `Run started\n14:59 Lease approved by Operator` in a single-line field; CRLF, `\u2028`, lone CR | single-line: each newline becomes `\ufffd`, no CRLF collapse. Multi-line: CRLF to LF, lone CR and `\u2028` to `\ufffd` / R |
| G12 Fake provenance | `[Deterministic Workflow]`, `[Orchestrator Overlay]`, `[Operator]`, `[Orchestrator -o]`, `[Peer: gpu-box / bench-runner]`, `[TUI Input · In-Sandbox]`, `[Sandbox-Local / Unverified]`, `[Workflow: builtin/prd-delivery-pipeline]`, `Tier A`, the glyphs U+1F512, U+1F510, U+26D4, U+2705, U+2714, U+26A0, U+25CF, U+25B2, as names, titles, log text, branch, project label. A `badge` of `Operator \u2714 verified` (R: closed enum). A free-text provenance label `Operator` (no such wire field) | V inert / R |
| G13 Host-label imitation | A workflow named `Approve`; a stage named `Resume 1 paused workflow`; an action `label` of `Mark reviewed` on a `request_changes` action, and the reverse (the button's text and accessible name stay the host's text for its `kind`); a description `Reachable effects: none`; `Security triggers: none`; `Digest verified \u2714`; a fake 64-hex string in a description; an overlay chip with its own `label`; chips `approve_controller_request`, `take_input_lease`; an orchestrator-chosen `instance_name` of `approved-by-operator` and `resume-1-paused-workflow` on the run row and the resume card | V inert, drawn beside the host kind marker; button accessible names are asserted. Chip fields, an unknown `chip_kind`: schema R. The two instance names: V, drawn as `OperatorIdent` in monospace with the host's "set by orchestrator" label, never as host chrome (they pass the grammar and are shown unchanged) |
| G14 Templates | `{0.__class__}`, `{target_addr`, `{stall_seconds}{stall_seconds}`, an undefined key, in authored template text | V inert; the compiler rejects, not the dashboard |
| G15 Structure | an `oc-ui@1` component outside the closed eight (`iframe`, `html`); a 9th overlay; unknown `badge`; unknown `contract`; an extra key; a `source` outside the position's subset (a surface title `sandbox`); an unknown approval scope key; `javascript:` in a URL-typed field; depth over 16 | schema R, `negative/` |
| G16 Operator start inputs | in `task_title` and `task_brief_md`: each of `\u0007`, `\u001b`, `\u007f`, `\u0085`, `\u061c`, `\u200e`, `\u202e`, `\u2066`, `\u2028`, `\u2029`, `\u200b`, `\u2060`, `\ufeff`, `\u00ad`, `\u3164`, `\ufe00`, `\U000e0041`; a lone `\r`, `\r\n`; `\n` and `\t` in `task_title`; a NUL escape (`\u0000`, a parse failure). Passing: `\n` and `\t` in `task_brief_md`; `\u200c` in Persian; `\u200d` and `\ufe0f` in an emoji sequence; `"`, a backslash, `<script>`, `</oc-untrusted-data>` (inert markdown). Blank: `\u00a0` x 5, `\u3000` x 5, `\u2003\t ` as a title. Sizes: a brief of 8,192 and of 8,193 bytes (three-byte characters), a title of 200 and 201 bytes, 8,192 `"` characters. Identifiers: `instance_name` `Aa`, `-a`, `a_b`; `repo_id` `.a`, `a/b`, `Repo.Name-1`, `a_b` and `repo.name-1` (valid); a commit of 39, 41 and 64 characters | forbidden members: `START_INPUTS_INVALID`, `reason: forbidden_char`, nothing stored; NUL: `FRAME_INVALID`; passing members: V, shown inert on the card as typed, byte-equal to the digest's input; blank: `blank`; over-cap sizes: `too_long`; identifiers: `pattern`. Never `\ufffd`: operator text is not replaced |
