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
| `pl-idle` (W1) | 15:30:00 | list shows both workflows; no run; no sandboxes | list; empty runs |
| `pl-lease-pending` (W1) | 15:32:00 | `apr-pl-01` rev 1 pending (bound fields include `requested_by` and `inputs: {}`), created 15:30:05, card expires 16:00:00; no run row; a second `workflow.start` with the same fields gets `START_ALREADY_PENDING` | Tier A lease card |
| `pl-decision-open` (W1) | 15:36:00 | `hi-pl-03` rev 1 pending, posted 15:35:50 by the `choose_review_order` stage: `gate_kind: decision`, `kind: captain_hold`, a builtin question with two `choose_option` actions, `lane_paused: 1`, no pins; `run-pl-01` running | decision gate |
| `pl-ship-running` (W1) | 15:40:00 | `run-pl-01` `running`, lease `active`, generation 1, approved 15:33:10, ship lane `implementing`, last change 15:38:45 | run view; fleet rows |
| `pl-verify-running` (W1) | 15:52:00 | lane done 15:49:30; `safe_run` job `sr-pl-01` started 15:49:35 | run mid-step |
| `pl-verify-failed` (W1) | 15:55:00 | exit 1 at 15:53:10; `failed`, outcome `verification_failed` | states sheet "Error" |
| `pl-gate-open` (W1) | 15:58:00 | exit 0 at 15:53:10; lane `awaiting_human`; `hi-pl-01` rev 1, posted 15:53:12, pins commit `C1` | Human Inbox drawer |
| `pl-gate-evidence-spooled` (W1) | 15:58:00 | as above, sandbox evidence over the in-card bound; the approving action stays disabled until every page is fetched | evidence viewed (1.3) |
| `pl-gate-pin-anomaly` (W1) | 15:58:00 | as `pl-gate-open`, `pin_verified: false`, `pin_anomaly: true`, `anomaly_reason: review_pin_mismatch`, `review_ready: false` | Resolve disabled |
| `pl-gate-revised` (W1) | 16:01:00 | host appended a note at 16:00:10: `hi-pl-01` rev 2, new `content_digest` | stale tab |
| `pl-gate-target-changed` (W1) | 16:06:00 | agent pushed `C2` at 16:02:00; item unchanged (rev 1, pins `C1`) | `TARGET_CHANGED` |
| `pl-gate-superseded` (W1) | 16:06:00 | lease revoked 16:04:20; run `revoked`; `hi-pl-01` status `superseded` | states sheet "Revoked" |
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
| `.STEP_SUPERSEDED` | `expected_workflow_seq` behind the lane | error |
| `.AWAKEABLE_EXPIRED` | awakeable past `expires_at` | error |
| `.TARGET_CHANGED` | `pl-gate-target-changed`, `C1` against live `C2` | error |
| `.EVIDENCE_NOT_VIEWED` | `pl-gate-evidence-spooled`, `mark_reviewed` before every page was fetched | error |
| `resolve.evidence-viewed.ok` | the same, after every page was fetched | ok |
| `decision.ok` | `pl-decision-open`, `choose_option` ordinal 2, no pins | ok, receipt |
| `decision.STALE_ITEM_REVISION` | rev 1 displayed against a revised `hi-pl-03` | error |

## Approval twins

`approval-twins.spec.ts` builds one twin per oracle path of each Tier A kind from its base fixture
(V12). These hand-written anchors are what fails on the old design. Kinds whose body is not yet
covered by `Payload.digest()` (DP-47) have only the head anchors.

| Kind | Anchor twins (each changes only the named field) | Expected |
|---|---|---|
| head, every kind | `pin.revision` and `pin.target` (last character, `alias` unchanged), `alias` (target unchanged), `scope`, `capability`, `intent`, `operation`, `subject.job_incarnation`, `expires_at_ms` by one second | cards differ; digests differ |
| `sandbox_launch_plan` | `plan_digest`; one `security_delta` parameter (an endpoint URL, last character); the endpoint host replaced by a homograph (a Cyrillic letter for a Latin one, canonicalised to its `xn--` form) | cards differ; the homograph renders as punycode |
| `paid_fallback_grant` | `target_api_route_id`; the credential id; `max_spend_microusd` by one; one entry added to `allowed_models`; the grant's `expires_at_ms` | cards differ |
| `workflow_run_lease` | `requested_by`; `inputs`; `target_scope`; one `allowed_orchestrator_signals` entry; one cap by one; the lease's `expires_at_ms` | cards differ |
| `calibration_replay_grant` | `candidate_rubric_digest`; one `choices` item; `sample_scope`; the disclosure policy | cards differ |
| `config_propose_revision` | `after_sha256`; one trigger code; the proposer role | cards differ |
| `input_lease` | `connection_id`; `surface_kind`; `target_addr` | cards differ |
| `workflow_resume_batch` | one run's `target_scope`; one run's `remaining_limits`; a run added | cards differ at that run |
| Tier B `code_review` | `expected_commit_sha`; `expected_tree_oid`; `target_addr` | cards differ |
| omitted | `pin.alias_generation`, `incarnation`, the tick `expires_at` alone (`fence`) | identical card text; digests differ |
| Tier B `inbox.get` | per `gate_kind`, `item_revision`, `workflow_run_id`, `target_incarnation_id` | cards differ |
| format | `format_version` set outside the schema's branches (for example 99; 1 is the valid head-only branch) | `FRAME_INVALID` (negative corpus), no card |

## Restart runs, scenarios and pairs

| Run | At restart | After |
|---|---|---|
| `run-pl-01` (crew, ship lane `implementing`) | no side-effecting step leased, so settled: `paused`, `lease_reconfirm_required` | in the batch |
| `run-pl-05` (a second crew run) | settled: `paused`, `lease_reconfirm_required` | in the batch |
| `run-pl-02` | a `launch_sandbox` leased and uncertain: `paused_needs_reconcile` | held apart, reason `paused_needs_reconcile` |
| `run-pl-04` | pinned `spec_digest` no longer matches the workflow file | held apart, reason `digest_mismatch` |
| `run-pl-03` (`user/docs-lint`, `observe_only`) | auto-resumes: `running` at 15:41:06, not on the card | `running` |

| Scenario | `now` | What it shows |
|---|---|---|
| `pl-restart-paused` | 15:42:30 | the card above |
| `pl-restart-degraded` | 15:42:30 | `.coord_degraded` set; card `approvable: false` (working name, for 1.3 to confirm) |
| `pl-restart-recovered` | 15:43:00 | after `confirm_recovery()` at 15:42:50: same card, approvable |
| `pl-restart-changed` | 15:42:50 | `run-pl-05` changed at 15:42:40 after the card was shown |
| `pl-restart-reissued` | 15:43:30 | fresh `apr-pl-05`, N = 1, `run-pl-05` held apart, reason `changed_after_card` |
| `pl-resumed` | 15:44:00 | approved at 15:43:10: `run-pl-01` and `run-pl-05` `running`, generation 2, card consumed |
| `pl-restart-twice` | 15:50:00 | second restart 15:48:00 (`dmn-pl-03`), nothing approved in between. `apr-pl-03` carries the **same runs, limits and generation 2** as `apr-pl-02`; only `request_id`, `daemon_incarnation` and `digest` differ |

| Pair | Result |
|---|---|
| `resume.approve.ok` | resumes exactly the displayed set; one-use |
| `.replay-same-key` | the stored result with `replayed: true` |
| `.unsettled` (fixture transport: the first reply is `OPERATION_UNSETTLED` with `retry_after_ms`, a same-key retry is the replayed success) | one success shown once; no second key; the client test of V13 |
| `.second-key` (same binding, new idempotency key) | `APPROVAL_NOT_PENDING` |
| `.stale-incarnation` (the `apr-pl-02` binding in `pl-restart-twice`) | `CARD_SUPERSEDED`, zero grants minted, though the displayed runs are identical (the decided test) |
| `.changed` (`pl-restart-changed`) | `CARD_SUPERSEDED`, nothing resumed (the recommended option in 1.3) |
| `.degraded` | `STORE_DEGRADED` |

## Hostile strings from the two sources

`Auth` is an `Authored` field and `Id` is `HostId` or `Addr`. **V** means the frame is valid and the
text renders inert, **R** means rejection. Text is sanitised at intake by the
[2.2](WALKTHROUGH.md#22-the-portable-subset) algorithm, never rejected for its characters.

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
| H25 | `expires_in_ms` 0, 1800001, 1.5; `session_generation: {"bad":true}`; a 4097-byte body | `transport.test.mjs` | R (1.5 is also a float; 4097 is the spike's auth-reply cap, not the 8 KiB request limit). `NaN`, `Infinity` are not JSON and stay in test code |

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
| G13 Host-label imitation | A workflow named `Approve`; a stage named `Resume 1 paused workflow`; an action `label` of `Mark reviewed` on a `request_changes` action, and the reverse (the button's text and accessible name stay the host's text for its `kind`); a description `Reachable effects: none`; `Security triggers: none`; `Digest verified \u2714`; a fake 64-hex string in a description; an overlay chip with its own `label`; chips `approve_controller_request`, `take_input_lease` | V inert, drawn beside the host kind marker; button accessible names are asserted. Chip fields, an unknown `chip_kind`: schema R |
| G14 Templates | `{0.__class__}`, `{target_addr`, `{stall_seconds}{stall_seconds}`, an undefined key, in authored template text | V inert; the compiler rejects, not the dashboard |
| G15 Structure | an `oc-ui@1` component outside the closed eight (`iframe`, `html`); a 9th overlay; unknown `badge`; unknown `contract`; an extra key; a `source` outside the position's subset (a surface title `sandbox`); an unknown approval scope key; `javascript:` in a URL-typed field; depth over 16 | schema R, `negative/` |
