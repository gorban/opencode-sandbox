# PRD index

How this tree works (progressive discovery, checkboxes, the human review gate): see
[`AGENTS.md`](../../AGENTS.md#prds-progressive-discovery-in-docsprds).

`[*]` means reserved by a named workstream. Leave reserved scope to its owner.
Use `[ ]` for open work and `[x]` for completed work. Transfer or release a
reservation explicitly in this index.

## Workstream reservations

- [*] Real subscription connections and sign-in lifecycle
  ([I4](prd_i4.md), [I3](prd_i3.md)) — **Outside-in integrations**.
  - [*] OpenAI sign-in and the ChatGPT orchestrator and sandbox path ([I4](prd_i4.md#gateway)) —
    **AGY**.
  - [ ] Claude subscription route and native sign-in qualification ([I4b](prd_i4b.md)) — **Codex**.
  - [ ] Antigravity subscription route and native sign-in qualification ([I4c](prd_i4c.md)) — **Codex**.
  - [ ] Shared provider settings, model selection and staged live acceptance
    ([I4d](prd_i4d.md), [I4f](prd_i4f.md)) — **Codex**, coordinated with **AGY** on shared
    launcher and relay changes.
    - [*] Fake GPT and Gemini stock picker and first-body measurement
      ([I4fa](prd_i4fa.md#first-inference-and-model-switches)) — **Codex · fake-pair stock
      measurement**. This reservation covers a synthetic probe and its evidence, not public
      launcher wiring or live provider qualification.
    - [ ] Multi-profile inference and sandbox tool acceptance ([I4fc](prd_i4fc.md)) —
      **Codex** for Claude/Google, **AGY** for OpenAI; coordinate only the shared
      launcher, catalog, and broker seams. This is the primary user outcome.
    - [ ] Physical proxy safety evidence ([I4fb](prd_i4fb.md)) — **Codex**; the
      offline LOSS check is recorded in #208, while guest and stock evidence remain open.
  - [*] Amazon Bedrock planning and qualification ([I4e](prd_i4e.md)) — **AGY**. Plan when
    ChatGPT review leaves capacity. Live Bedrock follows ChatGPT text in both placements.
- [*] SSH remote host onboarding and first remote sandbox run
  ([I2](prd_i2.md#workers-and-connectivity)) — **Outside-in integrations**.
- [*] Maintainer setup and end-to-end acceptance for these integrations
  ([I](prd_i.md#recommended-first-slice), [I2](prd_i2.md), [I4](prd_i4.md)) — **Outside-in integrations**.
- [*] Managed worker credential isolation, sign-in enforcement, and shared-home migration
  ([I3a](prd_i3a.md)) — **Worker credential isolation**. Provider onboarding and live acceptance
  stay with **Outside-in integrations**.
- [*] [I4a local OpenAI acceptance](prd_i4a.md) — **Codex**, within the Outside-in and
  worker isolation reservations. Qualify the workstation orchestrator first, then the managed
  worker through `oc-sandbox`. The Chromium and Postgres app proof follows provider acceptance.

- [*] PRD M first PoC — local worker addressing, orchestration, and thread projection
  ([M first PoC split](prd_m.md#first-poc-split)) — **PRD M coordination**.
- [*] Local compiled-profile proof ([L](prd_l.md#local-compiled-profile-proof)) — **Codex**.
- [*] Layered settings and skill sets ([L3](prd_l3.md)) — **Codex**, with **AGY** coordination
  on provider and workflow integration. PRD L owns the common contract. Coordinate the
  workflow layer with **PRD N workflows & supervision** before any workflow schema change.
- [*] Read-only thread projection ([M3](prd_m3.md#concrete-gaps-and-checkboxes)) —
  **PRD M coordination**.
- [*] PRD N planning & initial workflow/supervision slices (**N0–N2**) — `workflow@1`
  schema/kernel, host-authoritative metrics, and zero-authority System-1 + blind verification
  supervision ([N milestones](prd_n.md#phased-milestones-and-ownership)) — **PRD N workflows &
  supervision** *(builds on `[*] PRD M coordination` and open PRD I/L/M prerequisites;
  re-coordinate ownership at the start of the next phase)*.
  - [*] The Wave 1 backend items of N3 ([prd_n](prd_n.md#wave-1-thin-live-slice)): the minimal
    `builtin/prd-delivery-pipeline` and its skill, the Human Inbox store, read projection and
    resolve path, and the Wave 1 restart path with its batched Tier A resume approval
    ([prd_n1](prd_n1.md#concrete-checkboxes-and-open-decisions)) — **PRD N workflows &
    supervision**. Module home decided 2026-11-28: root package `oc_workflow/` (registered in
    `tools/ci/run.py`, relocating into `src/oc_sandbox/` later under `prd_k`). Wave 1A (`#118`),
    Wave 1B (`#126`), Wave 1C (`#215`, `fec47160`), and Wave 1D (`#242`, `oc_controller.py`
    `format_version = 2` covered bodies + DP-47 `CLOCK_BOOTTIME` dual-clock expiry + production
    `ControllerWorkflowLeasePort`, Gate 1 design in
    [WAVE1D_GATE1_WALKTHROUGH.md](spikes/n/WAVE1D_GATE1_WALKTHROUGH.md)) are merged on `main`.
  - [x] **Wave 2A (observe-only fleet supervisor backend in `oc_workflow/`):** merged on `main` in
    PR `#251` (`80162757`, Gate 1 design in
    [WAVE2A_GATE1_WALKTHROUGH.md](spikes/n/WAVE2A_GATE1_WALKTHROUGH.md)). Shipped
    host-authoritative metrics aggregator & `metrics_rollups`, `mode = "supervision"` compiler with
    coupled `(route_id, reasoning_effort)` route pools and `[supervision.excerpt_disclosure]`,
    closed `"decisions-typed"` & `"blind-check-typed"` policy builders/parsers + offline
    `decisions:local-rules-v1` + final-payload `OverlapCanaryScanner`, coalesced throttler + audit
    fairness, `ObserveOnlySupervisor` runtime + `restart.py` supervision reconciliation, and
    `builtin/firstmate-supervisor.toml`.
  - [x] **Wave 2B (production `oc_controller.py` supervision lease wiring, Tier-A display binding
    & supervision runtime hardening):** merged on `main` in PR `#263` (`44c60666`, Gate 1 design in
    [WAVE2B_GATE1_WALKTHROUGH.md](spikes/n/WAVE2B_GATE1_WALKTHROUGH.md)). Shipped 26-key
    supervision `workflow_run_lease` and 18-key `workflow_resume_batch` covered bodies in
    `oc_controller.py`, full `ControllerWorkflowLeasePort` supervision admission/reconcile/resume
    wiring, anti-forgery host-first `display_summary` binding, 1-token-per-byte worst-case spend
    reserves + overage audit, `budget_exhausted` vs. `ledger_unavailable` lifecycle,
    `ObserveOnlySupervisor.for_production(...)`, and out-of-scope / headroom / upsert hardening.
  - [x] **Wave 2C (typed stage contracts & bindings, host-generated diagram, `scout_lane` /
    `parallel_lanes`, coupled stage/subagent route pools & workflow queue with concurrency limits
    and blocker annotations):** merged on `main` in PR `#269` (`dae1c5ee`, Gate 1 design in
    [WAVE2C_GATE1_WALKTHROUGH.md](spikes/n/WAVE2C_GATE1_WALKTHROUGH.md)). Shipped
    `semantics_version = "wave2-statechart-v1"` (25-key covered run-lease body with anti-forgery
    `display_summary` and `worker_target` binding + 18-key `semantics_version`-dispatched resume
    entry), typed stage input/output contracts with origin-and-chooser provenance bindings and
    `workflow_stage_contract_changed` delta trigger, host-generated tables + allowlisted Mermaid
    diagram (`oc_workflow/diagram.py`), read-only `scout_lane`, isolated-worktree `parallel_lanes`,
    coupled per-stage/subagent `(route_id, reasoning_effort)` pools (`host_auto_fallback` with
    mandatory `QuotaLedger` reservation; Option B `orchestrator_pick_from_pool` chosen by the
    operator on 2026-12-02 in PR `#276`, with Gate 1 review and implementation follow-up open in
    [prd_n1](prd_n1.md)),
    `builtin/prd-delivery-pipeline-v2`, and SQLite-backed workflow queue with closed worker
    registry, workstation/remote concurrency caps and fail-closed blocker annotations
    (`oc_workflow/queue.py`), plus a containerized parallel-merge helper (hardened in PR `#276`,
    `309efd2f`, alongside 2026-12-02 PRD N operator decisions; live engine dispatch wiring
    tracked in [prd_n1](prd_n1.md)).
  - [x] **Wave 3A (live `nudge_bounded` & `orchestrator_signal` supervision actions, `FP` / `FN` /
    `FN_hat` drift alerts, per-record `calibration_examples_query`, and Tier-A
    `CalibrationReplayGrant` replay):** merged on `main` in PR `#274` (`b267de28`, Gate 1 design
    in [WAVE3A_GATE1_WALKTHROUGH.md](spikes/n/WAVE3A_GATE1_WALKTHROUGH.md)). Shipped coordinated
    `docs/prds/spikes/m/` extensions (`oc_address.py`, `oc_coord_contract.py`, `oc_registry.py`,
    `oc_hub.py`, `projection/oc_projection.py`, `projection/oc_projection_decode.py`) for
    `CoordRole.WORKFLOW` -> `TrustClass.SYSTEM_ALERT` / `ProvenanceBadge.WORKFLOW`, role-bound
    `WORKFLOW_MSG_KINDS`, and verified hub-backed dispatch; `oc_workflow/` and `oc_controller.py`
    extensions for `semantics_version = "wave3-supervision-v1"` (28-key covered run-lease body
    with pinned `orchestrator_target` and 6-key `nudge_caps` + 18-key resume entry) and
    `calibration_replay_grant` (`semantics_version = "wave3-calibration-replay-v1"`, 23-key
    single-use short-TTL Tier-A grant with controller-recomputed `candidate_rubric_digest` from
    `outbound_rubric_params`, `display_summary_sha256`, monotonic boottime deadline clamping,
    active-policy excerpt bounds, and `authorized_sample_scope`), printable-ASCII host-static
    `[templates]` with `workflow_template_changed` delta, three-state human `InputLease`
    auto-suspend + durable monotonic release grace window + suspension ceiling, recipient/subtree-
    verified nonce-framed canary-scanned `IncidentDossier` wakes (separate `"orchestrator_wake"`
    disclosure switch), local-first revocation fencing with preserved `incomplete_revocation`
    advisories, rolling 24h `FP` / `FN` / Horvitz-Thompson `FN_hat` drift advisories with durable
    cooldown, host-derived per-record authorized `calibration_examples_query` & scorecard, and
    offline-first `workflow_calibration_replay` — **PRD N workflows & supervision**.
  - [ ] The rest of N3 stays open until a workstream reserves it here: the workflow list,
    definition and run views, the Tier B Human Inbox drawer, `oc-ui@1` surfaces, `-o` MCP tools,
    and workflow change review. Their visual design stays with **Dashboard design**.
- [*] Dashboard product design and requirements for the shared SvelteKit static SPA (for both
  shells; the order is set by the [control-plane decision](prd_m.md#control-plane-decision)):
  [M3a](prd_m3a.md), [M3a1](prd_m3a1.md) design system and
  accessibility, [M3a2](prd_m3a2.md) UI SDK bridge and markup, and the visual design of the
  [N3](prd_n3.md) Trusted Chrome views — **Dashboard design** (`codex/m3a-dashboard-design`).
  Excludes moving Chromium launches into the app ([Gap M3.4](prd_m3.md#concrete-gaps-and-checkboxes)),
  the M3.1 projection and N3 backend work.

- [*] Delivery order for the dashboard and workflows: the wave plan in
  [prd_m](prd_m.md#delivery-order) and [prd_n](prd_n.md#delivery-order), the new
  [M3a3](prd_m3a3.md) frontend foundation, and the sections and notes it added to M3, M3a,
  M3a1, M3a2, M3b, N1, N3, J, K and L and to the
  [dashboard design README](spikes/m/dashboard-design/README.md) — **Delivery planning**
  (`spike-prd-n3-workflow-poc`, then `plan-wave0-code-home`).
  This reserves the plan text only. A `[ ]` in a wave list tracks delivery order. It does not
  open or release a reservation. Scope already reserved above keeps its owner when a wave list
  repeats it as an unchecked task, including N0–N2, the M first PoC and M3 projection, the
  dashboard design, and the Outside-in integrations. Epics that no entry above reserves stay
  open `[ ]` until a workstream reserves them here. The additions to PRDs reserved above were
  made at the operator's direction and wait for those owners' reciprocal review.
  The "Common egress relay" item and the critical-path note in Wave 0 of `prd_m`, its networked-step
  notes in steps 2 and 4, and the matching dependency bullet in `prd_n` were added at the operator's
  direction on 2026-12-01 ([prd_l1a](prd_l1a.md)). They wait for the same acknowledgments, and
  they reserve nothing.
  **Dashboard design** acknowledges [PR #113](https://github.com/gorban/opencode-sandbox/pull/113)'s
  design supplement, the locked mockup as the visual reference, and the separate frontend foundation
  and shared contract reservations. The
  [workflow design council brief](spikes/m/dashboard-design/brief/WORKFLOW_DESIGN_COUNCIL.md)
  records the design slice. The remaining Delivery planning edits to M3a, M3a2 and N3 §4,
  and the 2026-12-01 [egress-relay additions](prd_l1a.md), still await **Dashboard design** review.
  The **PRD M coordination** acknowledgment remains open.
  Acknowledged with challenges: **PRD N workflows & supervision** (N0 reciprocal review,
  `agy/prd-n-wave0-gate1`; commit recorded when it lands). The challenges below are for one
  paired Delivery planning change to `prd_n` and `prd_m`, and stay open until it lands. PRD N did
  not edit the wave items in `prd_m` or the reserved wave text in `prd_n`.
  1. **Tier B drawer has no build item.** The finish line has the operator resolve the human
     gate. The drawer and resolve action are already designed
     ([prd_m3a1](prd_m3a1.md), [DESIGN.md](spikes/m/dashboard-design/DESIGN.md)), but the Wave 1
     UI lists in `prd_m` and `prd_n` schedule only the Tier A view and the workflow views.
     Add one Wave 1 UI item to both.
  2. **The reviewed schema does not run the Wave 1 pipeline "as it stands".** `ship_lane`
     binds no route, spend or turn limit today (models are bound only for supervision). The
     minimal pipeline needs a closed Wave 1 statechart schema delta that Gate 1 reviews:
     states and transitions, initial and terminal markers, per-shape fields, the `safe_run`
     verification effect, the launched-targets scope and lane turn and spawn limits. Binding a
     live route and limits in Wave 2 is likewise a schema change and returns N1 to Gate 1; add it
     to the Wave 2 decision list. A "route kind" cannot be bound into the digest until the
     schema binds a lane route.
  3. **The restart path is unscheduled, and the `oc_controller` exception needs to be reflected.**
     Schedule the Wave 1 pause rule, the batched resume card, the degraded-store gate and the
     second-restart test in the Wave 1 lists of `prd_n` and `prd_m`. Under the maintainer's
     2026-11-28 exception, **PRD N workflows & supervision** owns the `WorkflowRunLease` and
     batched-resume adapter in `oc_controller.py` as a separate follow-up PR (`prd_m` Wave 1
     "host side of the Tier A Approval Inbox in `oc_controller`" should record that owner).
  4. **Align Wave 1 prerequisites.** `prd_n` Wave 1 host prerequisites list only the review,
     the decisions and Gate 1. `prd_m` Wave 1 also requires the Gap M3.6 contract, the
     [prd_k](prd_k.md#later-runtime-layout) module home (settled 2026-11-28 for PRD N as root
     package `oc_workflow/`), and the production ports of the daemon core and local worker
     transport (PRD M coordination); the kernel also depends on the `prd_l` `oc_schema`,
     `oc_store` and `oc_plan` production port.
  5. **Wave 1 and Wave 2 route and tool scope.** State that the synthetic route has no upstream
     credentials or egress and that a live route is refused for a plan compiled as synthetic.
     State that a Wave 2 "observe-only" supervisor with a paid blind check is not auto-admissible,
     because `health_nudge_lane` is a nudge effect and `observe_only` needs `$0` caps for
     auto-admission. Its live route and nudge-free tool subset need Tier A and Gate 1. On daemon
     restart (decided 2026-11-28), Wave 1 auto-resumes `$0` effect-allowlisted `observe_only` runs
     (Wave 1 rejects all spend caps `> 0`); Wave 2+ metered `observe_only` runs may also
     auto-resume by principle of least surprise, subject to an explicit operator warning when
     enabling the feature/lease that restart can resume long-running LLM calls incurring cost
     (bounded by remaining caps and TTL, `.coord_degraded` gate first, and Wave 2 Gate 1 review).
  6. **Wave 2 live-run conditions.** Anchor the spend limits to the durable first-write
     reservation and pre-dispatch quota admission in [prd_m1](prd_m1.md). Say what "accepted
     route" means (the staged live acceptance of the exact provider, model and placement). Say
     that "the same definition" differs only in route and limit bindings. Give the live-run
     slice its own Gate 1 note.
- [*] Frontend foundation: Wave 0 steps 1 to 5
  ([prd_m](prd_m.md#wave-0-prove-and-decide), [M3a3](prd_m3a3.md)) — **Frontend foundation Wave 0**:
  The dashboard tooling and Node pins merged in PR `#235` (`45059092`). The generator overlay tooling
  merged in PR `#349` (`fab6326b`). The [trusted dashboard runbook](../../tools/dashboard/README.md#trusted-workflow-provenance)
  merged in PR `#351` (`76197167`), with positive hosted provenance observed. The strict
  cache-only consumer merged in PR `#358` (`2a74a60d`); its full local Step 2A qualification
  remains open. Ruleset enrollment
  and the accepted-job and missing-check hosted probes remain open. Step 2A also awaits the
  [egress prerequisites](prd_m.md#wave-0-egress-relay), including a reviewed post-Slice-1B
  tooling follow-up for confined lock review and protected-main orchestration of hosted npm. The
  smaller protected-main cache-only record judge remains an open prerequisite; after it lands, the
  later [hosted npm review-consumer and base-coupled release design](spikes/m/frontend-foundation/HOSTED_NPM_CONSUMER_GATE1.md)
  remains open. Its strict atomic release primitive is unsupported by documented GitHub APIs, so
  the merge-queue/post-merge-outcome, custom-App CAS and strict-defer options require an explicit
  Gate 1 decision before implementation or qualification. Merge queue is unavailable on this
  user-owned repository without an approved organization transfer and separate protected
  orchestration; strict defer is the current fail-closed disposition.
  The existing direct-network `lock_review.py --online` steps and default-network npm steps in the
  PR-editable advisory workflow must be replaced or disabled before publishing the seed.
  The browser image build requires a passing confined signature audit of the inventoried local
  install. Step 2B needs the merged seed and a separate reviewed follow-up for confined Svelte docs
  acquisition. Steps 2 to 5 (`apps/dashboard/` shared scaffolding listed under the
  [code home](prd_m3a3.md#code-home), style guide with rule IDs & story review
  checklist, tech-stack spike, frontend foundation finish, and the typed client in
  `apps/dashboard/src/lib/client/`) are reserved here (PR `#319` merged the Gate 1
  [walkthrough](spikes/m/frontend-foundation/WALKTHROUGH.md) and draft
  [style guide](spikes/m/frontend-foundation/STYLE_GUIDE.md); operator decided on `2026-12-03` to
  wait for **PRD L1a** Slice 1 `registries-only` proxy rather than take a trusted-fetcher
  exception; coordinated with **Shared UI contract**, which owns `apps/dashboard/src/lib/contract/`
  and `apps/dashboard/src/lib/fixtures/`).
- [*] Local extension requirements and discovery ([P](prd_p.md)) — **Frontend foundation Wave 0**
  (`codex/extensions-prd`), documentation only. Extension execution and implementation ownership
  remain open until the extension-point and trust-boundary design is reviewed. The workflow-screen
  design supplement stays with **Dashboard design**.
- [*] Shared UI contract and fixture set
  ([Gap M3.6](prd_m3.md#concrete-gaps-and-checkboxes)) — **Shared UI contract**
  (`ui-contract-design`, then `ui-contract`; design
  [walkthrough](spikes/m/ui-contract/WALKTHROUGH.md)). It owns
  `apps/dashboard/src/lib/contract/` and `apps/dashboard/src/lib/fixtures/` (core contract and
  fixtures merged on `main`; Step 2A overlays clean scratch-generated scaffolding around them with
  zero collision). The client is built on its work in step 5.
- [*] Common egress relay and credential broker ([prd_l1a](prd_l1a.md)) — **Common egress relay &
  credential broker** (`l1a-egress-reserve`). Owns [prd_l1a](prd_l1a.md), its spikes under
  `docs/prds/spikes/l1a/`, and the new shared address-policy library, egress relay, sandbox shim,
  canary harness, and credential broker adapters (staged starting with the `registries-only` slice
  needed by [Wave 0](prd_m.md#wave-0-egress-relay)). Coordinates with existing owners before
  touching `oc-sandbox`, `oc-bridge.py`, `oc_controller.py`, or `tools/dashboard/box.py`, and
  leaves `prd_l1.md` amendments and `prd_l1a.md` decision updates to dedicated reviewed PRs after
  operator decisions.
- [*] PRD O — CI speedups, deterministic content-hashed caching, and test tiers
  ([prd_o](prd_o.md), [prd_o1](prd_o1.md), [prd_o2](prd_o2.md), [prd_o3](prd_o3.md)) — **CI
  speedups, caching & test tiers** (`ci/prd-o-reserve`, then phase branches after open decisions
  and Gate 1 review). Owns `docs/prds/prd_o*.md` and PRD O CI speedup, caching, and test-tier
  changes in `.github/workflows/pr.yml`, `.github/workflows/ci-baselines.yml`, `tools/ci/run.py`,
  `tools/ci/toolchain.py`, and `tests/test_ci*.py`. PR `#235` has merged; its temporary sequencing
  hold no longer applies. Other lanes remain free to register
  new suites in `tools/ci/run.py` and update the matching suite-inventory test in
  `tests/test_ci.py`. Future edits to `tools/ci/sonar-project.properties`,
  `tools/ci/supervisor.py`, `tests/test_ci_supervisor.py`, `.github/workflows/dashboard.yml`,
  and `tools/dashboard/**` require coordination with the dashboard and Sonar owners under their
  current reservations; this PRD O reservation assigns no new ownership of those paths. Coordinates
  before touching `tools/ci/core_coverage.py`, `tools/ci/coverage_check.py`,
  `tools/ci/sonar_ci.py`, or shared `mise` pinning ([prd_f](prd_f.md)). Does not alter
  [prd_k](prd_k.md) required-check ownership or the two-workflow Sonar trust boundary.
- [*] Pinned host tools, per-instance DNS, and local HTTPS
  ([F](prd_f.md), [D](prd_d.md), [E](prd_e.md)) — **Pinned host tools, DNS & local HTTPS**
  (sequential: PRD F -> PRD D -> PRD E). Owns `tools/mise.toml`, `tools/mise.lock`,
  `lockcmp.py`, and the PRD D/E DNS and TLS implementation; excludes `tools/ci/` and
  `tools/dashboard/`, and coordinates with in-flight `oc-sandbox` launcher work and
  [prd_l1a](prd_l1a.md) on egress relay / brokered data-source naming and CA scope.

Coordinate SSH fixtures and remote acceptance with **Warm worker seeding**
(`codex/warm-worker-seeding`). That workstream owns [I5](prd_i5.md) warm-start
seeding and cache qualification. The initial SSH onboarding and first run are
reserved above.

## Implementation review gates

These gates apply to work from any PRD, including a PRD that has already passed design review.

1. **Before implementation**, write a short pseudocode walkthrough of the proposed behavior.
   Cover the normal flow, failure and recovery paths, trust boundaries, and how tests will verify
   them. Include the proposed resolution of every open choice being made during implementation
   whose selected option did not receive explicit security review in the PRD. Get both a security
   review and a general PR-style review of the walkthrough and those choices. Address actionable
   findings and get the revised design re-reviewed before coding.
2. **After implementation and before merge**, get both reviews on the actual PR diff and test
   evidence for the exact commit under review. Check that the implementation and the choices it
   made match the reviewed design. Explain deviations and return material design changes to the
   first gate. Verify findings, fix them, add regression coverage where required, and get the
   updated commit re-reviewed until actionable findings are resolved.

Record the reviewed design revision, implementation commit and outcomes in the PRD or PR.
These gates are in addition to the [Human review gate](../../AGENTS.md#human-review-gate).

| PRD | Grouping | Status |
|---|---|---|
| [prd_a](prd_a.md) | Postgres reachable from the host (`-P 5432`, `-P 5433:5432`) | implemented; reopened for a host Python isolation fix (external and human review pending) |
| [prd_b](prd_b.md) | OpenCode upgrades ready before launch; no drop to the host shell | pre-launch slice human-approved; in-app restart and final review open |
| [prd_c](prd_c.md) | Worktree defaults: current repo, `wt/<repo>/NAME`, relaunch | implemented; external static review complete; human review passed |
| [prd_d](prd_d.md) | Per-instance address and DNS name (no port mapping needed) | forwarding feasibility measured; implementation open |
| [prd_e](prd_e.md) | Local HTTPS / TLS per instance (same URL in pod and on host) | CA feasibility measured, including host-browser subset; implementation open; depends on prd_d |
| [prd_f](prd_f.md) | Host tool dependencies, pinned and organised (mise) | dependency feasibility measured; implementation open |
| [prd_g](prd_g.md) | Carry-over from the parallel-instances plan | backlog |
| [prd_h](prd_h.md) | Warm start: shared setup (images, OpenCode install) done once under a lock | implemented; real acceptance passed; external static review complete; human review passed |
| [prd_i](prd_i.md) | OpenCode orchestrator and sandbox fleet | proposed; host-only Claude routing spike open |
| [prd_j](prd_j.md) | Host configuration and bridge merge tool preferences | proposed; TOML and editor design deferred |
| [prd_k](prd_k.md) | Contributor checks and repository layout | local CI and documentation PoCs human-approved; hosted qualification and final review open |
| [prd_l](prd_l.md) | Composable sandbox config, host providers, comm adapters, and orchestrator config MCP | offline spike PoC slice human-approved; external secret isolation ([prd_l1](prd_l1.md)), a common egress relay and credential broker plan ([prd_l1a](prd_l1a.md), proposed 2026-12-01, decisions open), production port, and final review open |
| [prd_m](prd_m.md) | Model telemetry, cross-model orchestration, and a shared SvelteKit control plane | local hub and worker proof merged; Wave 0 Steps 2–5 Gate 1 [walkthrough](spikes/m/frontend-foundation/WALKTHROUGH.md) and draft [style guide](spikes/m/frontend-foundation/STYLE_GUIDE.md) merged in `#319`; generator overlay merged in `#349`; trusted dashboard provenance runbook merged in `#351`; Step 2A awaits ruleset enrollment, hosted enforcement probes, the open cache-record judge prerequisite, the later [hosted npm consumer/release design and release-model decision](spikes/m/frontend-foundation/HOSTED_NPM_CONSUMER_GATE1.md), and the [Wave 0 egress prerequisites](prd_m.md#wave-0-egress-relay); Step 2B also awaits qualified Svelte docs acquisition; [Tauri desktop](prd_m3b.md) only if its Tauri qualification passes, otherwise [loopback UI first](prd_m3a.md), and either only after the shared frontend qualification; final review open |
| [prd_n](prd_n.md) | First-class long-running workflows (`workflow@1`), host metrics, zero-authority System-1 + blind-check supervision, non-blocking Human Inbox, and declarative `oc-ui@1` dashboard surfaces | Waves 1A (`#118`), 1B (`#126`), 1C (`#215`), 1D (`#242`), 2A (`#251`), 2B (`#263`), 2C (`#269` + hardening `#276`), and 3A (`#274`) merged on `main`; live statechart-v2 dispatch, N3 surfaces, and human review pending |
| [prd_o](prd_o.md) | CI build & test duration trends, test-scope expansion (spikes, integration, secret-gated live inference smoke), and deterministic content-hashed GitHub Actions caching | reserved (`[*]`); empirical CI baseline measured (`9b608f43`), ShellCheck direct download landed ([prd_o1](prd_o1.md)), coverage package policy decided ([prd_o2](prd_o2.md)); open decisions, Gate 1 & human review pending |
| [prd_p](prd_p.md) | Operator-loaded extensions: local unpacked first, discovery and cards later | requirements draft reserved; oc-sandbox target confirmed; manifest details, isolation and extension points need design and review before implementation; human review open |

The imported findings are evidence, not production implementation:

- [D1](prd_d1.md): `spike-d1` at `41f58da`; user-observed main 31, matrix 12, restart 8, atomic 12
  and dynamic 2 checks passed. The production teardown fix is separate work.
- [F](prd_f.md): `spike-f` at `d1027f6`; 123 checks, or 128 with the newer-mise option, passed on
  both host and devbox.
- [E1](prd_e1.md): `spike-e1` at `7c16f4d`; 2,268 matrix results and a separately observed six-case
  E/X subset in each host browser. Those host observations do not cover the full browser matrix.

Already answered and needing no PRD (from the 2026-11-15 issue list):

- **Relaunch after OpenCode exits:** `oc-sandbox -i feat-a` alone is enough. The working directory defaults
  to `wt/feat-a`, which is already the worktree, so `-W` isn't needed again. Port mappings are stored on
  the pod and kept until a new `-P` is given. `-P` can be repeated (`-P 3001:3000 -P 8081:80`) or
  comma-separated. A remaining gap is tracked in [prd_c](prd_c.md): a different `-W` is silently ignored
  once the worktree exists.
