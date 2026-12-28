# prd_m: Model telemetry, cross-model orchestration, and unified control plane

[Index](README.md) · children: [model selection, reasoning variants & dual-window quotas](prd_m1.md),
[cross-model & cross-sandbox orchestration](prd_m2.md),
[unified control plane, threads, embedded browser & confined terminals](prd_m3.md) · related:
[per-instance DNS](prd_d.md), [local HTTPS/TLS](prd_e.md), [orchestrator fleet](prd_i.md),
[worker fleet & browser wall](prd_i2.md), [credential broker](prd_i3.md),
[LLM gateway](prd_i4.md), [composable config & external brokers](prd_l.md),
[host credential brokering](prd_l1.md), [common egress relay](prd_l1a.md)

## Executive summary

PRD M extends `oc-sandbox` from single-sandbox launches and scattered browser/terminal windows into
a cohesive, zero-trust multi-model control plane covering three tightly linked areas:

1. **Normalized model selection, reasoning levels, and dual-window (`5h` + `7d`) quota telemetry**
   ([prd_m1](prd_m1.md)) for Codex (OAuth subscription / Responses / host-confined App Server) and
   Claude (Claude Code / OAuth / API) routed through OpenCode and the host LLM broker — closing the
   gap where ACP exposes only per-session context/cost (`usage_update`) and omits account-level
   rolling 5-hour and 7-day weekly quotas, while enforcing strict request-body allowlisting (blocking
   provider-side egress tools) and durable pre-flight spend-cap reservations.
2. **Cross-model, cross-sandbox orchestration ("orchestrator of orchestrators")**
   ([prd_m2](prd_m2.md)) supporting intra-sandbox OpenCode `task` subagents, capability-scoped
   inter-sandbox messaging across different model families and local/remote Podman hosts (e.g.,
   parallel Codex implementors each paired with an adversarial Claude reviewer), and host-enrolled
   external top-level peer streams, all addressed unambiguously as `"NAME"` (local),
   `"REMOTE / NAME"` (remote), or `"@PEER"` (external harness).
3. **Shared SvelteKit control plane (Tauri v2 or hardened loopback web, in the order the
   [control-plane decision](#control-plane-decision) sets)**
   ([prd_m3](prd_m3.md)) replacing per-sandbox Chrome windows and terminals with a single
   `Project -> Sandbox -> Thread` workspace where both the human operator and the root orchestrator
   message the same targets, alongside confined embedded terminal emulation (`opencode-tui` and
   `shell`) and **opt-in embedded sandbox browser views** (per-sandbox `Browser` tab + fleet-wide
   PiP "Browser Wall" shown only for sandboxes with `cap:browser.chromium@1.0`, powered by pod-local
   `builtin/chromium-managed`, [prd_d](prd_d.md) `<NAME>.oc-sandbox.internal` DNS, [prd_e](prd_e.md)
   name-constrained leaf certs, composable browser bundles defaulting to token-efficient
   `builtin/browser-axi`, and an authenticated CDP arbiter) inside zero-network null-origin iframes
   with `oc_controller` generation-fenced input leases.

```mermaid
flowchart TB
    subgraph UI["Trusted Control Surface (Tauri v2 Native UDS Bridge + Loopback Web UI)"]
        CHROME["Trusted Host Chrome\n(Project -> Sandbox -> Thread, Approvals, 5h/7d Quotas, Lease & WS Owner)"]
        THREADS["Inert Thread View\n(Host Write-Ahead Provenance Badges)"]
        PTY["Confined PTY & Browser Frames\n(Null-Origin Sandboxed xterm.js & Browser Canvas, connect-src 'none')"]
    end

    subgraph HOST["Trusted Workstation Daemon (oc_daemon · $STATE/registry.sqlite)"]
        CTRL["oc_controller\n(Approvals, PaidFallbackGrant, InputLease, <1s Cascade Revoke)"]
        CAT["ModelCatalog & Variant Lowerer"]
        QUOTA["QuotaLedger ($STATE)\n(Passive Header Tap + Durable Pre-Flight Reservation)"]
        HUB["oc_hub\n(Command/Event/Projection, RoutingEdge ACLs, Read-Only Spool)"]
        MUX["Unified Per-Job Broker\n(oc_broker_http /llm/* Allowlist + /mcp/oc-swarm)"]
        ANSI["Allowlist Host VT/UTF-8 Scrubber + CDP Browser Arbiter"]
    end

    subgraph FLEET["Untrusted Sandboxes (Local Podman & Remote SSH Workers)"]
        ORCH["Root Orchestrator (-o)\nOS-Sandboxed, Depth 0 (PARENT_TASK)"]
        SB_LOCAL["Local Sandbox 'NAME'\n(opencode serve job UDS + tmux + opt-in chromium-managed)"]
        SB_REMOTE["Remote Sandbox 'REMOTE / NAME'\n(Cross-Model Reviewer over SSH ControlMaster)"]
        EXT["External Stream '@PEER'\n(0o600 UDS + ocpeer_ Token, UNTRUSTED_PEER_DATA)"]
    end

    CHROME <-->|"UDS (Tauri) / 127.0.0.1 Cookie+CSRF+Ticket (Web)"| HUB
    CHROME <--> CTRL
    CHROME <--> QUOTA
    THREADS <--> HUB
    CHROME <-->|"Dedicated MessageChannel (No Lease Token in Iframes)"| PTY
    CHROME <-->|"Authenticated PTY & Browser WS (Ticket + Origin Pin)"| ANSI
    ORCH <-->|"0o700 UDS MCP"| HUB
    EXT <-->|"0o600 UDS + ocpeer_"| HUB
    HUB <-->|"Hardened HTTP/SSE Client (No Redirects/Gzip) -> Job UDS"| SB_LOCAL
    HUB <-->|"Hardened HTTP/SSE Client -> ssh -L Remote Job UDS"| SB_REMOTE
    ANSI <-->|"podman exec / Job UDS (PTY + Managed CDP Arbiter)"| SB_LOCAL
    ANSI <-->|"Hardened SSH tmux / ssh -L Remote Job UDS"| SB_REMOTE
    SB_LOCAL & SB_REMOTE & ORCH -->|"ocjob_ Bearer (Zero MITM)"| MUX
    MUX -->|"Passive Header & SSE Usage Tap"| QUOTA
    CAT --> MUX & HUB
```

## Architecture ranking and synthesis (3-way design review)

Three independent architecture lenses evaluated all three requirements against `oc-sandbox`'s
zero-trust invariants (`prd_i`, `prd_i3`, `prd_i4`, `prd_l`, `prd_l1`):

| Rank | Lens / Approach | Core Strengths | Key Weaknesses / Limits | Role in Selected Synthesis |
|---|---|---|---|---|
| **#1 (Selected Combination)** | **First-Principles Protocol & Threat Model** anchored on **Existing `oc-sandbox` Stack**, **Mirroring T3Code Patterns** | Preserves every `prd_i`/`prd_l1` boundary (zero secrets in sandboxes, host-owned `oc_controller` approvals, no host `git` or host writes in `~/opencode-sandbox`); clean 3-subplane model/reasoning/quota split with provider-tool egress allowlisting and atomic budget reservations; bijective RFC-1123 addressing (`"NAME"`, `"REMOTE / NAME"`, `"@PEER"`); unforgeable host write-ahead provenance; SvelteKit loopback UI followed by Tauri v2. | Requires building our own SvelteKit frontend views and Tauri packaging and `oc_daemon` SQLite event/mailbox projection (~3.5–5 weeks across phased slices). | **Adopted baseline** across `prd_m1`, `prd_m2`, and `prd_m3`. |
| **#2** | **Pure Incremental Patch on Existing `oc-sandbox` + tmux CLI** | Fastest path to M1/M2 (~1.5–2 weeks); zero frontend toolchain. | Does not eliminate Chrome/terminal window sprawl or deliver unified desktop/web agent threads + embedded terminal emulation. | Incorporated directly into M1/M2 (`oc_broker_http`, `oc_plan`, `oc_config_mcp`, host-trusted `$STATE/worktrees` auto-discovery) while adding M3 UI/PTY cleanly on top. |
| **#3 (Rejected for Direct Adoption)** | **Fork or Embed `pingdotgg/t3code` (MIT)** | Polished out-of-the-box React thread/diff UI, `packages/contracts`, SQLite Command/Event/Projection + Outbox, `CheckpointReactor`, mid-thread provider handoff. | **Inverted trust model:** Node + `node-pty` + Electron server runs directly on host UID/worktrees with local CLI credentials; retrofitting rootless Podman `pasta`, `safe_run` git isolation, `prd_l1` host-only brokers, SSH workers, and autonomous multi-sandbox lanes costs more (~5–8 weeks + rebase debt) than mirroring its best patterns cleanly. | **Mirror patterns only** (shared contracts, SQLite Command/Event/Projection + Outbox, mid-thread handoff, containerized `safe_run` turn checkpoints); do **not** fork/embed T3Code. |

## Shared `oc_controller.py` extensions & cascade invariants

All three child PRDs share three explicit extensions to `oc_controller.py` ([prd_i3](prd_i3.md)):

1. **`Role.EXTERNAL_PEER`:** Authenticates host-enrolled `@PEER` harnesses with `ocpeer_...` tokens
   and zero approval, spawn, or filesystem authority.
2. **`PaidFallbackGrant`:** Durable operator-approved record bound to
   `(source_bucket_id, target_api_route_id, allowed_models, max_spend_usd, max_concurrent, expires_at)`
   with persistent `spent_usd` and pre-flight reservations surviving daemon/controller restarts.
3. **`InputLease`:** Strictly ephemeral in-memory PTY and Browser write lease bound to
   `(operator_session, connection_id, target_addr, sandbox_incarnation, surface_kind, generation,
   expires_at)`, with surfaces `opencode-tui`, `shell`, and `browser`. Expiry, handoff, or a
   daemon/controller restart invalidates old stamps. Enforce the stamp at actual dispatch and
   discard queued input for the previous generation ([prd_m3](prd_m3.md)).
4. **Unified `<1s` Revocation Cascade:** Revoking a sandbox, worker, or `@PEER` in `oc_controller`
   cascades in `<1s` across `/llm/*` streams, `/mcp/oc-swarm`, `oc_hub` (`RoutingEdge` removal +
   waking blocked `agent_wait` callers), `oc_pty_relay`, and the browser CDP arbiter (`InputLease`
   revocation + PTY/browser stream disconnect).

## First PoC split

Build two local PoCs in parallel. The first integration test is one operator-driven OpenCode turn
that streams a response, edits a scratch file, and loses access when its job grant is revoked.

- [ ] **Local OpenCode integration** — launch one real OpenCode worker in a disposable Podman job.
      Use a private job endpoint and one model route through a host broker with a synthetic
      upstream ([I4](prd_i4.md), [M1.1–M1.2](prd_m1.md#concrete-gaps-and-checkboxes), and
      the local transport slice of [M2.2](prd_m2.md#concrete-gaps-and-checkboxes)). Own the
      local launch and broker adapter, isolated scratch workspace, and prompt, file edit, and
      revocation checks. Use synthetic credentials throughout this slice.
  - [x] Standalone devbox transport proof with OpenCode 2.3.0 and a synthetic model.
        The probe verified the streamed reply, native file write, revocation, and cleanup on
        rootless Podman with SELinux enforcing. See the [probe and run instructions](spikes/m/local/README.md).
  - [x] Attach the local transport to the coordination hub and verify the joint restart case below.
        The [joint synthetic proof](spikes/m/local/README.md#joint-coordhub-proof)
        verified live stream revocation, zero delivery on reopen against the same worker,
        and a fresh incarnation at the original address.
- [*] **PRD M coordination** — implement local target addressing and the send, status, and revoke
      workflow with a fake worker. Own the hub and registry together, including the thread
      projection and persistence tests ([M2.1 and M2.3](prd_m2.md#concrete-gaps-and-checkboxes)
      and [M3.1](prd_m3.md#concrete-gaps-and-checkboxes)). Start with the local address grammar
      and leave the worker ID migration, remote peers, and cross-model handoff for later slices.

Agree on one small command/event contract before implementation, with host-assigned job and thread
identities, bounded events with provenance, and terminal revocation semantics. Use the same fixture
in both lanes. The coordination lane owns the registry and outbox. The local integration lane
owns the worker transport and broker lifecycle. Make shared controller and schema changes through a
single coordinated integration change. The joint test replaces the fake worker with the local
OpenCode job and verifies that revocation stops its stream and denies the next call. It also
queues a turn, revokes before transport handoff, restarts the outbox with the same worker
incarnation, and verifies zero delivery under the old grant ([M2 recovery](prd_m2.md#failure-recovery-and-verification-tests)).

The [existing reservations](README.md#workstream-reservations) cover real subscription sign-in,
first SSH onboarding, and maintainer acceptance. Those integrations, full quota telemetry,
desktop and browser surfaces, and human review remain open. Review each lane's implementation
walkthrough and final diff under the [implementation review gates](README.md#implementation-review-gates).

The next local proofs are the [compiled profile](prd_l.md#local-compiled-profile-proof) and the
read-only M3.1 thread projection. They can run in parallel using synthetic fixtures and the
merged M command/event contract. When the frontend is built, and in which shell, is set by the
[delivery order](#delivery-order) and the [control-plane decision](#control-plane-decision).

## Scope and phased milestones

- [ ] **M1 — Model selection, reasoning variants, and dual-window (`5h` + `7d`) quota telemetry**
      ([prd_m1](prd_m1.md)): unify `/llm/*` onto `oc_broker_http.py` with per-provider request-body
      allowlisting (blocking provider-executed network tools in `managed` pods), compile
      host-authorized OpenCode `variants` (`OPENCODE_DISABLE_MODELS_DEV=1`) with host-side provider
      lowering, capture passive 5h/7d headers + OS-confined `codex app-server`
      `account/rateLimits/read` into `$STATE/telemetry/quota_state.json`, and enforce pre-dispatch
      quota admission + durable `PaidFallbackGrant` pre-flight spend reservations.
      *(Estimated: 4–6 days.)*
- [ ] **M2 — Cross-model, cross-sandbox orchestration and unambiguous addressing**
      ([prd_m2](prd_m2.md)): lock RFC-1123 addressing (`"NAME"`, `"REMOTE / NAME"`, `"@PEER"`),
      resolve the `worker@1` slash-free ID migration (preserving `is_builtin_id()` immutability),
      upgrade `oc-opencode-run.py` to per-job UDS `opencode serve` + `tmux`, harden `oc_daemon`'s
      HTTP/SSE client against hostile `opencode serve`, and add capability-scoped `oc_hub` MCP
      messaging with monotonic `SubtreeBudget` attenuation, per-edge turn budgets, nonce-framed
      `UNTRUSTED_PEER_DATA`, cycle-free waits, and host-owned `:ro` `/run/oc-inbox/` patch staging.
      *(Estimated: 5–7 days.)*
- [ ] **M3 — Unified Tauri v2 + hardened web control plane, confined PTY, and opt-in embedded
      browser views** ([prd_m3](prd_m3.md)): build `oc_daemon.py` (`$STATE/registry.sqlite`
      Command/Event/Projection + Outbox, auto-importing host-trusted `$STATE/worktrees/<NAME>` via
      `O_NOFOLLOW`), a SvelteKit static SPA in the shell the
      [control-plane decision](#control-plane-decision) selects: [Tauri v2](prd_m3b.md) with a
      minimal Rust UDS bridge, or hardened [loopback web mode](prd_m3a.md) (bootstrap-code
      exchange + `HttpOnly` cookie + CSRF + single-use WS tickets) first, full-key write-ahead provenance receipts, Trusted Chrome Approval Inbox + 5h/7d
      quota bar, zero-network null-origin `xterm.js` iframe behind an allowlist host VT/UTF-8
      scrubber + non-blocking PTY relay, opt-in per-sandbox `Browser` view + fleet PiP Browser Wall
      (backed by `builtin/chromium-managed`, [prd_d](prd_d.md)/[prd_e](prd_e.md) internal HTTPS,
      authenticated `managed` CDP arbiter, and composable `builtin/browser-axi` / MCP bundles),
      and Pattern 4 in `orchestrator_skills/oc-sandbox-authoring/SKILL.md`.
      *(Estimated: 10–15 days including M3 browser views & arbiter.)*

## Delivery order

Operator direction from the 2026-11-28 planning session. This section orders the control-plane
side. The workflow side is ordered in [prd_n](prd_n.md#delivery-order). The two lists share wave
numbers and the same [shared blockers and decisions](#shared-blockers-and-decisions). Change both
in one PR when a wave moves.

A `[ ]` below tracks delivery in this plan. It does not open or release a
[reservation](README.md#workstream-reservations). An item inside a reserved scope keeps its
owner, named in brackets where the index reserves it.

Direction recorded:

- Prove the tech stack on a thin live slice before rebuilding the whole
  [locked design](spikes/m/dashboard-design/DESIGN.md). That design is a UX mockup: the target
  for look and feel, not an implementation guide ([prd_m3a3](prd_m3a3.md#direction-recorded)).
- Lock the frontend's conventions before any UI stream starts: the stock skeleton, the style
  guide and the test pyramid ([prd_m3a3](prd_m3a3.md)).
- Tauri becomes the only shipping shell if Tauri qualification passes, once the shared frontend
  qualification has passed. See the [control-plane decision](#control-plane-decision).
- The first end-to-end example is a minimal crew pipeline ([prd_n](prd_n.md#delivery-order)).
- The slice uses a synthetic model route first, as the [local proof](spikes/m/local/README.md)
  does, so it does not wait on live providers. The operator confirmed this on 2026-11-28 and
  added one live run of the same pipeline in Wave 2, as soon as a live route is accepted.

### Wave 0: prove and decide

These unblock every later stream. The frontend steps run in order, because each needs the one
before it. The other items run in parallel with them.

In order:

- [ ] **Step 1: production code home and toolchain pins.** Decided by the operator on
      2026-11-28: the frontend lives in `apps/dashboard/`, which holds the generated project as
      it comes, with the Tauri shell in `src-tauri/` inside it
      ([prd_m3a3](prd_m3a3.md#code-home)). PR `#235` merged the Node pins and dashboard tooling.
      Land the Rust pin ([prd_f](prd_f.md)) after the Step 3 shared frontend qualification
      passes and before the Tauri qualification starts.
      Where the daemon modules live is not decided here. It stays with
      [prd_k](prd_k.md#later-runtime-layout) and is needed before the Wave 1 daemon port, not
      before steps 2 to 5.
- [ ] **Step 2: seed the common base** ([prd_m3a3](prd_m3a3.md#skeleton)). Generate the stock
      `sv create` project in a clean scratch directory with the settled add-ons only, without
      installing, and with async Svelte on; record the pinned command sequence and generator
      manifest from that clean output, assert zero path collision with the already-merged
      `apps/dashboard/src/lib/{contract,fixtures}/` trees, and overlay generator-owned files into
      `apps/dashboard/`. In Step 2A, resolve without installing, write and validate the stamp
      under [prd_f](prd_f.md), and use its `before` and exclusions for the R checks. Seal the review,
      R and input evidence before committing. Verify the committed manifest, `.npmrc`, lock and
      stamp against the seal and run the protected-base offline lock judge on the committed inputs
      before the first frozen install. Install with scripts disabled, verify the resulting tree
      against the reviewed lock, and retain its `app-tree.manifest.json` in private tooling state.
      Require a passing confined local signature audit bound to that inventory before building
      the browser image or running other installed package code. Commit `playwright-image.lock`
      with its deviation entry and run the full trusted dashboard job on the final seed head. Before
      release, require the protected-main judge to accept the exact canonical cache-only
      `GENERATOR.md`, and retain the final-head/current-base hosted npm operational receipt bound to
      the committed package inputs; the static trusted job does not substitute for that receipt.
      Storybook and `devtools` are excluded from the base. Step 2B starts acquisition after
      the seed merges and its separate Svelte docs follow-up lands and qualifies. Both steps
      depend on the [egress prerequisites](#wave-0-egress-relay).
- [ ] **Step 3: tech-stack spike** ([prd_m3b](prd_m3b.md#tech-stack-spike)). Under
      `docs/prds/spikes/`, it reruns the generation and checks it against the manifest. It then
      builds scratch variants on a copy of the base, each with its own frozen lockfile: one for
      each Storybook framework and one with `devtools`. Before any installed package code runs,
      verify an inventory and pass the confined signature audit for the base and every distinct
      variant graph; reuse evidence only for an exact identical graph and immutable installed-tree
      digest. It runs two sets of checks: the
      [shared frontend qualification](prd_m3a3.md#shared-frontend-qualification), then the
      [Tauri qualification](prd_m3b.md#tauri-qualification). It feeds the
      [shell order](#control-plane-decision) and the
      [UI SDK decision](prd_m3a2.md#open-decision).
- [ ] **Step 4: finish the frontend foundation** ([prd_m3a3](prd_m3a3.md#order-of-work)).
      Promote the winning Storybook framework and each add-on that qualified into the code
      home. Resolve the promoted set into a candidate lockfile (a networked step, which waits
      for the [egress relay](#wave-0-egress-relay)), review that exact graph, and
      commit it as the production lockfile. Rerun the shared checks on the promoted project,
      and the full `devtools` isolation checks too if `devtools` was promoted. Add the test
      harness in two browser engines and the style guide with rule IDs. Establish and pass the
      nonwaivable SG-11.7 release-versus-E2E bundle differential here; Step 5 extends and reruns
      it over the typed client and real fixture harness. Before the final Step 4 merge, require
      protected-main online review and a confined hosted npm operational receipt for the exact
      final head, current protected base and committed package inputs, then recheck that base
      immediately before merge. A static trusted dashboard receipt does not replace those runs.
- [ ] **Step 5: join the client to the contract** ([prd_m3a3](prd_m3a3.md#order-of-work)). Build
      the typed client and the session-generation fence on the merged contract and fixtures.
      It needs step 4 and the Gap M3.6 merge below, whichever comes later.

Who starts when:

- **Critical path.** Networked work in Steps 2 to 4 waits for the applicable
  [egress prerequisites](#wave-0-egress-relay). The trusted dashboard runbook merged in `#351`
  (`76197167`), and positive hosted job provenance was observed. Step 2A still requires ruleset
  enrollment and hosted probes that show the rule accepts the exact trusted job and blocks a PR
  missing the check. Shared UI contract and fixtures (`apps/dashboard/src/lib/{contract,fixtures}/`)
  are already merged on `main`. Every later UI stream waits for step 4 or 5. Contract, fixture,
  design, host, and non-networked Gate 1 / style-guide drafting work can proceed
  ([Wave 0 Steps 2–5 Gate 1 walkthrough](spikes/m/frontend-foundation/WALKTHROUGH.md),
  [draft style guide](spikes/m/frontend-foundation/STYLE_GUIDE.md)).
- Drafting the style guide can begin during steps 2 and 3. It is finished in step 4.
- The conversion lane starts after step 4. It builds presentational components, which read no
  data.
- Every other UI stream starts after step 5.
- Contract, fixture, design and host work does not wait for a spike result.

In parallel with those steps:

<a id="wave-0-egress-relay"></a>

- [x] **Interim dependency fetch for TypeScript coverage** (operator decision, 2026-12-03).
      The [K1 coverage job](prd_k1.md#typescript-coverage-dependency-order) may prefetch the
      existing UI contract harness lockfile's pinned npm tarballs for a token-free offline
      install and test. The Wave 0 production dependency steps follow the common relay policy
      below. Skip the interim fetch if the [Slice 1 relay path](prd_l1a.md#ordering-and-cross-links)
      is ready for the K1 runner first. If the fetch ships first, the relay migration owns
      switching the K1 job and deleting the temporary path.

- [ ] **Common egress relay** ([prd_l1a](prd_l1a.md); operator direction, 2026-12-01). Every
      networked step of the dashboard lane waits for its qualified confinement path. Slice 1B
      landed in PR `#360` (`336d2df8`), and its recovery landed in PR `#361` (`c24a9c7d`).
      Slice 1B covers the dashboard box tool's `registries-only` path for npm resolution, frozen
      and refresh installs, and image builds. The relay is also the network for the opencode agent
      sandboxes ([prd_i](prd_i.md)), so it is built once for both. It has open decisions and a
      first spike in [prd_l1a](prd_l1a.md#decisions-and-open-items). Contract, fixture and design
      work can proceed independently.
      - **Generator acquisition (Step 2A prerequisite).** Egress owns the separate post-Slice-1B
        producer and verified cache handover for both pinned tarballs.
        Wave 0 owns the strict cache-only consumer. Its signal-custody amendment received
        both reciprocal Gate 1 CLEAR verdicts, and Egress confirmed Wave 0's
        ownership of the narrow signal helper. The strict cache-only consumer merged in
        PR `#358` (`2a74a60d`). Before any live Step 2A scaffolding, even without an install,
        qualify that consumer in the complete local route and qualify the separate producer
        and its verified cache handover. From the intended checkout, invoke the host driver with
        exact `/usr/bin/python3 -I -B tools/dashboard/generate.py run --cache-only` (with any
        `--repo` identity assertion handled separately). On first-run publication that single host
        invocation launches the two internal confined-box `sv create` runs, compares their trees,
        and publishes the records. Any later reproducibility rerun, including Step 3, invokes the
        same host command again and follows its verification path; `generate.py` itself does not run
        inside either confined box. The final committed `GENERATOR.md` must record that
        system-interpreter command. A separate tools/CI follow-up must qualify a protected-main
        trusted judge that derives the expected Node version from protected-main
        `tools/dashboard/toolchain.py`, requires the manifest Node/LTS header to match protected
        pins, then requires Git mode `100644` and an exact byte match to
        `generator_md(<protected_main_pinned_node_version>, cache_only=True)` on the exact final head after its PR
        branch is published but before final seed merge or release. It rejects the legacy record,
        symlinks, gitlinks and every other non-canonical record; this remains a prerequisite, not an
        implemented gate.

        - [ ] Review, implement and qualify the focused
          [protected-main cache-only generator-record judge design](spikes/m/frontend-foundation/CACHE_ONLY_RECORD_JUDGE.md)
          in separate tooling/CI changes before Step 2A release; keep activation, exact accepted
          bytes, tree selection and protected-workflow provenance within the reviewed design.
      - **Confined lock review and hosted npm (Step 2A prerequisites).** Land a separate reviewed
        tools and CI follow-up after Slice 1B. Egress owns the acquisition path and verified
        handover. Wave 0 owns the review consumers. Qualify local access to npm registry
        metadata, keys and OSV. Only protected-main orchestration may grant relay access for hosted
        online review and npm operations. It stages PR objects as data and binds the review to
        the exact PR head and protected base before hosted install. Qualify hosted npm re-resolution,
        frozen install and signature audit under confinement, and run hosted `npm ls` offline.
        Before release, retain an operational receipt bound to the exact final head, current
        protected base, and committed `package.json`, `.npmrc`, `package-lock.json`, and
        `package-lock.review.json`. It must name successful confined hosted npm re-resolution,
        scripts-disabled frozen install, inventory-bound signature audit, and offline `npm ls`;
        the trusted static judge does not substitute for that receipt. Recheck the protected base
        immediately before final Step 2A merge or release; if it changed while hosted jobs ran,
        repeat the exact-head/base hosted proofs and receipt.
        Replace or disable the ordinary PR-editable workflow's direct-network
        `lock_review.py --online` steps and default-network Docker npm steps before publishing
        `dashboard-base`. Runner choice and approval remain open. Use the pinned Node/npm toolchain
        and exact committed `package.json`, `.npmrc` and `package-lock.json`. Re-resolution applies
        the validated stamp's `before` and exclusions.

        - [ ] Complete the separate hosted npm review-consumer and base-coupled release-contract
          Gate 1 review, implementation, qualification and explicit handoff before Step 2A release.
          That design is not included or claimed landed by the cache-judge documentation change.
      - **Confined Svelte docs acquisition (Step 2B).** Land a separate reviewed tooling follow-up
        after the seed merges. Egress owns acquisition and verified handover, and Wave 0 owns
        the snapshot and independent re-derivation consumers. Derive the snapshot from the
        merged seed lock and compare it offline against the exact docs PR head and the
        independently read second-party verdict digest.
      - [x] **Interim path for the lockfile review (decided 2026-12-03: wait for `PRD L1a`
            Slice 1 `registries-only` proxy).** At the time, the package manager's fetch destinations
            came from third-party registry data. A dependency can be a tarball URL, a git URL or
            a file or link spec, so "it runs no package code" does not
            make the network safe. Registry data **chooses destinations**. The narrowest network
            `box.py` used then was none, and a resolve could not run without network. A boxed
            resolve had to wait for the relay.
            The operator considered two options.
            - **Wait for the relay's `registries-only` slice (chosen 2026-12-03; recommended)** —
              that slice addressed the destination risk, and the generator and the installs of
              steps 3 and 4 needed it. `oc_egress/` Slice 1A had merged in `#305`, and Slice 1B
              (`box.py` wiring) was the remaining relay prerequisite at the time. The decision
              required every networked step to run in a box without a trusted-fetcher exception.
            - **A trusted-fetcher exception (not chosen)**, recorded as a one-off and not a box: a
              pinned package-manager image with an **empty `HOME`** and no host `~/.npmrc` or other
              host file, the registry pinned, `--package-lock-only --ignore-scripts` (no package
              code), and **non-registry specs refused anywhere in the tree**: git URLs,
              **GitHub-style shorthand** (`user/repo`, `github:`, `gitlab:`, `bitbucket:`), tarball
              URLs, file and `link:` specs. Refuse them by package-manager configuration where it
              exists (pnpm has a setting for exotic transitive specs; **npm's support is unverified**
              and must be checked first), or by scanning the package metadata before any fetch. The
              scan is **resolver-grade work**: it has to check every version a range could select,
              so it is estimated separately below. It still needs network, so it runs with the
              network a trusted fetcher needs, which is the residual PR #235 refuses for its own
              boxes. The generator (`sv create`, which downloads and runs a package) is not part of
              it: it waits, or runs from a reviewed, pinned tarball with its dependency closure
              inside a `--network none` box. Optionally the trusted side prefetches the reviewed
              lockfile's tarballs so steps 3 and 4 install offline in `--network none` boxes; the
              prefetch fetches **only the lockfile's `resolved` URLs on the pinned registry host**,
              checks **every integrity hash**, and never follows a redirect off that host. It
              would have unblocked the lockfile resolve and review of steps 2 and 4 and, with the
              prefetch, the installs of steps 3 and 4. The generator, browser downloads and image
              builds would still have waited. The trade-off was starting the lockfile review
              earlier while running a package manager with network outside the relay. Refusing
              non-registry specs would have reduced the risk and left residual exposure. The
              exception would have required extra trusted-side code. The estimate was 2 to 3 days
              for the resolve with a package manager that could refuse the specs, or 4 to 6 days
              with the pre-scan, plus 2 to 3 for the prefetch. PR #235's refusal applied to both
              variants.
- [ ] **Shared UI contract and one fixture set**
      ([Gap M3.6](prd_m3.md#concrete-gaps-and-checkboxes)). Every view stream builds against the
      fixtures and every host stream against the contract. Core contract and fixture files under
      `apps/dashboard/src/lib/{contract,fixtures}/` are already merged on `main` (Step 2A generates
      `sv create` in a clean scratch directory so `GENERATOR.manifest` covers generator-owned files
      only, asserts zero path collision, and overlays generator-owned files into `apps/dashboard/`).
      It owns the contract and the fixtures. The typed client is step 5.
- [ ] **Design supplement** ([prd_m3a1](prd_m3a1.md#design-supplement)) for the screens the
      locked design lacks. [Reserved: Dashboard design.]
- The workflow-side Wave 0 items in [prd_n](prd_n.md#wave-0-prove-and-decide).

### Wave 1: thin live slice

Workflow-side items for this wave are in [prd_n](prd_n.md#wave-1-thin-live-slice). The streams
do not all start together.

- **Host and backend streams** start when their own prerequisites pass. They do not wait for
  the frontend. The prerequisites are each stream's Gate 1 review, the reviewed contract
  ([Gap M3.6](prd_m3.md#concrete-gaps-and-checkboxes)) for anything that serves the dashboard,
  and for the daemon port the module home ([prd_k](prd_k.md#later-runtime-layout)).
- **UI and shell streams** wait for the frontend foundation: the
  [shared frontend qualification](prd_m3a3.md#shared-frontend-qualification), then step 4 of
  Wave 0 for presentational work and step 5 for anything that reads data.
- Both meet at the finish line below, which needs all of them.

Host and backend:

- [ ] Port the daemon core: registry, hub and the read projection, served over the host-only
      socket ([Gap M3.1](prd_m3.md#concrete-gaps-and-checkboxes),
      [M2](prd_m2.md#concrete-gaps-and-checkboxes)). [Reserved: PRD M coordination.]
- [ ] Port the local worker transport: one OpenCode job with the synthetic broker
      ([first PoC split](#first-poc-split)). [Reserved: PRD M coordination.]
- [ ] The host side of the Tier A Approval Inbox in `oc_controller`, at least for the run lease
      the pipeline needs.
- [ ] **(open; not decided for a release)** Attended CLI `approval list` / `approval decide`
      commands for Tier A operator approvals (coordinated with [prd_l.md](prd_l.md)): no attended CLI
      approval commands exist yet; design and release scoping remain open pending Gate 1 review.

UI and shell:

- [ ] Rebuild the design system and shell to match the mockup: tokens, trust primitives, header
      and footer bands, stage, sidebar and drawer ([prd_m3a1](prd_m3a1.md)). The
      [conversion lane](prd_m3a3.md#conversion-lane) can start on the presentational pieces
      after step 4 of Wave 0, ahead of the rest.
- [ ] Fleet overview and sidebar tree.
- [ ] Read-only thread view with provenance badges.
- [ ] The Tier A Approval Inbox view, wired to the host side above.
- [ ] The shell. The [Tauri qualification](prd_m3b.md#tauri-qualification) chooses it:
  - **If Tauri qualification passes:** the Tauri bridge, packaging and the session-generation
    fence ([prd_m3b](prd_m3b.md)).
  - **If Tauri qualification fails:** the loopback dashboard, subject to its web sign-in
    qualification, including the cookie port-sharing item ([prd_m3a](prd_m3a.md)). Tauri then
    follows loopback, as in the earlier order. If that sign-in qualification also fails,
    return to the operator.

Finish line, shared with prd_n. The steps are the same for either shell: on a synthetic model,
the operator starts a crew pipeline run, approves its lease, watches the ship lane work, sees the
verification pass, resolves the human gate and sees the run complete.

- **If Tauri qualification passes,** the operator does this in the packaged Tauri app.
- **If Tauri qualification fails,** the operator does this in the authenticated loopback
  dashboard.
- **If the shared frontend qualification fails,** there is no finish line yet. Work stops for
  the operator's decision, as the [control-plane decision](#control-plane-decision) says.

Either way the slice is local and synthetic. It needs no live provider route and no SSH worker.
One live run of the same pipeline follows in Wave 2. Full live and remote qualification stays in
Wave 3.

### Wave 2: widen

- [ ] One live run of the crew pipeline, as soon as a live route is accepted
      ([prd_i4](prd_i4.md)). It does not hold up the other items in this wave. The route itself
      is reserved to Outside-in integrations. The run has its own security conditions: a
      freshly compiled live plan, a fresh Tier A lease with limits, a scratch workspace, and a
      job-scoped broker route for the worker in place of any credential. They are listed in
      [prd_n](prd_n.md#wave-2-widen).
- [ ] Composer, target picker and message sending
      ([M3 §2](prd_m3.md#2-symmetric-human--root-orchestrator-messaging--full-key-write-ahead-provenance)).
- [ ] Diff drawer and checkpoints.
- [ ] Health Ribbon and account usage strip ([prd_m1](prd_m1.md)).
- [ ] Settings view and review of orchestrator-proposed changes
      ([Gap M3.7](prd_m3.md#concrete-gaps-and-checkboxes)).
- [ ] Observe-only browser view over the Chromium each pod already runs, with headless as the
      default mode. This removes the separate desktop Chromium window. It is a subset of
      [Gap M3.4](prd_m3.md#concrete-gaps-and-checkboxes) and takes no input. Taking no input
      does not make it safe to show, so it is gated on all of these before it starts:
  - the display confinement in
    [M3 §5](prd_m3.md#5-unified-embedded-sandbox-browser-views-opt-in-zero-separate-chrome-windows):
    a null-origin confined frame that paints validated images on a canvas, and sanitised
    addresses with an honest connection badge while [prd_d](prd_d.md) and [prd_e](prd_e.md)
    are not in place;
  - a hardened client for a hostile browser debugging endpoint, with that endpoint never
    published on the host;
  - its own Gate 1 review, because it reads from the pod's existing Chromium before the
    isolated sidecars exist;
  - a design for the browser view in the
    [design supplement](prd_m3a1.md#design-supplement).

### Wave 3: later

- [ ] Operator-only secret entry and the form editor
      ([Gap M3.7](prd_m3.md#concrete-gaps-and-checkboxes)). The form editor is built only if
      the [configuration editing decision](prd_j.md#later-configuration-and-editor) chooses it.
- [ ] Confined terminals ([Gap M3.3](prd_m3.md#concrete-gaps-and-checkboxes)).
- [ ] Interactive browser view ([Gap M3.4](prd_m3.md#concrete-gaps-and-checkboxes)): input
      leases, the debugging-endpoint arbiter on isolated sidecars, and internal HTTPS, which
      needs [prd_d](prd_d.md) and [prd_e](prd_e.md). The hardening for display is already a
      Wave 2 gate.
- [ ] Agent bridge runtime ([Gap M3.5](prd_m3.md#concrete-gaps-and-checkboxes),
      [prd_m3a2](prd_m3a2.md)).
- [ ] Live providers and remote workers ([prd_i4](prd_i4.md), [prd_i2](prd_i2.md)).
      [Reserved: Outside-in integrations.]

### Shared blockers and decisions

[prd_n](prd_n.md#shared-blockers-and-decisions) carries the same list. Keep the two in step.

Decisions:

- Shell order: [control-plane decision](#control-plane-decision), settled by the
  [tech-stack spike](prd_m3b.md#tech-stack-spike).
- How much of the UI is built on UI SDK primitives: [prd_m3a2](prd_m3a2.md#open-decision).
- Process for the design supplement, decided: a council round for the three workflow screens
  and one design for the rest ([prd_m3a1](prd_m3a1.md#design-supplement)).
- Frontend code home and development add-ons, decided:
  [prd_m3a3](prd_m3a3.md#code-home) and [prd_m3a3](prd_m3a3.md#open-decisions).
- How OpenCode agents get the Svelte tooling: an opt-in example the operator enables, never a
  product default. Open until the owners of [prd_b](prd_b.md) and [prd_l](prd_l.md) have
  reviewed it ([prd_m3a3](prd_m3a3.md#open-decisions)). It does not block seeding.
- Whether the managed-tier workspace lockout should cover only the product floor: open, for
  the [prd_l](prd_l.md#open-follow-up--production-port-items) owners.
- Network egress: Part 1 relay decisions are recorded in
  [prd_l1a](prd_l1a.md#decisions-and-open-items) (Part 2 credential broker decisions remain open),
  and the Wave 0 lockfile interim path is decided (`2026-12-03`: wait for `PRD L1a` Slice 1
  `registries-only` proxy, no trusted-fetcher exception; [Wave 0](#wave-0-egress-relay)).
- Model route for the first slice, decided: synthetic in Wave 1, then one live run in Wave 2.
- Engine under the first slice, decided: `workflow@1` from the start, pipeline first
  ([prd_n](prd_n.md#open-top-level-decisions)).
- Restart behaviour for active runs, decided for Wave 1: pause and resume with one approval.
  Opt-in unattended resume is a Wave 3 decision
  ([prd_n1](prd_n1.md#concrete-checkboxes-and-open-decisions)).
- Workflow authoring surface and authored deterministic steps:
  [prd_n1](prd_n1.md#authoring-surface-and-authored-deterministic-steps).
- Configuration editing interface: [prd_j](prd_j.md#later-configuration-and-editor).
- Secret storage and broker integration: [prd_i3](prd_i3.md#open-choices).
- Loopback cookie port-sharing ([prd_m3a](prd_m3a.md)) matters only if loopback ever carries real
  authority again.

Dependencies owned elsewhere:

- Credential brokering for sandboxes: [prd_i3](prd_i3.md), [prd_i3a](prd_i3a.md),
  [prd_i4](prd_i4.md) and [prd_l1](prd_l1.md). The dashboard's part is the Approval Inbox and
  grant revocation.
- Network egress for sandboxes and dashboard boxes: the common egress relay and its operator
  permits ([prd_l1a](prd_l1a.md)). Wave 0's networked steps wait on it
  ([Wave 0](#wave-0-egress-relay)). Permits are grants, so the Approval Inbox is where the
  operator approves a requested one. [prd_n](prd_n.md#shared-blockers-and-decisions) carries the
  same bullet.
- Sandbox profiles and the config tools the orchestrator uses: the
  [prd_l](prd_l.md) production port.
- Named workstream [reservations](README.md#workstream-reservations). Take an epic by reserving it
  there.

## Control-plane decision

- [x] Use SvelteKit with the static adapter and a client-rendered SPA. Qualify the
      [loopback dashboard](prd_m3a.md) before packaging the shared frontend for
      [Tauri v2](prd_m3b.md). Reuse the documented T3Code architectural patterns.
- [ ] **Shell order.** The operator chose Tauri only on 2026-11-28, and approved changing the
      order across these PRDs to match. This item is the one place the order is set, and the
      table below is the authority. Every other mention of shell order in the PRDs defers to
      it. That includes the checked item above: its loopback-first order applies only in the
      row that names it. While the [tech-stack spike](prd_m3b.md#tech-stack-spike) has not
      reported, no shell is selected. The spike runs two sets of checks, and they lead to
      different results:

      | [Shared frontend qualification](prd_m3a3.md#shared-frontend-qualification) | [Tauri qualification](prd_m3b.md#tauri-qualification) | Result |
      |---|---|---|
      | Pending | Pending | Contract, fixture, design and host work continues. No UI stream starts. |
      | Fails | Not run | Stop UI work and return to the operator. A failure here affects loopback as much as Tauri, so loopback-first is not a remedy. Contract and fixture work stays valid. |
      | Passes | Passes | Tauri only. The choice takes effect. |
      | Passes | Fails | Loopback first, subject to its web sign-in qualification ([prd_m3a](prd_m3a.md)), then Tauri, as in the earlier order. If that sign-in qualification also fails, return to the operator. |

      "Passes" means every must-pass check in that set. For Tauri that includes the
      release-build check that no remote-control endpoint is reachable, so Tauri only is never
      chosen before that is shown. What the spike merely records, such as cold start time, does
      not decide the shell.

      Time estimates below are rough.
  - **Tauri only; loopback serves fixtures for tests (chosen).** The dashboard has no TCP
    listener. The web sign-in work and the cookie port-sharing problem in
    [prd_m3a](prd_m3a.md) are not needed. Each stream surface is qualified once. No access from a
    browser or another device. WebKitGTK becomes the only production engine on Linux, and Rust
    and desktop packaging become foundations. Saves roughly 4–6 days of loopback sign-in work and
    adds roughly 3–5 days of packaging and bridge work up front.
  - **Both shells, Tauri first.** Browser access stays possible. Two sign-in surfaces to review
    and keep in step, and cookie port-sharing still has to be solved before loopback ships. The
    full cost of both.
  - **Loopback first, then Tauri (the earlier order).** Mature Chromium test tooling and direct
    reuse of the web-host and web-ui spikes. Consolidating the sandbox browser waits, and cookie
    port-sharing blocks the first shippable build.
  - Under every option the typed client stays transport-neutral, so a second shell can be added
    later without reworking views.

## Open decisions

- [ ] (decision needed) **Embedded PTY renderer** — **Sandboxed-iframe `xterm.js` behind allowlist
      host VT/UTF-8 scrubber (recommended first)**: mature, OSC 52 off by default, standard GC, no
      `wasm-unsafe-eval` CSP relaxation on Linux WebKitGTK (included in M3); *vs.*
      **`libghostty-vt` / `ghostty-web` WASM**: superior Unicode/TUI fidelity, but younger JS
      bindings, requires `wasm-unsafe-eval`, and WASM linear memory does not shrink after output
      floods without worker recycling (keep `MessageChannel` iframe interface pluggable for later
      upgrade).
- [ ] (decision needed) **Embedded browser streaming mode** ([prd_i2](prd_i2.md), [prd_m3](prd_m3.md))
      — **CDP screencast (`Page.startScreencast`) + authenticated host arbiter (recommended
      first)**: lightweight JPEG/PNG frames ideal for PiP Browser Wall tiles and remote SSH links,
      no X11/VNC server in pod, ~3–5 days; limited to page viewport (no full browser URL bar, tabs,
      DevTools, or native dialogs); *vs.* **Pod-local virtual display + noVNC / WayVNC**: renders
      complete browser chrome (URL bar, HTTPS lock icon, tabs, DevTools, dialogs), higher CPU/RAM
      footprint and MPL-2.0 companion terms for `noVNC`, ~1–2 weeks (can be added as an optional
      full-chrome escalation mode sharing the exact same `InputLease` and confined iframe boundary).
- [ ] (decision needed) **Default opt-in browser automation bundle** ([prd_m3](prd_m3.md),
      [prd_l](prd_l.md)) — **0-MCP `builtin/browser-axi` (`chrome-devtools-axi`, recommended
      default)**: pinned CLI + progressive-disclosure skill using TOON-compressed a11y snapshots
      with generation-prefixed refs (`STALE_REF` protection) and bundled multi-step actions,
      cutting token usage ~40–66% while preserving console/network/perf debugging with zero MCP
      server schema bloat (~2–3 days; requires version/checksum pin in `mise.lock` and supply-chain
      license check); *vs.* **`chrome-devtools-mcp` (current baseline)**: mature DevTools MCP
      working in shell-restricted personas, higher token/schema overhead (~1–2 days); *vs.*
      **`@playwright/mcp`**: ARIA ref-based E2E ergonomics, heavier Playwright runtime and weaker
      low-level DevTools profiling (~2–3 days). All three remain swappable `bundle@1` variants over
      the same `cap:browser.chromium@1.0` / CDP arbiter endpoint.
- [ ] (decision needed) **Worker ID migration (`prd_l` compatibility)** — migrate `worker@1` IDs
      from `OPAQUE_ID_RE` (`builtin/local-workstation`) to strict slash-free `WORKER_NAME_RE`
      (`"local"` & `"peer"` permanently reserved; update `oc_schema.py`'s `is_builtin_id()`
      immutability guard to check explicit built-in origin / `"local"` so built-in worker
      immutability is preserved) (**recommended**, 0.5–1 day); *vs.* adding a separate slash-free
      `remote_alias` field on `worker@1` (avoids `worker.id` migration but introduces dual-name
      mapping).

## Review record

- 3-way architecture synthesis completed (`2026-11-22`) across current-stack (`arch-current`),
  ecosystem/T3Code (`arch-t3code-eco`), and first-principles (`arch-first-prin`) lenses, with a
  follow-up convergence pass resolving untrusted `opencode serve` provenance, dynamic model/variant
  lowering, `xterm.js` vs `libghostty-vt`, and DNS-1123 / `@PEER` addressing.
- Gate 1 design review round 1 (`Security-Focused PR Reviewer Setup`, `3f43443`): 5 P1, 4 P2, and
  3 P3 findings addressed in `5d618be`.
- Gate 1 design review round 2 (`Security-Focused PR Reviewer Setup`, `3f43443..5d618be`):
  **GATE 1 CLEARED** at commit `5d618bed556bea41e48c46a8a90d4b453a9f2c85` (prior to embedded
  browser & composable browser bundle additions).
- Gate 1 design review round 3 (`Security-Focused PR Reviewer Setup`, `5495ae3..d620f70`, embedded
  browser & composable bundle additions): 3 P1, 2 P2, and 2 P3 findings addressed in `84a4ccf`.
- Gate 1 design review round 4 (`Security-Focused PR Reviewer Setup`, `d620f70..84a4ccf`):
  **GATE 1 CLEARED** (full PRD M suite) at commit `84a4ccfde832904bfe2901a950d23f4db7a2034c`:
  - `docs/prds/prd_m.md` SHA-256: `6b21cc6ff4c3d6d8f1c1b6da25582a41b9d7d83410a7ab4278f0b26406d26270`
  - `docs/prds/prd_m1.md` SHA-256: `2d2df8b2026c6e46dfe91e1226b6c64c11dfc71d3d28a70c5abc052168ceca50`
  - `docs/prds/prd_m2.md` SHA-256: `fff8fbeee3b0ecba6f7f92c62dfc57b72be2669ef4f8ba90a78c3fcc5a3b402c`
  - `docs/prds/prd_m3.md` SHA-256: `05a06cec57e1cecfe31453edb7fecd8bd41a6e8535b0682d8851b860c53a83dd`
  - Implementation reminders for Gate 2:
    1. Qualify the paired browser frame and metadata envelope and observed TLS label against
       dropped frames and missing security evidence.
    2. Qualify the target-route spend bound and durable send transition. A proven pre-send
       failure may release the reservation. Uncertain transmission holds the full bound.
    3. Verify null-origin PTY/Browser iframe `script-src` hash/static URL behavior under both
       WebKitGTK (Linux Tauri v2) and Chromium loopback web mode.

- Independent review of PR #48 at `a06276e` raised four security findings and one design
  consistency finding. The follow-up pins outbox deliveries and surface input to current grants
  at handoff, scopes managed browser takeover to the arbiter, pairs frames with observed TLS
  evidence, and reserves the full worst-case cost of the selected paid route. The new verification
  cases describe planned evidence for the PoCs and later qualifications.

- Optional product-review evidence for the first visual seed can record the qualified revision
  and explicit `--cache-only` mode used, along with the expected refusal when a pinned tarball
  is missing.

- Cache-only record judge implementation PR 1 is based on protected main
  `9e24215efe50aedddccb0f702a0e7926ae8c4e96`; the earlier `adcc0c13` identifier in the Gate 1
  walkthrough remains the reviewed design-composition origin, not the implementation base.
- [ ] **Cache-record P3 follow-up — hosted document custody:** the local Gate 1 probe now uses its
      fixed sibling or `--stdin`; before any future hosted reuse, keep stdin byte-bounded and strict
      UTF-8, and require `O_NOFOLLOW`, a regular file and a byte cap for any file-input route. This is
      deferred hardening, not a PR 1 or Step 2A blocker under the reviewed local-only scope.
- [ ] **Cache-record P3 follow-up — renderer drift:** when a non-Node generator-record constant
      changes, update the protected renderer and its full-byte drift test in the same reviewed
      change, or move that literal to the protected-base bounded source reader.

- [ ] **Human review**: checked only when the user says so
