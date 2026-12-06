# Dashboard Wave 0 (Steps 2–5): Gate 1 Walkthrough

- **Lane:** **Frontend foundation Wave 0** ([PRD index](../../../README.md#workstream-reservations))
- **Scope:** Wave 0 Steps 2 to 5 ([prd_m](../../../prd_m.md#wave-0-prove-and-decide),
  [prd_m3a3](../../../prd_m3a3.md), [prd_m3b](../../../prd_m3b.md#tech-stack-spike))
- **Companion draft:** [Frontend Style Guide & Story Review Checklist](STYLE_GUIDE.md)
  (drafted here prior to Wave 0 Step 2 scaffolding; promoted to `apps/dashboard/STYLE_GUIDE.md` in Step 4)
- **State:** Gate 1 walkthrough merged in [PR #319](https://github.com/gorban/opencode-sandbox/pull/319)
  after security and general review of `259bbf67`. Generator overlay tooling merged on `main` in
  [PR #349](https://github.com/gorban/opencode-sandbox/pull/349) (`fab6326b`). The trusted dashboard
  runbook merged in [PR #351](https://github.com/gorban/opencode-sandbox/pull/351) (`76197167`).
  Positive hosted job provenance was observed. Ruleset enrollment and hosted enforcement probes
  remain open. Step 2A also awaits the qualified egress paths below.
- **Operator decision recorded (`2026-12-03`):** **Option A** — wait for the
  [PRD L1a](../../../prd_l1a.md) Slice 1 `registries-only` egress relay (`oc_egress/` Slice 1A merged
  in `#305`; Slice 1B supplies the `tools/dashboard/box.py` wiring).

---

## 0. Scope, Ownership, Prerequisites, and Seam Boundaries

### What this lane owns (Steps 2–5)

| Step | Branch / PR(s) | Owned files | Prerequisite(s) |
|---|---|---|---|
| **Step 2A** | `dashboard-base` | Generated `apps/dashboard/` skeleton, `GENERATOR.md`, `GENERATOR.manifest`, `DEVIATIONS.md`, `package-lock.json`, `package-lock.review.json`, `playwright-image.lock`, PRD/README progress updates | PRs `#235`, `#349` and `#351` merged; L1a Slice 1B merged; qualified generator producer and cache-only consumer; post-Slice-1B lock-review and hosted npm follow-up landed and qualified; trusted check enrolled and enforcement probed |
| **Step 2B** | `dashboard-docs` | `apps/dashboard/svelte-docs/` (lock, manifest, `sections.json`, pages) verified via second-party re-derivation and `svelte_docs.py compare` | Step 2A (`dashboard-base`) merged, then separate Svelte docs acquisition and independent re-derivation follow-up landed and qualified |
| **Step 3** | `wave0-tech-stack-spike` (throwaway spike; retained findings & probes in docs PR) | `docs/prds/spikes/m/tech-stack/` only (never edits `apps/dashboard/`); records Shared Frontend Qualification + `devtools` Qualification + feeds UI SDK decision + Tauri Qualification handoff | Step 2A merged (plus Rust toolchain pin under `prd_f` before Tauri half runs) |
| **Step 4** | `dashboard-foundation-finish` | Promoted Storybook framework (and `devtools` only if every Step 3 & Step 4 check passes), `GENERATOR.finish.manifest`, updated production `package-lock.json` + review stamp, two-engine Chromium + WebKit test harness, ESLint rules (`apps/dashboard/eslint-rules/`), fixture-exclusion checks, `apps/dashboard/STYLE_GUIDE.md` | Step 3 Shared Frontend Qualification must-pass checks green |
| **Step 5** | `dashboard-client-join` | `apps/dashboard/src/lib/client/` (typed transport-neutral `DashboardClient`, `(generation, link)` fence, shared `$lib/contract/` decoder wrapper, `loopback`/`native`/`fixture` transports), `apps/dashboard/scripts/fixture-server.mjs`, conformance & negative tests | Step 4 merged (Shared UI contract `apps/dashboard/src/lib/{contract,fixtures}/` is already on `main`; any pending contract guard-set PR such as `#264` merged or aligned) |

### Strict non-overlap seams (never edited by Steps 2–5)

- **Step 1 / Gate tooling (PR `#235` + PRD L1a Slice 1B):** `tools/dashboard/**`,
  `.github/workflows/dashboard*.yml`, `.sonarcloud.properties`, `tools/ci/sonar-project.properties`.
  Every Step 2–5 PR satisfies **Precondition 1** (touches nothing under `.github/`, `tools/dashboard/`,
  `tools/ci/`, or `.sonarcloud.properties`), verified via the GitHub PR files API command before merge.
  If a Step 2, Step 4, or Step 5 requirement needs a tooling or CI update (for example, adding the
  `jsonschema` 4.26.0 differential job and `EXPECTED_HOST` bundle diff in
  `.github/workflows/dashboard.yml`), that change is landed first as a separate reviewed tooling PR,
  never mixed into an `apps/dashboard/` PR.
- **Shared UI contract:** `apps/dashboard/src/lib/contract/` (`49` files) and
  `apps/dashboard/src/lib/fixtures/` (`194` files) are **already merged on `main`**. Step 2A
  (`dashboard-base`) never edits those directories: `sv create --no-install` runs in a clean scratch
  directory, captures `GENERATOR.md` and `GENERATOR.manifest` strictly from that clean generator
  output, asserts zero path collision with `apps/dashboard/src/lib/{contract,fixtures}/`, and
  overlays only generator-owned files into `apps/dashboard/`. Any Step 5 update to
  `apps/dashboard/src/lib/fixtures/auth-file.schema.json` (which notes that the foundation lane owns
  its final form) is coordinated explicitly with **Shared UI contract**.
- **Host/daemon & launcher code:** `oc-sandbox`, `oc-bridge.py`, `oc_*`, `tests/`.
- **Production Rust Tauri shell:** `apps/dashboard/src-tauri/` belongs to Wave 1 Tauri packaging
  after Step 3 Tauri Qualification passes; Step 3 probes Tauri exclusively in throwaway scratch under
  `docs/prds/spikes/m/tech-stack/`.
- **Human review checkboxes:** never checked without explicit user sign-off.

### Coordination sequence (end-to-end)

```mermaid
flowchart LR
    P235["PR #235\ndashboard-gates\n(Step 1)"] --> L1B["PRD L1a Slice 1B\nbox.py registries-only\n(uses merged #305 oc_egress)"]
    P235 --> RUNBOOK["Trusted provenance runbook merged\n(PR #351)"]
    RUNBOOK --> REQ["Enroll trusted check and verify\naccepted-job and missing-check probes"]
    P235 --> OVERLAY["Generator overlay tooling merged\n(PR #349)"]
    L1B --> ACQUIRE["Post-merge provider for both pinned tarballs\nand verified cache handoff"]
    OVERLAY --> CACHE["Qualify Wave 0 strict cache-only launch"]
    ACQUIRE --> CACHE
    L1B --> LOCK["Post-Slice-1B lock tooling and CI follow-up\nEgress acquisition and verified handover"]
    LOCK --> REVIEW["Qualify Wave 0 lock-review consumers\nand protected-main hosted orchestration"]
    CACHE --> S2A["Step 2A: dashboard-base\n(audit installed tree before browser build,\nfinal trusted check with browser pin)"]
    REQ --> S2A
    REVIEW --> S2A
    S2A --> DOCS["Post-seed Svelte docs tooling follow-up\nEgress acquisition and verified handover"]
    DOCS --> DOCSCONSUMER["Qualify Wave 0 snapshot and\nindependent re-derivation consumers"]
    DOCSCONSUMER --> S2B["Step 2B: dashboard-docs\n(exact-head offline compare)"]
    S2A --> S3["Step 3: Tech-Stack Spike\n(docs/prds/spikes/m/tech-stack/)"]
    S3 -->|"Shared Frontend Qual PASS"| S4["Step 4: Foundation Finish\n(Storybook, 2-engine harness,\nESLint rules, STYLE_GUIDE.md)"]
    S3 -->|"Shared Frontend Qual FAIL"| STOP["STOP all UI work;\nreturn to operator"]
    S3 -->|"Tauri Qual (after Shared PASS)"| SHELL["Settle shell order in prd_m\n& UI SDK choice in prd_m3a2"]
    S4 --> CONV["Conversion lane starts\n(presentational components)"]
    S4 --> S5["Step 5: Typed Client Join\n(apps/dashboard/src/lib/client/\nover merged src/lib/{contract,fixtures}/)"]
    S5 --> W1UI["Wave 1 UI streams start"]
```

---

## 1. Step 2: Seeding the Common Base (`dashboard-base` and `dashboard-docs`)

### 1.1 Normal flow (`Step 2A: dashboard-base`)

Complete the [hosted qualification and operator checks](../../../../../tools/dashboard/README.md#operator-items)
before starting Step 2A. The Actions API showed positive provenance for the base-owned
`oc-sandbox dashboard-trusted / required` job. Enroll that check in the ruleset and record both
hosted enforcement probes. The ruleset must accept the trusted job on its PR head and block a PR
when the check is missing. The merger verifies the latest trusted run against the exact head and
current protected base. The ordinary dashboard workflow remains advisory.

Use the Slice 1B `registries-only` path for local npm resolution and frozen install once it lands
and qualifies. The rootless Podman boxes use `--network=none`, a loopback shim, and per-instance
UDS to the confined Placement `4-D` `oc_egress` L7 relay with verified TLS SNI and certificate chain
and ECH rejected. Run npm and Node against the app only in their qualified boxes.

**Stop Step 2A at generator artifact acquisition.** Both pinned tarballs, `sv@1.7.1` and
`@sveltejs/sv-utils@1.1.4`, must be supplied through the qualified `registries-only` relay under the
[Wave 0 egress decision](../../../prd_m.md#wave-0-egress-relay). Slice 1B awaits merge and has no
supported command to acquire those tarballs. Step 2A depends on a separate post-Slice-1B PR owned
by Common Egress Relay & Credential Broker to add relay-backed acquisition and verified handover
into the generator cache. Wave 0 owns the strict cache-only consumer. Its signal-custody
amendment received both reciprocal Gate 1 CLEAR verdicts, and Egress confirmed Wave 0's ownership
of the narrow signal helper in `box.py`. Implementation and runtime qualification remain open.
The consumer must prevent host egress and fail if either artifact is missing or invalid. The
merged generator falls back to direct host HTTPS for a missing or nonregular cache entry before
starting the offline generator box. Preserve the pinned SHA-512 SRI and SHA-256 checks before extraction.

The qualified launch must invoke the reviewed `tools/dashboard/generate.py` from the intended
checkout root. Optional `--repo` only asserts the checkout that contains the script. Publication is
bound to that checkout.

Land a separate reviewed tools and CI follow-up after Slice 1B and before live Step 2A. Egress
owns confined acquisition and verified handover of npm registry and OSV evidence. Wave 0 owns the
review consumers. Only protected-main orchestration may grant relay access for hosted review
and hosted npm operations. It stages PR Git objects as data and binds the hosted online review
of the graph and stamp to the exact PR head and protected base before hosted install. Relay-backed
steps use protected code and run with package scripts disabled.

The current PR-editable advisory workflow uses default-network Docker for npm re-resolution,
frozen install, signature audit and `npm ls`. Replace or disable those steps before publishing
`dashboard-base`. Qualify protected-main re-resolution, frozen install and signature audit under
confinement, and run hosted `npm ls` with networking disabled. Hosted package-code execution
requires a passing signature audit of the inventoried hosted install. Hosted runner choice and
approval remain open.

The qualified local online reviewer writes and validates the stamp for the exact graph. Its
`--ci` flag controls diagnostics. Use its `before` and exclusions for confined re-resolution
in scratch without installing packages or running scripts, run the lockfile-only `npm ls`
check offline, and pass both results to the R comparator. Use pinned Node/npm and exact project
inputs. Seal local review, R and input evidence before committing. Before the first install,
check the sealed inputs against committed Git blobs and run the protected-base
offline lock judge over the committed lock, stamp and package manifest with the protected-base
review inputs. The judge opens no network.

Perform the first frozen install with scripts disabled. Verify its tree against the reviewed
lock and keep `app-tree.manifest.json` in private local tooling state beside the Node manifest
and outside the Git index and commit. Require a passing confined local signature audit that
verifies every installed package against that same inventory before building or locking the
browser image or running any other code from the installed tree. The builder reads the local
inventory and checks its copies of Playwright and Playwright Core against it before running the
installed Playwright CLI. Commit `playwright-image.lock` with its entry in
`DEVIATIONS.md`. The full trusted dashboard job runs on that final seed head because its
`register` judge requires the committed pin.

```text
procedure seed_dashboard_base():
    # Pre-existing files under apps/dashboard/ MUST be strictly limited to the merged
    # Shared UI contract & fixtures trees (src/lib/contract/** and src/lib/fixtures/**).
    # Check the working tree, including untracked and ignored entries, before running.
    assert only_allowed_preexisting_trees(
        "apps/dashboard",
        allowed=["src/lib/contract/", "src/lib/fixtures/"],
    )
    # Pin the pre-generation base commit and enumerate every tracked seed path from its
    # Git tree. Before generation, compare each working-tree file's bytes, type and mode
    # with that commit's blob/entry; also compare the staged seed tree separately.
    # Refuse any mismatch without cleaning, resetting or overwriting local work.
    base = pin_pre_generation_base()
    seed_entries = git_seed_entries(base, "apps/dashboard/src/lib/{contract,fixtures}")
    assert_worktree_seed_equals_git_blobs(seed_entries)
    assert_staged_seed_tree_equals_base(base, seed_entries)
    assert_no_extra_seed_entries_or_links()
    assert trusted_dashboard_check_qualified_and_required("oc-sandbox dashboard-trusted / required")
    assert l1a_slice1b_registries_only_active()
    assert checkout_includes_generator_overlay("fab6326b")

    # 1. Once artifact acquisition and cache-only launch are qualified, generate the stock
    #    skeleton in clean scratch directories without installing.
    #    - Exact pinned tool: sv@<pinned_exact_version> (e.g., 1.7.1, subject to 7-day cooldown)
    #    - Template: minimal, TypeScript
    #    - Base add-ons ONLY: eslint, prettier, vitest (unit+component), playwright,
    #      sveltekit-adapter (static), ai-tools (Claude Code ONLY: individual tools,
    #      local stdio MCP, AGENTS.md, NO opt-in feedback skill, NO OpenCode client)
    #    - Explicitly OMITTED from base: storybook, devtools, tailwindcss, drizzle,
    #      better-auth, mdsvex, paraglide, enhanced-img
    #    - Flags: non-interactive (all answers on CLI) + --no-install
    # 2. The host driver runs the generator twice in confined boxes, compares the outputs,
    #    captures the generated manifest, and publishes only generated paths after checking
    #    for collisions. It writes GENERATOR.md and GENERATOR.manifest before manual edits.
    # Recompare every tracked seed path's working-tree bytes, type and mode to the
    # pinned base Git blob/entry. Separately compare the staged tree (git write-tree)
    # or committed tree IDs to the same base. Neither tree check substitutes for the
    # working-tree comparison. Check extra files, including ignored entries, and links.
    assert_worktree_seed_equals_git_blobs(seed_entries)
    assert_staged_or_committed_seed_tree_equals_base(base, seed_entries)
    assert_no_extra_seed_entries_or_links()

    # 3. Apply ONLY recorded departures (each logged with rationale in apps/dashboard/DEVIATIONS.md)
    apply_recorded_departures():
        D01: vite.config.ts -> enable experimental.async inside sveltekit() plugin (NOT svelte.config.js)
        D02: vite.config.ts -> configure adapter-static({ fallback: '200.html' }),
             inlineStyleThreshold: 0, paths: { relative: false }, json: { namedExports: false }
        D03: src/routes/+layout.ts -> export const ssr = false; export const prerender = false;
        D04: package.json -> replace all ranges (^/~) with exact pinned versions;
             add exact devDependencies: @sveltejs/mcp@<pinned> and ajv@8.20.0 (no ajv-formats)
        D05: apps/dashboard/.mcp.json -> invoke "/usr/bin/python3 -I -B ../../tools/dashboard/box.py mcp"
             (no npx/dlx, no package spec, no hosted URL, no env block)
        D06: apps/dashboard/AGENTS.md -> prepend precedence line stating root AGENTS.md wins
             on conflict and linking STYLE_GUIDE.md (promoted in Step 4)
        D07: Remove any non-allowlisted agent config if emitted; verify LF-only (zero CR bytes)

    # 4. Resolve -> Review -> Commit -> Frozen Install (exact order)
    #    4a. Resolve candidate lockfile ONLY (--package-lock-only --ignore-scripts --before=<BEFORE>)
    candidate_lock = run_in_box(policy="registries-only", cmd=npm_resolve_lockfile_only)
    #    4b. Review the exact graph online under prd_f (7-day cooldown, licences, OSV, scripts).
    local_review, stamp = write_and_validate_stamp_with_qualified_local_online_review(candidate_lock)
    resolved = confined_reresolve(project_inputs, candidate_lock, stamp.before, stamp.exclude_values)
    tree_status = run_offline_npm_ls(project_inputs, candidate_lock)
    r_evidence = require_r_comparator(candidate_lock, resolved, tree_status)
    sealed = seal_review_and_r_evidence(project_inputs, generator_manifest, candidate_lock,
                                       stamp, local_review, r_evidence)
    #    4c. Commit the reviewed files and compare the Git blobs for package.json, .npmrc,
    #        package-lock.json, package-lock.review.json and GENERATOR.manifest to the seal.
    head = commit_reviewed_inputs_and_stamp(sealed)
    require_committed_blobs_match_seal(head, sealed)
    current_protected_base = read_current_protected_main()
    run_protected_base_offline_lock_judge(head, current_protected_base)
    assert_protected_main_still_current(current_protected_base)
    #    4d. First frozen install from the exact committed inputs, with scripts disabled.
    installed_tree = run_in_box(policy="registries-only", inputs=committed_npm_blobs(head),
                                cmd=npm_frozen_install_without_scripts)
    inventory = verify_and_record_tree_inventory(installed_tree, committed_npm_blobs(head),
                                                 private_state_file="app-tree.manifest.json")
    require_confined_local_signature_audit(installed_tree, inventory)
    require_installed_tree_still_matches_inventory(installed_tree, inventory)
    build_and_pin_playwright_image_from_audited_tree(installed_tree, inventory)
    record_playwright_image_lock_deviation()

    # 5. Offline verification gates (all run with --network=none)
    stage_seed_with_browser_lock_and_deviation()
    assert_inventory_outside_git_index(inventory)
    run(tools/dashboard/gate.py agent-config)   # checks repo root + apps/dashboard/ allowlist
    run(tools/dashboard/gate.py exact-pins)     # no semver ranges in package.json
    run(tools/dashboard/gate.py register)       # every diff vs GENERATOR.manifest has a DEVIATIONS.md entry
    require_source_hygiene()                    # zero inline Sonar suppressions, zero CR bytes, closed dot-entry allowlist
    run_in_box(policy="none", cmd=box.py mcp --offline-self-check) # MCP starts cleanly with no network
    run_in_box(policy="none", cmd=npm_build_and_base_checks)       # static build, typecheck, lint, base tests

    # 6. Check the final seed head. The full trusted job includes the register judge.
    final_head = commit_staged_seed_with_browser_lock_and_deviation()
    assert_inventory_outside_commit(final_head, inventory)
    require_committed_blobs_match_seal(final_head, sealed)
    assert_default_network_hosted_npm_steps_replaced_or_disabled()
    publish_seed_for_hosted_checks(final_head)
    current_protected_base = read_current_protected_main()
    require_protected_main_online_review_before_hosted_install(final_head, current_protected_base)
    require_full_trusted_dashboard_job(final_head, current_protected_base)
```

### 1.2 Step 2B (`dashboard-docs`)

After `dashboard-base` merges, land and qualify a separate Svelte docs tooling follow-up before
any live acquisition. Egress owns confined upstream acquisition and verified handover. Wave 0
owns the refresh and independent re-derivation consumers. Use the committed
`apps/dashboard/package-lock.json` to derive the exact upstream tags for the separate
`dashboard-docs` PR. Verify the GitHub tag ref and the tagged commit's ancestry on upstream
`main`. Review the pinned upstream pnpm lock before the confined frozen install with scripts
disabled, then run docs sync offline. Exclude the `ai` topic and cross-check the snapshot offline
against committed `content/docs` and raw tag markdown. Obtain independent
second-party re-derivation for the exact docs PR head and read the verdict SHA-256 independently
from the second party's session. From a `main` checkout, run the offline
`tools/dashboard/svelte_docs.py compare` against the committed Git objects of that exact head and
the supplied verdict file, using the independently read digest. Repeat the comparison with a
fresh second-party verdict if the PR head changes.

### 1.3 Step 2 failure & recovery paths

| Failure | Behavior (fail closed) | Recovery |
|---|---|---|
| Seeded app in a checkout that predates overlay PR `#349` | The older generator refuses the first run | Use a checkout that includes `fab6326b` |
| `generate.py run --repo` names a different checkout | The selector refuses before generator setup | Use the qualified cache-only path with the reviewed script from the intended checkout root |
| Either pinned tarball is unavailable through the qualified relay, or the cache-only launch path is missing | Stop before invoking the generator | Resume once both relay-supplied artifacts and a qualified cache-only launch path are available |
| A tracked seed file differs in working-tree bytes, type or mode from the pinned pre-generation base, or the staged/committed seed tree differs | Refuse before generation or after overlay; no seed preservation claim from `git write-tree` alone | Preserve dirty and untracked work without reset or cleanup; inspect the mismatch, coordinate with Shared UI contract if needed, and retry only from a verified checkout |
| Unexpected files in `apps/dashboard/` or a generator path collision with `src/lib/{contract,fixtures}/` | Precheck or collision check refuses before overlay | Inspect unexpected entries and preserve existing work. Coordinate a path collision with Shared UI contract before retrying |
| Generator emits disallowed agent file (e.g. `.opencode/`, `.claude/settings.json` enabling self-updating plugin, or `npx` in `.mcp.json`) | `gate.py agent-config` fails PR | Fix generator CLI answers / apply recorded departure; re-run generation through the qualified cache-only path and re-run `gate.py` |
| Online review, R evidence, committed inputs or offline lock judgment fails | Stop before the first install | Recover the affected path and repeat the evidence checks against exact inputs |
| Local inventory verification or signature audit fails, or the installed tree changes after audit | Stop before the browser build and other installed package-code execution | Verify a fresh install against the reviewed lock and rerun the confined audit against its inventory |
| Protected-main orchestration is unqualified or default-network hosted npm is still active | Stop before publishing the seed | Land and qualify the hosted replacements first |
| Final trusted job or protected-main online review is missing, stale or mismatched | Stop hosted install if its review is missing or stale, and block merge | Repeat the affected checks on the exact final head and current protected base |
| Confined Svelte docs acquisition or independent re-derivation is unavailable | Stop Step 2B acquisition | Resume after the seed merges and the docs path qualifies |
| Candidate lockfile fails 7-day `--before` cooldown, OSV advisory, licence check, or non-registry spec | `lock_review.py` fails; zero packages installed | Pick newest version passing `--before` or wait for cooldown; never bypass with unreviewed override |
| Precondition 1 check detects edit to `.github/`, `tools/dashboard/`, `tools/ci/`, or `.sonarcloud.properties` | Merge blocked | Split tooling changes into their own reviewed PR first |

---

## 2. Step 3: Tech-Stack Spike (`docs/prds/spikes/m/tech-stack/`)

Step 3 follows the spike rules in `AGENTS.md`: all scratch builds live under
`docs/prds/spikes/m/tech-stack/` (or ephemeral scratch outside the repo) and **never edit
`apps/dashboard/`**. Every container, pod, and image created by the spike is cleaned up before exit.

### 2.1 Variant matrix & lockfile discipline

```text
procedure run_tech_stack_spike():
    # A. Manifest reproducibility proof
    # Use the pinned tarballs supplied through the qualified relay and the cache-only launch from Step 2A.
    rerun_pinned_sv_create_in_scratch()
    diff = compare_tree_to("apps/dashboard/GENERATOR.manifest")
    if diff is not empty:
        FAIL_QUALIFICATION("Generator output drifted from committed GENERATOR.manifest")
        # Never work around a manifest diff

    # B. Copy committed apps/dashboard/ into isolated scratch base and frozen-install
    scratch_base = copy_committed("apps/dashboard/")
    frozen_install_in_box(scratch_base, lock="apps/dashboard/package-lock.json")

    # C. Build isolated scratch variants (each: Resolve -> lock_review.py -> save spike lock -> Frozen Install)
    variant_sb_kit  = add_pinned_storybook(copy(scratch_base), framework="sveltekit")
    variant_sb_vite = add_pinned_storybook(copy(scratch_base), framework="svelte-vite")
    variant_dt      = add_pinned_devtools(copy(scratch_base))
    variant_uisdk   = add_pinned_uisdk_probe(copy(scratch_base))  # feeds UI SDK decision ONLY

    # D. Run Shared Frontend Qualification (MUST PASS)
    shared_result = run_shared_frontend_qualification(scratch_base, variant_sb_kit, variant_sb_vite)
    record_evidence("docs/prds/spikes/m/tech-stack/SHARED_QUALIFICATION.md", shared_result)
    if not shared_result.all_must_pass_green:
        # HARD STOP per prd_m.md#control-plane-decision:
        # Do NOT run Tauri qualification; do NOT fall back to loopback; stop UI work and report to operator.
        return STOP_FOR_OPERATOR_DECISION

    # E. Collect non-native devtools evidence on variant_dt (§2.3)
    dt_non_native = run_non_native_devtools_checks(variant_dt)

    # F. Run Chromium half of UI SDK CSP probe on variant_uisdk (feeds prd_m3a2 open decision only)
    uisdk_chromium = run_uisdk_csp_probe(variant_uisdk, engine="chromium")
    record_evidence("docs/prds/spikes/m/tech-stack/UISDK_PROBE.md", uisdk_chromium)

    # G. Gate both Tauri probe sets on the dedicated, reviewed Rust pin under prd_f (FF-4)
    dt_native = EVIDENCE_PENDING
    if reviewed_rust_pin_has_landed():
        tauri_result = run_tauri_qualification(scratch_base, variant_uisdk)
        record_evidence("docs/prds/spikes/m/tech-stack/TAURI_QUALIFICATION.md", tauri_result)

        # H. Collect devtools checks 1 and 7's Tauri dev/release evidence on the same variant_dt
        dt_native = run_tauri_devtools_checks(variant_dt)

    dt_result = qualify_devtools_if_all_7_checks_pass(dt_non_native, dt_native)
    record_evidence("docs/prds/spikes/m/tech-stack/DEVTOOLS_QUALIFICATION.md", dt_result)
```

### 2.2 Shared Frontend Qualification: concrete verification procedure (all 13 must-pass items)

| # | Requirement (`prd_m3a3`) | Verification & pass criterion |
|---|---|---|
| 1 | Manifest rerun + frozen install | Rerun with the pinned tarballs supplied through the qualified relay and the cache-only launch from Step 2A. Compare byte-for-byte against `apps/dashboard/GENERATOR.manifest`. Offline frozen install from `apps/dashboard/package-lock.json` exits 0 |
| 2 | Static client-rendered build | `adapter-static` emits `build/200.html` + `build/_app/**` with `ssr = false`, zero server files, zero runtime Node server |
| 3 | Enforcing CSP in Chromium & WebKit | Serve static build with enforcing header (`default-src 'none'; script-src 'self' 'sha256-<bootstrap>'; style-src 'self'; img-src 'self'; font-src 'none'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'`). Navigate startup + multi-route transitions in Playwright **Chromium** AND **WebKit** with `securitypolicyviolation` listener + console error trap: **0 violations**. Includes SvelteKit 3 route-announcer check: if `@sveltejs/kit/src/runtime/components/root.svelte` still emits an inline style on the announcer, verify exact SHA-256 hash-pinned Vite pre-transform (Choice FF-3) moves it to scoped CSS and fails closed on upstream hash drift |
| 4 | Storybook framework comparison | Compare `variant_sb_kit` ("Storybook for SvelteKit") vs `variant_sb_vite` ("Storybook for Svelte & Vite") via directly pinned `create-storybook@<exact>` (plus pinned `@types/node`) on SvelteKit 3 + Svelte 5 with `experimental.async: true` in ONE shared `vite.config.ts`. Both variants must render an `await`-using async component story without SvelteKit `$app/*` imports. Select whichever shares `vite.config.ts` with the fewest departures from stock (expected winner: **Storybook for Svelte & Vite**, since SG-01 prohibits `$app/*` imports below routes). If neither works -> **FAIL qualification** (no standing fallback) |
| 5 | Stories as tests in two engines | Run Storybook Vitest browser integration against the winning variant in **Chromium** AND **WebKit** with `@storybook/addon-a11y` / axe assertions enabled and `TZ=America/Chicago`: 0 failures |
| 6 | Async Svelte in static build | Built static SPA renders an `await`-using component under pending/resolved/rejected boundary states in both Chromium and WebKit with zero runtime errors |
| 7 | Coverage thresholds | Vitest V8/Istanbul coverage reports 100% line & branch threshold enforcement on logic modules (`.ts`, `.svelte.ts`) — proved with a negative control (drop 1 branch -> command fails) — and emits component coverage for `.svelte` files |
| 8 | Required lint rules | Verify exact ESLint rule names (and local `eslint-rules/` plugin rules under Choice FF-1) fail on positive-control test fixtures for: banned waits (`waitForTimeout`, `networkidle`, hydration markers, `{ force: true }`), selector strategy (reject `getByTestId`, `data-testid`, CSS/XPath locators), fixture import boundary (including `#lib`/`$lib` aliases, dynamic `import()`, `import.meta.glob`, named JSON exports), `ajv` generator-only boundary, and wire-field `.length` validation (`oc/no-wire-string-length`) across `client/` and `contract/` — scoping exemptions strictly to low-level UTF-16 primitives (`parse.ts`, `ucs2length.ts`, `unicode.ts`) and an explicit per-function allowlist of reviewed ASCII-verified helpers in `semantic.ts` (never a whole-file exemption for `semantic.ts`), verified by a negative lint test case inside a `semantic.ts`-scoped fixture |
| 9 | Lockfile review before first install | Record `lock_review.py` stamp and SHA-256 for base lockfile and every scratch variant lockfile proving review occurred prior to install |
| 10 | Fixtures excluded from release build | Verify all 5 layers: (a) Rollup/Vite `moduleParsed` build-graph plugin refuses any module under `src/lib/fixtures/` or `transport-fixture`; (b) ESLint fixture import rule; (c) post-build grep over `build/` + sourcemaps for fixture marker and `fx6c1d` canary prefix; (d) release config attempting `VITE_OC_TRANSPORT=fixture` or `EXPECTED_HOST=fixture` fails the build; (e) **positive-control probe build** importing one fixture frame into a route MUST fail layers (a) and (c) |
| 11 | Agent-config allowlist | `tools/dashboard/gate.py agent-config` exits 0 on repo root and `apps/dashboard/` |
| 12 | Offline MCP server startup | `box.py mcp` starts `@sveltejs/mcp` from committed `.mcp.json` inside `--network=none` box and answers `initialize` + `tools/list` (with `playground-link` filtered out) |
| 13 | Spike hygiene | `git status` confirms `apps/dashboard/` is completely unmodified; all temporary containers/images cleaned up |

### 2.3 `devtools` Qualification (Variant C — all 7 checks)

After Shared Frontend Qualification passes, run the non-native portions of the seven checks on
`variant_dt`. Collect the Tauri dev evidence for check 1 and Tauri release evidence for check 7 on
that exact scratch variant only after the dedicated, reviewed Rust pin lands (FF-4). Record the
`devtools` verdict independently of the Shared verdict and the Tauri shell outcome. All seven
checks must pass in Step 3 for promotion. Unavailable native evidence leaves `devtools` unqualified.
If promoted, rerun all seven checks on the combined tree with Storybook in Step 4. Any failure in
that rerun excludes `devtools`:

1. **Refuses real daemon state:** Launch Vite dev server with `devtools` active pointed at (a) a
   real/populated `$STATE` env/path and (b) a real daemon socket path -> both MUST exit non-zero
   before listening. Also verify Tauri dev mode disables `devtools` when pointed at a real daemon.
2. **Loopback-only binding & full endpoint census:** Commit `server: { host: '127.0.0.1' }` (or
   explicit loopback list) in `vite.config.ts`. Inspect live sockets (`ss -ltnp` / `ss -lunp` /
   `ss -xlnp`) and record every HTTP, WebSocket, and diagnostics endpoint, port, and exposed API.
   Every listener MUST bind strictly to `127.0.0.1` or `::1` (zero wildcard `0.0.0.0` / `::` sockets).
3. **Refuses unauthorized, cross-origin, and DNS-rebinding access:** Against every recorded
   endpoint: (a) unauthenticated protected RPC/call -> HTTP 401/403 or `dtk0013` refusal; (b) foreign
   `Origin: https://evil.example.invalid` -> refused; (c) non-loopback `Host: rebind.example.invalid`
   -> refused.
4. **Unreachable from an `oc-sandbox` pod container (with positive control):** Start a real rootless
   Podman container with `oc-sandbox`'s pod network configuration and probe `127.0.0.1:<port>`,
   `[::1]:<port>`, the container gateway IP, and any runtime host alias (`host.containers.internal`)
   -> every connection MUST fail. Run the same probe against a deliberately exposed positive-control
   listener to prove the probe itself is valid (not vacuous).
5. **Private discovery, token, and cache storage:** Inspect every file created by `devtools` via
   strace/directory diff; every file MUST have owner-only permissions (`0600` files / `0700` dirs) and
   sit strictly outside `~/opencode-sandbox` and every path mounted into any sandbox.
6. **Authorization cannot be switched off unnoticed:** Add a permanent static check rejecting any
   committed file/script that disables `devtools` client auth, embeds a static auth token, registers a
   remote dock, or exports the auth-disable environment variable.
7. **Absent everywhere else:** Inspect production static `build/`, preview server (`vite preview`),
   Storybook build/server, and Tauri release build — even when `devtools` env vars are exported —
   proving zero `devtools` bundle bytes and zero open `devtools` sockets/endpoints.

### 2.4 Tauri Qualification handoff (`prd_m3b.md#tauri-qualification`)

Runs **only after** all 13 Shared Frontend Qualification must-pass checks pass and after the Rust
toolchain is pinned under `prd_f` (Choice FF-4). Exercises:
- **Must-pass (failure selects loopback-first per `prd_m.md#control-plane-decision`):**
  1. Static SPA packages in Tauri v2 on Linux WebKitGTK and changes routes under strict desktop CSP
     with 0 violations.
  2. Typed Rust UDS bridge calls a fixture daemon over a `0o600` host-only socket with `SO_PEERCRED`
     check; WebView has zero filesystem/shell/HTTP/clipboard access.
  3. One observe-only sandbox browser frame paints onto a canvas inside a null-origin confined iframe
     with `script-src` hash/static URL pinning working in WebKitGTK (Gate 2 reminder 3).
  4. Async Svelte (`experimental.async`) works inside the packaged WebKitGTK WebView.
  5. Separate automation build drives the app via WebDriver against a private per-run fixture daemon
     and refuses real `$STATE` / real daemon socket.
  6. **Release-build remote-control isolation (V10 probe):** launched release binary in isolated
     namespaces with `WEBKIT_INSPECTOR_SERVER` and `WEBKIT_INSPECTOR_HTTP_SERVER` set and debugging
     settings present exposes zero listening remote-control/WebDriver/inspector sockets, developer
     extras off, and passes the 3-phase `bridge.hello_begin` / `host: "fixture"` latch check.
  7. Release artifacts contain zero fixture data/canaries and zero fixture transport, and a release
     config selecting the fixture transport fails to build.
- **Recorded (non-decisive):** WebKitGTK CSS gaps vs `DESIGN.md#engine-notes`, WebKitGTK half of UI
  SDK CSP check (feeds `prd_m3a2`), WebDriver vs Chromium DevTools observability comparison, full
  WebKitGTK/Tauri remote-control endpoint census, and cold launch time to first populated sandbox list.

---

## 3. Step 4: Finishing the Frontend Foundation (`dashboard-foundation-finish`)

Executed only after Step 3 Shared Frontend Qualification passes:

```text
procedure finish_frontend_foundation(winning_sb_framework, devtools_qualified_in_step3):
    # 1. Promote winning Storybook framework using the exact pinned command from Step 3
    run_in_box(policy="registries-only", cmd=pinned_create_storybook(winning_sb_framework, no_install=true))

    # 2. Promote devtools ONLY if all 7 Step 3 checks passed
    if devtools_qualified_in_step3:
        apply_pinned_devtools_to_vite_config(guard="serve && dev && fixture-only")

    # 3. Record second manifest for promoted generator files + update DEVIATIONS.md
    capture_manifest("apps/dashboard/GENERATOR.finish.manifest")

    # 4. Resolve -> Review (prd_f + 7-day cooldown) -> Commit -> Frozen Install
    #    Replaces base package-lock.json with one production package-lock.json
    resolve_review_commit_frozen_install("apps/dashboard/")

    # 5. Mandatory re-qualification on the combined promoted tree
    run_all_shared_frontend_must_pass_checks("apps/dashboard/")
    if devtools_qualified_in_step3:
        if not run_all_7_devtools_checks("apps/dashboard/"):
            # Roll back devtools cleanly per prd_m3a3#order-of-work
            remove_devtools_config_and_deps("apps/dashboard/")
            resolve_review_commit_frozen_install("apps/dashboard/")
            run_all_shared_frontend_must_pass_checks("apps/dashboard/")
            record_devtools_dropped_for_operator()

    # 6. Install two-engine harness, lint rules, build-graph checks, and Style Guide
    configure_two_engine_vitest_and_playwright(engines=["chromium", "webkit"], tz="America/Chicago", retries=0)
    install_local_eslint_plugin("apps/dashboard/eslint-rules/")   # Choice FF-1
    install_build_graph_and_canary_checks()                      # Rollup moduleParsed + post-build grep + positive control
    wire_contract_scripts_and_cr_check()                         # contract:generate, contract:check, zero CR bytes
    promote_style_guide("docs/prds/spikes/m/frontend-foundation/STYLE_GUIDE.md" -> "apps/dashboard/STYLE_GUIDE.md")
```

### Exact lint rules and build checks installed in Step 4

All custom rules live in `apps/dashboard/eslint-rules/` (zero external npm dependencies, 100% unit-tested
with ESLint `RuleTester` in Vitest):

| Rule / Check | What it enforces | Style Guide ID(s) |
|---|---|---|
| `oc/no-fixture-import-in-app` | Forbids importing `$lib/fixtures/**` or `#lib/fixtures/**` (static, relative, aliased, dynamic `import()`, `import.meta.glob`, `createRequire`) outside `*.spec.ts`, `*.svelte.spec.ts`, `*.e2e.ts`, `*.stories.ts`, `.storybook/**`, and `scripts/fixture-server.mjs`; forbids `transport-fixture` from importing fixtures; forbids named imports from fixture JSON | `SG-01.8`, `SG-09.5` |
| `oc/no-app-modules-below-routes` | Forbids `$app/*` imports outside `src/routes/**` | `SG-01.5`, `SG-09.6` |
| `oc/tier-import-order` | Enforces strictly downward imports across the five presentation tiers (`tokens` → `primitives` → `composites` → `views` → `routes`), enforces infrastructure module boundaries for `src/lib/contract/`, `src/lib/client/` (only imported by `views/` and `routes/`), and `src/lib/fixtures/`, and treats foundation-owned generated root files (`src/app.html`, `src/app.d.ts`, `src/lib/index.ts`) as explicit exceptions (zero runtime imports in `src/app.d.ts`; `src/lib/index.ts` strictly import-free and re-export-free — rejecting any static `import`, `export ... from`, dynamic `import()`, `import.meta.glob()`, or `createRequire`/`require()` with negative `RuleTester` coverage for each form so no barrel bypass is possible) | `SG-01.1`, `SG-01.4`, `SG-01.7` |
| `oc/no-banned-waits` | Forbids `waitForTimeout`, `setTimeout`/`setInterval` waits in tests, `waitForLoadState('networkidle')`, hydration/readiness marker waits, and `{ force: true }` clicks | `SG-10.4` |
| `oc/role-name-selectors-only` | In `*.svelte.spec.ts`, `*.stories.ts`, and `*.e2e.ts`, forbids `getByTestId`, `data-testid`, `locator('...')` with CSS/XPath selectors, `querySelector`, and `$()` selectors | `SG-07.6` |
| `oc/no-raw-html` | Forbids `{@html}`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write` | `SG-08.2` |
| `oc/no-ajv-outside-generator` | Forbids importing `ajv` outside `src/lib/contract/` generator scripts | `SG-01.9` |
| `oc/no-wire-string-length` | Forbids JS UTF-16 `.length` for wire-field length/byte validation across `src/lib/client/**` and `src/lib/contract/**` (requiring `$lib/contract/ucs2length.ts` / `utf8ByteLength` per DP-28); scopes exemptions strictly to reviewed low-level UTF-16 primitives (`parse.ts`, `ucs2length.ts`, `unicode.ts`) and an explicit per-function allowlist of reviewed ASCII-verified helpers inside `semantic.ts` (never a whole-file exemption for `semantic.ts`), backed by a negative `RuleTester` case inside a `semantic.ts`-scoped fixture proving a non-allowlisted `.length` check fails lint | `SG-01.10` |
| `oc/no-persistent-private-storage` | Forbids `localStorage`, `sessionStorage`, `indexedDB`, `document.cookie`, and `navigator.serviceWorker` in `src/` | `SG-03.3` |
| `oc/no-devtools-auth-bypass` | Static check rejecting disabled `devtools` auth, static tokens, remote docks, or auth-disable env vars in committed files | `SG-11.6` |
| Rollup `ocFixtureExclusionPlugin` | Fails any release build if `moduleParsed` sees any id under `src/lib/fixtures/` or `transport-fixture`, or if `VITE_OC_TRANSPORT=fixture` or `EXPECTED_HOST !== 'daemon'` in release mode | `SG-01.8`, `SG-11.7` |
| Post-build check + positive control | Greps `build/` & sourcemaps for fixture marker and `fx6c1d` canary prefix; checks `static/` has no unexpected files; runs positive-control probe build importing 1 fixture frame to prove both build-graph and grep checks fail; diffs E2E vs release build proving only `EXPECTED_HOST` differs and release `EXPECTED_HOST === "daemon"` | `SG-01.8`, `SG-11.7` |

---

## 4. Step 5: Typed Client Join (`apps/dashboard/src/lib/client/`)

Step 5 begins once Step 4 (`dashboard-foundation-finish`) is merged on `main` (the **Shared UI
contract** files under `apps/dashboard/src/lib/{contract,fixtures}/` are already merged on `main`,
and any pending contract guard-set PR such as `#264` is aligned before Step 5 merges). It
implements the exact client contract specified in
[Shared UI contract §1.7, §1.8, §1.10, §2.5, §3.6, and §5](../ui-contract/WALKTHROUGH.md#17-client-shape-for-the-foundation-lane),
composing the merged contract parser, type guards, and semantic validator directly with zero
duplicated parsing or semantic logic.

### 4.1 Module layout (all `.ts` modules held to 100% line and branch coverage)

```text
apps/dashboard/src/lib/client/
  index.ts                 Public DashboardClient factory & re-exports
  types.ts                 Client-side types (Query<T>, SessionState, ClientEvent, Outcome<C>, ClientError)
  transport-select.ts      Compile-time transport & EXPECTED_HOST selection (fails release build on fixture)
  decode.ts                Single shared decoder composing $lib/contract/{parse,guards,semantic}.ts + envelope/session echo
  fence.ts                 Session-generation & link fence, monotonic+wall deadline tracker, retire()/bump_link()
  query-cache.ts           In-flight dedup (op+canonical+gen+link), stale-join state machine, 250ms pacing, backoff
  client.ts                DashboardClient: shared contract.describe handshake + HOST_REFUSED latch, query(), live(), command(), events(), fetchPage(), pump()
  transport-loopback.ts    Loopback HTTP + NDJSON stream + serialized auth controller + throttled activity touch
  transport-native.ts      Tauri v2 invoke/Channel adapter (dashboard_open, dashboard_read, per-op commands, HOST_REFUSED bridge pass-through)
  transport-fixture.ts     In-process fixture transport (accepts frames as args; NEVER imports $lib/fixtures/**; excluded from release)
  *.spec.ts                Colocated 100% line + branch unit tests + cross-transport conformance suite

apps/dashboard/scripts/
  fixture-server.mjs       Loopback HTTP fixture server (outside src/; binds 127.0.0.1:0; refuses real $STATE; validates session/*.json against auth-file.schema.json)
  fixture-server.spec.ts   Unit & negative tests (Content-Length, auth-file.schema.json validation, canary substitution, byte-for-byte faults, bootstrap code)
```

### 4.2 Core runtime flows (pseudocode)

#### A. Single shared decoder composing `$lib/contract/` (`decode.ts`)

Per `$lib/contract/parse.ts` and
[Shared UI contract §2.5](../ui-contract/WALKTHROUGH.md#25-parsing-one-profile-three-implementations),
there is **exactly one TypeScript frame parser and semantic layer**. `decode.ts` never implements a
second JSON scanner or inline semantic rule table; every transport passes raw `Uint8Array` bytes
(already length-capped while streaming using `$lib/contract/schema/index.json` `limits`:
`request_bytes: 20480`, `response_bytes: 262144`, `event_bytes: 65536`; cursor cap `512` bytes) into
`decodeFrame`:

```text
import { parseFrame } from '$lib/contract/parse';
import { errorGuard, eventGuards, guardFor, requestGuards, responseGuards } from '$lib/contract/guards';
import { validateFrame } from '$lib/contract/semantic';
import schemaIndex from '$lib/contract/schema/index.json';

function decodeFrame(rawBytes, expectedKind, requestOp, expectedSession, maxBytes):
    # 1. Exact single strict parse profile (stage order fixed in parse.ts:
    #    size -> encoding -> depth -> scan -> build; rejects empty, oversize, BOM,
    #    invalid UTF-8, depth > 16, duplicate keys, floats, unsafe ints, lone surrogates)
    parsedResult = parseFrame(rawBytes, maxBytes)
    if !parsedResult.ok:
        raise ProtocolError(parsedResult.code, parsedResult.reason)
    parsed = parsedResult.value

    # 2. Envelope kind & dispatch ref lookup from schemaIndex.dispatch
    #    - request:  ref = schemaIndex.dispatch.requests[parsed.op],  guard = guardFor(requestGuards, parsed.op)
    #    - response (ok === true):  ref = schemaIndex.dispatch.responses[requestOp], guard = guardFor(responseGuards, requestOp)
    #    - response (ok === false): ref = schemaIndex.dispatch.errors,               guard = errorGuard
    #    - event:    ref = schemaIndex.dispatch.events[parsed.event], guard = guardFor(eventGuards, parsed.event)
    (ref, guard) = resolve_dispatch_and_guard(parsed, expectedKind, requestOp)
    if ref == null:
        raise ProtocolError("FRAME_INVALID", "dispatch")

    # 3. Single schema + full semantic validation via $lib/contract/semantic.ts:validateFrame
    #    Runs Ajv standalone guard FIRST, then the complete semantic.ts rule table
    #    (OperatorIdent, HostUrl, x-oc-max-bytes, exact error.field + error.reason iff
    #    START_INPUTS_INVALID, checkActions, checkStartInputs, unicode-policy.json, etc.)
    semResult = validateFrame(parsed, ref, requestOp, (_ref, frame) => guard(frame))
    if !semResult.ok:
        raise ProtocolError(semResult.code, semResult.rule)

    # 4. Exact contract & minor pin check (no skew tolerance per DP-02)
    if parsed.contract != schemaIndex.contract or parsed.minor != schemaIndex.minor:
        raise ProtocolError("FRAME_INVALID", "version")

    # 5. Exact session echo verification (stateful; intentionally outside semantic.ts)
    if expectedSession != null and !deep_equal(parsed.session, expectedSession):
        raise SessionEchoMismatch()                # caller MUST retire() immediately
    return parsed
```

#### B. Shared session handshake, fence, stale-join reads, commands, and event pump (`fence.ts`, `query-cache.ts`, `client.ts`)

The client implements the exact pseudocode of
[Shared UI contract §1.10](../ui-contract/WALKTHROUGH.md#110-pseudocode) with these non-negotiable
invariants:

1. **Shared `contract.describe` startup verification & `HOST_REFUSED` latch (all transports):**
   Immediately after `transport.open()` establishes a session on **either `loopback` or `native`**
   (and `fixture` in test builds), `client.ts` issues `query.contract.describe` before marking the
   session `ready` or dispatching any view query, command, or event stream:
   - Requires exact equality on `contract === schemaIndex.contract` (`"oc.dashboard@1"`),
     `minor === schemaIndex.minor`, `schema_sha256 === PINNED_SCHEMA_SHA256` (from
     `$lib/contract/schema/DIGEST`), and `host === EXPECTED_HOST`.
   - If `host !== EXPECTED_HOST` (or the native Rust bridge returns `HOST_REFUSED`), `client.ts`
     latches `HOST_REFUSED` for the lifetime of the process, closes/retires the session, refuses
     all subsequent queries, commands, and stream reconnects (zero retries), and exposes
     `host_unavailable` / refused state.
   - If `contract`, `minor`, or `schema_sha256` mismatches, `client.ts` retires the session and
     enters unrecoverable `CONTRACT_MISMATCH` / `host_unavailable` without retrying.
2. **Synchronous retirement (`retire()`):** increments `fence.generation` synchronously BEFORE any
   `await`; aborts all `AbortController`s; closes the event stream; cancels every pace/backoff/expiry
   timer; clears all cached query data, drafts, and pending confirmations; rejects in-flight commands
   as `OUTCOME_UNKNOWN`; triggers `onRetire` (views use Svelte `flushSync` on `pagehide`/hide so no
   private rows survive in bfcache). Every `await` captures `gen = fence.generation` and drops
   results silently if `gen !== fence.generation`.
3. **Link bump vs `stream.reset` (`bump_link()` / `mark_stale()`):**
   - Reconnect calls `bump_link()` (increments `fence.link`, cancels open confirmation modals, calls
     `mark_stale()`).
   - `stream.reset` calls `mark_stale()` directly without incrementing `fence.link`.
   - `mark_stale()` aborts all in-flight reads, clears fetch tickets, sets `entry.fresh = false`,
     increments `entry.cycle`, clears the `inflight` dedup map (so post-event callers never join a
     pre-event fetch even on non-abortable transports like Tauri `invoke`), drops held
     `inbox.artifact` pages without refetching them, and schedules bounded refetch (`bound views`
     first, 250 ms pace floor, 250 ms..8 s jittered backoff).
4. **Keyed invalidation & bound-view arming:**
   - Each query entry tracks `pending_seq`, `snapshot_seq`, `topics`, and optional exact `key`
     (`request_id` for `approval.get`, `item_id` for `inbox.get`/`inbox.artifact`).
   - A concerning invalidate (`seq > snapshot_seq`) raises `pending_seq` and immediately clears
     `entry.fresh = false` (disarming Approve/Resolve).
   - `load()` captures `target = max(pending_seq, snapshot_seq)` and allows at most **one** paced
     extra fetch if the host lags behind `target`; a second lag raises internal `StaleRead` (never
     published, never rejects `query()`, schedules backoff).
   - `entry.fresh` becomes `true` ONLY when a reply issued after the last bump/reset/invalidate is
     published with `resp.snapshot_seq >= entry.pending_seq`.
   - **Arming preservation vs re-arm:** If the fresh reply has identical revision, `pin_state`, and
     every covering digest (`digest` for Tier A; `content_digest` + `review_pin_v2_sha256` on a
     normal Tier B leaf), arming is restored with accumulated dwell kept; any change requires a
     fresh `event.isTrusted === true` activation and 750 ms visible dwell via shared
     `src/lib/contract/arming.ts`.
5. **Evidence pager (`fetchPage()`):** The ONLY caller of `load()` outside `request_cycle()`.
   Invoked exclusively from a trusted (`event.isTrusted === true`) pager activation on a visible
   page (zero prefetch; pager is `data-agent-hidden`). Refuses dispatch from agent continuations.
   On `STALE_ITEM_REVISION`, leaves the page unfetched, keeps Approve disabled, shows host-voice
   error text, and schedules `request_cycle` for `inbox.get`.
6. **Operator-only commands (`command()`):** Refuses agent-originated continuations and withholds
   CSRF there. Mints one 22–64 char base64url `idempotency_key` per operator activation, echoes the
   exact displayed `binding`, retries up to 3 attempts within 60 s ONLY on `OPERATION_UNSETTLED`,
   `CONTROLLER_UNAVAILABLE`, `NetworkError`, or `Timeout` with identical key and body, and maps
   ambiguous failures or generation bumps to `OUTCOME_UNKNOWN`. Never retries conflicts or
   validation refusals (`START_INPUTS_INVALID`, `STALE_APPROVAL_REVISION`, `STALE_ITEM_REVISION`,
   `DIGEST_MISMATCH`, `TARGET_CHANGED`, `EVIDENCE_NOT_VIEWED`, `CONTENT_TOO_LARGE_NO_APPROVE`).
7. **Event pump (`pump()`):** Single stream per generation, multicast to consumer queues (64-frame
   bound; overflow yields `stream.reset` to that consumer). 15 s heartbeat, 45 s silence ->
   disconnect + `bump_link()`. Partial trailing bytes discarded unparsed -> `disconnected`. Three
   consecutive malformed frames -> `stream_failed` (stops reconnect loop). `epoch` change ->
   `stream.reset {epoch_changed}` + `last_seq = 0`. Session echo mismatch -> `retire()`.

#### C. Loopback transport & auth serialization (`transport-loopback.ts`)

- Routes: `POST /api/dashboard/v1/{query,command,events}` plus auth plane
  `POST /api/auth/exchange`, `GET /api/auth/session`, `POST /api/auth/logout`,
  `POST /api/auth/activity`.
- Every request sets `credentials: 'same-origin'`, `redirect: 'error'`, `cache: 'no-store'`,
  `X-OC-UI: 1`, and in-memory `X-OC-CSRF` (required on reads too).
- Auth controller serializes `exchange` and `logout` through full response validation. An
  unconfirmed auth mutation leaves the view signed out and blocks further exchanges until a fresh
  document / host reset.
- Session expiry anchors both `performance.now()` (monotonic) and `Date.now()` (wall) immediately
  before dispatching `exchange` / `session`: expires on monotonic deadline, on wall elapsed >=
  reported TTL, or on backwards wall-clock jump (handles suspend/resume).
- NDJSON stream buffers up to 64 KiB + 1 byte before `\n`; exceeding emits `oversize`; EOF before
  `\n` discards trailing bytes unparsed and emits `disconnected`.
- Trusted operator input triggers throttled `POST /api/auth/activity` (at most once per 60 s; never
  from agent continuations).
- Runs the shared `contract.describe` startup verification and `HOST_REFUSED` latch in `client.ts`
  (§4.2 B.1) before exposing a `ready` session.

#### D. Native Tauri transport (`transport-native.ts`)

- Wraps exact Tauri commands: `dashboard_open`, `dashboard_events_open`, `dashboard_events_close`,
  `dashboard_read` (queries only), and one command per privileged op (`dashboard_approval_decide`,
  `dashboard_inbox_resolve`, `dashboard_workflow_start`).
- Event stream arrives over a Tauri `Channel` (one whole frame per message).
- Propagates Rust bridge `HOST_REFUSED` errors directly into `client.ts`'s process-wide latch, and
  runs the shared `contract.describe` verification (§4.2 B.1) as defense in depth after
  `bridge.hello_begin` / `bridge.hello`.

#### E. Fixture transport (`transport-fixture.ts`) & loopback fixture server (`scripts/fixture-server.mjs`)

- `transport-fixture.ts` accepts fixture frame providers as constructor arguments — it NEVER imports
  `$lib/fixtures/**` directly.
- `scripts/fixture-server.mjs` lives outside `src/` so Vite/SvelteKit cannot bundle it into release
  assets. It:
  - binds one ephemeral loopback port (`127.0.0.1:0`),
  - refuses to start if pointed at any real `$STATE`, real daemon socket, or host runtime path,
  - loads ONLY scenarios listed in `apps/dashboard/src/lib/fixtures/manifest.json`,
  - validates loaded auth-plane fixtures (`session/*.json`) against
    `apps/dashboard/src/lib/fixtures/auth-file.schema.json` (strict closed object, `_fixture_marker`,
    32-char `read_session_id` / `canary`, 43-char `csrf_token` / bootstrap `code`, bounded
    `expires_in_ms`; `auth-file.schema.json` is already on `main` noting that the foundation lane
    owns its final form — any Step 5 refinement to that schema is coordinated with **Shared UI
    contract**),
  - mints a fresh CSPRNG single-use bootstrap code per server run,
  - rejects negative, non-numeric, or oversized `Content-Length` (> 20 KiB for requests, > 4 KiB
    for auth/CSP reports) before reading the body and escapes all logged fields,
  - declares `host: "fixture"`,
  - enforces §1.3 command ordering and §1.6 error codes,
  - substitutes ONLY the `fx6c1d...` canary values at `id` and `session` positions on normal frames,
    serving `negative/` and fault-injected frames byte-for-byte,
  - exposes deterministic fault triggers (fixture-only) for every conformance test: drop, delay,
    oversize, invalid frame, generation bump, reset, expiry, mid-frame cut at a chosen byte offset,
    and reply held across reconnect.

---

## 5. Open Choices and Proposed Resolutions (Gate 1 Review)

| ID | Open Choice | Options (pros / cons / rough time) | Proposed Resolution |
|---|---|---|---|
| **FF-1** | **Packaging of custom ESLint rules** (banned waits, role/name selectors, fixture boundary, tier + infrastructure + generated-root imports, `ajv` isolation, wire-field string `.length` in `client/` & `contract/` with per-function `semantic.ts` allowlist, no raw HTML, no persistent private storage) | **A (Recommended, ~0.5 day):** Local ESM flat-config plugin under `apps/dashboard/eslint-rules/` using ESLint's built-in AST + `RuleTester` in Vitest. *Pros:* zero third-party npm supply-chain footprint, exact match to our rules, 100% unit-tested. *Cons:* maintained in-repo. **B (~0.5 day + `prd_f` reviews):** Pull multiple third-party ESLint plugins (testing-library, boundaries, security). *Pros:* upstream maintenance. *Cons:* large transitive dependency graph, still needs custom rules for fixture/tier/`ajv`/wire-length. | **Option A** — local `apps/dashboard/eslint-rules/` plugin (0 extra dependencies). |
| **FF-2** | **Home of the loopback HTTP fixture server** | **A (Recommended, ~1 day):** Standalone Node stdlib script `apps/dashboard/scripts/fixture-server.mjs` (outside `src/`), started by Playwright `webServer` for E2E and proxied by Vite dev server for `npm run dev`. *Pros:* completely outside Vite/SvelteKit module graph, identical behavior between dev and E2E, directly unit-testable. *Cons:* separate process in dev. **B (~1 day):** Vite dev-server plugin middleware only + separate E2E server. *Pros:* one process in dev. *Cons:* duplicates server logic and lives closer to `vite.config.ts`. | **Option A** — standalone `apps/dashboard/scripts/fixture-server.mjs` outside `src/`. |
| **FF-3** | **SvelteKit 3 route-announcer inline style under `style-src 'self'`** | **A (Recommended, ~0.25 day):** Reuse the `web-ui` spike's build-only Vite pre-transform targeting `@sveltejs/kit/src/runtime/components/root.svelte`, pinned by exact upstream SHA-256 (failing closed on hash drift), moving the announcer's single inline style declaration into scoped CSS, recorded in `DEVIATIONS.md` (and omitted if the pinned SvelteKit 3 version no longer emits an inline style). *Pros:* zero `unsafe-inline`, zero patched files on disk, deterministic fail-closed check on upgrades. *Cons:* pin must be re-verified on SvelteKit upgrades. **B (~0):** Relax CSP to `style-src 'unsafe-inline'`. *Rejected:* violates `prd_m3a` / `prd_m3a1` security invariant. | **Option A** — exact SHA-256 hash-pinned Vite pre-transform (only if pinned SvelteKit 3 still emits the inline style). |
| **FF-4** | **Rust toolchain pin timing for Step 3 Tauri half** | **A (Recommended, ~0.5 day):** Keep Node-only pins in PR `#235` and Step 2; land a dedicated small `prd_f`-aligned Rust pin PR right before executing the Tauri half of Step 3 (after Shared Frontend Qualification passes). *Pros:* does not stall Step 2 or Shared Frontend Qualification; clean `prd_f` review for Rust. *Cons:* one extra small PR before Step 3 Tauri checks. **B (~1 day):** Block Step 2 on pinning Rust now. *Cons:* stalls Step 2 and Shared UI contract merge unnecessarily. | **Option A** — dedicated Rust pin PR immediately before Step 3 Tauri Qualification. |
| **FF-5** | **Conditional `devtools` Vite plugin wiring (if `devtools` qualifies)** | **A (Recommended, ~0.5 day):** Enable `devtools` plugin in `vite.config.ts` ONLY when `command === 'serve' && mode === 'development' && transport === 'fixture'`, with an upfront synchronous guard that throws before Vite listens if any real `$STATE` or real daemon socket env/arg is present; static AST check + build output scan prove zero `devtools` imports in build/preview/Storybook/Tauri release. *Pros:* defense in depth across config, runtime guard, and artifact scan. *Cons:* requires explicit env check wiring. **B (~0.25 day):** Rely solely on upstream plugin default (`apply: 'serve'`). *Cons:* does not enforce fixture-only or real-`$STATE` refusal. | **Option A** — strict serve + dev + fixture-only guard with real-`$STATE` refusal. |

---

## 6. Trust Boundaries, Threat Model, and Failure Matrix

| Trust Boundary | Hostile Actor / Input | Control | Fail-Closed Behavior |
|---|---|---|---|
| **Package registry -> Dev/CI box** | Registry metadata returning git/tarball/exotic URLs, pre-cooldown malicious release, install scripts | L1a Slice 1 `registries-only` proxy (`--network=none` + UDS L7 verified TLS), `--package-lock-only --ignore-scripts --before=<BEFORE>`, `lock_review.py` before install, frozen `npm ci` | Unreviewed or off-registry fetch refused; build aborts before install |
| **Repository agent config -> Local agent harness** | Unreviewed `.opencode/`, self-updating plugins, `npx` runners, hosted MCP URLs, `playground-link` MCP App exfiltration | `gate.py agent-config` allowlist (root + `apps/dashboard/`), boxed `--network=none` launcher (`box.py mcp`), stdio allowlist filter dropping `playground-link`/prompts/icons | Gate fails PR; runtime filter kills child process on any unexpected shape |
| **Fixtures & `devtools` -> Release build / Real daemon** | Accidental fixture leak into bundle, `EXPECTED_HOST=fixture` in release, `devtools` exposed to sandbox or pointed at real `$STATE` | Rollup `moduleParsed` check + ESLint rule + output/canary grep + positive-control build + E2E/release bundle diff + 7 `devtools` checks (run in Step 3 AND Step 4) + V10 release probe | Release build fails; `devtools` refuses real `$STATE`/socket and is dropped if any check fails |
| **Daemon / Fixture server -> Client UI** | Oversized frame, BOM, duplicate JSON keys, floats, lone surrogates, deep nesting, unknown fields, mismatched session echo, partial trailing frame, lagging `snapshot_seq`, held reply across reconnect/logout | Pre-decode byte caps, strict JSON profile parser, closed Ajv standalone validators, semantic checks, `(generation, link)` fence + fetch tickets, synchronous `retire()`, `flushSync` on `pagehide` | Whole frame rejected (`PROTOCOL_ERROR`); session mismatch triggers `retire()`; held reply dropped unpublished; 3 bad stream frames enter `stream_failed` |
| **Agent bridge / Untrusted text -> Operator authority** | Agent-originated continuation trying a mutation or `inbox.artifact`, synthetic click on Approve/Confirm, bidi/control spoofing, stale card approval | Client refuses commands & `inbox.artifact` from agent continuations and withholds CSRF; `isTrusted` + 750 ms visible dwell (`contract/arming.ts`); `fresh` cleared on invalidate/reset/`bump_link`; server-side authoritative binding & actor checks | Command refused client-side AND host-side; Approve/Resolve stays disarmed until fresh read + re-arm |

---

## 7. Verification and Test Matrix

| Tier | Runner & Engines | Coverage / Gate Target | Required Positive & Negative Controls |
|---|---|---|---|
| **Gate / Tooling** | `tools/dashboard/gate.py`, `lock_review.py`, `box.py mcp` | 0 findings, exact pins, 7-day cooldown, offline MCP | Disallowed agent file fails; semver range fails; inline Sonar suppression / CR fails; `playground-link` dropped |
| **ESLint Rules** | Vitest + ESLint `RuleTester` | 100% line & branch on `apps/dashboard/eslint-rules/*.mjs` | Positive & negative cases for every rule (`SG-01`..`SG-11`), including a negative `oc/no-wire-string-length` case inside a `semantic.ts`-scoped fixture (proving non-allowlisted Unicode checks fail lint) and negative `oc/tier-import-order` cases proving runtime imports in `src/app.d.ts` and any static `import`, `export ... from`, dynamic `import()`, `import.meta.glob()`, or `createRequire`/`require()` in `src/lib/index.ts` fail lint |
| **Unit (`*.spec.ts`)** | Vitest (Node) | **100% line & 100% branch** on `src/lib/client/*.ts`, `scripts/fixture-server.mjs`, and `src/lib/contract/*.ts` | Every `$lib/contract/parse.ts` (`parseFrame`) and `semantic.ts` (`validateFrame`) refusal path wired through `decode.ts`; shared `contract.describe` version/digest/host check + `HOST_REFUSED` latch on both `loopback` and `native`; every fence/stale-join/backoff/retry/idempotency/clock-jump case; V7/V9/V11–V14/V16 conformance over all 3 transports; `auth-file.schema.json` validation |
| **Component (`*.svelte.spec.ts`)** | Storybook + Vitest Browser (**Chromium + WebKit**) | Every state on states sheet + both themes + both densities + hostile fixtures + axe a11y | Async `await` boundary story; early-action test under CPU throttling proving 0 lost clicks; synthetic (`isTrusted=false`) activation rejected; keyboard/AT activation passes |
| **E2E (`*.e2e.ts`)** | Playwright (**Chromium + WebKit**) against built static SPA + `fixture-server.mjs` | Primary jobs, enforcing CSP (0 violations), `TZ=America/Chicago`, `retries: 0`, zero banned waits | Held reply across logout & fresh login; held reply across reconnect (`bump_link`); mid-frame stream cut; `pagehide` + Back/Forward showing zero private rows; 320 px reflow |
| **Release & Artifact Checks** | Build pipeline + CI | Fixture exclusion + `EXPECTED_HOST` + `devtools` absence | Positive-control fixture-import build MUST fail; release build with `EXPECTED_HOST=fixture` MUST fail; E2E vs release diff allows ONLY `EXPECTED_HOST` |
