# I4fa · Config-first provider rollout walkthrough

Parent: [I4f](prd_i4f.md) · [provider and picker contract](prd_i4d.md)

Start from reviewed `main` at `3c25934aeb01f2aa22b3643326197a15759d2201`.
The first reviewable outcome is one real, exact `ok` through each qualified provider's normal
OpenCode launch, with zero tool calls. The full and Mini sandbox checks use the same
configuration and policy. One provider can reach this milestone while the others qualify.

## Shared launch and test contract

1. The trusted launcher loads the operator's configuration and preflights enabled instances
   for the actual placement. Reuse the provider-instance, readiness, and selection types from
   `oc_providers`. Keep new provider implementation modules isolated until a caller needs a
   shared API change. Use one config reader and catalog authority. Abort launch on integrity
   failures, including corrupt provider configuration, an untrusted state store, a tampered
   exposure receipt, or an invalid executable override. Under the
   [I4d default launch policy](prd_i4d.md#default-multi-provider-launch-and---mini-ui-mode),
   report each excluded disabled, unqualified, cleanly disconnected, unapproved or held
   instance. Start no relay for excluded instances. Abort on uncertain publication or revocation
   that affects this launch.
   Refuse explicit selection of an excluded instance without fallback. In a default launch, show
   eligible discovery rows in the stock picker. An ordinary launch aborts if the discovery
   catalog is empty. Discovery carries no dispatch authority.
2. Project a discovery row for each eligible `(scoped_provider_id, upstream_model_id)` pair.
   Present the model name first, then the configured instance label. Show version distinctions,
   use `kind/label` when labels collide, and retain the instance's billing disclosure. Take
   labels, collision disambiguation, and billing disclosures from trusted host configuration
   and policy. Bound and sanitize display names obtained from providers. Display data carries
   no routing authority. If a saved model is unavailable, report the reason and wait for a
   new eligible selection before inference.
3. Launch admission authorizes a guarded discovery-only stock frontend with a fresh proposal
   epoch and no provider grants, bearers or listeners. Retire it under custody after trusted
   submission and before the first executable generation. Each executable generation in the
   ordinary text slice has one executable row and one single-use prepared grant. Follow the first-write rules
   below to authorize that route. Before provider dispatch and continuation, the broker
   rechecks the exact instance, upstream model, placement and job incarnation, selection epoch,
   credential generation, lease, auth mode, billing policy, and applicable exposure authority. Hold native
   provider state, keyring, provider executable, and provider protocol on the trusted host.
   Pass only the admitted model reference and scoped broker route to OpenCode. Deny unknown,
   stale, or revoked bindings. Retire owned processes and relays and verify cleanup on cancel,
   failure, or owner loss. Preserve recoverable evidence when cleanup is uncertain.
4. Live pytest requires the provider's direct command-line opt-in and the provider's
   reviewed test allowance. AGY owns the live `conftest.py` helpers
   `explicit_cli_flag(flag, argv=None)`, `explicit_cli_option(option, argv=None)`, and
   `validate_source_sha256_pin(value)`. Check direct argv from
   `request.config.invocation_params.args` before `--` and require pytest to recognize the
   same options and values. Use option parsing that distinguishes an option occurrence
   from a value consumed by a preceding option. Reject duplicates, ambiguous parses,
   and any live option supplied via `PYTEST_ADDOPTS` or ini `addopts`, including matching
   overrides. Require direct values for source pin, model, mode, and route wherever
   the proof accepts those options. Disclose the resolved model and mode before dispatch.
   Before accessing provider state, the credential-owning driver verifies an exact
   reviewed SHA-256 manifest of a read-only execution snapshot. Include every
   first-party script and module actually invoked, including `oc-sandbox`,
   `oc-openai-session.py`, `oc-orchestrate.py`, helpers, `oc_providers/`, provider
   packages, and the selected driver where applicable. Execute the verified snapshot
   and abort on missing or unmeasured code. A parser or source check failure permits
   zero dispatches.
5. Before live use, prove the actual launch and selector with a synthetic provider and sentinel
   credentials. Verify exact route dispatch, zero unintended tool calls, credential inaccessibility,
   and cleanup. The live check uses the public launch command, a fresh conversation, and the
   fixed `Reply with exactly: ok` prompt. Verify exact `ok`, route attribution, zero tool calls,
   and zero requests through other admitted instances. Document which frontends actually passed.

### Named provider sets

- [x] Validate named subscription sets in the offline [config parser](../../oc_providers/config.py).
  The parser checks model membership against the exact chosen provider instance and produces
  distinct canonical declaration and exact config-byte digests. See `codex/named-provider-set-schema`.
- [x] Validate named-set declarations during managed pre-admission and prepared broker reads
  using one trusted config snapshot and its exact byte digest. Dormant declarations leave
  ordinary launch defaults intact. A selected named set, including one with a disabled default,
  is refused before provider discovery or setup, even with an explicit provider filter.
  This carries forward the pre-admission scope of
  [PR #109](https://github.com/gorban/opencode-sandbox/pull/109)
  (`codex/named-set-admission-handoff`).
- [ ] Qualify named-set dispatch before admitting any selected set. Bind standing approval
  to the exact config digest, selected set name, and declaration digest. The declaration
  digest describes the delegation independently of the set name and member enabled state.

### First inference and model switches

- For a fixed live proof, the operator approves one exact instance, upstream model ID, placement
  and launch incarnation before dispatch. Keep inference closed during startup. The exact
  OpenCode row is a readiness check against the tuple already resolved by the trusted owner.
  The owner activates a broker-enforced one-send latch for that tuple and fixed proof turn.
  The broker atomically claims and closes the latch before the first upstream write, including
  on uncertain delivery. Refuse title, restore, summary, compaction, retry and other automatic
  requests before and after the approved turn.
- For ordinary launches, the [protected standing approval](#standing-approval-for-named-subscription-profiles)
  authorizes the qualified subscription scope at workstation setup. A stock picker event can
  propose an eligible scoped row. It cannot authorize text, retire a generation or alter
  exposure. The workstation owner independently displays the exact route and attests the
  actual operator submission in a clean foreground input boundary. No per-launch CLI
  confirmation is required. Follow the
  [ordinary GPT and Gemini walkthrough](spikes/i4f/ordinary-dual-provider/WALKTHROUGH.md)
  for PTY isolation, input transitions, same-target new conversations and the job-level
  socket guarantee.
- In Phase 1 only a valid independently attested new-conversation submission can trigger
  replacement. Retire the old selection under the dispatch fence and stop writes and
  continuations. Require exact teardown, quiescence and durable custody release across providers
  before replacement. A durable exposure hold can remain after verified retirement. Require
  independent evidence that the new target is outside the held scope before dispatch. Start a
  fresh launch with newer epoch under the original placement and narrowing. Require durable custody,
  release of lifecycle locks before prepared authority and verified empty frontend state.
  Inspect the exact first body before reserving or sending. Reject prior messages, summaries,
  session or response references, continuation markers, reasoning, tools and altered text
  with zero provider bytes. For native lowering, independently verify the final wire envelope
  and route for every attempt. A frontend restart or picker event alone cannot attest
  freshness. [The #131 stock switch probe](https://github.com/gorban/opencode-sandbox/pull/131)
  observed earlier transcript material reaching another route even after a controlled restart.
  Keep a failed replacement closed after retirement. Same-worker changes require separate
  review and equivalent context and epoch isolation.
- [ ] Obtain security and general design review before implementing configured first inference
  and Phase 1 replacement. Independently measure the fake-pair stock picker, submission and
  first request on pinned Full and Mini. Test separate discovery and prepared authority,
  forged and queued proposals, exact short text, cancellation and competing job streams.
  Require zero inference from selection, model discovery, startup, title, restore or other
  automatic activity. An eligible saved row may preselect a proposal. Then prove successive
  authorized fresh conversations under one foreground command, with exact route attribution
  and independently checked emitted bodies.
  - [*] **Codex · fake-pair stock measurement** — review the
    [narrow synthetic measurement walkthrough](spikes/i4f/ordinary-dual-provider/FAKE_PAIR_MEASUREMENT_GATE1.md)
    before writing the probe. Keep public wiring, live provider qualification, and Human review open.
  - [x] Review the [ordinary named-profile discovery projection](spikes/i4f/ordinary-dual-provider/COMMON_DISCOVERY_GATE1.md)
    against the offline shared catalog seam from [PR #176](https://github.com/gorban/opencode-sandbox/pull/176).
    Security and general review of the existing-code gap found no blocking projector change.
    Stock measurement, canonical protected evidence, and public launch custody remain
    separate prerequisites to wiring.
  - [x] Expose the shared observation target resolver and test exact scope agreement with the
    projector on `codex/ordinary-observation-target-resolver`. Security and General Gate 1
    cleared for R1
    (`a290938297b0327ff2281fefa7a728a3a21ab782e96533edd49e5ed03ab19715`).
    The offline implementation validates the complete config and terminal policy before
    narrowing. Protected evidence deployment and public wiring remain open.
  - [x] Implement the [read-only ordinary discovery reader](../../oc_providers/ordinary_discovery_reader.py)
    on `codex/ordinary-protected-discovery-reader`. Bind the protected config and terminal
    policy samples, attest each target's canonical scopes before reading billing or exposure,
    and require continuity through the final readbacks. Temporary protected stores and synthetic
    authorities cover successful reads and refusals. Deployment of the independent evidence
    sources, launcher wiring, and live qualification remain open.
  - [x] Project the verified catalog to bounded, keyless
    [stock discovery configuration](../../oc_providers/ordinary_discovery_config.py) on
    `codex/ordinary-stock-discovery-config` (Gate 1 R1 `372aad27`). The in-memory
    stage reads once, retains each scoped model and redacted suggestion, and carries no
    launch or dispatch authority. Full and Mini stock rendering, verified isolation and
    foreground ownership remain open.
  - [x] Exercise the [managed admission handoff](../../oc_openai/session_admission.py) with
    an injected foreground owner on `codex/ordinary-foreground-admission`. Synthetic
    OpenAI, Google and Claude profiles go through the protected reader and keyless
    builder. Tests preserve the original request and deadline and refuse stale evidence
    before delivery. Public owner deployment, stock execution and provider turns remain open.
  - [x] Implement the [request-scoped foreground owner](../../oc_openai/ordinary_foreground_owner.py)
    on `codex/ordinary-foreground-owner` (Gate 1 R2 `b6aeb970`, fence amendment R5
    `5f7b0010`). The owner consumes a host-established read loan and returns one inert
    result after normal admission cleanup. Synthetic tests cover exact binding, logical
    revocation, interrupted fence entry and exit, and discard after uncertain completion.
    Independent reservation establishment, public wiring and stock custody remain open.
- [ ] Review the [production writer walkthrough](spikes/i4f/ordinary-dual-provider/WRITER_GATE1.md)
  at a separate Gate 1 before wiring. Verify the config, approval, observation, lease and
  canonical exposure participants, permit and lock order, bounded claim and readback, and
  serialization at each physical write. Keep synthetic feasibility on isolated fixture stores.
- [ ] Keep the saved-row and second-send denials specific to fixed proofs. Test an attempt to
  select a saved row in place of the authorized fixed tuple and test a second send after the
  one-use latch. Both submit zero bytes. In either mode, require zero bytes for a different
  model or the other instance's valid token. For Phase 1, test rerun with stored transcript,
  reinserted reasoning or continuation, altered first request after attestation, placement or
  provider scope widening, and old-epoch replay after A → B → A. Confirm a clean replacement
  succeeds within the original narrowing and that a canceled change leaves the old binding
  intact when retirement has yet to commit.

### Standing approval for named subscription profiles

- [x] Implemented and tested the host-only [approval transaction](../../oc_providers/standing_approval.py)
  against overlapping writers, stale configuration and authority evidence, foreground loss, and
  publication durability. The inactive helper and its 19 scratch filesystem tests were
  reviewed at `72e542d25f8633df0db85e24a5f45bfe3278903f` on `codex/named-standing-approval`.
- [x] Implemented the offline host-only [v2 policy transaction](../../oc_providers/standing_policy.py)
  at `cc21fd0a5877d63f1a9194002fdf957354144f37`. Scratch tests use fake continuity and
  observations to verify approval, revocation, stale-rule retirement, recovery, and reset.
- [x] Exercise [attended recovery in a synthetic policy fixture](spikes/i4f/standing-subscription-policy/ATTENDED_REVOCATION_GATE1.md).
  On `codex/attended-policy-recovery-offline`, the fixture tests scoped assent, hold enforcement,
  and authenticated retry after an uncertain reply. Real foreground recovery and launcher
  wiring remain open.
- [ ] Before launch wiring, add attended revocation under the approval writer lock and
  verify durable receipt removal or invalidation. Define the recovery path for a cancelled
  decision reported as published. Block launch and resolve the published approval before
  retrying or accepting later use of that receipt.
- [ ] Before exposing configuration writes, validate config bytes before publication and
  test refusal of invalid TOML. Reconcile stale preparation files under the writer lock.
  Remove only files with verified ownership and identity, and retain ambiguous files for inspection.
  The inactive standing approval writer now validates the exact proposed bytes before
  taking the writer lock or staging a file. Stale-file reconciliation remains open.
- [ ] After G1 and placement qualification, wire the transaction into trusted configuration and
  the bare named Full launch. Verify the real foreground owner, registry lineages, and placement
  policy under the existing fences, then test admission and cancellation through the public launcher.
- [ ] Extend the protected workstation transaction before ordinary launch wiring. Use it
  for all ordinary routes, including initial, bare/default, named and Phase 1 replacement
  launches. At attended publication, disclose the proposed scope and bind the effective
  trusted config revision, stable instance ID, independently verified account and
  credential lineage/generation, exact model IDs, placement, billing terms and exposure
  authority. For named sets also bind the exact config and declaration digests and selected
  set name. TOML, environment and CLI can only narrow an existing grant. Live routes stay
  inactive until their exact placement is qualified and protected standing approval is current.
- [ ] Make publication and revocation durable under the protected approval writer lock, with
  monotonic revision and revocation evidence independent of the replaceable approval or config
  file. Validate config before publication. Bind successful publication and revocation to
  verified durable readback and serialize their effects with admission and the physical
  write fence. No stale reader can enable a grant or send after committed revocation.
  On interrupted or uncertain publication or revocation, block affected admission and
  dispatch until protected recovery reconciles the outcome. A foreground cancellation
  after possible publication needs reconciliation before reuse. Reconcile stale preparation
  files under the writer lock and remove only those with verified ownership.
- [ ] Test recreate under the same label, reconnect to a different account, credential rotation
  and config change then restoration of the original bytes. Each invalidates old authority.
  Reject replay of a receipt or later matching config bytes with an older revision. Exercise
  racing launch/dispatch, approval and revocation, lost acknowledgment and interrupted durable
  readback. Verify no authority elevation through TOML, environment, CLI or restored picker
  state, and zero sends for ambiguous state across restart. Test verified recovery, deliberate
  new publication and a no-prompt subsequent launch.

### Subscription request and usage bounds

Use the [I4d billing disclosure](prd_i4d.md#default-multi-provider-launch-and---mini-ui-mode)
with the protected workstation approval. Preauthorize broker-enforceable request, concurrency
and usage bounds per approved scope, including verified shared upstream quota where applicable.
Specify the units, accounting window, and maximum work delegated per request. These are local
broker limits. An admitted native invocation can consume more upstream attempts or credit
than the broker's submission count. Measure and disclose that risk, cap delegated work where
the route supports it, and keep the route inactive if the promised local limits cannot be
enforced. Claim a monetary cap only when independently verified for the exact upstream scope.

- [ ] Recheck the billing state before each request's first write or native handoff. Require
  dispatch-time evidence that the actual terms match the protected approval, including any
  claim of no credit consumption or overage. If those terms cannot be verified or enforced at
  dispatch, classify the billing state as unknown and refuse before handoff unless the current
  approval explicitly accepts the relevant unknown credit or overage risk. A cached observation
  of no extra charges cannot establish that state. Retire the old approval when a billing
  change is known, even if the config revision, account and credential lineage are unchanged.
  Route-specific gates may impose narrower eligibility. The [Google live gate](spikes/i4f/google-live-route/WALKTHROUGH.md#live-gates)
  requires independent subscription billing and usage evidence, enforceable bounds, no overage
  and no paid fallback. For Google, even explicit unknown-risk consent cannot authorize an
  unverified handoff or replace authoritative terminal usage. Preserve a hold on ambiguity.
- [ ] Before first write or native handoff, atomically recheck policy and exposure and reserve
  the worst-case amount in each enforced unit in protected durable state. Count attempted
  upstream handoffs against applicable limits and persist the may-have-sent transition before
  dispatch. Account for known request multiplication in the approved limits wherever the
  broker promises to constrain it. Refuse when a required bound is unavailable or exhausted.
  Settle against authoritative request-bound usage. Persist the full unresolved reservation
  and an exposure hold on ambiguous submission, usage, overage, crash or publication failure.
  Policy edits, restart, disconnect, failover, route change and window rollover cannot clear
  uncertainty or enable replay. Use the [shared exposure recovery rules](#shared-scope-exposure-foundation)
  and the [first-write accounting model](prd_m1.md#time-decay-unknown-lattice-pre-dispatch-admission-and-atomic-paidfallbackgrant-accounting).
  Before wiring I4 subscription routes into M1, require the I4 billing gate and durable
  reservation before every upstream quota refresh, reset-elapsed canary and M1 dispatch
  in that scope. Quota eligibility or the absence of a `PaidFallbackGrant` cannot bypass
  these checks, including on the first canary after a quota reset.
- [ ] With fake observations, prove known credit consumption and unknown credit/overage
  require the matching explicit setup acceptance. With unchanged config, account and
  credentials, test stale or missing billing evidence and out-of-band enablement of credits or
  overage. The prior no-credit approval permits zero handoffs in each case. Verify that an
  observed change retires the old approval and that unresolved billing proceeds only under
  matching explicit unknown-risk consent where the route-specific gate permits it. Exercise ordinary
  M1 dispatch without a `PaidFallbackGrant`, quota refresh and the first reset-elapsed canary. Require zero
  submissions under stale no-credit approval or unaccepted unknown charging and verify
  each eligible path with exact current consent and a durable reservation within bounds.
  Test missing or exhausted local limits, concurrent reservation contention,
  missing usage, a native retry producing multiple upstream attempts, uncertain first writes
  and recovery after restart. Require zero new dispatch while a hold applies. Release or
  settle held reservations only on independent, verified evidence of no submission or of
  actual attributable usage and resolution of any overage. The worker cannot recover or
  acknowledge the hold.

### Provider qualification before live dispatch

- OpenAI shell acceptance uses the normal public launch and reads the operator's
  `~/.config/oc-sandbox/providers.toml` without editing it. Scratch config overrides
  are confined to offline tests. A live alternate config path would need its own review,
  including the unchanged real credential store and exposure checks.
- Verify Claude login on the workstation with the trusted native `claude` binary pinned
  by provenance and version. Strip API-key and gateway overrides. Check native status
  for `account.tokenSource == "claude.ai"` and `apiProvider == "firstParty"`.
  Verify that provider egress belongs only to the isolated native holder and OpenCode
  has no external egress on this route.
- For Antigravity, carry forward the [I4c enrollment checks](prd_i4c.md), including
  reopen across private D-Bus and keyring daemon restart, denial of ordinary workstation
  credentials to isolated `agy`, and known-present private home, keyring and socket
  denial to worker and relay. Verify that non-subscription fallback is unavailable.

### Shared-scope exposure foundation

The offline `oc_openai/scoped_exposure.py` helper serializes compatible OpenAI profiles on the
canonical exposure lock. Its private anchor binds the exact journal bytes, and claim admission
reserves space for maximum supported terminal usage, including overage. Scratch tests cover
contention, interruption, stale and partial publications, and exact settlement.

- [x] Project one attested ordinary pool window into a shared
  [exposure observation](../../oc_providers/exposure_accounting.py)
  (`codex/ordinary-exposure-accounting`). Synthetic checks cover retained attempt and usage
  debits, cross-window holds, and the same bounded headroom across aliases in the protected
  reader. The protected ledger source, continuity, and shared enforcement for named-set and
  ordinary sends remain open.
- [ ] Qualify independent deployment evidence for writer compatibility and scope continuity across
  rollback or loss of both files before wiring any public dispatch path. Require separate review
  of shared enforcement across existing and named sends.
- [ ] Before wiring, define attended recovery under the canonical lock and writer fence for a
  proven unsent claim, a settled overage, an interrupted journal and anchor publication, and a
  full journal. Require independent evidence before releasing an unresolved claim. Keep ambiguous
  writes held, preserve the old anchor and evidence when reconciling or rotating, and verify that
  prior operations cannot replay after recovery.
- [ ] Set and enforce a deadline for the first write while the canonical lock is held. Test that
  a stalled writer cannot hold other scopes past that bound. Review the ledger interface used
  by the scoped journal before enabling both writers on the same scope.

## Parallel lanes

| Owner | First slice | Boundaries |
|---|---|---|
| AGY | OpenAI live full and Mini sandbox acceptance | OpenAI driver and test, shared pytest option registration, OpenAI I4f entry. Use the normal public launch and read-only workstation configuration. |
| Codex | Claude live orchestrator qualification | Start from PR #72's synthetic boundary and reuse its owner-lifeline fence. Check that a known-present login sentinel is available to the isolated native process and denied to OpenCode and the shim. Native-boundary evidence must show zero tool calls. Integrate the live entry after review of the exact launcher and shim topology. |
| Codex | Antigravity ACP qualification | Audit the existing I4c private-profile and enrollment candidates against current main. Qualify isolated, pinned `agy` with fake credentials. Qualify attended enrollment, fresh-process readiness, and reviewed text as separate steps. Require native evidence of zero tool calls and preserve the ordinary workstation profile. |
| Codex | Full and Mini model picker feasibility | Synthetic catalog with repeated models across kinds and accounts. Measure labels, list/search order, exact IDs through selection, and a stale saved selection in both pinned frontends. Review the smallest supported model-first change separately before adopting a frontend change. |

Independent offline lanes can begin after both reviewers clear their walkthroughs.
Shared launcher, broker and pytest changes wait for both reviewers to clear the common
contract. Claude and Antigravity coordinate any edits to `oc-orchestrate.py`, shared
configuration, or broker APIs before integration. Keep the picker probe and OpenAI-only
acceptance independent. The combined live sandbox test follows individual qualifications.

- [x] Build and test the [offline ordinary catalog](../../oc_providers/catalog.py) over synthetic
  evidence. It checks whole-rule eligibility, exact Full or Mini placement, and declared
  defaults before projecting redacted model rows (`codex/ordinary-discovery-offline`).
  Stock wiring, provider custody, and live qualification remain open.
- [ ] Reciprocal security and PR-style reviewers approve the common contract and each walkthrough.
- [ ] Verify the common pytest opt-in and source pin using fake transport before subscription use.
- [ ] Integrate reviewed lane outputs, rerun the affected checks, and obtain reciprocal reviews
      on the exact integration head.

### Isolated holder spike

- [x] Exercise the [controller receipts and inherited channels](spikes/i4/isolated-authority-r3/WALKTHROUGH.md)
  in scratch. Verify that lost acknowledgments and uncertain publication block reuse, a retained
  socket cannot prolong the original peer's authority, and an invalid local lock cannot hang the
  bounded transaction. See `codex/openai-isolated-holder-r3`.
- [x] In a disconnected enforcing guest, verify independent holder and controller identities,
  the exact legacy paths, a holder-only rewind that preserves the controller volume, and the
  pre-write scope check. Source `745d5159981b04c8fd37b83b49fa431eded3bcbc`.
  The worker could read its job data and recorded zero protected reads. A fresh controller
  refused reuse with zero new authorizations or holder sends, and all owned scratch retired.
  The synthetic result SHA-256 is
  `11d051540389851f013e80be24caae1bfde1d9b426ef5fff96c695d6e74c470a`.
- [ ] Before using this proof as a production gate, rerun the sealed guest at the exact
  candidate source and register the offline suites in the portable runner. The guest result
  above comes from the cited source, before the test environment changes in `73974ec`.
