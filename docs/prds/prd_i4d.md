# I4d: Provider settings and first-use connection

Parent: [I4](prd_i4.md) · related: [configuration](prd_l.md),
[layered settings and skill sets](prd_l3.md),
[worker credential isolation](prd_i3a.md), [Claude sign-in](prd_i4b.md),
[Antigravity sign-in](prd_i4c.md)

Owner: **Codex**, coordinating the shared contract with **AGY**, which owns the ChatGPT
launch slice. This is the proposed interface. Shared code extraction and live route
qualification have their own review gates.

## One configuration model

Follow the api-agent pattern of versioned field declarations, typed values, conditional fields,
explicit overrides and source provenance (`7b6ded36077d`, `src/api_agent/config/`). A registered,
workstation-trusted component contributes
its own settings and may override a shared default only where the base schema explicitly allows it.
Reject conflicting declarations, type changes and attempts to weaken a field's validation,
sensitivity or authority. Compose inert declarations without importing provider code or selecting
executables from the workspace. Reuse the same resolved configuration for CLI, help, preview,
the eventual settings editor and the launcher. [L](prd_l.md) owns the general configuration
contract. I4d is its first model-provider consumer.

[L3](prd_l3.md) reserves user-facing provider privacy defaults, named skill sets and
approval-gated edits across configuration scopes. Resolve the link between its proposed scope
order and I4d's trusted TOML, environment and CLI inputs before implementing either change.

Under the proposed grammar, a typed setting has one canonical path. TOML, environment and CLI
spellings are inputs to that same setting. For example, a declared boolean `some_setting` accepts
`--some-setting` as `SOME_SETTING=True`, `--something-else valueA` maps to `SOMETHING_ELSE=valueA`,
and `--equals-one=1` maps to `EQUALS_ONE=1`. The resolver converts the values to their declared
types. These names illustrate the mapping. Actual environment inputs use the `OC_SANDBOX__`
prefix. CLI parsing records overrides without exporting them to the process environment.
Use dots between nested CLI segments and `__` between environment segments. Instance labels
use lowercase ASCII words and digits, start with a letter, and permit single hyphens between
segments. Reject case variants, underscores in labels, reserved separators and collisions after
normalization. For example, TOML `providers.google.personal.cli_path`, CLI
`--providers.google.personal.cli-path`, and environment
`OC_SANDBOX__PROVIDERS__GOOGLE__PERSONAL__CLI_PATH` address the same setting. Resolve the target
instance before expanding legacy shorthand. A shorthand and its canonical spelling in one source
are duplicate settings even if their values agree. Reject unknown fields and duplicate settings
within one source. Overrides across sources follow the normal precedence.

For eligible workstation settings, the value precedence is declared defaults, trusted operator
TOML, trusted operator environment, then operator CLI. Workstation policy still decides which
source may set each field and which routes and placements are allowed. Only trusted operator
TOML can create an instance or change `enabled`, `auth_mode`, `credential_ref`, its billing
policy or `provider_defaults.<kind>`. A dedicated operator setup action can persist those
configuration changes. Effective inputs from TOML, environment and CLI can only narrow the
set granted by a current protected workstation approval. Configuration edits and overrides
cannot publish or widen that approval.
CLI or environment settings may override `cli_path` for an existing instance. The normal
`oc-sandbox` and `oc-sandbox orchestrate` launch flows catalog enabled, qualified provider
instances covered by current approval for their placement. Choose a model in OpenCode after launch. An optional `--provider`
restricts one launch to a single already enabled instance. `--mini` selects the OpenCode UI
through trusted operator CLI or configuration. Full OpenCode is the default. Provider
declarations, instance profiles and agent requests cannot use precedence to elevate authority.
Use only trusted startup inputs for a persistent supervisor.

## Named instances and credentials

A provider kind names an integration. A provider instance names one configuration and credential
binding, with its own lifecycle, limits and allowed models. Support multiple instances of the
same kind even when they use different authentication modes. Use explicit opt-in per instance in
operator-owned TOML under `~/.config/oc-sandbox/`.

```toml
[provider_defaults]
openai = "personal"

[providers.openai.personal]
enabled = true
auth_mode = "subscription"

[providers.openai.team-api]
enabled = true
auth_mode = "api_key"
credential_ref = "openai-team"

[providers.google.personal]
enabled = true
auth_mode = "subscription"
cli_path = "/home/operator/.local/bin/agy"
```

`google` denotes the Google integration. Its subscription route uses Antigravity ACP. Use an
initial default only until persisted selection state exists. An explicitly disconnected or
unusable selection cannot fall through to the TOML default. For an explicit launch, select an
instance such as `openai/team-api`. A bare `openai` resolves only through a persisted selection
or explicit default. Unqualified routes can be configured while remaining unavailable.

Accept API keys through a workstation-only masked prompt or the approved host secret manager.
Store a reference in configuration. The broker resolves it after policy admits the route.
Multiple keys for one provider use separately named instances. Bind approval to a stable instance
identity, auth mode, credential generation and billing policy. Recreating a deleted label creates
a different identity. A changed vault reference, secret version or billing binding requires fresh
verification and approval. Rotation invalidates stale grants before further dispatch. Raw key
values are outside the general config resolver. Keep them out of argv,
generic environment, TOML, model transcripts, logs, and worker state. An instance specifies its
authentication mode and billing. Exhaustion or auth failure returns a typed reason and leaves any
other instance for the operator to select explicitly. In-flight and continued work remain bound
to the authorized instance and credential generation.

T3 Code provides distinct instances per driver and a picker for native accounts. Its usage view
aggregates and deduplicates reported subscription limits across environments and optional hubs.
Connecting a usage hub alone does not route requests through it. Use named instances first.
Cross-account dispatch or pooled quota would need separate authorization and design for consent,
provider rules, tenant boundaries, budget attribution and session state. Do not combine limits
unless identity and quota equivalence can be established through supported provider signals.
Separate local budgets can still draw on the same upstream quota.
[T3 provider instance contract](https://github.com/pingdotgg/t3code/blob/main/packages/contracts/src/providerInstance.ts) ·
[T3 usage and limits](https://github.com/pingdotgg/t3code/blob/main/docs/user/usage.md#track-subscription-limits)

## Native executable settings

Resolve native executables in this order for a trusted workstation invocation:

1. A scoped CLI setting such as `--providers.google.personal.cli-path /absolute/path`,
   or `--cli-path` on a command that selects that instance.
2. The scoped workstation environment setting, for example
   `OC_SANDBOX__PROVIDERS__GOOGLE__PERSONAL__CLI_PATH`. Earlier proposed shorthands
   `OC_SANDBOX_CLAUDE_CLI` and `OC_SANDBOX_AGY_CLI` have the same scope restrictions.
3. The instance's `cli_path` in trusted user TOML.
4. An approved executable on the workstation's trusted PATH (`claude` or `agy`). ChatGPT's
   workstation browser flow needs no native CLI.

An override changes executable discovery only. Resolve the configuration root from the trusted
operator context. Exclude empty, relative and untrusted PATH entries. Before executing even
`--version`, verify provenance, the resolved executable and its parent directories, and any
wrapper or interpreter it invokes. Fail on an invalid effective override without trying the next
source. Bind verification and launch to the same executable identity and require re-verification
if it or its placement changes. Never resolve from the workspace, worker environment,
project-local shims or an agent-supplied path. Use argv, no shell, a clean environment and a
trusted working directory. Standalone invocations may use trusted environment overrides.
A persistent supervisor takes them only from its operator-owned startup environment or
configuration, never from a client request.

## Default multi-provider launch and `--mini` UI mode

A normal `oc-sandbox` launch (without `--provider`) loads the **enabled, qualified provider
instances covered by standing approval** for the selected placement. It projects each admitted
instance under its stable provider label into OpenCode's read-only configuration behind isolated
host brokers and relays. The operator can select and switch between models from multiple configured
providers (for example, both OpenAI and Claude once each adapter and placement is qualified) without
passing `--provider`. Switching happens in the stock picker and keeps the conversation, as
decided in [I4f](prd_i4f.md#same-worker-provider-switching).

- **Standing subscription policy:** At workstation setup the operator connects and explicitly
  publishes approval through a protected foreground action. The
  [publication and revocation contract](prd_i4fa.md#standing-approval-for-named-subscription-profiles)
  applies to every ordinary route in both placements, including bare, default and named
  launches. A current approval binds the effective trusted config revision, stable
  instance, account and credential lineage, exact models and placements, billing terms and
  exposure scope. A TOML declaration, environment or CLI override, saved default and picker event
  can select or narrow only within that authority. Ordinary configured launch, selection and
  turns use the approval without a recurring prompt. If a default becomes unavailable, show a
  typed reason and let the operator select another eligible row without automatically changing
  the provider, account or billing.
- **Subscription credit and overage disclosure:** At policy enablement, show the instance,
  auth mode, models, placement, exposure, and the actual known quota, credit and overage
  behavior for this account and route. A subscription route can consume purchased or
  auto-replenished credits or incur overage without an API key. Require explicit acceptance of
  the disclosed state, or explicit opt-in to the stated unknown credit or overage risk.
  Explain the broker-enforced request and usage limits, and disclose when there is no verified
  provider-side monetary hard cap or when the native holder may retry and multiply upstream
  spend. Bind the accepted risk and enforceable limits to the approval. Before each provider
  handoff, verify that the actual billing state is covered. Treat stale, missing or unenforceable
  evidence of no extra charges as unknown and require matching explicit standing acceptance
  of the unresolved risk. An observed billing change retires the old approval even when
  the config, account and credential are unchanged. Keep the route inactive until it is
  qualified, the approval is current and the local limits can be enforced. Paid
  `api_key` routes and fixed live proofs require separate explicit authorization per
  [I4](prd_i4.md) and the [first-write contract](prd_i4fa.md#first-inference-and-model-switches).
- **Concrete per-instance isolation boundary:** Cataloging multiple enabled instances never pools
  accounts, merges quotas, shares tokens across relays, or enables automatic fallback between
  providers or paid API keys. Each admitted instance receives its own collision-free scoped
  OpenCode provider ID, distinct local worker bearer token, distinct broker/relay grant and
  endpoint/SELinux MCS compartment, distinct reasoning vault, and independent lease and
  selection-epoch binding — preventing a sandboxed agent or subagent from replaying instance A's
  token against instance B's broker or splicing continuations or reasoning state across instances.
  Every dispatch, retry, and continuation stays bound to the explicitly chosen provider instance,
  auth mode, credential generation, billing policy, selection epoch, and exposure checks.
- **Fail-closed partial preflight, exposure holds, empty catalogs, and mid-session revocation:**
  - *Benign exclusion vs. integrity failure:* Benign states (disabled by policy, unqualified for the
    selected placement, cleanly disconnected, or clearly lacking a current approval) may be
    excluded from a default launch with a visible typed operator summary and zero relay started.
    Trust or integrity failures (corrupt or
    untrusted credential store, corrupt or tampered exposure receipt, invalid TOML, or tampered
    executable override) **must fail closed** and abort launch — never silently drop the affected
    instance.
  - *Active exposure hold:* A valid active exposure hold on an enabled instance requires explicit
    per-instance foreground handling under its exposure policy. Exclude the instance with zero
    relay started while the hold remains unresolved. Preserve its historical receipt and
    require independent evidence to resolve an uncertain dispatch or usage hold.
  - *Zero admitted ready instances:* Fail closed with typed readiness guidance (or offer attended
    interactive sign-in) — never launch OpenCode with an empty or ambiguous provider catalog and
    never fall back to ambient API-key environment variables (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`,
    etc.) or `~/.local/share/opencode/auth.json`.
  - *Mid-session revocation and mutation:* Revoking, disconnecting, rotating credentials, or mutating
    the exposure hold of one instance in an active multi-provider session immediately retires that
    instance's lease, broker, and relay (returning `401` with zero further upstream writes) while
    other admitted instances remain isolated; `select` is refused while any instance lease is active.
- **Placement qualification gate:** A live combined OpenAI + Claude launch remains gated until the
  exact Claude host-isolated launch topology clears qualification and review.
  The [Stage 0 analysis](spikes/i4/claude-stage0/AUTHORIZATION.md) changes that topology: the
  recommended primary route is a sandbox shim bridged to a hardened host holder, and the API-key
  fallback is a broker route with no holder. Update this gate once the route is chosen.
- **Optional narrowing (`--provider KIND[/INSTANCE]`):** Passing `--provider KIND[/INSTANCE]`
  restricts one launch to a single already enabled instance, takes precedence over the default
  multi-provider catalog for that launch, and leaves persisted configuration and selections
  unchanged. Qualify normal human review through configuration and the in-session picker.
  Passing `--provider` for a disabled, unqualified, disconnected, unapproved or held
  instance **fails closed** with a typed reason (zero launch, zero fallback to other enabled
  instances). A bare `--provider KIND` (without `/INSTANCE`) resolves only via persisted selection
  or explicit default — never falling through from a disconnected selection to the TOML default.
- **Opt-in OpenCode Mini (`--mini`):** `oc-sandbox` accepts `--mini` (composable with optional
  `--provider`) to launch OpenCode Mini instead of full OpenCode, defaulting to full OpenCode when
  omitted. OpenCode Mini requires pinned version/digest provenance with zero runtime auto-update or
  download and the exact same hardening environment (`OPENCODE_DISABLE_AUTOUPDATE=true`,
  `OPENCODE_CONFIG_PROJECT_DISABLE=true`, `OPENCODE_DISABLE_MODELS_FETCH=true`,
  `OPENCODE_DISABLE_FREE_MODELS=true`), host broker, read-only config, SELinux/container isolation,
  exposure hold, and worker credential isolation invariants as full OpenCode.

### Model-first picker

Show the model name first, with the configured provider instance label after a hyphen. For
example, if `claude-personal`, `agy-personal`, and `claude-work` each offer the same model, the
picker shows these entries together:

```text
Claude Opus - agy-personal
Claude Opus - claude-personal
Claude Opus - claude-work
```

Group and sort by model name, then by provider instance label. Preserve version distinctions
when providers expose different model versions under similar names. Use `kind/label` if
different provider kinds use the same configured label. Search by model name or instance label.
A picker row binds to the exact provider instance and upstream model ID. Changing the display
label or adding the same model in another account cannot change that binding, combine quotas,
transfer reasoning state, or allow fallback. Keep billing and eligibility visible at selection.

OpenCode supports configurable model display names. Both the pinned
[full picker](https://github.com/anomalyco/opencode/blob/v2.3.0/packages/tui/src/component/dialog-model.tsx#L124-L175)
and [Mini picker](https://github.com/anomalyco/opencode/blob/v2.3.0/packages/tui/src/mini/footer.command.tsx#L1124-L1155)
group by provider today. Verify both frontends with a synthetic duplicate-model catalog.
Use stock configuration for visible labels if it suffices, and review the smallest supported
picker change for model-first browsing. Keep provider IDs, broker endpoints and grants stable
across the presentation change.

- [ ] Verify both full OpenCode and Mini show distinct rows for equal model names across
      provider kinds and across two registrations of the same kind. Check model-first ordering,
      repeated instance labels, version distinctions, and exact route attribution. Test a
      disconnected selection with zero sends through any other route.

## Connection and first-use flow

The proposed CLI shape is `oc-sandbox <openai|claude|google> <connect|status|verify|select|disconnect>`.
`connect LABEL` starts attended setup for that instance and authentication mode. `status` reads projected local metadata
only. `verify` explicitly checks the active or requested registration from a fresh workstation
process without inference. `select LABEL` picks an existing instance. `disconnect` revokes local
routing for the selected instance first and preserves unrelated native sessions. Advertise supported actions as each
adapter qualifies. Claude can guide the operator through native sign-in and verification while
its separate worker subscription route remains unqualified.

The trusted launcher preflights configured instances for the selected placement without
inference. On a default launch, exclude instances that are disabled, unqualified, cleanly
disconnected, clearly without current approval, or subject to an unresolved exposure hold.
Give a typed reason and start no relay for each excluded instance. A held instance stays
excluded until protected recovery resolves the hold on independent, verified evidence.
Trust or integrity failures, including uncertain approval publication or revocation affecting
the launch, block admission until reconciled. Abort when no instance is eligible. With explicit
`--provider KIND[/INSTANCE]`, refuse an excluded instance or an incompatible model or placement
with a typed reason. Neither launch mode falls back to ambient credentials or paid routes.
Use one typed workstation operation for CLI and orchestrator connection. An interactive
session can show the reason, offer the applicable attended action and repeat preflight.
For a running orchestrator selecting a worker model, the restricted interface returns a typed
readiness result and may request that the workstation offer the connection action. It carries
provider and local label, without native commands, executable paths or credentials. The
workstation UI owns policy approval and sign-in. For connected subscriptions, the trusted
broker resolves stock picker requests against the persisted eligibility policy.

| State on model selection | Workstation guidance |
| --- | --- |
| Disabled by policy | Show how the operator can enable the route. |
| Route unqualified for this placement | Show the outstanding qualification and any separately selectable route. |
| CLI missing or unsuitable | Show the expected CLI, supported version and trusted path override. |
| Disconnected or needs verification | Offer attended `connect` or explicit `verify`, respectively. |
| Ready | Continue using the exact selected provider, placement and registration generation. |

For ChatGPT, the attended action reuses the `openai connect` workstation browser flow, including
its manual open-link option. For Claude and Antigravity, guide the operator through the supported
native login or open a qualified operator-only terminal action. Keep links, codes and native
output in the trusted workstation UI. Headless startup exits with a typed reason and fixed operator
hint when setup is needed. A worker has no authority to initiate enrollment. Sign-in or verification
establishes readiness only. Job creation and inference still need the applicable execution authority
and exposure checks. At dispatch, recheck the provider instance, model, placement, credential
or registration generation, current standing approval and selection epoch. Returning to an
earlier route requires a fresh binding at a strictly newer epoch under current protected
standing approval and the [switch checks](prd_i4fa.md#first-inference-and-model-switches).
An earlier epoch cannot be reused even when that approval still covers the route.
An abandoned or failed connection leaves the model launch pending or exits with a reason.
Never switch provider, account or billing automatically.

AGY can deliver the private ChatGPT route through its existing review gates before shared TOML,
command migration or code extraction. Later integration preserves its browser options,
registration binding and exposure holds.

The [offline model picker spike](spikes/i4/model-picker/WALKTHROUGH.md) measures model labels,
route attribution, and saved-route removal in both stock OpenCode 2.3.0 terminal frontends.
Both frontends group normal browsing by provider. The spike uses synthetic accounts and leaves
the managed launch and live provider acceptance checks below open.

## Acceptance

- [ ] (decision needed) Confirm scoped CLI and environment naming with the grouped command plan.
  Qualify override precedence,
  typed source equivalence, provider-contributed fields and permitted overrides, normalized-name
  collisions, trusted PATH lookup, invalid paths, changed executable identity and disabled routes.
- [ ] Test same-kind subscriptions and API keys with separate fake identities and budgets. Verify
  explicit selection, single-instance lease scope, vault resolution, key rotation and revocation,
  redaction, and a typed refusal at quota exhaustion without a second account receiving the request.
  Verify that the environment cannot redirect a bare first launch to a different default and
  that an explicit approved `--provider openai/team-api` can select that route for one launch.
  Replace a fake vault key out of band between a turn and continuation. Refuse the continuation
  before dispatch and preserve the original usage attribution. Repeat with a deleted and recreated
  instance with the same label.
- [ ] With fake adapters, test first launch and later model selection, no automatic browser from a
  worker or non-interactive job, attended approval/cancellation, stale bindings, revoked access,
  and zero inference or paid fallback while the provider is unavailable. Start with no ready
  orchestrator model, complete sign-in, assert zero inference, then switch A → B → A before
  dispatch. Even with the original registration and generation restored, the stale selection
  epoch must cause refusal and zero inference.
- [ ] Reuse the CLI workstation action in the orchestrator. Keep browser/terminal interaction and
  provider state out of model transcripts, worker config and the orchestrator's generic tools.
- [ ] Verify default multi-provider launch catalogs all enabled, qualified, currently approved
  provider instances for the selected placement (with no `--provider` flag), enumerates every
  admitted instance and its billing/hold state on the trusted setup surface, enforces distinct
  per-instance provider IDs,
  worker tokens, grants, MCS compartments, reasoning vaults, and leases with zero cross-provider or
  ambient fallback, excludes benign unavailable instances while failing closed on integrity
  failures or zero admitted instances, isolates mid-session single-instance revocation, and honors
  fail-closed `--provider KIND[/INSTANCE]` narrowing for a single launch.
- [ ] Obtain security and general design review before implementing ordinary no-prompt launch
  and stock picker use under the trusted subscription policy. Verify initial and subsequent
  bare and default launches, model selection and successive authorized text turns
  without CLI confirmation. Exercise absent, revoked and uncertain approvals, recreated
  instances, stale configuration and paid or held exceptions with zero unauthorized dispatch.
  Verify credit and overage disclosure and the [broker and recovery cases](prd_i4fa.md#subscription-request-and-usage-bounds).
- [ ] Confirm OpenCode Mini packaging and pinned provenance mechanism (**Option A approved**: built-in
  `opencode mini` subcommand on the same pinned OpenCode v2.3.0 artifact in `oc-agent`, selected via
  `--mini` with `--no-mini` override), and verify `--mini` launches OpenCode Mini while default (no
  `--mini`) launches full OpenCode with identical hardening env flags, read-only config, broker
  isolation, exposure hold, and credential-separation invariants in both modes.
- [ ] Link and qualify the per-provider and combined opt-in live e2e pytest milestones in
  [I4f](prd_i4f.md#opt-in-live-e2e-pytest-milestones).
- [ ] Review every live adapter and placement independently under [I3a](prd_i3a.md),
  [I4](prd_i4.md), and the [implementation review gates](README.md#implementation-review-gates).
