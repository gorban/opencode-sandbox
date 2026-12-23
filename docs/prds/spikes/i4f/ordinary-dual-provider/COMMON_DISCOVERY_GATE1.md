# I4fa Gate 1 · Ordinary named provider discovery

Parent [I4fa](../../../prd_i4fa.md#first-inference-and-model-switches) ·
[ordinary launch](WALKTHROUGH.md) · [writer gates](WRITER_GATE1.md).
Original design base `3d3530eb51cb54c7b93cd585ce514a8d4f0bdb28`, tree
`ecc61d8982350a04201f9aa50a794d767af8d42d`.

## First implementation increment

The pure ordinary discovery projector landed in `oc_providers/catalog.py` in
[PR #176](https://github.com/gorban/opencode-sandbox/pull/176), with trusted in-process
synthetic evidence and no launcher caller. A named profile is a configured
instance such as `google/work`. Selected `profile_sets` still refuse before catalog
work under the [named-set admission gate](../../../prd_i4fa.md#named-provider-sets).
Reuse canonical IDs, validators, model-first sorting and label collision rules.
The existing confirmation planner and executable slot builder keep serving their callers.

### Typed eligibility and ordinary scope

The offline evaluator accepts one bounded private fixture batch. It contains the requested
Full/Mini mode and exact placement identity, a verified config seal (epoch, exact byte digest,
ancestry), the protected policy store identity and terminal head (revision, payload digest),
and one current observation identity. Each entry matches exactly one configured key
`(kind, label)`. Its typed inputs are the config-derived enabled flag and auth mode, exact
placement readiness, terminal rule selection, independent registration evidence, billing and
canonical exposure observations, and current inventory model IDs. Bind them to the same
evaluation identities. The evaluator returns either the complete validated catalog for the
resolved scope or a closed refusal. A narrowed scope contains exactly the resolved selected
instance's observation. Validate the entire config and terminal policy bundle before
narrowing. The trusted caller must obtain billing and exposure from one canonical protected
ledger per scope, including shared and unresolved holds from sibling instances; an
instance-local cache cannot establish eligibility. CLI, environment, saved state and stock
events can only select within the bound scope.

Represent protected policy state as verified terminal, pending, or uncertain. A terminal
entry selects exactly one ordinary rule or independently verified terminal absence.
Represent readiness as qualified for this placement, verified unqualified, or verified
disconnected. Qualified entries provide typed registration, billing and canonical exposure
observations for their exact scopes. A missing observation is an integrity failure.
Represent exposure as verified available, held or exhausted only after matching the canonical
scope and limits. Derive exclusion labels and eligible models from the evidence. An input
string, boolean such as `approved=True`, or caller-supplied display reason cannot supply
an outcome. A pending or uncertain alternative never reaches the projector as a benign
result. Disabled and API-key entries supply config-derived exclusion
evidence and cannot carry ordinary eligible-rule observations.

Before intersecting any rule with inventory, require all of the following.

1. Complete verified input and a coherent terminal policy head. Pending publication,
   revocation, reset, unverified recovery, stale revision or rollback aborts the whole catalog.
   An old head stops being eligible once blocking revocation begins, even before completion.
   Only verified terminal evidence can establish that a rule is missing or durably revoked.
2. One current rule for the enabled configured subscription instance, with both
   `set_name` and `declaration_digest` absent. Dormant set rules may coexist but cannot
   satisfy the match. Bind the rule, config seal and policy identity to this exact evaluation.
   Require independent qualification of the requested placement including the frontend mode.
   A positive result for Full conveys no Mini qualification.
3. Independently observed active stable instance and account, credential lineage and
   generation, subscription auth, billing scope and exposure scope. The offline v2 rule
   requires exact credential identity including generation. A same-lineage refresh under
   old assent depends on the separately reviewed production transition. Every model in the
   rule must belong to the independently qualified registration for this placement.
   A partly stale rule fails as a whole. A narrower current inventory can remove a qualified
   model after rule validation and can never repair the rule.
4. Current billing with matching canonical scope, monotonic epoch and approved terms.
   Check exact credit and overage consent. Known charges require the corresponding consent.
   An independently observed unknown can qualify only under matching explicit consent
   and the additional route-specific limits. Google's verified subscription and no-overage
   boundary still applies. Missing, unverifiable or changed evidence cannot qualify.
   Require canonical exposure scope, units, window and limits matching the rule, with
   capacity for its full delegated usage and maximum attempts and at least one concurrent
   request. Observe shared and unresolved holds. A verified active hold or verified
   exhaustion excludes the route. Uncertain scope, hold or ledger aborts.

Use closed cases for eligible rules and verified exclusions. A disabled, paid-key,
unqualified, cleanly disconnected, unapproved, durably held, exhausted or inventory-empty
scope can be excluded with positive typed evidence. A clean disconnect requires settled
revocation. A stale credential binding, inconsistent billing, unmatched identity or retiring
or unconfirmed revocation aborts. Missing entries, duplicates, unsupported variants and
contradictory evidence reject the batch. For each entry this also applies when it would
otherwise be excluded. Neither a `PolicySnapshot` nor a `PolicyError` determines eligibility.
Supply typed synthetic observations explicitly. This slice reads no live stores and does
not invoke `synthetic_use`. The future owner and writer independently establish real freshness
and completeness and recheck at submit, activation and physical write.

### Narrowing, caps and suggestions

Use `parse_provider_filter`. Without a filter evaluate the configured ordinary profiles.
With `--provider KIND/LABEL` evaluate only the declared instance. With `--provider KIND`,
a verified persisted `SELECTED` resolves its single label. Only verified `UNSET` uses
the kind's `provider_defaults` label. A disconnected or unverified selection, unknown label,
missing default or excluded narrowed target refuses. Preserve the resolved kind and label
across generations. Missing config grants no legacy registration discovery. Before public
wiring, use one shared target resolver in `oc_providers/catalog.py` so the trusted caller
observes the same exact `(kind, label)` that the projector will evaluate; do not duplicate
the narrowing logic in the launcher. A disconnected sibling outside a narrowed observation
cannot leave an active rule behind: the protected policy store must enforce blocking
revocation before reporting a terminal head. Preserve full config and terminal-policy
validation before selecting the narrowed observation.

The offline batch allows at most 64 configured entries including exclusions, 16 enabled
entries and 16 rules, and 64 models per rule, inventory or qualification list per instance.
Check lengths before set conversion and sorting. Return at most 1,024 rows and 64 typed
exclusions. Use canonical ASCII labels of 1–32 characters and case-sensitive model IDs of
1–64 characters with the existing grammar. Reuse the closed kind enum, exact digests of
64 lowercase hex characters and bounded revision types. Reject overflow, duplicates, invalid
types and zero rows.
No truncation. These caps are explicit proposals for review, independent of stock layout.

Use separate typed inputs for the configured `[launch]` default and the saved row. With
both absent, return no suggestion and an absent status. A provider-only input is
incomplete and does not imply a model. If only one exact pair is present and retained,
suggest that pair. If both are present, require agreement on the same retained pair.
Disagreement, a present unavailable pair, or an incomplete pair leaves the proposal unset
even if the other pair is eligible. Report fixed statuses. For overlapping cases give
incomplete priority, then unavailable, then conflict. Malformed identity aborts.
An automatic stock highlight cannot supply a proposal. Require a deliberate eligible selection
when the suggestion is unset.

### Closed display and offline checks

Emit only validated `(kind, label, model)`, derived scoped ID, model-first label and
separate credit/overage enums. Each enum is `no_charge_observed`,
`known_charge_accepted` or `unknown_risk_accepted`. Use fixed strings for them and each
exclusion, refusal and suggestion status. Build the label from exact IDs, with `kind/label`
on collision. The maximum base label is 106 ASCII characters (64 + 3 + 39). Measure
fit before public wiring and refuse unreadable or ambiguous rows. Use a minimal discovery
row. The current `PickerRow` carries free-form `route_policy`, and the ordinary projector
accepts no `InstancePreflight`, adapter diagnostics or arbitrary display metadata.
The projector has no settings serializer. Keep credential references, identities other than
the public scoped tuple, handles, term IDs, exceptions and raw evidence out of display,
results, logs and worker configuration.

```text
validate bounded batch identity, completeness, ordinary scope and terminal evidence
for each resolved instance:
    classify verified exclusions or refuse uncertainty
    qualify the whole rule against independent observations
    intersect approved exact models with current inventory
    convert current accepted billing to closed display values
project immutable rows and enum-only exclusions; refuse empty catalog
derive a suggestion from the exact retained pairs and explicit precedence
```

Offline tests cover three provider kinds and a same-kind sibling with overlapping labels or
model IDs, partial qualification, and unapproved or unavailable inventory. Cover corrupt
config, restored policy, pending and committed revocation, dormant named rules, stale
account, lineage or generation, cross-placement evidence, changed and unknown billing,
scope mismatch, verified exhaustion and unconfirmed holds. Cover explicit kind versus
instance narrowing, every suggestion case, zero rows, and each cap at its limit and one
over. Inject distinct synthetic secret markers into account, lineage, credential reference,
billing terms, raw adapter policy and diagnostics. Confirm exact public outputs and fixed
failures contain none of them even when a marker fits the public ID grammar. Verify
zero adapter calls, prompts, resource operations, policy mutations and network use.

## Later public composition

This document records the existing offline projector contract. Its public caller, stock
measurement and physical send gates remain open. The
[fake-pair measurement](FAKE_PAIR_MEASUREMENT_GATE1.md) and
[fixture walkthrough](FAKE_PAIR_FIXTURE_PRECODE.md) own the no-forward stock driver.
#168 supplies the keyless fixture config and pane checker. It leaves observation of both actual
stock frontends and their ingress open. A measured stock pane can suggest an exact tuple.
The production proposal channel and independent workstation input boundary need reviewed
decisions and exact measurements before public wiring.

The [public synthetic Full predecessor](../public-text-admission/IMPLEMENTATION_GATE1.md#reconciliation-with-the-merged-launcher)
already specifies a sealed custody/release extension. At this base `_run_admission_session`
calls `prepare_route` inside the creation context. `_run_multi_slot_session` prepares the
executable config and slots before `_attach_session_worker` releases its guard.
The shell's bare `CREATED` does not attest all three guard releases to the owner. Reuse the
predecessor's reviewed custody/release protocol after it lands and qualifies. Reuse #133's
prepared binding, executable projection and original socket handoff after custody validation.
Its projector requires the exact initial scoped pair. Form the singleton plan from the attested
pair after revalidation.

```text
compile inert discovery rows from the protected placement snapshot
create discovery with durable intent and exact resource identity
transfer custody; verify every guard release, current custody and direct inference egress denial
start discovery stock only after all checks pass
keep discovery free of relay, listener, bearer and grant throughout its lifetime
on a fresh foreground-owner submit:
    resolve the scoped stock proposal, display current exact route and billing
    accept fresh literal text from the independently verified owner input boundary
    revalidate the owner, exact route, snapshot and original narrowing
    under the authority fence, commit retirement
    invalidate the retiring proposal epoch and queued input at that commit
    release the authority fence
    verify exact old worker, relay, frontend and host-writer exit and custody release
    if exposure remains unresolved, require independent target-scope disjointness
    create the fresh quarantined placement under lifecycle and transfer custody
    verify guard releases, empty frontend state, owner and exact route
    activate one prepared row and grant, then attach stock
    verify original worker FD, bearer and complete first body before any claim or write
    settle durably before delivering the response on the original socket
    retire on failure; preserve uncertain evidence without fallback or replay
```

Before committed retirement, cancel or forged input leaves the old generation available only
while its authority remains current.
After commit, failed replacement stays closed. Lifecycle and dispatch locks never nest.
Each release evidence binds its generation and exact custody receipt. Missing acknowledgments,
unverified old resources or stale owner stops replacement across all providers. Recovery
retires only verified owned resources and preserves uncertain records.

At the real terminal boundary suspend worker input forwarding and rendering, reset the
terminal, drop queued bytes and incomplete paste or control frames, and render the exact
route and billing using the owner surface. Arm a new input epoch only after that render.
Pin placement, route and epoch through submission. Ignore later proposals while the
composer is open. Enter typed before that boundary, worker PTY bytes, replay from
an old owner/input epoch and paste containing Enter never authorize a submit. Keep
the independently witnessed stock PTY submission separate from owner attestation.

### Public synthetic acceptance after prerequisites

Run bare `oc-sandbox` and separately `oc-sandbox --mini` with pinned stock in a sealed
disposable fixture and synthetic workstation observations, using the reviewed measured
fixture composition outside the public CLI. Start with overlapping GPT and Gemini model IDs.
Add Claude and a same-kind sibling under the same contract as those placements clear.
Under one foreground command, run A → B → A → A with distinct owner-entered short texts
chosen after freeze, including a deliberate same-target fresh conversation. Verify exact
visible replies and literal text, empty first-body context, one attributable physical request
per successful turn, zero tools, and no off-target traffic. Bind evidence to executable,
config, route, launch incarnation, exact custody/release records, original socket, claim,
settlement and verified cleanup.

Require zero provider attempts, relays, listeners and grants throughout discovery. For an
executable generation whose authority is still current, a proposal alone or canceled text
leaves its custody and authority unchanged, with zero additional provider attempts, relays,
listeners or grants.
Verify fresh submission with an independent destination-attempt observer and physical stream
witness before and through teardown. Confirm observer detectability with a separate failed
inactive-destination control and the actual one-send positive, with the exact original
ingress and one attributed peer request. Exercise additional bytes queued on the original
connection and a competing fresh stream after its one accepted request, in separate controls.
Independently witness both refusals and zero additional provider-directed attempts or request
bytes, including late writes.
Check startup/title/restore, queued Enter before display and across cancel, stale input
and proposal epochs across A → B → A, unavailable or conflicting defaults, and missing
guard release. Require zero new scope, grant or physical send in all refusal controls.

A shared readable synthetic job marker is the positive control for access checks.
A separate known-present synthetic credential remains inaccessible to worker and relay.
Verify exact worker, relay, frontend, host writer and delegated journal helper quiescence,
closed descriptors and durable custody release before replacement and after final exit.
Delay old writer exit and withhold cleanup readback separately. Neither allows replacement
or another provider attempt, even for a disjoint scope. Record results per provider and
placement. Writer deployment, continuity, billing and holder gates remain prerequisites
to production enablement. Human review remains open.
