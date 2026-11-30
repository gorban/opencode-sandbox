# I4fa Gate 1 · Attended revocation and interrupted publication recovery

Base `a1f481b6f89399554cf4a17f5ad5bcc29a89f577`, tree
`66123395ad080fb65357f6e3aa818ea9805da23f`. This request covers one
offline operator-flow fixture. Public command names below are proposals.
No launcher, login, credentials, service or provider traffic is used.

## Source and review gap

I4fa lines 140–179 retain attended revocation/cancel recovery as open.
The storage walkthrough landed in #146 and storage in #149. The #160
review of `d51a85b4030f8988ec79797712073b0226a0354e` left the deployed
authority, rollback-resistant continuity and retirement choices open.

| Exact base source | Existing seam |
| --- | --- |
| `oc_providers/standing_policy.py` `28bd62afe630ec5e23c9653ef18a4002f9ed336a`, lines 263–270, 343–357, 549–585, 630–639, 713–793 | Verified head, exact subtractive prepare and accept, proven recovery. `recover` can complete an already accepted publication. |
| `oc_providers/standing_policy_records.py` `f0eabf19642b25da87e0e0c83928a683f891fbf8`, lines 152–193 | Rule key covers provider kind, label, placement and named-set context. |
| `oc_providers/standing_policy_fs.py` `8aa5975a48b29392909c31c2697436df4eb8bf41`, lines 79–155, 234–249 | Pinned permanent writer lock with one-second acquisition budget. Staging cleanup verifies identity. |
| `oc_providers/standing_approval.py` `61957b4390ff5572ed9fe9cd24981c8300198a95`, lines 397–467 | Inactive v1 helper reports possibly published decisions. It lacks v2 recovery continuity. |
| `oc-sandbox` `3f4d5b165dcf5d50dda0a14efc74bea56599c93e`, lines 59–65, 195–232 | Public OpenAI disconnect is profile lifecycle. No approval command. |
| `tests/test_standing_policy.py` `e65c93afa94d41af24e3f3b61e502279461ebe2e`, lines 714–729, 769–815, 849–865 | Fake continuity demonstrates exact removal, pre-edge cancellation, accepted publication recovery, and lost-prefix recovery. |

Main has no production constructor of `StandingPolicyStore`. The store
tests already exercise the v2 revocation core. In the post-edge test,
recovery installs or verifies the accepted approval and synthetic use
succeeds before a separate revocation. That is the current storage
contract. The attended flow needs an independent hold spanning both
transactions before it can be exposed.

## Operator contract

`oc-sandbox policy revoke KIND/LABEL --placement PLACEMENT` selects one
ordinary subscription rule using the exact kind, label and placement
from a verified terminal v2 snapshot. Current configuration, registration
and exposure supply neither scope nor veto. A deleted profile or missing
config can still have a stored rule. Exclude named sets. Show sanitized
exact kind, label, placement, models and base revision. Require fresh
single-use foreground assent to this subtraction. Before confirmation
display “Once the revocation is recorded, cancellation can stop waiting
but cannot restore this approval.” The irreversible edge is the
independently verified durable subtraction prefix. Before the edge,
sticky cancellation wins and no prefix may be created. After the edge,
always resolve the exact subtraction, including by v2 recovery after
interruption. A later change requires a new attended approval.

Verified absence gives `No matching approval`; stale assent requires
a new display. Unknown outcome gives `Approval blocked. Run oc-sandbox
policy recover.` Recovery finds the sole held operation from trusted
continuity and displays sanitized scope. It accepts no caller transaction
or path. Durable subtraction reports `Approval revoked` or `Cancelled
approval removed`. An exact completed retry returns the same outcome.

## Fixture authority and ordering

A separate fixture authority persists across restart. Under its outer
fence, create a hold only in an empty store slot. Every transition and
release compares exact store incarnation, operation ID and hold version,
then advances the version. No stale caller can adopt, mutate or release
a hold. All writers refuse while held except the exact current phase
and its sole qualified successor. This also applies while awaiting
successor assent after first completion.

Persist foreground outcome independently of v2 accept and stdout.
Unknown stays held; cancel or owner loss selects removal irrevocably.
Release a future publication hold only after an independently acknowledged,
noncancelled exact terminal result.

Hold the whole store while unresolved. Every synthetic use rereads the
exact current hold inside the same outer fence used to install it.
Refuse active, unknown, stale or mismatched state. Keep the fence
through bounded v2 `synthetic_use` and its effect. Use-first finishes
that effect before hold commit. Hold-first permits zero effects, including
for callers with a prior no-hold read. Preserve unaffected rules.

At continuity begin, bind exact first prefix, transaction/intent digest,
proposed head and keys before local install or reply. Keep the verified
first completion/head as immutable lineage. Bind the sole successor's
exact prefix and keys to it in the same versioned hold. Authenticate
FIRST or SUCCESSOR against current pending or terminal continuity before
v2 recovery. v2 retains only its latest completion. Once SUCCESSOR is
bound/current, recover only that transaction and consult the retained
first proof for lineage. Unknown or conflicting bindings stay held.
Release atomically records the exact terminal outcome with the version
transition. A lost release reply returns that retained authenticated
historical outcome for the same operation, without repair or repeated accept.

## Fixture flow

The first increment is one typed operator-flow fixture in the PRD spike
with injected continuity, clock and scripted foreground, no CLI or launch
registration. Deadline is 30 seconds for foreground exchange and five
seconds for a recovery attempt; retain the hold after possible mutation.
Prompt outside locks. Use outer authority → pinned v2 writer → short
continuity operation. No provider observation, prompt, exposure release,
network call or unbounded wait under these locks.

```text
revoke(target):
    select exact protected rule; disclose irreversibility and get assent
    under outer fence, recheck same protected base, target and foreground
    create hold only if absent; continuity orders sticky cancellation against prefix
    if independently proven cancel before prefix, verify unchanged head
        and quiescence, finish hold without a v2 mutation
    if outcome, prefix or foreground is uncertain, stay held
    prepare exact v2 subtraction; continuity atomically commits its prefix
        only while fresh assent remains live
    accept at most once if still authorized; on uncertainty leave held
    verify exact completion and affected-rule absence through durable readback
    release hold only with verified disposition; report revoked

recover():
    under outer fence, authenticate exact store, operation, version and phase
    return retained terminal outcome for an authenticated completed release
    if proven no prefix, end only after unchanged head and quiescence
    if FIRST pending/current, recover that exact v2 transaction only
    retain its verified completion before proposing a successor
    if FIRST complete with affected keys still present after cancel:
        display and obtain fresh exact subtraction assent outside locks
        recheck the same hold version, first proof, current head and no successor
        bind sole qualified subtractive prefix as SUCCESSOR under the fence
    if SUCCESSOR is bound/current, recover only that exact v2 transaction
    verify exact current completion and affected-key absence
    compare-and-swap release with retained outcome; refuse uncertain evidence
```

After a verified prefix, resolve that subtraction through v2 recovery.
Before a successor prefix, absent fresh assent leaves the hold intact.
Use existing v2 staging recovery. No provision, reset, v1 fallback,
repeated accept or independent staging cleanup.

## Acceptance

- Remove one exact ordinary rule with same-label other-placement and
  named-context siblings retained. Refuse missing/ambiguous placement
  target or stale head; verified missing rule is a no-op. Repeat revocation
  with missing or unreadable current TOML and with denied config,
  registration and exposure hooks. Scope still comes from terminal policy.
- Race a reader in both fence orders. With use first, verify its already
  admitted bounded effect finishes before hold commit. With hold first,
  including a reader that previously cached no hold, require zero effects.
  Repeat the deny after first exact completion and before successor
  readback. Restart roles and verify the held state is still current.
- Cancel before assent, before the revoke prefix and after the prefix.
  Verify zero writes before assent, zero v2 mutations before prefix,
  unchanged head before prefix recovery, and exact irrevocable subtraction
  after verified prefix. A missing prefix acknowledgment stays held until
  independently resolved. Kill the foreground after v2 publish acceptance
  and verify sticky independent cancellation or owner loss across restart.
- At the successor prompt race a competing writer or stale recovery.
  Require no prefix, hold adoption or stale release. Accept only the
  qualified same-hold successor. Refuse superseded heads and key drift.
- Lose first and successor prefix/completion and release replies. After
  successor binding, require no first recovery even when latest v2
  completion omits it. Check exact retained outcome after lost release,
  at most one accept/transaction and one successor. Refuse ambiguous
  staging or replaced locks; no provider, profile or exposure calls.
- Require a red control if the fixture drops its hold between accepted
  publication recovery and subtraction. Run the existing v1/v2 suites.
  Gate 2 covers this scratch fixture only.

The fixture can proceed after exact Gate 1 clearance, independently of
#179. Public wiring still needs selected and qualified independent
continuity/foreground authority and deployed writer, deny and recovery
fences. Live launch and Human review remain open.
