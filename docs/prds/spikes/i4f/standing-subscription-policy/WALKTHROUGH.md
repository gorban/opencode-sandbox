# I4fa Gate 1 · Protected standing subscription policy storage

Review base is main at `ddb54bde1fcb23ffb6bfbcaedbc57edf328edb12`.
Requirements are the I4fa and I4d revisions and the ordinary-launch section of
the public text walkthrough in [PR #145](https://github.com/gorban/opencode-sandbox/pull/145)
at `59ea96da1804006f7db378e3de163e8036578687`.

This slice provides a host-only policy transaction and scratch tests with fake
workstation observations and continuity. V2 uses distinct records on the v1
permanent writer lock. Only explicit provisioning may create the lock for a
new store. V1 receipts supply no v2 authority. Reuse the existing
no-follow open, bounded read, lock and write primitives where their contracts
fit. Launcher, native-adapter, selector, relay and physical-write composition
require separate review. An in-fence test decision confers no transferable
authority, credential or reservation.

## Scope and trusted observations

The workstation owner supplies trusted directory roots and observation
fences. Worker events, CLI selectors, environment, picker state, and
configuration fields can only narrow existing authority. They cannot supply
trusted account, credential, billing, exposure or continuity evidence.

Validate the protected TOML snapshot from one bounded, no-follow read.
Decode it once. Use the existing field validators for providers, defaults,
launch and named declarations, with strict keys for the named-aware schema.
The legacy whole-file parser intentionally rejects named-set keys. Compose
its field validators with the existing named-set validators in a pure
snapshot validator for this store. For a selected set, check its enabled
default and the exact rule member and allowed models using the instances
from that same decode. The production reader's named-set behavior and config
installation require separate review.

A published route rule binds:

- Exact TOML digest, effective configuration epoch and protected ancestry
  binding for the resolved config file.
- Provider kind, registration label, stable instance ID, independently
  verified opaque account ID and credential lineage ID, and credential
  generation. Require the trusted registry to reject reused instance IDs and
  formerly retired generations, including after reconnect to a prior account.
  Store bounded opaque values and exclude provider credentials, native state,
  and display account identifiers.
- Subscription auth mode, exact qualified placement, exact upstream model
  allowlist, and the selected set name and declaration digest when present.
- Verified billing scope and observation epoch, applicable known terms, and
  independent explicit consent for known credit consumption, known overage,
  unknown credit and unknown overage.
- Canonical exposure scope and positive local limits for requests,
  concurrency and usage. Record the units, accounting window and maximum
  delegated units and upstream attempts per handoff. Disclose native retry
  multiplication and the absence of a verified upstream monetary cap.

### Configuration continuity

A trusted config authority supplies a monotonic epoch tied to the installed
snapshot and pins the resolved ancestry from a trusted root to the config
file. Use each component's device, inode and change evidence, plus the exact
file identity, change evidence and digest. Recheck the snapshot and ancestry
under the observation fence. The authority increments the epoch even for
managed replacement with identical bytes. Metadata checks conservatively
deny mismatches, including a swapped directory with identical contained file
metadata. They do not establish rollback protection by themselves.

The authority also records a witnessed out-of-band mismatch or observation
gap as a persistent stale epoch. A read seeing B followed by restoration of A,
including replacement and restoration of an ancestor directory, cannot
revalidate an earlier A. When checking mutable config evidence, begin the
durable blocking observation described below before reading changes and keep
unresolved observations blocked. The current v1 config writer is an
out-of-band writer for v2 unless a qualified config authority tracks it. V2
config installation, v1 writer migration, and excluding out-of-band mutation
during a physical send are outside this storage slice. Fake config evidence
models the required epoch and fencing behavior.

### Billing, observation loss and exposure

A trusted billing authority supplies independently verifiable, monotonic
epochs for the exact billing scope. Check current known terms against the
approved terms for credit and overage separately. A witnessed change advances
the epoch durably before the previous evidence can be used again. Reversion
of terms cannot lower the epoch. A known change denies the current rule and
triggers automatic subtractive retirement. Unknown consent alone cannot
authorize newly observed paid terms. Stale, missing or inconclusive charging
details are unknown in the relevant dimension. Accept that dimension only
when exact current consent covers its unknown risk and observation continuity
is verified. A missing epoch, unreliable authority or unresolved observation
is an integrity failure even when the operator accepted unknown charging.

If a source must read mutable evidence to detect a change, it first publishes
and reads back a durable observation intent in its independent protected
continuity authority. Readers holding an older epoch refuse while that intent
is unresolved. Complete the observation under its fence. Preserve the current
epoch only for a verified compatible result. Commit a new epoch or stale
marker for a known change or a witnessed config mismatch. On interruption
or lost acknowledgment, leave the observation blocked for independently
verified recovery. If begin fails with no verified blocking intent, perform
no mutable observation. Continuity evidence that cannot distinguish a
committed begin from a failed one is itself unusable. With this ordering,
an observed change followed by a failed policy intent write remains denied
even after restart and restoration of the old terms or config bytes. A source
with an independently trustworthy monotonic revision for every such change
may provide equivalent fenced evidence. This slice models these contracts
with fake sources. Qualification of real observers and their durability is
a prerequisite to live use.

Exposure remains owned by the canonical ledger for the exact verified scope.
The store reads an in-fence scope observation. Refuse missing or exhausted
required local limits, unknown scope, ambiguous state and unresolved holds.
A hold applies across rules sharing that scope, even across account labels,
config revisions or restart. An unrelated scope's hold has no effect on the
current rule. Publication, revocation and recovery never release an exposure
hold, replenish budget, or copy reservations. Production reservation and
settlement require separate review.

## Protected state and ordering

A bounded canonical payload contains the current route rules. A distinct
protected control record binds the monotonic policy revision and exact
payload digest, including an explicit no-grant state. A separate local intent
records one transaction's type, nonce, base revision, next revision, affected
rule keys and candidate digest. A policy continuity authority independently
attests the control revision, exact digest, and whether a pending transaction
could have changed it. Readers require continuity, exact durable agreement
and absence of an unresolved intent. They reject missing, recreated, partial
or rolled-back state. Provision only a separately known unused protected root.
Restart or recovery never silently provisions a missing store.

The policy continuity fence records a durable blocking transaction prefix
before the local store writes intent or payload. An unresolved prefix blocks
readers even if no local intent reached disk. Finish advances the protected
revision only after verified local terminal state. Partial or ambiguous finish
requires independent reconciliation. State corruption can affect the whole
bundle, while a known exact revoke removes only the identified rules. This
slice uses fake continuity under the writer lock. An independent protected
authority capable of detecting loss or rollback of the local state and
excluding incompatible concurrent writers must be qualified before deployment.
Loss or rollback of both policy state and its independent continuity authority
is outside the local store threat model.

### Permanent writer identity

Explicit provisioning durably binds the protected root and permanent lock
identities to the independently verified store incarnation. The identity
evidence includes the trusted mount, device and inode of each object and
must distinguish a new incarnation if an inode number is reused. Reuse an
existing v1 lock only after verifying that every authorized writer uses that
same lock and cannot recreate it while this store is active. Sync the lock
and its root, verify the installed names and pin the identities before
recording successful provisioning in continuity. Incomplete provisioning
keeps the store closed.

On every open, resolve the protected root without following symlinks, open
the existing permanent lock relative to that pinned root, and pin both file
descriptors. Acquire the lock on that descriptor, then verify both
descriptors and their current names against the independent binding before
reading policy records or entering another authority fence. Verify that the
lock is a private single-link regular file. Recheck the descriptor and name
bindings immediately before each fenced use or durable transition. Hold the
original lock through the effect and terminal verification. A matching
local control digest never substitutes for the independent lock and root
binding. This verification applies to admission, publication, revocation and
recovery, including a fresh process whose first open follows replacement.

A missing, renamed, recreated or replaced root or lock denies use. An
original holder detecting identity loss stops new effects and treats any
in-progress mutation as uncertain. A fresh caller holding a replacement
inode cannot perform policy effects while the original holder can still act.
No ordinary read or recovery can rebind the authority. Qualification of
non-reusable identity and exclusion of incompatible writers is required before
deployment. The scratch tests model the independent identity evidence.

### Attended reset and drain

The independent continuity authority serializes entry and reset for the exact
store incarnation. After acquiring and validating the permanent lock, every
effect-capable caller enters that independent scope. Entry atomically checks
that the incarnation is open and registers a permit for that operation.
The caller retains the permit through its last effect and terminal verification.
A lock descriptor, a cached continuity check and a lease timeout confer no
permit. An interrupted holder remains accounted for until its release or
independently verified loss of its ability to act.

For an exact attended reset, atomically publish and verify a durable
reset-pending state in that same independent scope. This closes entry for the
old incarnation and freezes the cohort of prior permits before checking
quiescence. Any caller paused before acquiring the original lock or before
entering continuity must still obtain a permit after it resumes. It refuses
while reset is pending and after retirement, even if the original lock name
and inode have been restored. If entry won before closure, reset waits for that
permit to drain or proves its holder can no longer act. A process count or an
empty enumeration taken before closure cannot establish quiescence.

Only after independent proof of quiescence may reset durably retire the old
incarnation and provision a newer one with no grants. The reset orchestration
uses the independent entry state without relying on the possibly lost local
lock. It releases the continuity operation lock before waiting for holders,
so an old holder can complete and release its permit. The durable entry
barrier remains in force through the wait, verified retirement and any
crash or restart. A restart with interrupted or ambiguous reset evidence
refuses entry and resumes protected reconciliation. If begin is independently
proven to have left no pending state, the reset ends before any enumeration
or retirement. If a prior permit cannot be accounted for, retain the hold.
Verify the old incarnation is permanently retired and the new one has its
own bound root, lock and empty policy before admitting any new grant. Reset
never carries over old receipts or clears exposure holds.

Call only bounded local operations within the writer, continuity and
observation fences.
Keep prompting, network, lifecycle calls and lock reacquisition outside.
Run the synthetic fenced effect before releasing policy and observation
fences. A receipt or returned snapshot may inform setup only. Production
composition with the lifecycle, exposure and physical-write locks, and bounded
I/O deadlines, require separate review.

## Transaction paths

```text
propose and prepare publication:
    outside locks, render exact config, rules, billing and exposure scope
    collect attended scope consent or stop before any store mutation
    under the writer lock, require current continuity and no unresolved intent
    verify attended base revision and one exact config snapshot and scope
    record and verify durable blocking prefix in policy continuity
    durably install and verify local intent and candidate
    return exact pending transaction and digest to the workstation
    readers remain blocked if this response is lost

accept publication:
    under the writer lock and qualified local observation fences
    require exact pending identity, candidate, config and current authority
    atomically record terminal acceptance of that candidate against the
        sticky cancel or owner-loss latch under the foreground decision fence
    if cancellation or loss won, keep policy closed and reconcile subtractively
    after durable acceptance, install and verify new local control and payload
    clear local intent and prove terminal local state durably
    finish the same transaction durably in policy continuity
    verify exact terminal agreement before reporting commit

owner revocation:
    authenticate owner assent for exact protected base revision and rule keys
    under the writer lock, verify protected records and the exact removal
    record and verify the blocking prefix for proposed subtraction
    accept the exact removal through the same ordered foreground decision edge
    if cancellation or loss won, reconcile the blocked transaction first
    install and verify candidate containing only unchanged surviving rules
    prove terminal local state and finish the new revision in continuity
    this path needs no current config, billing, registry, placement or exposure
    if prior pending state prevents comparison, recover with subtraction

automatic retirement on billing or config drift:
    under the writer lock, require independently verified newer or stale epoch
    deny affected use and identify exact affected rules from protected state
    use the same subtractive storage transition without attended assent
    preserve uninterrupted denial on failure before local intent because
        the independent observation epoch or unresolved intent survives restart
    even after terms or bytes revert, the previous epoch remains ineligible

simulate one fenced use:
    require protected continuity, exact local committed revision and no intent
    require exact current config, registry, route and billing authority
    apply exact-scope hold and local bounds
    perform the synthetic trusted effect within the same writer and observation fences

recover:
    under the writer lock, inspect authenticated continuity and exact local records
    if both prove a completed accepted terminal state, report its exact outcome
    otherwise preserve the hold until independent evidence identifies the state
    where independently verified repair is possible, increase the revision
        and remove affected rules, keeping verified unaffected rules
    require fresh attended publication for removed rules
```

The foreground decision fence has one irreversible edge for each transaction.
The same ordered decision mechanism latches cancellation or owner loss and
accepts the exact pending transaction. A cancellation latched before acceptance
wins. Cancellation after durable acceptance becomes a new removal request. A standby owner cannot substitute a
different candidate or generate acknowledgment from a timeout. Pending intent
blocks readers throughout the interval between acceptance and durable
terminal agreement. Loss before acceptance leaves it blocked. Loss after
acceptance follows terminal verification or subtractive recovery. Mere
absence of a local intent or loss of the final response proves neither
acceptance nor cancellation. A completed fence must finish before revocation
can commit. Every later fence reads the new protected outcome.

### Store filesystem protocol

Under the writer lock, reserve one bounded bootstrap preparation name (for
example, `.standing-v2-intent.prepare`). Create it exclusively with no-follow,
mode 0600, and bind its device and inode to the transaction in the durable
continuity prefix. Require a private single-link regular file and canonical
bounded bytes. Fsync the file, atomically install
the final intent, fsync the containing directory, then reopen and verify
identity and exact bytes through the pinned directory before proceeding.
No candidate mutation is permitted before that readback. A policy continuity
prefix with no local name remains blocked. A recognized bootstrap preparation
with matching transaction and identity can be removed under recovery after
verification. If interrupted before identity or bytes can be verified, retain
the artifact and the hold. A bootstrap name without a corresponding continuity
prefix or with ambiguous provenance is an integrity failure. Never remove a
staging name solely because it matches a pattern.

Prepare later records with names and identities bound to that local intent.
Use exclusive creation, file fsync, atomic installation, directory fsync and
no-follow exact readback for each. Verify payload and new control durably
before clearing local intent. Fsync the directory after removing each
verified preparation and the intent. Reopen and verify the installed control
and payload, fsync the files and directory, and verify their identities and
intent absence again before policy continuity is finished. Readers check
durable terminal agreement under the lock. A crash between any two steps
either leaves a verifiable completion or requires protected reconciliation.
Never remove or roll back monotonic revision evidence to revoke.

## Offline verification

| Test | Required observation |
| --- | --- |
| V1, missing and fresh v2 state | V1 receipt, absent required control, and unapproved config grant zero use. One exact attended transaction permits later in-fence checks without a per-launch prompt or policy rewrite. |
| Config schema and ancestry | Reject malformed TOML, a disabled instance or selected default, API-key route, wrong set name, wrong declaration digest, and out-of-set model. Validate from one exact read. Check same-byte managed change, in-place A → B → A, and directory or ancestor A → B → A with unchanged contained file bytes and metadata. Witness B, fail policy mutation before intent, restart, and require restored A to remain stale. |
| Registry lineage | Independently change same-label instance ID, account, credential lineage, and generation. Reconnect to a prior account after rotation and reject the old generation. Wrong model, mode, placement, and wider narrowing all give zero fenced effects. |
| Billing | Separately vary credit and overage, terms, freshness, and exact unknown consent without changing config or credentials. Fail blocking observation begin and confirm zero mutable reads. Witness drift, fail policy publication before local intent, restore old terms, restart and require zero effects. Show automatic removal succeeds without an attended checkpoint. Unknown charging with unresolved continuity gives zero effects. |
| Owner subtraction | Break the config, registry, billing, and exposure observations individually and confirm exact authorized removal still commits. Restore previous evidence and require zero use of the removed rule while unrelated unchanged rules remain eligible. |
| Exposure | Absent enforceability, exhausted limits, a same-scope hold through a different rule, and a wrong-scope observation deny. An unrelated hold allows an eligible rule. Replacement and restart preserve the scope's hold and budget. |
| Races and cancellation | Race publication, revocation and fenced use in both orders. Exercise cancel or owner loss just before acceptance and after acceptance but before local intent removal. In both orders lose responses and restart. Before acceptance there is no grant. After acceptance verify pending denial and an exact terminal result or independent reconciliation. Confirm no fenced effect after committed revocation. |
| Permanent writer identity | Hold the initialized lock in one caller, then replace its name with a new inode before another caller opens it for the first time. Existing control and payload still match. The fresh caller must refuse admission, publication, revocation and recovery without effects. Resume the original holder after replacement and verify its next check denies. Repeat with the protected root replaced and with reused numeric inode identity but a different incarnation. With the original lock intact, race admission against revocation in both orders and require zero use after committed revocation. |
| Reset entry and drain | Pause a caller before acquiring the original lock, then close old-incarnation entry and begin the quiescence check. Resume it against the intact lock and against a reattached original lock. Both paths must deny before any effect. Repeat with the caller paused after flock and before entry. Reverse the order by granting a permit just before closure, then verify reset cannot retire until that effect and its terminal verification finish or loss of authority is proved. Interrupt and restart before and after closure, drain, and durable retirement. A verified pending or ambiguous reset must stay closed, including when an original holder is unaccounted for. Verify the new incarnation has no old grants. |
| Replay and interruption | Restore old payload or config against the current control. Interrupt before and after continuity begin, bootstrap creation, file/dir fsync, replacement, readback, local intent removal and continuity finish. Assert held restart, exact verified recovery, and fresh approval. Exercise missing, conflicting, unrelated and stale prepared files and prove recovery removes only those with matching ownership. |
| Boundaries | Observe all effects in scratch directories with fake sources and a local fenced counter. No provider call, upstream credential, reservation, system resource or worker-controlled authority is used. |

Run focused and legacy standing approval tests, portable checks,
`git diff --check`, and real-Podman `tests/security.sh` for implementation.
Run Bash syntax validation for changed shell scripts. This slice changes no
instance, pod, port, Postgres or sidecar behavior. Obtain security and general
review of this walkthrough before implementation and of the exact
implementation and evidence before merge.
