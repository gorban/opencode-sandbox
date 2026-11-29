# I4fa Gate 1 · Protected standing subscription policy storage

Review base is main at `ddb54bde1fcb23ffb6bfbcaedbc57edf328edb12`.
Requirements are the I4fa and I4d revisions and the ordinary-launch section of
the public text walkthrough in [PR #145](https://github.com/gorban/opencode-sandbox/pull/145)
at `59ea96da1804006f7db378e3de163e8036578687`.

This slice provides the host-only policy transaction and offline tests with fake
workstation observations. Keep the existing inactive v1 named approval and its
callers intact. V1 receipts and configuration alone never confer v2 authority.
Reuse its private directory, exact snapshot, bounded read, lock and durable
publication primitives where their contracts fit. The new store has distinct
record names on the same permanent writer lock. Extend lock-loss detection to check both
formats before any lock creation. Leave instantiation by the
launcher, native adapters, selector, relay, physical writer, and live providers
to later gates. The fake check provides a result inside the fence and cannot
be used as an upstream credential, reservation, or transferable grant.

## Scope and observations

The caller is the trusted workstation owner. It supplies trusted directory roots
and qualified evidence sources, never values taken directly from a worker event,
CLI selector, environment, picker state, or an unchecked configuration field.
The store validates an exact no-follow TOML snapshot with the existing pure config
parsers before staging any grant. If a named set is selected, validate its
instance and model membership from that same snapshot, check enabled state,
and bind its selected name and canonical declaration digest as well as the
whole-file digest. Refuse a selected set whose default is disabled. The deployed
config reader's named-set behavior stays behind its own review gate.

A proposed route rule binds:

- Effective configuration digest and monotonic configuration revision, plus
  exact file identity/change evidence from the trusted snapshot.
- Provider kind, registration label, stable instance ID, independently checked
  opaque account ID and credential lineage ID, and credential generation.
  Store bounded opaque local values, with no login identifiers intended for
  display, credential material, or provider-native state.
- Subscription auth mode, exact qualified placement, exact upstream model
  allowlist, and selected named-set identity where applicable.
- Verified billing terms when available, explicit acceptance of known credit
  consumption and known overage where applicable, independent opt-ins for
  unknown credit and unknown overage, and the exact exposure scope ID.
- Positive local request, concurrency, and per-window usage limits in stated
  units, with accounting window and maximum delegated units and upstream
  attempts per handoff. These values constrain the advertised contract.
  Disclose native retry multiplication and absence of an independently
  verified upstream monetary cap. This slice introduces no monetary-cap claim.

A protected config writer serializes installation with the approval writer and
advances effective revision even when the replacement bytes match or restore an
older snapshot. A config edit detected outside that writer stales the old grant.
Bind the captured file device, inode and change time to catch ordinary replacement
and in-place edit/restore, even across process restart. A later attended grant
gets a fresh monotonic revision and a new snapshot. Qualification must establish
independent revision continuity and exclusion of out-of-band config mutation
during a live physical write. Filesystem metadata alone cannot establish
continuity after host snapshot rollback or a writable owner bypassing the
authority fence. The fake tests never certify that deployment property.

Billing evidence comes from the trusted owner at each decision point. Check
current known terms against the reviewed terms including credit and overage
individually. A known change retires the affected rule through the protected
revocation transaction before returning a usable result. Later observations
matching the prior terms cannot reactivate it. Stale, unavailable or
inconclusive evidence is unknown for the affected dimension. Accept unknown
only when that dimension has explicit standing consent. Unknown consent alone
confers no authority for newly observed paid terms. Use distinct typed
outcomes for known changes, unaccepted known or unknown risk, and integrity or
durability error. The fake observations test the decision logic. The future
adapter must prove freshness/enforceability and continuity for real
observations, including changes that revert between observations.

Exposure remains owned by the canonical ledger for the exact verified scope.
The policy stores approved bounds and scope identity, and reads a local,
fenced scope observation. Required limits must be enforceable by that ledger.
A same-scope hold excludes every rule sharing that scope, even across account
labels, config revisions, or restarts. Unknown scope, missing evidence, or
ambiguous state denies. An unrelated scope's hold carries no authority over an
eligible rule. Publication, revocation, rotation, and configuration changes
never acknowledge holds, reset remaining budget, or copy reservations. The
production reservation/settlement path remains a separately reviewed dependency.

## Protected state and lock

Use a bounded canonical approval payload and a separate protected control
record. The control record is the current monotonic revision, config revision
and exact binding for the committed payload, including no-grant or revoked
state. A distinct protected pending intent describes one in-progress
transaction. No reader treats an old payload as current without the expected
revision and payload digest in the control record. For a per-route revocation,
publish its removal with an incremented revision and exact binding of any
remaining rules. Uncertain control/readback blocks the whole policy bundle
while integrity of unaffected rules cannot be established. If the removed rule was the last, retain the new revision
with an explicit no-grant record. Never unlink revision evidence to revoke.

Storage initialization is an explicit operation for a separately known unused
protected root. Missing, recreated or changed writer-lock/control identity,
partial state, counter exhaustion and uncertain writes deny. Neither publication
nor recovery can silently initialize an absent or rolled-back control store.
The independent trusted continuity and writer-compatibility prerequisites for
deployment are outside this slice. The tests simulate their success and
failure without a live authority. Replaying the replaceable payload or TOML
file against the current protected control state is in scope. Replaying an
entire protected root including the continuity authority is outside the local
file-store threat model.

Take the permanent approval writer lock before any registry, placement, or
read-only exposure fence supplied by the trusted caller. Review composition
with the canonical exposure, lifecycle and first-write locks separately before
activation. Snapshot verification and use of the decision happen while the
same lock and observation fence are held. Do not return a snapshot or boolean
that can be cached and later used as write authority. No network, prompts,
lifecycle calls, or lock reacquisition inside the fence. Hold the lock only
for the bounded local transaction, with existing bounded lock acquisition.
Review bounded I/O and a production physical-writer deadline before any live
use.

## Transactions

```text
prepare outside locks:
    read one trusted config snapshot and the current protected revision
    render the complete proposed route rules and risks on the workstation
    collect exact attended consent or cancel without changing authority

stage publication or revocation:
    take the approval writer lock and enter verified local observation fences
    require continuity, verified control and no earlier pending intent
    compare the current config and revision with the attended proposal
    for publication: validate config, exact route, placement, credential
        and billing evidence, and the local bound capability
    check the publication foreground immediately before any durable mutation
    durably publish and read back intent for a unique transaction and next revision
    materialize and verify the exact proposed payload under the pending fence
    keep admission closed until an explicit attended acknowledgment
    return the exact pending transaction and digest to the workstation

acknowledge at the workstation:
    under the same writer lock, verify intent, candidate, current config and
        authority, and foreground acceptance of the exact staged transaction
    durably publish the next control record and verify payload and revision
    recheck foreground before durably clearing intent
    require final stable control, payload and absence of intent on durable readback
    refuse stale, conflicting or replayed acknowledgments

read or simulate one fenced use:
    take the same writer lock and verified local observation fences
    require current control, canonical payload binding and no pending intent
    require exact config revision, instance, account, generation, placement,
        auth mode, model and named-set scope
    apply current billing and exact-scope exposure restrictions
    retire a known-changed rule durably under the same writer lock
    pass only a matching, current decision to the trusted fenced test operation

recover on the workstation:
    deny while pending or ambiguous, including across process restart
    inspect exact intent, proposed and committed revisions, and file identities
    require independent protected state evidence for any result
    if a transition cannot be reconstructed, retain the hold
    after verified uncertainty, resolve to a higher no-grant revision for
        each affected rule, preserving verified unrelated rules
    do not restore earlier grants or clear an exposure hold
    make a fresh attended publication for any replacement grant
```

Install private records by same-directory exclusive creation, file fsync,
atomic publication, directory fsync, and no-follow exact durable readback
of the expected identity and bytes. Bound sizes, reject noncanonical records,
and revalidate pinned names and directory identities. Store prepared files
only at a transaction identity recorded in durable intent. A process left
without acknowledgment before activation leaves intent blocking readers.
Cleanup under the lock removes only the exact proven operation-owned
staging name and identity. If the process dies before the identity is
recorded, preserve the artifact for attended recovery. Preserve other files
and fail closed on unexplained evidence. Do not glob-delete temporary files or treat their absence as receipt
of the workstation decision.

Lost response handling relies on the distinct attended acknowledgment.
Staging never grants use if its reply is lost. After final acknowledgment,
a consumer must verify stable durable state directly under the lock on each
fenced use. If final removal or its readback is uncertain,
treat the transaction as unresolved, retry durable readback under the lock,
and use the verified durable intent and exact terminal control record.
An acknowledged terminal record with independently verified durable absence of
intent resolves a lost final response, including after restart. Without that
verified result keep the rule closed. A failed or canceled staging call
must never unconditionally restore the old grant. An acknowledged revocation
blocks all later fenced use of the removed rule. A fence already entered must
complete before revocation can commit.

## Offline verification

| Test | Expected result |
| --- | --- |
| V1, missing and fresh v2 state | V1 receipt, absent required control, and unapproved config grant no use. An exact attended decision is available to later in-fence checks without a prompt and without rewriting it. |
| Config lineage | Malformed TOML, disabled instance or set default, API-key route, wrong set name, wrong declaration digest, mismatched allowlist, file replacement, in-place edit then restoration, and managed A → B → A invalidate old authority. The candidate uses one exact config read. |
| Registry lineage | Same-label recreation, new account, credential lineage change and generation rotation deny old grants independently. Wrong model, placement, or subscription mode yields no fenced operation. Requested narrowing grants no additional authority. |
| Billing | Independently exercise credit and overage, known terms drift, stale or missing observations, exact unknown-risk opt-in, and unchanged config and credentials. Verify known drift's revocation survives matching evidence and restart. |
| Exposure | Absent enforceability, exhausted limits, same-scope hold under a second rule, and a wrong-scope observation deny. An unrelated hold does not affect current policy. Replacement and restart leave the scope's hold and budget unchanged. |
| Races | Concurrent publication/revocation, compare-and-commit on a stale proposal, and both orders of revocation versus the fenced test operation. No use can occur after committed revocation. Verify the result with fresh store instances. |
| Replay | Restored replaceable payload, different revocation revision, and reinstated config bytes cannot confer authority. Verify malformed or contradictory protected state denies. |
| Interruption | Inject preparation, fsync, replace, directory sync, readback and foreground failures before and after intent, payload, and control publication. Lose the staging response, replay stale acknowledgment, and simulate loss after attended final acknowledgment. Test held restart, verified reconciliation, fresh publication, and provenance-limited preparation cleanup. |
| No up-front authority transfer | Tests use scratch directories, fake owner and scope observations, and a local fenced effect counter. No system authority, provider credentials, dispatch effects, resources, or live provider calls. |

Run the focused and legacy standing approval tests, full offline checks,
`git diff --check`, and the real-Podman `tests/security.sh` gate.
Run Bash syntax validation if the patch changes shell scripts. This storage
slice has no instance, pod, port, Postgres or sidecar changes. Obtain security
and general review of this walkthrough before implementation and the same
reviews of the exact implementation and evidence before requesting merge.
