Gate 1 R5 · One bounded request through ordinary oc-sandbox
Status: send-capable ordinary launch is on hold for security and general review.

Standing approval and route state

The workstation owner grants one standing approval outside the sandbox. The
protected record binds an ordered primary and optional fallback. Each tuple
contains the exact scoped provider and account, upstream model, subscription
and billing policy, bounded text and tool/retry policy, exact approved source,
worker, relay and holder topology and egress profile, workstation and placement
class, config version and digest, and credential lineage/generation. Any
incarnation must be verified against that profile and bound to this approval
before activating a lease. The credential remains in the holder. Approval
does not authorize interchangeable accounts, models, credentials or billing.

Use an exclusive trusted workstation writer for active configuration and
approval. Read ordinary TOML only to propose changes. Its inode, digest and
publication nonce are checked against the active receipt before any admission
or dispatch. Only the writer can publish effective config, approval, selection
or credential changes. It acquires the instance state lock and registration
locks in the shared order, increments the relevant persistent revisions, and
writes immutable snapshots and tombstones. First persist an invalidation
generation, then sync the staged new snapshots, then replace and sync one
versioned active pointer to the complete transaction. Until the last durable
publication, every reader sees either the previous intact authority before
invalidation or an unapproved route. On a crash, partial, missing or uncertain
transaction state cannot revive authority. Disconnect or revoke persists its
new revision before telling the owner it completed. Compare active revisions,
exact normalized policy and source digests, pointer identity and credential
lineage at every fence. A→B→A gets a new revision even when bytes are equal.

Externally edited TOML has no publish authority. Treat replacement or observed
change to the ordinary source, active pointer, snapshots or relevant credential
as a failure requiring explicit trusted readmission. Do not use a polling
mtime check as the ABA mechanism. Active snapshots are writable only through
the trusted writer in the threat model. If the deployment cannot enforce that
exclusive authority and detect unmediated substitution, admit no live route.
Test an unmediated edit, A→B→A, crash before and after invalidation, partial
publish, and rollback of a pointer or receipt with zero stale dispatch.

Fallback applies only before any request is admitted, under the same trusted
publication revision and exact ordered approval. Its allowlist contains only
(1) the exact primary holder was verifiably unavailable before startup, with
no holder or upstream action taken and all standing identities current, or
(2) the authenticated, bounded, current discovery catalog positively removed
the primary model while account, credential lineage, source and billing are
still verified. An exact reason must be named in the standing approval. Every
unknown, malformed, tampered or unverifiable primary, broken trust path,
ambiguous result, stale approval, credential change or failed security check
aborts globally with zero worker or setup effects; none triggers fallback.
Absent a matching fallback, disclose the benign refusal and show surviving
discovery rows on the host. With an eligible fallback, disclose the substitution
before attaching a fresh session and require a fresh message there. Never
transfer a queued request, replay, retry, or switch after any admission.

Audit every configured or displayed row for integrity before admission. One
malformed, tampered, untrusted or unverifiable row aborts the entire launch
before ADMITTED, setup, provider leases or worker effects, even if the primary
is otherwise valid. Integrity failures are never exclusions or fallback
signals. Verify the valid-primary/tampered-alternate and malformed-display
cases with exact zero setup and generation.

Every row that passes integrity checks has one of three states:
- Active: exactly one verified, preselected tuple. Open a scoped worker slot,
  relay and bounded grant and permit one request.
- Display-only: trusted metadata only. Do not supply a provider URL, slot,
  relay, credential, worker token or grant. If measured stock OpenCode cannot
  render such a row, show it on the trusted host surface only. An alternate
  selection has no execution channel and cannot fall back to the active row.
- Excluded: no worker config or grant for a positively identified benign
  unavailable, disabled, disconnected, held or unqualified row. Global
  integrity or placement failures have already aborted.

With one active route, bare oc-sandbox displays the named model, metadata-only
discovery where the client supports it, and the policy without a routine
launch confirmation when standing approval matches. Without an executable row,
print discovery rows and trusted selection instructions on the host and exit
before creating a worker or services. #98 still confirms each ordinary launch,
and the offline overlay still assigns all displayed rows relay credentials.
Before implementation, amend I4d, I4fa and G1 to describe standing approval,
the changed #98 handoff and preserved exposure hold behavior. Prove the actual
UX and absence of alternate grants before adopting the change. Keep GPT-only
behavior outside the approved bounded mode on its existing contract. Changing
the active selection requires a trusted selection change and fresh launch.
Same-session switching, Mini, Claude, additional turns and tools are out of scope.

One request, write custody and handoff

The stock token authenticates the verified worker incarnation. Authorize one
bounded eligible worker request; it gives no proof who typed a prompt. Disable
title, resume, summary and compaction generation on the measured Full build
and prove those requests cannot reach generation. Check the exact observed
first-user wire structure, bounded UTF-8, fresh conversation, current model
and slot, and refuse tools, attachments, history or native command syntax.
Rebuild upstream requests from approved model, validated user text and trusted
constants. Do not forward worker instructions, cache keys, URLs or credentials.
If automated stock requests cannot be reliably excluded, hold admission.

The workstation broker owns the request and original relay peer. Holder
startup before the durable claim is a distinct inert operation. Verify the
exact build's startup with an independent canary and an upstream observation
that allows zero generation, generation retries, switching accounts, and
credential refresh or registration mutations that could change who would send.
If readiness cannot be checked with generation and routing mutations closed,
do not start it. Existing ACP catalog and text mocks do not prove this property.
In acceptance, a fake holder attempts each prohibited effect before the claim,
while an independent upstream counts zero writes. Pre-claim cancellation also
retires the exact holder and yields zero writes, even if startup finished.

Use two distinct per-instance resources. A launch-lifetime pin excludes a
second owner for the same instance. It is held from admission until cleanup
is settled. It is never reacquired in provider or relay calls. A short,
deadline-bound per-instance admission/cleanup state lock serializes all
admission transitions, send, revoke, settle, and final relay delivery. It
permits an authorized revoker to write terminal state during an active
launch. Under that state lock the common acquisition order is provider
registration/profile and credential-generation fence, original relay lease,
applicable exposure ledger, then the exact one-turn grant. Take only relevant
suffixes or omit locks a path does not use; never acquire a preceding lock
while holding a later one. The worker and relay have no provider credential
or registration-store access. Project narrowly scoped generation and terminal
state to the relay under the same state/lease/grant fence, using an
identity-checked descriptor for the current incarnation. If the deployment
cannot share that revocation fence safely with the relay, refuse live use.
Use finite deadlines, and treat lock failures and owner loss as refusals.
Release the transition and provider locks before waiting for native or
container retirement. Take the state lock again to persist verified cleanup;
an unresolved disposition leaves the lifetime ownership unavailable for reuse.

At trusted admission pin the original attended controlling terminal's device and
inode, session identity, exact owner process and foreground group. Verify the
expected attach handoff and preserve identity of the active foreground group
and original receiving worker. Stale terminal evidence, redirect, backgrounding,
hangup, a superseding foreground group, or owner/process loss closes authority.
Bind one revocable owner lifetime to both final fences. At each physical write,
verify original foreground authority in the same fenced operation, using fresh
trusted terminal evidence, not an earlier boolean snapshot, PID or forwarded
worker assertion. The final relay writer uses the bound shared projection of
that trusted foreground authority and a synchronous revocation mechanism.
A committed revocation and a physical write are serialized by the shared
fence: a revocation committed first prevents that write. A process death or
foreground change occurring after the last trusted observation but before the
socket syscall cannot be made atomic with a userspace send. Treat any such
ambiguous attempt as terminal and possibly sent or delivery unknown; do not
retry. Hold live use if committed terminal loss cannot reach the last check
and original transport fence. Test deterministic foreground loss after the
upstream claim and separately after durable settlement; each loss observed at
the final fence stops the corresponding write and preserves spent/held evidence.

Before the physical upstream write, recheck exact source, approved placement,
original relay/client, holder, model, current revisions, active roles,
authorization and deadline under the relevant locks. Hold them through one
nonblocking physical upstream write. The OpenAI path uses its registration,
credential, lease and exposure boundaries. The Google path requires an actual
holder registration lock; resolver equality alone is inadequate. Persist and
sync one redacted possibly-sent claim before the write, then check original
peer, stop signals, gates and deadline again. Simultaneous valid requests yield
at most one reservation. An uncertain write, short write, TLS want-write or
post-claim loss remains spent and no reply is released. No second physical
send, automatic retry or continuation. Existing general Responses transport
may finish partial request bytes outside its first-write fence. It does not
prove this contract for live bounded text.

For return, authenticate the holder transport, exact invocation, correlating
request, model, credential generation and terminal result against the original
possibly-sent claim. Exact holder retirement is also required. Validate bounds and
rule out unapproved tools, callbacks, conflicting terminal events or output
tail. Project the exact bounded reply bytes once, compute SHA-256 and byte
length, and authenticate that projection to the original holder, invocation,
model and claim. Under the same instance/registration/lease/grant ordering,
transition that specific claim to settled using an authenticated terminal and
retirement receipt that includes the projected reply digest and length. Fsync
the record and its directory, then reopen and validate the exact persisted
claim, identities, terminal state, settlement, reply digest and byte length.
Keep the answer bound to the verified invocation in memory without storing raw
prompt or reply text in the receipt. Before durable same-claim readback succeeds, give the relay no
bytes or delivery authority. Fsync failure, readback ambiguity, mismatch or loss
of ownership leaves the original possibly-sent claim held and produces zero
worker bytes. Test failures on both syncs and substituted claim, invocation,
terminal and model as refusal cases.

Issue one delivery grant only after that verified settlement. Tie it to the
claim revision, current attended original foreground lifetime, turn, worker,
relay, and the settled reply digest and length. The broker sends an authenticated
one-use frame to the original relay carrying those exact bindings. The relay
buffers the complete bounded reply, recomputes its digest and byte length, and
refuses any mismatch before consuming the grant or writing to OpenCode. The
relay thread that writes to the original OpenCode client acquires the same
instance state, lease and delivery-grant fence. It confirms the current
foreground binding, nonterminal lease, matching settled turn, original live
receiver, frame authentication, byte binding and deadline, and consumes that
delivery grant under the fence before one nonblocking final worker egress. Revocation writes terminal
authority under the same locks and invalidates the pending return synchronously.
It may then close transports outside the lock. A paused relay released after
committed revoke or verified foreground loss produces zero worker bytes.
If the physical send wins, a partial or unacknowledged write remains delivery
unknown and is not resumed or attached to a replacement peer. Test a substituted
same-length payload and a crossed authenticated frame; both produce zero worker
bytes and leave the delivery grant unused or terminally refused. Host-side
delivery to the relay alone does not satisfy this gate. Prove paused-before-
egress revocation, original worker and relay last-check loss, and simultaneous
send/revoke/settle with bounded deadlines and no wrong-instance cleanup.

Recovery and verification

Guard admission and cleanup with the per-instance lock. Before acknowledging
ADMITTED, reconcile only durable retired receipts with exact instance, boot,
launch tag and owned filesystem identities, and prove no matching container
remains. Retain incomplete, legacy, replacement or missing-owner evidence.
No blind deletion, automatic unblock of unsettled grants or cross-instance
effects. Prepared #98 callbacks still validate roots, exact create receipts,
readiness, the lifecycle handoff and filtered cancellation.

Run the existing fake picker and add stock UI observations for zero routable
rows and alternate display. Exercise simultaneous requests, ABA transitions
for config/approval/credential lineage, crossed tokens, stale selection,
queued message on fallback, alternate-row attempted send, first physical
send and worker delivery last-check losses, and failures at each cleanup
boundary. Assert one send or zero as appropriate, spent uncertain claims,
no raw prompt in receipts, exact job-data reads and holder-only sentinel
access. Verify full HTTP close cancels both brokers while SHUT_WR can still
receive a response. Requalify worker and relay egress denial and active labels
under shared-host concurrency before enabling a live route. The offline
candidate uses held fake transports and does not qualify real provider egress.

For Google require exact approved dedicated profile, private D-Bus and Secret
Service, persistence across genuine restart, continuity of account and
credential lineage, exact authenticated model, bounded holder-only egress,
and evidence of no native/provider tools, retries or subscription fallback.
ACP silence alone does not prove these properties. Use only qualified official
placement and sanitized exact-build frames. The maintainer has already
authorized personal prototype testing. Freeze the exact source and obtain both
implementation reviews plus real security and isolated parallel evidence
before that test. Leave public Google disabled while holder qualification and
the documented release decision are open. The provider FAQ names OpenCode
and the ACP editor guide separately documents cached official agy ACP login.
Record that documentation mismatch for the release decision. Human review
remains open.

https://antigravity.google/docs/faq#why-cant-i-use-third-party-software-such-as-claude-code-openclaw-or-opencode-with-my-antigravity-login
https://antigravity.google/docs/ide/extensions/acp/#authentication
