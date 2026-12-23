# G1 follow-up: Retire a new pod after a failed managed launch

This first rollback slice addresses [G1's post-admission gap](../../../prd_g1.md)
from base `f53009da05b6b6f9331318decbb8266850dbe364`. A clean Fedora guest
accepted a synthetic Google-only launch, created the pod and started Chromium,
then failed to acquire the broker's instance session lock. The launcher returned
an error and left Chromium and the pod infrastructure running. The shared
broker lock-parent repair is independent.

## Ownership and ordering

```text
Initialize all invocation, supervisor, placement and rollback state in Bash
  before installing the EXIT trap. Inherited environment values cannot arm
  rollback, supply a receipt or attest a phase.
Admit the managed launch as today, before acquiring any launch locks.
Acquire the shared lifecycle guard and finish serialized installation setup.
Keep the existing per-instance worktree guard from selection through setup,
  placement handoff and its disposition. Other instance names remain parallel.
  Legacy and setup-only launches retain this guard through create or setup
  success so they cannot adopt a pod while a managed launch rolls it back.

For a managed launch with no existing pod, allocate a random launch token
  and durably publish a recovery intent under both guards before pod create.
  The intent holds the instance and token even while the full pod ID is unknown.
  Label the new pod with the token and the existing ownership labels.
  After create returns a full ID, verify that lookup selects the labelled pod,
  then durably advance the recovery receipt to bind that ID. Keep the original
  intent in force across a failed create, lookup or receipt update.
  Use the verified pod ID for Chromium, Postgres and DinD creates.
  Give containers created there the same immutable token and expected role.
  Volumes, secrets, profiles and worktrees remain under their current lifetime.
For an existing pod, preserve current ownership and never arm this rollback.

Before writing any part of placement, mark placement as possibly delivered.
  A valid CREATED commits the setup and permits retiring its recovery receipt
  under the launcher guards. Release the guards and supervise the session as
  today. Later worker exit leaves normal retained services.
  Before placement was possibly delivered, Bash can prove no broker create.
  After placement might have been delivered, only the trusted supervisor can
    attest that it returned before any possible broker container creation.

On a failure before CREATED, cancel the supervisor, close its control pipes,
  and wait for confirmed exit without releasing the launcher guards. Preserve
  the original failure status. If placement was possibly delivered and safe
  failure was not confirmed, or supervisor exit needed forced escalation or
  could not be proved, retain the pod and report cleanup as incomplete.

For a safely failed new-pod launch, verify pod identity, labels and membership.
  Before destructive dispatch, confirm the durable receipt binds the full ID.
  Remove only exact labelled sidecar IDs; then remove the infra-only pod
  without --force. Verify absence. Release the launcher guards on exit.
  Clear the recovery receipt only after all dispatched mutations are confirmed
  complete and the exact pod is verified absent. Otherwise retain it.
```

The per-instance worktree guard lives in the existing host-owned state and
uses the validated persistent inode. It continues to follow lifecycle and
shared setup acquisition. The launcher releases the shared setup guard before
worktree selection as it does today. Extend only the per-instance guard, and
release it before the lifecycle guard at normal setup or create success. Keep
both held while stopping the supervisor and retiring resources on failed setup.
The two lock helpers ignore caught INT, TERM and HUP once started, including
when the signal targets the launcher's entire process group. Their existing
owner-pipe and parent-PID checks still release their locks when the launcher
closes the pipe or dies. Bash holding a pipe is insufficient evidence that a
helper still holds its flock. Before rollback mutations, verify each helper's
parent and UID, held advisory lock mode, and opened inode against the validated
host-owned lock file. Retain resources and report incomplete cleanup if either
guard cannot be verified. Terminating a guard with KILL after verification
remains outside the catchable-signal guarantee.
Failure before publication dispatches no create or rollback. Once publication
starts, any resulting receipt entry remains a recovery hold until ownership or
absence is resolved. After a valid handoff, the existing guard and receipt rules
continue to cover supervised worker and relay lifetime.

Apply the fresh-pod ID and labels outside the literal `# >>>chromium-run`
config digest markers. Scope the pod override to a subshell around the
unchanged Chromium command and append its launch label arguments before
entering that block. Updating the launcher then keeps the config digest of
a matching existing Chromium container stable.

The EXIT handler records the original status and installs caught no-op traps
for INT, TERM, HUP and PIPE before disarming EXIT. During bounded retirement,
a second catchable signal cannot recursively exit or drop the guards
mid-cleanup. The no-op traps do not change the default signal dispositions of
new Podman children. Reap the supervisor and attempt cleanup once, then exit
with the recorded status. A hard kill can still interrupt recovery.

## Supervisor failure evidence

Bash distinguishes a failure it observes before writing placement from one
after placement may have reached the supervisor. The same private bounded
response stream can carry a new final `FAILED_SAFE` result after placement
validation or broker failure, provided the supervisor can prove it never passed
the first possible relay or worker create boundary. Set that boundary
conservatively immediately before the first lease/create path. Once crossed,
worker or relay teardown remains the supervisor's responsibility and Bash
preserves the pod. A late create can race a point-in-time empty inventory, so
an empty inventory alone cannot replace the side-effect evidence.

Require an exact final frame and end of stream. Keep the supervisor alive
until Bash closes the private request pipe after receiving the safe-failure
frame, subject to a bounded wait and owner checks. This prevents a fast
supervisor exit from withdrawing Bash's coprocess descriptors before the frame
is received. Cancellation may preclude the failure frame. Treat an invalid,
absent or conflicting response after placement as uncertainty. Separate proof
of the supervisor's normal exit from its exit status, and do not infer
quiescence from the driver's TERM or KILL fallback. Preserve the launcher's
original failure status and any exact earlier broker status. A failed PID
probe, interrupted cleanup wait, or forced reap cannot substitute a status
from cleanup for the original failure.

## Podman cleanup and recovery

```text
Require a successful pod create receipt with a full lowercase hex ID,
  then independently verify ID, expected name, instance and launch token.
Verify pod membership from Podman, including infra ID. Validate every row:
  require full unique IDs, the exact pod ID, and role tokens matching the
  known Chromium, Postgres and DinD names and launch token. Refuse an
  unexpected member or any malformed, uninspectable or ambiguous inventory
  before deleting anything. A stopped worker is still unexpected.
For each verified non-infra container:
  remove with the anchored full-ID and launch-token filters, no positional
    selector and no volume removal. Require checked exact-ID absence.
  On uncertainty, leave the pod in place and report incomplete cleanup.
Re-verify the pod identity and confirm it has no non-infra members.
  Use non-force pod removal. Confirm absence only when bounded host-local
    `podman pod exists -- <full-id>` explicitly returns 1. A surviving ID,
    exact-name collision or failed check leaves absence uncertain.
```

Podman resolves pod arguments through a name-or-ID lookup. Verify that the
complete create ID selects the same labelled pod at the point of removal and
refuse a name collision. Current supported Podman has no filtered pod removal.
The fixture will include a pre-existing collision. Agent processes lack host
Podman control. The launcher guard excludes participating same-instance starts,
while the shared lifecycle guard excludes launcher teardown. Podman can remove
stopped members as part of non-force pod removal. Its CLI offers no atomic
condition on membership, so the lock and supervisor disposition are required
alongside the final inspect. A privileged host operator directly joining a
container to that pod or renaming its lookup target between inspect and removal
can bypass those guards. Direct host Podman operations share the launcher
account and are within the host trust boundary.
[Podman lookup](https://github.com/containers/podman/blob/v6.1.3/libpod/sqlite_state.go#L1364) ·
[Podman removal](https://github.com/containers/podman/blob/v6.1.3/pkg/domain/infra/abi/pods.go#L262).

Use a bounded host-local, non-remote Podman invocation for cleanup. In a
distrobox, put the short timeout around Podman on the physical host, and give
the distrobox client a longer outer timeout. For each destructive command,
the trusted host wrapper verifies the pending rollback receipt before acting,
and then emits a dedicated exact completion marker only after the local
process and its timeout have completed. Podman output cannot supply that
marker. A client-side exit or timeout alone cannot prove that host work ended.

## Recovery receipt publication

Establish a durable host-owned directory path for receipts before publishing
the first intent. Use a previously established durable ancestor whose identity
is validated. From the receipt directory up to that ancestor, sync each
parent directory that contains a newly created path component. Treat existing
components of unproven durability as new for this check, including the state
and worktree directories on a first install or retry. Verify each component's
identity through the trusted parent, without following symlinks. A failed or
ambiguous sync or identity readback prevents pod create and cleanup dispatch.

Reserve the canonical per-instance receipt entry with exclusive, no-follow
creation in the validated host-owned worktree directory. Its mere presence
fences setup and teardown, even if interrupted publication leaves it empty or
malformed. Write the initial intent with its instance, expected pod name and
launch token. Sync the record file, sync its parent directory, then reopen and
read back the exact bytes and identity through the trusted directory before
dispatching pod creation. A failure or ambiguous result from file sync,
directory sync or readback prevents dispatch and keeps any existing blocker.

Advance the receipt to include the verified full pod ID by publishing a synced
replacement atomically under the same guards. Sync the parent directory and
verify the exact replaced entry by readback before starting sidecars or
dispatching cleanup. A failed update leaves either the previous intent or the
replacement as a hold and dispatches no further pod mutation. The host wrapper independently verifies the exact,
trusted full-ID receipt before accepting a cleanup command. It cannot act on
an intent without a full ID, a malformed or mismatched entry, or an update
whose durable publication the launcher could not confirm.

Track host command completion separately from resource disposition. A valid
completion marker resolves that command's in-flight status, even if it
reports failure. The recovery receipt still blocks adoption
if the pod or any of its sidecars may remain. For example, if Chromium was
removed and a completed Postgres removal failed, retain the receipt and the
original launch failure status. Clear the receipt automatically only when
every dispatched mutation has acknowledged completion and a bounded host-local
`podman pod exists -- <full-id>` explicitly returns 1. A missing or malformed
result, an exact-name collision, or an existing pod keeps the recovery hold.
A valid CREATED acknowledgement from this invocation is the successful
transition to normal ownership. Apart from CREATED and verified absence, only
explicit, trusted manual reconciliation may clear the receipt. That requires
confirming host mutations have ended and resolving the resource disposition.
Persist any receipt retirement under the guards by syncing its parent
directory. An automatic retry never discards an unresolved hold. When host-
local dispatch cannot be established, perform no destructive operation and
report incomplete cleanup.

A later public setup refuses to start or adopt an instance with a recovery
receipt while holding that instance's guard. Named and global teardown check
the affected receipts under the exclusive lifecycle guard. The global check
enumerates rollback receipt entries directly in the trusted worktree state,
independently of Podman inventory, before disarming the bridge, mutating any
pod, or deleting state. Global `-d -a` aborts if it finds any pending or
recovery-required receipt, including a malformed receipt or one without a
matching Podman row. A failed or ambiguous state enumeration also aborts.
Podman pod inventory may silently omit an unhealthy pod, so an empty
`pod ps` result cannot establish absence or authorize deleting recovery state.
These checks also fence a host wrapper that starts after its client timed out.

Retain an uncertain create, malformed inventory, surviving ID, or failed
cleanup. Retain the launch labels on any survivors and log the instance and
known full pod ID or launch token for recovery. No name fallback, automatic
purge or destruction of persistent state. A hard kill or server-side mutation
that completes after a failed `pod create` remains an unresolved recovery case.
Explicit replacement and reused-pod sidecar changes keep their existing
lifecycle in this slice. Replacement recovery and legacy attach failures are
separate G follow-ups.

## Evidence

- Run the actual public launcher from trusted scratch source with scratch HOME,
  Podman/systemd stubs and a synthetic admission supervisor. Reach ADMITTED,
  create the pod, start Chromium, submit placement, and fail before broker
  side effects. The previous commit must reproduce the residue and fail the
  cleanup assertion. Use the same test to prove exact cleanup and the original
  nonzero status on the revised launcher. Inject forged state through the
  launcher environment and verify early admission failure cannot arm rollback.
- Cover Chromium startup/readiness failure before placement, optional sidecar
  or validation failure, safe and ambiguous broker failure, successful CREATED
  followed by nonzero exit, adopted pod, and setup-only success. Include unknown
  or foreign pod members, ID collision, unexpected inventory, and failed removal.
- Exercise an overlapping same-instance setup waiting during cleanup and a
  different name proceeding under the shared lifecycle guard. Deliver a caught
  signal to the launcher's entire process group before placement, verify the
  same per-instance and lifecycle locks remain held while rollback is blocked,
  then deliver a second caught signal. Require exact cleanup and the original
  exit status after releasing the block. Kill a guard before verification and
  require retention. Exercise private-frame validation and ensure a late broker
  failure never emits the safe receipt.
- Simulate a distrobox transport that starts its host command after the client
  has timed out. Assert the same instance cannot be relaunched or torn down
  while the receipt is pending. Verify that a direct host Podman success
  confirms absence before automatic receipt removal.
- Simulate successful pod create followed by a failed Chromium or membership
  inspection. Require the pre-create intent to remain, and run a fresh same-
  instance public launch and global teardown. Both must refuse before adopting,
  disarming or mutating resources, even if the failed inspection left no full-ID
  receipt or Podman inventory has no pod row.
- On a fresh install with nested state and worktree directories, fault the
  sync of a new directory's parent above the receipt directory. Require no
  Podman pod create or cleanup dispatch. Repeat with the directories left by
  the failed first attempt, and verify the retry must establish their durability
  before it can dispatch either mutation.
- Fault initial receipt file sync, parent-directory sync and exact readback
  separately. Require no pod create or cleanup dispatch and retention of any
  created blocker. Repeat each fault during the full-ID update and require
  no cleanup dispatch and a retained hold. Verify the host wrapper rejects
  incomplete or mismatched receipts, and later setup and teardown respect the
  retained entries.
- Simulate Chromium removal followed by a confirmed Postgres removal failure.
  Require the original exit status, a retained recovery receipt after the
  completion marker, and refusal of relaunch or named teardown.
- With empty Podman inventory and a trusted-state receipt for an omitted pod
  whose full ID still returns 0 from `pod exists`, run global `-d -a`.
  Require refusal before bridge disarm, pod mutation, or state deletion.
  Repeat with a malformed receipt that cannot be matched to any inventory row.
  Verify both receipts remain for trusted reconciliation.
- Validate non-force infra-only pod removal, full-ID existence and collision
  behavior, and exact sidecar filters using rootless Podman in a clean
  SELinux guest. Run Bash syntax and diff checks,
  portable quality checks, and real Podman security and parallel suites for the
  same tree. Record both walkthrough reviews and both implementation reviews.
  Keep the parent Human review open.
