# Google provider-local relay: strict held start, identity, readiness, and atomic activation — Gate 1 R4 candidate

This R4 candidate supersedes the R3 public candidate at SHA-256
`534c7765311bbab5c13071f81153ed9534ce0b99948c13cae342269dccf61ef7` while leaving all earlier
public candidates unchanged.

Status: repository-safe, self-contained documentation candidate for review. This document is design
only. It authorizes no source change, repository publication, container or guest execution, provider
login, credential access, live request, or production qualification.

Planning base: `origin/main` at `96ae56aeb8b72bdec9bdbba83fbd04303f3651f4`. Before any
implementation, rebase the design assessment onto then-current `main`, record all relevant drift, and
repeat the required reviews.

## Purpose and fixed scope

This design specifies the shared, main-owned boundary needed to start a Google provider-local relay
without allowing an unverified process, readiness probe, queued control peer, or ambiguous capability
write to gain authority. The first tranche is deliberately narrow: exactly one prepared, strict,
synthetic Google text turn.

Trusted admission refuses all of these shapes before any per-slot root, slot, broker, lease, grant,
gate, cleanup registration, or container is created:

- unprepared strict launch;
- proof cutover;
- strict discovery or `open_discovery_slot()`;
- mixed-provider or multi-slot launch containing the strict route;
- more than one strict Google instance, model, or turn;
- any live credential, provider, or non-synthetic route.

The checks repeat immediately before prepared create. Existing closed Google discovery is an
independently selected route and is never a fallback from a refused strict request. Unprepared mode,
proof cutover, discovery, mixed-slot rollback, public launcher integration, production registry,
configured callers, and live providers require separate designs and reviews.

## Security result in one sentence

No relay activation capability exists until the exact held process, reciprocal identities, endpoint,
listener, strict readiness record, lease, and synchronous one-shot broker loop are verified; one
shared activation lock then classifies exactly one nonblocking capability send and permits broker
processing only after a complete send and a final authority recheck.

## Roles and authority

The main lifecycle owns admission, prepared create/runtime receipts, process and namespace evidence,
pidfds, the durable journal, bootstrap release, strict activation, cancellation, cleanup, lease
settlement, and verified removal. It is the only component allowed to advance the shared lifecycle.

The broker owns only the explicitly transferred provider endpoint/listener, one control connection,
and one received worker FD. The relay owns its TCP listener, accepted worker, and control socket until
a complete handoff. The synthetic turn owns only its anonymous AF_UNIX socketpair endpoint. No
authority transfers by process name, container name, uid alone, a provider-returned boolean, or a
first-observed peer.

Route/grant authority and cleanup authority are distinct. Failure, cancellation, or uncertainty
revokes the route/grant authority that could admit or continue a turn, but retains cancellation,
identity-pinned cleanup, broker close, container removal, journal recovery, and lease-settlement
authority until the generation is verified safe. Uncertain cleanup quarantines; it does not release
authority or become success.

## Prepared held start and zero-effect refusal

Common code first verifies that a prepared strict request supplies the complete closed capability set.
Missing, mixed, legacy, or partially populated capabilities fail before create. It then creates the
exact prepared envelope, records conservative cleanup ownership, and starts a reviewed bootstrap that
is held.

Before immutable endpoint bind, the security boundary includes provider-endpoint absence. After that
bind and through bootstrap release, the endpoint exists but remains verified non-listening; effective
bootstrap-release, handoff, strict-readiness, and activation material also remains absent from the held
child's reachable inputs. These controls prevent authority;
they do not excuse the held bootstrap from its reviewed software obligations. While held, it must not
bind or accept on the worker TCP port, connect to the provider broker or synthetic upstream, transfer
FDs, spawn a child, emit bound readiness, or consume unpublished material. A container-started event
or ordinary log line is not route readiness. The held process is released once through a preverified,
bounded, nonblocking custody mechanism only after the exact live identity and both direction-specific
authorities are installed. Physical characterization must confirm endpoint/material absence, the
bootstrap's pre-release behavior, and the retained SELinux/MCS measurements.

Bootstrap release and stop/cancellation share one main-owned serialization boundary. Cancellation
that wins first records stop and prevents release. A bootstrap-release attempt that may have delivered
is never retried; later cancellation retires the possibly released generation.

## Strict executable and source envelope

Main owns the measured absolute interpreter, exact ordered arguments, closed environment, working
directory, image, mounts, labels, namespaces, capabilities, user, and pre/post-start inspection. The
command has the measured form:

```text
/measured/absolute/python3 -E -S -B /source/google_relay_entry.py <closed fixed arguments>
```

Common create clears inherited and image-provided environment and supplies only a reviewed allowlist.
No `PYTHON*`, proxy, credential, configuration, provider, dynamic-import, repo/site import, writable
source, cache, cwd-controlled import, or environment-supplied module path is allowed. Runtime source
is a closed, immutable, read-only manifest with an audited AST/import closure and exact hashes. The
prepared create receipt and runtime identity receipt bind the same manifest digest. Host inspection
before and after start must match the receipt and the live process argv/environment.

## Reciprocal identity is two independent proofs

Broker-as-seen-by-relay and relay-as-seen-by-broker are distinct typed identities. Each receiver
obtains its peer evidence independently before protocol bytes or ancillary FDs are consumed. The
expected values come from trusted host observation of the exact live process, start time, pidfd,
namespaces, cgroup, uid/gid maps, socket evidence, and SELinux label; they are not mirrored from the
opposite direction, learned from the first connection, widened to a set/range, or rebound.

Physical characterization must record `SO_PEERCRED`, `SO_PEERPIDFD` behavior, `SO_PEERSEC`, socket
inode/cookie, process incarnation, pidfd, namespaces, cgroup, and the exact per-relay SELinux
process label/MCS for both receiving sides. uid/gid maps never translate PID. `SO_PEERPIDFD` success,
uid equality, process name, or a readiness assertion alone is insufficient. PID reuse, process
replacement, map gaps/overlaps/drift, namespace drift, restart, same-uid/same-MCS siblings, socket
replacement, attach hijack, and conmon failure must all fail closed.

The concrete bootstrap custody mechanism is selected only after benign physical measurement proves
exclusive custody under the exact runtime profile. Candidate mechanisms may include a fully specified
Podman attach/stdin channel, a pinned container-private exact-MCS AF_UNIX bootstrap socket, or a
reviewed namespace arrangement with directly comparable identities. Each candidate needs a closed
descriptor-ownership contract, challenge-response binding, concurrent-adversary controls, and its own
review. No design inference chooses one.

## Provider endpoint custody and descriptor-safe binding

During create and held start, no provider AF_UNIX socket inode exists. The relay may see an empty
mounted provider directory, but it cannot connect because the endpoint is absent and effective
handoff/readiness secrets are withheld.

After identity binding, main authorizes a separately reviewed descriptor-anchored mechanism to create
a bound but non-listening AF_UNIX endpoint in a pinned `0700` directory. An absolute pathname plus
directory checks is not descriptor-relative binding, and `O_NOFOLLOW` on directory opens does not
govern the pathname resolution performed by `bind()`. Acceptable mechanisms require a separately
reviewed minimal helper or verified Linux-specific mechanism, or a separately reviewed abstract
address with equivalent random generation binding. The endpoint receipt pins two different identities
without equating them:

- the listener FD's kernel socket identity, including exact FD custody, socket inode/cookie where
  available, domain/type/protocol, bound address, and `SO_ACCEPTCONN == 0`; and
- the visible AF_UNIX pathname's VFS identity, including exact parent/mount identity, basename,
  `lstat` device/inode, file type, owner, mode, and SELinux label/MCS.

On a bound pathname AF_UNIX socket, the listener FD's socket inode and the visible pathname's VFS
`st_dev`/`st_ino` are distinct values. No receipt, comparison, test, or cleanup rule may require them
to be equal. The separately reviewed binding mechanism must prove their association during the bind
transaction using exact address, retained descriptor custody, generation-bound receipt, parent/mount
identity, and a no-other-writer boundary or an independently verified equivalent.

The selected binding mechanism must implement the complete alias and cleanup contract directly; this
is not deferred to an unspecified later mechanism review:

- Before bind, verify the descriptor-held parent directory's identity, ownership, mode, mount identity,
  and closed expected inventory. Reject any preexisting endpoint name, including a socket, regular
  file, directory, symlink, or other object. Never replace or unlink an unexpected preexisting name.
- Hold the trusted parent directory FD continuously from the pre-bind inventory through bind,
  verification, runtime custody, and cleanup. Reject ancestor replacement, directory-FD/pathname
  disagreement, bind-mount or mount-namespace aliasing, symlink traversal, rename exchange, endpoint
  rename, and any change in the pinned parent or mount identity.
- Immediately after bind and again at every lifecycle boundary, separately reverify the listener FD's
  kernel socket identity and the visible pathname's VFS identity. The reviewed association proof must
  still bind those distinct identities to the same endpoint generation and exact bound address. A
  pathname `lstat`, listener-FD receipt, matching basename, or either inode alone is insufficient.
- Cleanup uses the retained parent dirfd and immutable endpoint receipt. It first closes/retires broker
  users, then enters a reviewed no-other-writer boundary covering the final descriptor-relative
  pathname lookup, comparison, and unlink. Within that one boundary it compares the visible name's VFS
  device/inode, type, owner, mode, label/MCS, parent, mount, basename, and generation association to the
  pinned pathname VFS receipt; it does not compare the pathname VFS inode to the listener FD's socket
  inode. It unlinks only that verified pathname VFS object descriptor-relatively before releasing the
  boundary. A pinned parent dirfd alone is custody, not serialization against basename replacement.
  Missing name, replacement, symlink, rename, ancestor/mount drift, VFS identity/label/type mismatch,
  loss of writer exclusion, or any ambiguous lookup forbids unlink and quarantines the generation for
  explicit recovery. Cleanup never follows a replacement and never removes a path merely because it
  has the expected basename.

Because a socket created after a container directory was relabeled may otherwise inherit the wrong
SELinux MCS context, characterization must verify atomic label creation for the exact container MCS
(for example, a minimal helper using the reviewed equivalent of `setfscreatecon` before `bind()`),
followed by `getfilecon` verification under SELinux Enforcing. No implementation may assume the
directory's prior relabel automatically labels a later socket correctly.

Endpoint construction is not endpoint admission. The endpoint remains non-listening through bootstrap
release, strict readiness verification, and internal ACTIVE publication. Any early listener, socket
replacement, label drift, or endpoint receipt mismatch is terminal.

## Strict readiness v2 and independent listener evidence

Readiness v1 and every real TCP readiness probe are forbidden. A route connect used as a health probe
could consume the one accepted worker and spend the one-shot latch.

After one bootstrap release, the relay binds the exact loopback TCP port without accepting and emits a
canonical domain-separated HMAC record:

```text
"oc.strict-relay-ready.v2"
prepared container/pod ID; slot/scope ID; generation/incarnation
image digest; staged manifest digest; verified runtime process-incarnation digest
network/PID/user namespace digest; exact SELinux process label
port; release epoch; independently expected listener identity; state="bound-no-accept"
```

The host mints the v2 key/challenge and random release epoch after identity binding. The key is
distinct from lease, handoff proof, bootstrap release, and relay activation. The relay emits v2 only
after bind and remains unable to accept while pending.

Listener identity is not a relay assertion. Before execution, a reviewed observer must independently
tie the listener to the same live process and network namespace using race-resistant evidence such as
the exact process pidfd/incarnation, a pinned `/proc/<pid>/fd` socket inode, matching LISTEN entry in
the pinned network namespace, namespace inode, socket inode/cookie, address, and port. The observer
repeats immediately inside guarded activation. If rootless permissions or races prevent independent
observation, the proof scope remains blocked.

The prepared pod must also prove that no untrusted peer can reach the worker TCP listener before relay
activation: exact members, network namespace, publications/firewall state, and sibling processes are
pinned. This is a physical prerequisite, not an assumption.

## Internal ACTIVE, broker listen, and BROKER_READY

Under the generation/stop fence, the strict-only activation guard reopens and validates exact v2
bytes/MAC, repeats process/listener observation, checks pending lease, deadline, cancellation, release
epoch, endpoint receipt, and absence of prior publication, then durably records one internal ACTIVE
publication while both broker and relay are still unable to accept.

Main rechecks the bound non-listening endpoint and cancellation, calls `listen(1)` exactly once,
verifies the same FD/address/inode/label and `SO_ACCEPTCONN == 1`, and persists the listen outcome. It
then installs a synchronous one-shot broker loop for that exact listener and generation.

`BROKER_READY` is a supervisor-verified synchronization barrier, not a thread-created flag. Its
immutable receipt binds:

- slot/scope ID, generation/incarnation, and broker-binding digest;
- listener FD identity, address, inode, label, and listen-outcome digest;
- one-shot loop epoch and task identity;
- accepted-peer and handler counts of zero;
- the cancellation/stop epoch observed at the wait boundary; and
- a supervisor challenge returned only from that installed loop's exact wait boundary.

The loop must publish readiness without requiring a lock/fence held by the supervisor waiting for it.
Main starts it, awaits its receipt outside any lock the loop needs, then reacquires the transition
authority and revalidates everything before the one-shot activation send.

An optional backlog observation is diagnostic only and cannot prove no concurrently queued peer.
Security relies on exact remote identity, activation-bound protocol proof, and the processing gate.

## Atomic activation commit

The activation object is main-owned and bound to exact generation, strict-v2 digest, listener receipt,
`BrokerReadyReceipt`, relay process incarnation, and capability digest. The broker loop, capability
writer, cancellation, and retirement reference this same object and one non-reentrant lock/condition.

Its states are:

- `BROKER_READY`: exact loop installed/current at its wait boundary; processing closed; no send attempt;
- `ACTIVATION_COMMITTING`: durable intent exists and a single send is in progress; processing closed;
- `ACTIVATION_OPEN`: exactly one complete send returned, final authority recheck passed, and processing
  opened under the lock;
- `ACTIVATION_UNCERTAIN`: delivery may have occurred, reconciliation failed, or complete delivery was
  followed by failed final authority recheck; processing stays closed and conservative retirement
  begins;
- `TERMINAL`: definitive zero delivery, pre-attempt cancellation, invalid state, or cleanup completion;
  processing stays closed.

There is one fsynced final activation intent, distinct from the earlier bootstrap-release intent and
written outside the short activation lock. Under the lock, main rechecks the activation intent, state,
deadline, cancellation, route/grant authority, live process/v2/listener,
`BROKER_READY`, and channel identity; records a transient in-memory attempt; performs exactly one
nonblocking send syscall for one fixed canonical frame; classifies its immediate result; records the
transient outcome; and opens the broker gate only on complete delivery plus the final authority
recheck. Durable outcome persistence may follow outside the short section. Any surviving intent
without a verified terminal receipt is treated as possibly sent after restart.

No blocking I/O, fsync, cleanup, or readiness wait occurs while holding the activation lock. Cleanup
is bounded and runs outside it.

Send classification is closed:

- **complete:** return equals the exact frame length and no exception occurred. A final
  route/grant/cancel recheck still runs under the lock. If it passes, set `ACTIVATION_OPEN`, signal the
  broker condition, then unlock. If it fails, classify as `ACTIVATION_UNCERTAIN`, possibly active,
  keep the broker gate closed, revoke route/grant, and retire.
- **definitive zero/not delivered:** a characterized result proves no byte or frame could have been
  delivered. Keep processing closed, revoke route/grant, and retire. Never retry.
- **partial:** a positive short result, truncated message, or incomplete framed delivery. Treat as
  possibly delivered and externally active; keep processing closed, revoke route/grant, and retire.
- **unknown:** exception or outcome not proving zero delivery, channel death, interruption, state
  corruption, or crash around the attempt. Treat as possibly active; keep processing closed, revoke
  route/grant, and retire.

Every transition out of `ACTIVATION_COMMITTING` occurs under the shared activation lock and notifies
the shared condition before unlock. This includes complete/open, definitive-zero/terminal,
partial/uncertain, unknown/uncertain, cancellation, failed final authority recheck, and any other
terminal disposition. The failure wake lets the loop observe `ACTIVATION_UNCERTAIN` or `TERMINAL`,
close/unregister its listener, and exit; bounded retirement and cleanup then run outside the lock.
No failure path may leave the loop asleep behind a closed processing gate.

If the chosen transport cannot distinguish complete from partial/unknown in one nonblocking syscall,
it is unsuitable and returns to custody design. Later acknowledgement or consumption evidence can
strengthen evidence but never authorizes retry. Even a complete send without verified relay
consumption/readiness remains possibly externally active for recovery and cleanup purposes.

## Broker processing boundary and honest chronology

While state is `BROKER_READY` or `ACTIVATION_COMMITTING`, the loop waits on the shared activation
condition. It does not poll a level-triggered listener, call `accept`, consume protocol bytes, or busy
loop. `ACTIVATION_OPEN` authorizes waiting for a peer; the OPEN condition wake is not listener
readiness. After observing OPEN, the loop waits for actual listener readability under the bounded
turn deadline and cancellation, then acquires the shared state lock. It holds that lock continuously
across the final exact-listener, process-incarnation, generation, cancellation, and
`ACTIVATION_OPEN` recheck and the one nonblocking `accept` syscall. An `EAGAIN` or equivalent
characterized would-block result releases the lock without claiming or spending the one-shot peer and
returns to the bounded readability wait if state/deadline still permit. Spurious readiness and
readiness followed by state drift behave the same or retire on cancellation, deadline, identity drift,
or terminal state.

The accept-error taxonomy is closed. `EINTR`, `ECONNABORTED`, `EPROTO`, and every other error default
to terminal listener close, no dispatch, and no accept retry unless that exact result has a separately
characterized, dual-reviewed safe disposition. Only receipt of an actual accepted FD synchronously
commits the single claim under the lock; the loop then unregisters/closes the listener and dispatches
at most one handler. It never accepts or skips to a second peer. On
`ACTIVATION_UNCERTAIN` or `TERMINAL`, it closes/unregisters the listener and exits without accept.

Once `listen(1)` exists, userspace cannot truthfully prove exactly when an external connect occurred.
A relay may receive the capability and queue before the sender returns complete. This is allowed: it
cannot be accepted or processed before `ACTIVATION_OPEN`.

The first accepted peer must independently pass exact reciprocal identity checks and present a frame/
MAC bound to the activation epoch and capability digest, plus the existing generation, lease record,
proof, and original-worker identity. A prequeued unauthorized peer cannot forge this authority. It may
consume the one-shot slot and cause denial of service, but the broker never skips it in favor of a
second peer. Wrong peer, malformed/no/extra FD, timeout, EOF, cancellation, `GET /v1/models`, synthetic
error, or success commits terminal state. `GET /v1/models` is rejected before response construction.

## Worker FD and synthetic upstream closure

Handoff remains one original IPv4 loopback TCP socket with the exact slot port, valid loopback
ephemeral peer, TCP cookie, one fixed frame, one SCM_RIGHTS FD, lease-record MAC, and no unknown,
extra, or truncated ancillary data. The broker revalidates domain, type, protocol, listening flag,
local/remote tuple, cookie, proof, owner, generation, epoch, config/profile, and incarnation before
reading the request. The relay closes its accepted copy after complete handoff without `shutdown()`.

The only upstream is an existing anonymous AF_UNIX synthetic socketpair with pinned bounded request
and response bytes/digests, endpoint identity, and closure. There is no DNS, proxy, network fake
endpoint, provider configuration, credential, provider login, child process, or second turn. Success
requires exact response submission on the unchanged original worker FD, positive submission evidence,
settlement, and terminal retirement. Connect, accept, handoff, buffered data, or upstream response
alone is not success.

All descriptors are `CLOEXEC`, and every role has a tested inheritance allowlist. The broker closes
every received or extra FD on rejection. Cancellation closes listeners/control/upstream endpoints,
prevents new work, fences the owner, revokes route/grant, terminates and reaps children, closes pidfds,
and verifies container removal. Lease release occurs only after broker clients are gone, relay and
children are reaped, removal is confirmed, route/grant is revoked, and settlement is verified.

## Durable journal and crash recovery

Before slot work, main owns a descriptor-pinned durable `0700` directory and fsynced generation/create
record that makes the generation discoverable after restart. The journal is a host-only child, never
mounted into a container, and contains no keys. Directory identity, owner/mode, closed member set, and
generation record are verified before interpreting presence or absence.

The journal has two separately named, fsynced, immutable intent stages; they are never one reused record:

1. **bootstrap-release intent** binds the prepared create/runtime receipts, generation and process
   incarnation, reciprocal peer binding, non-listening endpoint receipt, bootstrap channel identity,
   release epoch, and exact bootstrap capability digest. It is persisted and completely verified
   before the one-shot bootstrap release.
2. **final activation intent** binds the verified bootstrap outcome, strict-v2 digest, independent
   listener receipt, internal-ACTIVE and broker-listen receipts, `BrokerReadyReceipt`, final activation
   channel identity, and activation capability digest. It is persisted and completely verified before
   the one-shot final activation send.

Each intent is created descriptor-relatively with exclusive/no-follow/close-on-exec custody, mode
`0400`; its file and directory are fsynced, reopened, and completely verified. A terminal record names
the stage and its closed outcome. Neither stage infers the other from record absence.

Absence is meaningful only if the independently pinned directory and prior generation record verify
and the inventory is exact. Unknown members, replacement, truncation, drift, inconsistent readback,
or I/O error mean uncertainty. Recovery is stage-specific and conservative:

- proved absence of bootstrap-release intent: bootstrap was not authorized; final activation must be
  absent; retire the exact held/created generation without claiming bootstrap ran;
- bootstrap-release intent without a verified terminal bootstrap outcome: bootstrap may have run;
  never retry; retire or quarantine while retaining cleanup authority;
- verified terminal bootstrap failure with proved zero delivery: final activation must be absent;
  retire without claiming readiness or activation;
- verified bootstrap success but proved absence of final activation intent: bootstrap ran, but final
  activation was not authorized; do not infer activation; retire the released generation;
- final activation intent without a verified terminal activation outcome: activation may have been
  sent; never retry; keep the broker processing gate closed and retire conservatively;
- complete activation send with missing/failed final authority receipt: possibly active; gate closed;
  revoke route/grant and retire;
- durable activation OPEN plus interrupted run: treat the route as exposed, revoke and retire;
- identity/receipt mismatch or an undiscoverable generation at either stage: quarantine for explicit
  recovery.

In particular, absence of the final activation intent never implies bootstrap release did not run;
the verified bootstrap-stage records decide that fact.

Journal removal occurs only after exact relay removal, broker/listener/client retirement, route/grant
revocation, lease settlement, and a fsynced terminal generation record. Absence after cleanup is not
historical proof.

## Required event order

```text
trusted_preflight
< prepared_create_verified
< held_process_started_and_identity_verified
< reciprocal_authorities_bound
< endpoint_bound_nonlistening
< endpoint_nonlistening_verified
< bootstrap_release_intent_durable
< bootstrap_release_once
< strict_v2_and_listener_verified
< internal_active_publication_durable
< endpoint_rechecked_nonlistening
< broker_listen_called
< broker_listen_verified_and_durable
< broker_one_shot_loop_installed
< broker_activation_wait_boundary
< broker_ready_verified
< activation_intent_durable
< activation_lock_acquired
< activation_committing
< activation_send_attempt
< activation_send_classified
< activation_open_or_uncertain_or_terminal
< activation_condition_notified
< activation_lock_released
< listener_readability_observed    # OPEN only
< activation_open_rechecked        # OPEN only
< broker_accept_called             # OPEN plus actual readability only
< broker_protocol_bytes_consumed   # OPEN only
```

Relay receipt/connect may occur between the send attempt and classification. Tests never assert it
happens after sender return. They assert broker accept and protocol processing happen strictly after
`ACTIVATION_OPEN`.

## Mandatory tests and evidence

The future implementation needs focused old-red/new-green evidence and deterministic interleavings:

1. Every excluded request shape produces zero setup effects and the defensive pre-create check also
   fails closed.
2. Exact argv/environment/source closure survives hostile cwd, Python/site, proxy, and import inputs.
3. Reciprocal identity controls reject swapped, copied, wildcard, uid-only, stale-incarnation,
   mapping-gap/overlap/drift, replacement, and first-peer-learning cases before bytes/FDs are consumed.
4. Endpoint is absent until immutable bind, then bound non-listening through bootstrap release with
   exact receipt and MCS label. Tests pin the distinct listener-FD socket identity and pathname VFS
   device/inode, prove their reviewed association without equality, and reject every preexisting name,
   symlink, rename exchange, ancestor replacement, mount alias, association mismatch, early listen,
   path substitution, and label drift. Cleanup retains the parent dirfd plus a no-other-writer boundary
   through final pathname-VFS comparison and unlink; it quarantines on every drift/ambiguity case.
5. V1, relay-only listener evidence, stale/duplicate/malformed v2, wrong domains/fields/MACs, TCP
   readiness probes, and an unisolated prepared pod all fail.
6. BROKER_READY receipt mismatch, loop delay/failure/death/replacement, listener drift, accepted or
   handler count drift, and cancellation prevent the activation attempt.
7. A fake receiver obtains the full capability and queues a connection before the sender returns.
   While the return is held, state is `ACTIVATION_COMMITTING` and accept/handler/protocol-byte counts
   remain zero. Complete classification opens first; partial/unknown never opens. A separate delayed
   normal-relay positive control opens activation before any peer is readable, proves the loop waits
   under deadline/cancellation without accepting, then makes the listener readable and completes one
   successful accept/handler path.
8. Definitive zero, partial, unknown, writer exception, complete-send plus failed final authority
   recheck, cancellation at every edge, and crash at every intent/attempt/classification/open boundary
   exercise the closed recovery matrix without retry. Every exit from committing notifies the shared
   condition under lock; failure wakes close/unregister the listener and bounded cleanup runs outside
   the lock.
9. An unauthorized prequeued peer is the sole post-open accept, fails its activation proof, and does
   not yield a second chance to the valid relay.
10. OPEN condition wake without listener readability, delayed readability, spurious readiness, and
    `EAGAIN` do not claim a peer, close the listener, dispatch a handler, or busy-loop. The loop rechecks
    incarnation/OPEN under the shared lock and holds it through the one nonblocking accept; only an
    actual accepted FD spends the one-shot claim, and no second peer is accepted. Fault tests inject
    `EINTR`, `ECONNABORTED`, `EPROTO`, and representative other errors and require terminal close, no
    dispatch, and no retry unless a later exact characterization is separately approved.
11. Worker handoff mutation covers tuple, valid port/address, cookie, FD count/type/protocol/listening,
    proof, lease, owner, generation, epoch, and frame/ancillary closure.
12. Success proves exact synthetic request/response, unchanged original worker identity, submission,
    settlement, and verified terminal cleanup. Every fault injection closes owned FDs and denies lease
    release for uncertain outcomes.
13. Existing non-strict OpenAI and closed Google discovery behavior remains unchanged.

Before implementation: obtain exact Security and General design review from both required independent
reviewers. Then perform physical identity/custody/listener-isolation/descriptor-bind characterization;
implement the main-owned prepared strict lifecycle; implement the provider-local closed runtime/latch;
obtain distinct adversarial code review; run focused controls, real-Podman security tests, applicable
parallel tests, pinned quality/Sonar, exact-head external reviews, hosted CI, and an exact composed
preboot review before any synthetic physical qualification.

## Stop conditions

Stop and return to design review for any of the following:

- setup effects for an excluded shape or fallback from a refused strict request;
- provider endpoint existence before identity binding, or listen before internal ACTIVE;
- pathname-only bind claimed as descriptor-safe, or `O_NOFOLLOW` claimed to govern `bind()`;
- preexisting endpoint name, symlink/rename/ancestor replacement, mount alias, listener-FD socket inode
  equated with pathname VFS device/inode, missing association proof, parent-dirfd release before
  cleanup, no writer-exclusion boundary across final pathname check/unlink, basename-only cleanup,
  unlink of an unverified pathname VFS object, or cleanup drift handled by deletion instead of
  quarantine;
- wrong/unverified SELinux socket label;
- guessed, uid-only, TOFU, mirrored, learned, or rebindable peer identity;
- relay-only listener evidence, readiness v1, or any TCP readiness probe;
- activation send before exact BROKER_READY, or a loop installed after send;
- readiness wait while holding a lock the loop needs to publish readiness;
- broker poll, accept, protocol read, or FD consumption before `ACTIVATION_OPEN`, or OPEN wake treated
  as listener readability/peer claim;
- final OPEN/incarnation/listener recheck and nonblocking accept not covered by one shared-lock hold,
  or `EINTR`/`ECONNABORTED`/`EPROTO`/uncharacterized accept errors retried or dispatched;
- separate/unshared writer and loop locks, blocking send, more than one send, or retry;
- partial/unknown delivery treated inactive, or complete send plus failed final recheck treated safe;
- exact connection chronology claimed, or a first peer skipped for a second;
- route authority revocation that also discards cleanup/recovery authority;
- mounted journal, unproved absence, or uncertain cleanup treated as success;
- relative interpreter, inherited environment, mutable/unclosed source, dynamic import, or credential/
  provider mount;
- live credential/request, public launcher, registry, shared caller, proof-cutover, discovery,
  unprepared, mixed, multi-slot, or UI scope expansion.

## Non-claims

This candidate does not implement or qualify held start, identity binding, endpoint custody, strict
readiness, activation, a broker or relay, a listener observer, a bootstrap channel, Podman/conmon,
SELinux behavior, a guest, credentials, Google/Gemini traffic, live inference, normal launcher,
provider registry, stock OpenCode, tools, UI, final composed source, or Human review. Each remains
open until its separately required implementation and evidence gates pass.

## Review lineage

This standalone R4 candidate consolidates the following reviewed design lineage without relying on
workstation paths. It succeeds the first public candidate at SHA-256
`be6c1393795e5b2b7b3d41d39e6480d14c02a88ab4620fde017bb0a94b90bdf0`, R2 at SHA-256
`d2f2659b5f11f4411ce7dd7c342c49e9d6bbf63603a29c0b379aa3bbb8d82850`, and R3 at SHA-256
`534c7765311bbab5c13071f81153ed9534ce0b99948c13cae342269dccf61ef7`:

- shared startup-binding review R1, SHA-256
  `1cc1e7a260245f125b7e69245815074f6061a10eb346675068d4dc553b8a12e0`;
- shared startup-binding review R2, SHA-256
  `933ef22dad7f0db7c473a8cb1bfd3d9a9621185bca6c9b233030f944e3f4c844`;
- provider-local R4B, SHA-256
  `bec31ea90e67e41a49651e6055a5da396bda27461b2f71a54c56c748704454ad`;
- provider-local R5B, SHA-256
  `0cff2f8127fa1df7fc13e5d98754a175ab496d08e406f994f594f1540c2e3fc0`;
- provider-local R6B, SHA-256
  `4f6f5a2489814ea403f1c49fd1ad8656d3918f2cd196fe65c7b69dc99b4543c6`;
- provider-local R7B, SHA-256
  `836a1c767532dc75596cc61060df54e6dd9fd6a348021952e6acc4a667c95baf`;
- provider-local R8B, SHA-256
  `bfad82677bc7905f6820467f0dec1b4fe61d60c43ef45d2c6e0b0380fa730a95`;
- provider-local R9B, SHA-256
  `105133c8fd0c4a899a4d9e3aac140f28072c6ddf7c355841625c3ebfa70a1f32`;
- private R10B activation-commit design, SHA-256
  `43a5998eb48a2161b5c6b74670fa3f64c471b09b1aeafc99f54b978108a509a8`.

The private R10B design received Security CLEAR and General CLEAR with no P1/P2 findings. The first
public candidate's source-owner readback identified the two narrow corrections preserved here from
R2: post-OPEN actual-readability/accept semantics, and separate stage-specific bootstrap versus final
activation recovery. A distinct high review also required condition notification for every transition
out of committing and an explicit terminal event-order branch. Its follow-up on R2 required the full
endpoint alias-resistance and identity-pinned cleanup contract preserved here from R3. The R3
source-owner readback required the R4 distinction between listener-FD socket identity and pathname VFS
identity, their reviewed association proof, and writer-excluded final pathname check/unlink. The
distinct high R3 follow-up also required the closed accept-error taxonomy and one shared-lock hold
across final recheck plus nonblocking accept. The inherited nonblocking implementation notes are also
incorporated here: wait on the shared condition rather than a level-triggered listener before OPEN;
use nonblocking accept only after OPEN and actual readability;
keep a separately named fsynced final activation intent plus transient attempt/outcome under the short
lock; classify complete send followed by failed final authority recheck as uncertain; perform bounded
cleanup outside the lock; verify atomic exact-MCS socket labeling; omit workstation paths; and pin the
exact reviewed design digest into any later physical characterization package. This candidate contains
changed bytes and therefore requires its own exact review before it can serve as a repository design
pin.
