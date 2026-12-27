# I4f Gate 1 · One synthetic text turn through the public Full launcher

Parent [I4f offline stock tool proof](../../../prd_i4f.md#offline-stock-tool-proof) ·
[I4fa first inference](../../../prd_i4fa.md#first-inference-and-model-switches) ·
[I3a worker credential isolation](../../../prd_i3a.md)

Review base is main at `ddb54bde1fcb23ffb6bfbcaedbc57edf328edb12`. Security and
general design re-review are pending.

See the [current-main implementation supplement](IMPLEMENTATION_GATE1.md) for
the #125/#133 reconciliation and review order, and the
[split guest controller proposal](../stock-text-envelope/SEALED_CONTROLLER_GATE1.md)
for the prerequisite stock envelope measurement.

Use bare `oc-sandbox`, the normal attended launch, and pinned stock OpenCode Full
in a disposable job on a sealed rootless Podman guest with SELinux enforcing. A single
trusted TOML declares a synthetic named OpenAI Responses subscription and a second
instance with an overlapping model. The trusted workstation fixture harness approves one exact route and the
fresh prompt `Reply with exactly: ok` outside the public CLI. Only the selected row
receives an executable
relay, bearer and grant. Require exact visible `ok` and zero tools. This predecessor
qualifies that launch, original worker transport and delivery contract for the next
stock tool gate. Its adapter and transport dependencies are private to the measured
guest source. The public CLI, default registry and live credentials stay out of fixture
activation. Use disjoint scratch state, no real provider stores or shared `oc-home`,
no sidecars or published ports, and deny worker and relay provider egress.

## Dependency order

1. Review this design against the named main revision and the exact prerequisite
   interfaces. [#125](https://github.com/gorban/opencode-sandbox/pull/125) owns verified
   fresh-pod rollback. [#133](https://github.com/gorban/opencode-sandbox/pull/133)
   owns the private prepared-route seam and authenticated original descriptor fixture.
   Confirm after both merge that the admission and cleanup seams compose on main.
   Use their actual merged revisions, policies and lock order for implementation.
   Return a material change to authority, transport or ordering to Gate 1.
2. Reconcile and requalify [#121](https://github.com/gorban/opencode-sandbox/pull/121)
   independently against current main. Its cumulative stock wire fixture base
   [#107](https://github.com/gorban/opencode-sandbox/pull/107) is merged. #121 owns
   durable tool handoff fixture evidence. Text admission does not consume that
   fixture's handoff journal or require #121 to merge first.
3. After the text predecessor and #121 have landed, reconcile the stock tool Gate 1
   walkthrough against both merged revisions. Record this predecessor's sealed proof
   before implementing the separate stock Full patch and continuation. That slice
   can reuse the proven launch and physical write boundary.

## Sealed composition and attended preflight

The public command still runs the verified `oc-sandbox` → `oc-openai-session.py` →
`oc_openai/session_admission.py` owner. The sealed launcher's measured source
requires managed sealed admission before Bash's ordinary mode detection, default
mode selection, directory creation or setup. Bind and verify the entry source,
owner source, composition and image manifest against the trusted guest measurement
before entering that source. In the sealed shell entry, verify the mandatory result
and require sealed managed preflight on bare invocation even when neither ordinary
provider marker exists. A missing or invalid mandatory input or owner acknowledgment
terminates the invocation. An ordinary launcher substituted at the entry path fails
the source measurement. No marker, TOML presence, environment variable, extra CLI
option or request from the worker selects or disables the sealed path.

Compose the synthetic registry, exact trusted TOML loader, synthetic credential
source, fake-peer dialer and route factory at the verified owner entry before any
ordinary adapter import or lookup. Pass the inert placement inputs explicitly
through guarded creation and the authority dependencies only to the post-guard
activation path. The ordinary installed source has no fixture binding. The sealed
candidate has an owner-only, read-only composition in the verified disposable guest.
Missing, malformed, altered or partial composition or TOML, an unreachable peer
at preflight, or execution outside the verified seal refuses before setup,
selection or attach. There is no live store, registry, backend, proxy or redirect
fallback. Keep the credential out of shell setup messages and the fixture manifest.

The owner reads one no-follow trusted TOML snapshot and renders the exact model,
instance, subscription billing policy, placement, exposure and one-text-turn scope on
its trusted foreground surface. Before setup effects, the owner verifies the fixture harness's attended authorization
for this foreground launch and binds the snapshot digest. The bare CLI consumes
that scoped fixture authorization without a trial or per-turn confirmation prompt.
Preflight returns an acknowledged launch plan identifying
the isolated topology to the existing shell owner over the verified admission channel.
Pass the actual prepared IDs back through that channel. Bind the plan, verified
worker and relay identities and lease before giving stock OpenCode one hardened row.
Keep inference closed until the entire binding verifies. Tools, plugins, MCP and
snapshots are disabled. A narrow worker bearer establishes request identity. Model
discovery uses the trusted workstation TOML and selection surface only. Stock
OpenCode receives one configured model row and uses that static row without worker
model-list traffic. The sibling stays in workstation discovery without a relay,
bearer or grant. If the pinned stock binary requires a worker model-list endpoint
or startup response, stop qualification and return that choice to Gate 1.

Run the fake peer independently under fixture control on the trusted side, outside
the job namespace. Use a fixed local TLS endpoint with an exact expected peer name
and pinned certificate identity in the sealed dialer. Complete peer authentication
before serializing any credential-bearing application write. No cleartext fallback,
ambient trust, arbitrary endpoints, connection reuse across attempts or redirection
are allowed. Retain authenticated connection identity throughout submission and
terminal validation and close it on drift. The independent peer witnesses upstream
application bytes, terminal identity and usage for the authorized synthetic turn.

## Bare launcher topology and custody

The current bare command and #125 prepare Chromium in the worker pod and use
`pasta:--host-lo-to-ns-lo`. For the admitted fixture, branch on the verified launch
plan before desktop prerequisites, sidecar images, volumes, inherited sidecars,
port reconciliation or pod creation. Carry the explicit sidecar-free topology
through the guarded creation schema and membership validation. Keep the trusted
workstation authorization check, shell setup barriers, guarded create response
and stock Full attach/exit path. Use a verified fresh disposable pod, private shared loopback
namespace with Podman `--network none`, and only infra, pinned stock worker and the
exact relay. Verify loopback availability, effective routes, absence of non-loopback
interfaces, port publishing and forwarded host loopback, and lack of privileges to
join or configure other namespaces. Refuse an existing pod, an unexpected member,
required sidecar or unavailable isolation. Do not build, create, start or inherit
Chromium, Postgres or DinD, shared `oc-home` or their mounts and sockets. Exclude
bridge spool setup, bridge staging and installation, unit activation and host editor
preflight from the verified branch. Before any worker-writable tree is exposed,
verify the sealed guest has no existing bridge process, active or activatable
service, path or timer, or other host-side dispatcher that can read or act on that
tree. Verify no bridge staging, inbox or dispatch socket is reachable from the job.
Refuse if that exclusion cannot be verified. No helper invokes the worker in place
of the ordinary attach.

The worker's home, XDG directories and workspace belong to this fresh generation.
Create them empty under custody, then place only the measured stock configuration
and job inputs. Neither shared `oc-home` nor the managed per-instance
`OPENAI_HOMEVOL` is eligible. A same-instance retained provider home, including one
under an older launch, triggers refusal before any resource or attach effects.
Never adopt, mount or delete it by name as part of sealed admission. Pin separate
worker and relay allowlists and verify their effective mounts and backing identities,
environment, inherited descriptors, sockets, devices and privileges before the
first untrusted process and again before readiness. Hold the entrypoint behind a
trusted bootstrap gate if inspecting effective runtime state requires a running
container. Failed inspection keeps the entrypoint closed. Allow only the measured image,
generation-owned stores, approved read-only inputs and required job loopback for
the worker. The relay alone receives the exact control socket and only its measured
inputs and runtime necessities. Include generated runtime mounts in the inventory
and refuse any unexplained path or inherited state. In particular, exclude host
homes, provider histories, workstation credential or agent sockets, native provider
login state, and unrelated host devices. A job-owned marker remains readable.

Extend the verified branch in `oc_openai/session_broker.py`. Verify the relay image,
command, control socket mount inode, effective process and mount labels, and worker
exclusion from the mount. Pin the relay lifetime, listener namespace, exact pod
membership and admitted incarnation. In `oc_providers/worker_handoff.py` authenticate
the trusted Unix control peer using verified peer credentials and the live pinned
process, and receive exactly the original connected worker TCP descriptor. Verify
the expected connected socket and local listener identity against the transfer and
current pod record. The relay relinquishes its sole writable copy and the workstation
takes exclusive ownership. Pod loopback establishes job reachability. Every process
in that job remains untrusted and the address cannot identify an individual TCP
process. Recheck identity before accepting a transfer and before physical writes.
Refuse stale transfer identities, dead pinned lifetimes and cross-job descriptors.

Extend the #125 lifecycle receipt through attached execution and teardown. Creation
success acknowledges the exact created identities and permits attach while durable
custody stays active. Reserve the instance with a per-launch generation under the
existing lifecycle barrier before setup. Publish and verify durable creation intent
with the generation and role before each resource create, then record full IDs and
provenance as resources appear. If creation may have run but its result is missing,
recover only with equivalent verified ownership evidence or retain a hold. Transfer
cleanup custody to the verified owner with a durable transition before `CREATED`.
After the [sealed acknowledgment](IMPLEMENTATION_GATE1.md#bounded-post-create-release),
the shell releases and waits for its worktree and lifecycle helpers in that
order, then acknowledges release. The owner exits its lifecycle scope and
verifies the shell helper exits before accepting the release.
The live receipt prevents same-instance reuse throughout this gap and attached
execution. Only then does the owner revalidate the receipt, configuration, foreground
and pinned identities, construct and activate the grant, commit readiness under
authority and attach. On normal exit, decline, attach failure, cancellation or
disconnect after activation, fence retirement first and then reacquire the lifecycle
barrier to remove only verified generation-owned resources.

On owner or launcher KILL, the next invocation takes the #125 recovery gate before
setup or reuse. Under the lifecycle barrier prove quiescence of the prior launcher,
supervisor, host dispatch owner and delegated processes that can mutate resources
or journal state, including any journal helper. Bind process identity to the receipt
and rule out PID reuse. A process still capable of host mutation or an uncertain
identity leaves a hold. A surviving worker, relay or infra container is instead a
generation-owned recovery target. After proving host-side quiescence and validating
durable ownership, recovery may stop and remove those exact live IDs. If resource
identity or ownership cannot be verified, preserve the #125 hold and forbid adoption
or deletion by name. Launch, setup-only, named teardown and global teardown check
receipts under the applicable lifecycle barrier before effects. Refuse operations
that intersect an active, establishing or uncertain receipt. Recovery of the exact
receipt is the only path to resolve the hold, and global teardown checks all affected
instances before its first mutation.

Keep the lifecycle receipt and attempt journal in a pinned owner-only recovery
directory separate from broker scratch, with no worker or relay mount. Generic
scratch cleanup may remove disposable config and sockets after closure. It cannot
unlink receipts, held claims or failed/uncertain settlement and submission evidence.
Release the live custody receipt only after verified teardown and durable cleanup
readback. Persist held evidence after cleanup for review, and keep admission closed
if an unresolved custody hold remains. A new admitted launch always requires a
fresh authorization from the attended synthetic fixture harness and spends a
new one-use grant. Recovery never recreates
a grant or replays a send.

## Placement before authority

The reviewed #133 seam currently calls its factory, grant digest check, broker
projection, slot reference acquisition and guarded failure retirement inside the
creation scope. Those calls can take the grant mutex. The sealed path must split
that seam. Keep existing #133 callers on their reviewed path and return a material
interface or ordering change to Gate 1 when reconciling the actual merged revision.

Under lifecycle, accept a distinct inert placement value containing only the
immutable projected row, topology, source/config/selection digests and generation.
It has no grant, mutex, slot, lease, credential, or callable authority hooks. Use
its static row to write the measured config and verify placement. Guarded preparation
may create the quarantined pod, relay, worker and control plumbing and verify those
identities. It cannot run stock OpenCode, consume a transfer, open a provider slot,
or publish a usable listener/bearer. Before `CREATED`, use only lifecycle-custody
rollback on failure. There is no authority object to retire and a failed rollback
keeps the receipt held. After `CREATED`, a missing release acknowledgment leaves
readiness closed and the durable receipt recoverable through #125. With all
three lock scopes verified closed, revalidate the inert value and custody,
then construct authority, open the one provider slot and publish readiness.
Post-guard activation failure
retires any constructed authority outside lifecycle, then requests custody teardown.
No code path, including cancellation or guarded error/finally, acquires one lock
under the other.

## Exact stock envelope

Read one HTTP request on the original descriptor with strict framing, a monotonic
deadline and fixed byte limits. Reuse provider-specific parsing and projection in
`oc_openai/session_protocol.py` only after the exact fixture envelope check. The
old relay reader truncates over-read bytes and cannot supply that check. Reject
ambiguous or unsupported framing, repeated or conflicting lengths, premature EOF,
over-limit headers or body, or any extra bytes already read or visibly queued at
a defined preclaim check. Process at most one request on each descriptor, close it
after the first response or refusal, and use `Connection: close` where a response
is authorized.

Before implementation pin a canonical envelope from the stock binary and its
empty, measured workspace, config, project and global settings. Record the
binary/image/config hashes, method/path, required and allowed headers, exact
reviewed title/startup and first-user JSON templates and permissible value patterns
for incidental generated metadata. Parse strict JSON with unique keys. Accept only
the selected model and one exact user message on an empty history. Instructions
must be absent or byte-for-byte the reviewed synthetic template, with one exact
choice per measured request shape. Pin any required streaming, generation, storage
and reasoning flags to their measured values and reject other options. Reject tool
declarations, history, continuations, file/context content and unexpected fields.
The projector builds the reviewed upstream envelope from constants and the accepted
user text. It never forwards caller-selected instructions, knobs or incidental
metadata. Bind the digest of exact input bytes and the exact projected application
bytes to the claim. The independent fake peer must check the full received envelope
against the reviewed allowlist, including instructions and metadata, with redacted
byte counts and digests as evidence.

A measured local title and an authorized, fixed, non-reflective local refusal are
separate response classes with no upstream claim or usage. Both require a current
binding and the same stop checks and physical worker-send fence as a settled success.
Suppress them after committed retirement, settlement failure or uncertainty, and
for unbound descriptors. An error after a claim may close silently. Any inference
success requires verified durable settlement before headers.

## Authority, physical writes and durable evidence

Extend the first-write boundary in #133's
`oc_providers/prepared_route.py` (`PreparedRouteGrant.dispatch_once`) to cover
the exact attempt through terminal settlement and worker delivery. For this
sealed synthetic slice use one workstation owner and one per-launch authority mutex. The fixture owns the only synthetic registration, credential
generation, lease and exposure state. Capture the immutable source/config snapshot,
placement, selection epoch, billing and foreground identity at admission. Bind the
verified worker and relay incarnations, peer connection, original descriptor and
request/projection digests at claim. Configuration, lease and exposure invalidations,
including disconnect, generation or selection change, expiry and owner loss, go
through the same authority transaction. A changed input retires the launch. Live
exposure receipt and lease stores do not participate. The shell lifecycle barrier
owns setup and recovery only. Neither lock may be acquired under the other.
The owner latches stop and commits retirement under authority before releasing
lease or calling teardown under lifecycle custody. Admission keeps the grant
closed during creation and publishes readiness only after capture of the verified
resource identities. Competing lifecycle operations check the active receipt under
their own lock and refuse. Watchers only latch stop or request retirement. Every
authority transaction also checks monotonic expiry, current foreground and pinned
lifetimes directly. Fixture config and its containing source are immutable during
the launch. The sealed negative controls submit invalidation through the same
authority owner and prove any unexpected integrity loss stops the launch.

Keep polling, framing, TLS authentication, response parsing and subprocess
operations outside the mutex. Under it, write bounded slices with a nonblocking
physical socket submission and no hidden transport flush, retry or background
write. Prepare transport bytes outside the mutex and keep its authorization through
each actual ciphertext submission. Would-block releases the mutex. Retry only
after readiness and a fresh fenced check. No callback reacquires the authority
mutex or enters lifecycle or live store locking. A signal or loss watcher latches
stop before every bounded send and at wakeup from durable I/O. At most an already
checked syscall can race the latch. A physical prefix can reach the peer later.
Committed retirement prevents all later upstream and worker submissions.

The launch-scoped journal uses a pinned no-follow directory, owner-only bounded
regular records and unique identities per generation and transition. For each
transition, write a same-directory private temporary file of bounded size, fsync
the file, publish with no replacement, fsync the directory and reopen via the
pinned directory to verify file identity, exact bytes and the previous record
binding. Use an isolated file-only helper for bounded waits, including fsync and
readback. It owns no sockets, authority or cleanup capability. The authority owner
retains the mutex through publication/readback when the transition requires a fence.
Enforce a declared monotonic deadline of one second per journal transaction and 30 seconds from the first
accepted descriptor for the turn. Limit records and physical send slices to 4 KiB.
The turn deadline includes parsing and readiness waits. Check stop and expiry
after every publication/readback before accepting the outcome. Never join a
stalled helper while holding authority or a lifecycle lock.
On timeout, stop, mark the attempt spent, fence all writes and quarantine the
generation and journal path. Any late publication is private uncertain evidence
and cannot reactivate the grant. Recovery keeps the hold until helper death and
journal state are verified. A missing, partial, contradictory or unreadable
record leaves a hold. A failed claim readback allows no upstream submission.
A settlement failure allows no worker response bytes.

```text
preflight and attach:
    require the measured sealed shell entry before ordinary mode detection
    verify the composition and trusted fixture authorization for the exact text scope
    under lifecycle, use inert placement to create verified isolated resources
    on pre-CREATED failure, roll back with custody and no authority object
    retain custody across CREATED and verify worktree and both lifecycle scopes are released
    revalidate identities, create and activate authority, publish readiness, then attach

on one verified original descriptor:
    authenticate the relay transfer, worker bearer and exact stock envelope
    enforce the preclaim framing boundary and handle eligible local-only writes
    authenticate the independently run fake peer before any credential-bearing write
    under authority, revalidate and consume the one-use slot
    durably publish and read back the possibly-sent claim
    recheck stop and binding and perform the first physical upstream submission
    after each later readiness wait, repeat the fenced check and bounded submission

on complete upstream outcome:
    validate peer connection, terminal identity, bounded usage, exact ok and EOF
    reject malformed, incomplete or tool-bearing outcomes
    buffer the complete bounded response including headers and terminator
    under authority, durably publish and read back the exact settlement
    for each worker write, recheck stop, binding and settlement under authority
    hold authority through the final physical slice and durable submission readback
    close the descriptor and leave the grant spent

on any stop or exit:
    latch stop, commit retirement under authority and cancel streams
    preserve any held or ambiguous evidence under owner-only recovery custody
    retire verified generation-owned resources under the lifecycle barrier

on recovery after owner or launcher loss:
    take the #125 recovery gate before any setup or reuse
    prove prior host mutation and journal writers are quiescent
    stop and remove exact verified generation-owned containers even if still live
    retain holds and evidence if either proof fails
```

Successful full submission records kernel acceptance. The stock export and visible
response independently establish client processing. If publication or readback
fails after the last syscall, the peer may already have a complete response.
Keep the attempt retired and uncertain. A stop latched during final readback
retires the launch and preserves the verified byte record, even if the socket
accepted the complete response. The synthetic adapter owns provider
protocol and terminal usage validation. Terminal text and usage cannot grant new
authority.

## Exact-candidate acceptance

| Case | Required observation |
| --- | --- |
| Bare Full positive | Run bare `oc-sandbox` through actual preflight, shell setup, guarded create, stock attach and normal exit. Authorize this run through the trusted fixture harness and observe the bare command proceeds without a CLI confirmation prompt. Observe one admitted row, visible exact `ok`, and a stock export with zero tool parts. Witness one claim, one first credential-bearing physical submission, one complete inference request, exact settlement and full worker response submission. The sibling has zero relays, bearers, claims and sends. Distinguish local title, discovery and setup from inference. |
| Topology and capability custody | Inventory Podman calls, containers, volumes, network namespaces, interfaces, routes and host bindings. No sidecar builds, starts or preparation, shared home, publish or host-loopback forwarding. The verified in-job original socket succeeds. Host, external network and other jobs cannot reach it, even with the genuine current bearer. Try a reused bearer in a later launch. The worker reads a job-owned marker in the fresh workspace. Worker and relay cannot read the known-present credential sentinel via mounts, environment, arguments or inherited descriptors, and cannot reach external provider or fake-peer endpoints. |
| Host bridge exclusion | Independently trace spool/stage preparation, unit writes or activation, bridge reads and host editor dispatch. Observe zero on the sealed success path. Have the worker write a benign marker to a mock inbox and invoke an instrumented bridge command. Observe zero host reads, dispatches and editor starts. Present an existing bridge reachable from the proposed worker tree and verify refusal before exposing the tree. |
| Worker state isolation | Inventory effective mounts and source IDs, environment, descriptors, sockets and devices separately for worker and relay. Seed a same-instance retained provider home with synthetic login and startup markers and verify refusal without mounting, reading or deleting it. Refuse unexpected effective entries. In the clean positive control, the intended job data remains readable and neither provider-home marker is visible. |
| Mandatory sealed entry | Independently remove, alter or partially supply the TOML and source composition, and substitute the ordinary source at the measured entry path. Include the case with both ordinary provider markers absent and the case with instrumented ordinary stores present. Run the bare command with the peer unreachable and outside the guest seal. Observe refusal and zero ordinary-mode entries, default/store resolution, setup/bridge effects, Podman creates and stock attaches. |
| Verified peer and composition | An exact sealed candidate authenticates the independent fake TLS peer and sends synthetic credential bytes only from the authorized host writer. The same endpoint presenting a wrong peer identity gets zero credential-bearing bytes and no inference. Wrong relay control-peer credentials, dead pinned lifetime and stale or substituted descriptors are refused before claims. Run the exact in-job relay path as a positive control. |
| Closed authority and exact content | Before approval, after decline, for a wrong model, job, route or incarnation and for a stale epoch, witness zero claims and upstream submissions. Use the actual canonical startup and turn envelopes. Keep the right user prompt and change the instructions, then separately vary a knob and add context. All are refused before claim and upstream send. The fake peer independently verifies the complete approved upstream body and absence of injected content. |
| Placement and readiness ordering | Trace the shell worktree and lifecycle helpers, owner lifecycle scope, authority mutex, provider-slot opens and listener/bearer publication. Until all three releases verify, require zero authority objects, acquisitions, grants, usable listeners and slots. Inject failure before and during `CREATED`, withhold the release acknowledgment, and independently hold the worktree helper alive. Verify guarded rollback or a retained receipt and zero activation. After release, fail identity revalidation and fail activation after grant creation. Verify retirement before reacquiring lifecycle. |
| Workstation model discovery | Resolve both overlapping models on the trusted surface. Prove one static row reaches the pinned stock worker and trace zero worker model-list and discovery traffic in the positive case, before and after the turn. A model-list request receives no catalog and creates no claim, usage or upstream submission. |
| Framing and one-use claim | Accept the exact permitted header/body size boundary and reject one byte over it, premature EOF and conflicting lengths. Queue two eligible requests before parsing and refuse before claim. Send a second request after the preclaim check and verify it never triggers parsing or submission. Race two eligible descriptors and observe at most one claim. |
| Output, local writes and durable evidence | For malformed, incomplete or tool-bearing output, verify zero tools, zero success bytes and a held claim. Fail write, fsync, publish and exact readback at claim and settlement. Stall durable I/O beyond its deadline and release the helper late. Confirm zero new sends, bounded logical retirement and quarantined evidence. Fail final submission publication after full worker bytes and retain uncertainty without rearming. Demonstrate the title and fixed refusal are local-only and both are suppressed after a committed stop or settlement/readback failure. |
| Physical writes and invalidation order | Exercise both orders for exposure, lease, config, generation, foreground and lifecycle invalidation against first and later upstream slices, worker headers, body and terminator, and final durable worker submission. Include local-only writes. Force partial acceptance, would-block then revocation before retry, and pending signal between last check and a bounded syscall. Count physical submissions independently of peer parse counts and verify zero bytes submitted after committed retirement. |
| Attached exit and recovery | Exercise clean exit and same-instance fresh relaunch, failed attach, cancellation after `CREATED`, and launcher and owner KILL while verified worker and relay containers remain alive. With a prior host mutation process or journal helper still live, uncertain, or replaced at a reused PID, verify no recovery mutation or new admission. After host-side quiescence, recover the exact live generation-owned IDs through #125. Try concurrent relaunch, setup-only, named teardown and global teardown against active and uncertain receipts, including global refusal before touching other instances. Induce ambiguous ownership and cleanup plus uncertain upstream or final worker submission. Generic scratch cleanup and restart preserve receipts and evidence, refuse reuse while uncertain and never replay a send. |

Report base, source and tree hashes, pinned stock templates, binary and images, actual
topology, redacted writer ordering and byte counts, independently observed peer
traffic, original-worker bytes and owned-resource teardown. Record focused fake
transport and race tests, locked quality, Bash syntax and diff checks. Run security
and parallel checks with real Podman for the implementation because it changes relay
and pod lifecycle. Repeat the exact Full case in the sealed enforcing guest. Get
security and general design review before coding, and both exact-candidate
implementation reviews before merge. Human review stays open.

## Path to the configured picker

The synthetic one-turn proof above can qualify the launch and transport for a later
stock tool gate. Widen synthetic catalog acceptance to GPT, Claude and Gemini in
fresh Full and Mini launches from one trusted TOML, including overlapping model
names, stable scoped IDs, model-first labels and visible billing. No live provider
or placement is released until the exact holder and text route qualify, and its use
needs a current operator standing approval. Production policy publication, broker
accounting, and Phase 1 replacement need their own security and general design
review before implementation. Same-session switching has a separate gate.

### Ordinary launch and subscription use

Use the [I4d standing subscription policy](../../../prd_i4d.md#default-multi-provider-launch-and---mini-ui-mode)
and [I4fa protected approval transaction](../../../prd_i4fa.md#standing-approval-for-named-subscription-profiles)
for initial, bare/default, named and replacement launches. At workstation setup the
operator connects and explicitly publishes approval for the effective config revision,
stable instance identity, verified account and credential lineage, exact models and
placement, and the applicable billing and exposure scope. TOML, CLI and environment
inputs can only narrow an existing approval. Effective revision evidence must survive
config restoration or replacement. Serialize durable publication and revocation with
launch admission and the first-write fence. An ambiguous race, lost acknowledgment
or uncertain readback blocks affected admission and sends until protected reconciliation.
A recreated instance, a different connected account, stale credential lineage or
restored config bytes at the wrong revision cannot reuse the old approval.

Before publication, disclose actual known subscription billing behavior or require
explicit acceptance of unknown credit or overage risk. Subscriptions can consume
credits or incur overage on the subscribed route itself. Disclose the absence of a
verified upstream monetary cap where applicable and the risk of native retries
multiplying upstream spend. At each first handoff verify the billing state against
the current approval. Stale or missing evidence, including a cached no-credit
observation that cannot be verified or enforced at dispatch, means unknown billing.
Deny the handoff unless the current approval explicitly covers that unresolved risk.
An observed change retires the approval even with the same config, account and
credential. The [I4fa broker bounds](../../../prd_i4fa.md#subscription-request-and-usage-bounds)
govern durable reservation before handoff, bounded dispatch and verified usage
settlement. Apply the billing check and reservation before every upstream quota
refresh, reset-elapsed canary and M1 subscription dispatch, including paths that
have no `PaidFallbackGrant`. Quota eligibility cannot authorize a subscription
handoff by itself. Refuse when the broker cannot enforce the approved local limits. An
uncertain submission or usage leaves a durable hold that survives restart and
policy changes and requires independent evidence for recovery. No automatic paid
fallback. Paid API-key use and each fixed live proof need separate explicit
authorization.

The stock picker can request selection within the launch's admission scope. The
trusted owner resolves the model and rechecks policy, binding and reservation
under the reviewed fences. Ordinary launch, eligible selection and authorized text
turns proceed without recurring confirmation. Prove zero discovery and startup
inference independently of successful user turns, then send at least two
authorized ordinary text turns. An allowed saved row may preselect but cannot send.
Denial of an alternate saved row and denial of a second eligible send apply to the
fixed one-use proofs.

### Phase 1 replacement

The [#131 stock switch probe](https://github.com/gorban/opencode-sandbox/pull/131)
observed prior transcript material on the newly selected synthetic route even after
a controlled stock restart. Treat the picker event as an untrusted proposal.
Resolve and validate the requested route within the original operator-selected
placement and provider narrowing. Retire the old route under the write fence, stop
in-flight writes and continuations, and resolve or hold the previous turn's
disposition before the replacement can dispatch. Recheck live policy, create a new
launch generation and bind a strictly newer selection epoch. The trusted owner must
attest an empty conversation, including absence of restored session, history,
reasoning and continuation state. Before any upstream write, verify the exact
projected first body carries only fresh authorized user text in the reviewed clean
request shape. If freshness, provenance of the first turn, the old turn's safe
disposition or the original narrowing cannot be established, keep dispatch closed.
Follow the [I4fa first-write and switch checks](../../../prd_i4fa.md#first-inference-and-model-switches).

| Production negative control | Required result |
|---|---|
| Start bare/default or replace without a current approval. Recreate the instance, reconnect a different account, rotate credentials, or restore prior config bytes. | Zero affected relay activation and upstream sends on old authority. Test exact model, placement, billing and exposure mismatches individually. A TOML edit, environment or CLI argument cannot widen scope. |
| Race publication or revocation with admission and first write. Lose an acknowledgment or reintroduce a cached approval after restart. | Deny uncertain state, prevent writes after committed revocation and reconcile only through the protected workstation transaction. |
| Keep config, account and credentials unchanged while no-credit evidence goes stale or missing, or enable credit charging or overage out of band. | Zero handoffs under the prior no-credit approval. Retire approval after an observed billing change. Allow an unresolved billing state only under current explicit acceptance of that unknown risk and within the local bounds. |
| Exercise upstream quota refresh, the first reset-elapsed canary and ordinary M1 subscription dispatch with no `PaidFallbackGrant`. | Stale no-credit approval and unaccepted unknown charging each yield zero submissions. A positive control for each path requires exact current consent and a durable reservation within bounds before handoff. |
| Supply missing consent for known credit use or unknown overage risk, change billing terms, or exhaust the broker's bounds. Simulate native retries, lost usage, contention and restart with a may-have-sent record. | Deny unapproved or over-limit handoff. Count the applicable reserved units, retain uncertain usage, prevent automatic fallback and replay, and release the hold only against independent verified evidence. |
| Trigger title, discovery, automatic first requests and saved-row preselection. Then submit two authorized ordinary turns. | Zero automatic inference and two correctly bound user turns. Under the separate fixed one-use proof require zero dispatch on saved-row substitution and the second-send attempt. |
| Replace after stored history, restore or transplant reasoning/continuation state, or mutate the first body after readiness. Try broader provider scope, different placement and an old epoch after A → B → A. | Zero new provider bytes for each rejected case. A clean replacement preserves original narrowing and exposes only the new authorized text. |
