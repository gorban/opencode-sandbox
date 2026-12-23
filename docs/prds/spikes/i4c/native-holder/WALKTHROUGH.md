# Google Antigravity native holder · Gate 1 walkthrough

Parent [I4c sign-in and Google holder](../../../prd_i4c.md) ·
[I4f rollout](../../../prd_i4f.md) · [I4fa launch contract](../../../prd_i4fa.md)

## Minimum deliverable

Exercise the real pinned Antigravity CLI on the workstation side of an isolated, disposable
SELinux-enforcing guest. One private test driver opens one fresh holder against a synthetic
credential and a local fake upstream. It verifies one native ACP text turn and returns a
sanitized fixture outcome after settlement and retirement. The positive case must show the
same credential lineage from fixture enrollment through the native inference request.

The [offline route walkthrough in PR #134](https://github.com/gorban/opencode-sandbox/pull/134) and
[PR #136](https://github.com/gorban/opencode-sandbox/pull/136) cover a bundled fake ACP child.
Reuse the strict-parser, deadline and custody patterns and keep its fixture dialect private.
This slice adds the real CLI, a private synthetic profile/keyring, and a separate constrained
fake upstream. The public registry continues to classify Google as unqualified. The fixture
uses a private driver and a fresh scratch store, with no public launcher option or real
provider destinations. A separate guest custody case starts inert worker and relay principals
to check access with known-present sentinels. Full public worker/relay integration follows
this gate.

## Build and placement

- Use one exact Linux `agy acp` CLI distribution. The version string and the standalone editor
  ACP pair in `oc_google/native_artifacts.py` do not identify that distribution. Supply a reviewed
  manifest for the vendor source, architecture, raw artifact digests and sizes, actual entry
  point, interpreter/loader and runtime dependency inventory, fixed argv, and hashes of the
  restrictive settings and guest image/policy. Pin source and fixtures separately. Reject a
  missing release artifact or unverified dependency before invoking even `--version`.
- Provision the reviewed artifact outside the fixture run. Open from the trusted manifest
  root without following symlinks, measure source and copy into a fresh launcher-owned
  private stage, then project verified bytes read-only and execute the staged path from the
  pinned mount. Verify the stage identity at launch and exclude writable aliases. Use a fixed
  argv, empty cwd, fresh HOME/XDG dirs and an allowlisted environment. Supply no API key,
  ADC, cloud project, native proxy override, ordinary desktop bus, browser, agent socket,
  provider state, or workspace. Any transport and trust anchors are explicit fixture inputs.
- Reuse the location and retirement ideas in `native_namespace.py` and `native_service.py`
  (fixed supervisor, private namespaces, attested unit invocation/cgroup and pidfd). Keep
  their metadata-only paths and `NativeEnrollmentAcp` separate. Pin the actual native process,
  launcher, namespace and enrollment generation before releasing startup egress. The outer
  guest has no provider credentials, workstation shares or general network egress. Run the
  holder rootless. The operator and host supervisor are trusted, as specified by I4c.

## Continuous guest boundary

Before boot, the trusted host controller pins a closed inventory of boot devices, shares,
network interfaces, passthrough devices and host/guest service channels, including management
and guest-agent channels. Allow only the exact devices and channels required by the reviewed
image and fixture. A host-side policy must prevent attachment, hotplug and channel activation
outside that inventory from before boot through guest destruction. Keep configuration
authority with the controller and deny the fixture access to any management interface that can
change it. Take baseline and final inventories as corroboration. Neither snapshots nor periodic
polling can rule out a transient attachment.

Require the host controller to attest the continuous policy and its enforcement state for the
exact boot identity, guest image/policy digests, launcher and fixture source digests, and fresh
run identifier. Capture that run's deny and policy-health evidence through guest destruction.
Before sealing the provisional result inside the guest, verify the bound record through
retirement of the fixture resources. The host validates the final enforcement record through
guest destruction before releasing the result. A missing or stale record, controller loss or policy drift closes fixture
admission and leaves the run unqualified. Test denied attach-and-detach attempts during the prompt and physical-send
windows, covering shares, devices and service channels. No guest resource may become visible
during a denied operation. Test controller loss and reject evidence from a different boot,
source or run. A fixture lacking a continuously enforceable host configuration cannot qualify
the text turn.

## Synthetic credential lineage

1. Allocate one generation per fixture enrollment. Produce a fresh synthetic subject and
   credentials within the sealed guest *using the exact cache format and credential backend
   of the pinned CLI*. Use the native login cache path against the local fake only if the
   measured build supports the synthetic flow without an external identity. Otherwise use a
   reviewed offline provisioner for the same native representation. Establish the expected
   subject and generation independently of the holder, with a private verifier record. It
   binds the protected profile directory and credential identities, backend type, private
   bus and collection/item identity when applicable, account subject, and the fake upstream's
   expected authorization bytes. Record digests or typed verdicts in exported evidence.
2. Place the cache under that generation's private directory and keep settings separate.
   Where the native backend uses Secret Service, give it a dedicated D-Bus daemon with an
   address inside the namespace and an isolated Secret Service daemon and persistent backing
   store. An I4c control must reopen a synthetic marker after both services restart. Record
   the new daemon identities and prove they serve the same store and item. The real holder
   must exercise its measured credential backend. If this build uses a file cache, prove
   that read and bind the file identity instead. A separate keyring control cannot qualify
   native Secret Service use for that build.
3. Exit the provisioner and close its writer authority before startup. Keep the selected
   generation immutable for the turn. Project native file credentials read-only with pinned
   identities. For Secret Service, enforce a default-deny D-Bus policy outside the holder's
   control, with an immutable allowlist of the exact destination, peer identity, object or
   validated object scope, interface and read/session methods the measured CLI requires.
   Validate arguments and returned item identity where a method operates over multiple
   objects. Use a trusted mediator if daemon policy cannot enforce these restrictions.
   Expose only the selected collection/item and a backend without persistent write authority
   during use. Deny all credential mutations, including item/collection creation, changes,
   deletion and lock-state changes, as well as name acquisition, unapproved calls and
   activation of other services. If the measured backend needs credential mutation or a
   broader bus policy, stop before qualifying text. Exercise a well-formed item mutation
   as the holder-equivalent principal. Require denial before backend dispatch and independently
   confirm the same generation, item identity and synthetic secret before and after.
4. Confirm the fresh holder presents the expected synthetic credential on an authenticated
   fake request, then bind it again on the exact inference request. An ACP-ready result,
   a file-existence check or a native account display supplies no credential-equality proof.
5. Refuse an expired or missing credential, a replaced file or directory, account or collection
   substitution, a bus or daemon restart during the turn, or a source/settings change.
   Revalidate at the physical egress write under the owner fence. Revocation disables the
   request gate and invalidates the generation for this attempt.

Keep credential bytes in the private provisioner, selected holder backend and fake verifier.
The terminating fixture gate sees them only for bounded validation in memory. Keep them out of
arguments, environment, ACP/diagnostic output, worker mounts, shared agent home and retained
evidence. Put distinct ordinary-home and sibling-generation sentinels out of the holder's
reach. A trusted fixture inventory must prove both sentinels exist throughout the custody
case. Start an inert holder-equivalent probe with the same principal, namespaces, effective
mounts, credentials policy and private service rules as the native holder. Require it to
read its own generation's synthetic sentinel through the actual selected backend and to fail
to read the known-present ordinary-home and sibling-generation sentinels, including through
any applicable keyring endpoint. Prove the positive and both denials in the same placement.
Separately, the inert worker and relay principals must be able to read a positive ordinary-job-data
control while failing to read or invoke the known-present credential paths, private socket,
native process environment/stdio, or provider artifacts. The trusted inventory establishes
that the denied resources exist and that useful job data remains readable.

## Fake egress and tool authority

The owner controls one private native transport socket to a terminating fixture gate. Reuse
the existing metadata proxy's private namespace/connector concept with a separate prompt
policy. The gate parses native requests and emits only canonical operations to the in-guest
fake upstream. The fake is independently instrumented, listens on a private endpoint, and
has zero external egress. No transparent CONNECT, arbitrary forwarding, host socket
inheritance, DNS, real Google connection, or public network route is available. If the
measured CLI cannot use this transport with reviewed fixture-only trust, stop at signed-out
or authentication-only evidence and return to Gate 1.

Allow exactly the reviewed startup method, authority and paths needed for one fresh
synthetic session and exact configured model. Propose a maximum of two startup requests,
one per distinct authenticated readiness/catalog operation, zero refreshes, one inference
attempt, zero redirects, retries, fallbacks or overage operations. Startup may use fewer
operations. Record the exact paths, shapes, limits and fixed read/write deadline in the
reviewed build manifest. Any measured need to widen this budget returns to Gate 1.
Validate every request, including on an existing connection, against its phase, canonical
schema, subject, generation, model, exact challenge-bound prompt and allowed bounded
system metadata for that phase. Cap concurrent ingress streams at one and stop on an unrecognized
or additional request. Use one request per connection on the gate-to-fake link. Refuse ambiguous
framing, unknown host or path, alternate model/account/API-key or credits project, upgrade
or tunnel, redirect and unsupported status. Pin `useG1Credits` off, verify the effective
fixture route and require explicit synthetic subscription-only accounting at the fake.
Google's credit settings motivate the fixture variants. Real billing evidence is a separate
gate. [Google CLI credits](https://antigravity.google/docs/cli/credits/)

Keep inference closed until the full native prompt write. Serialize the write and phase
transition under the owner fence so an immediate native request cannot race the transition.
The owner authorizes exactly one native prompt write and separately spends its sole
inference attempt before the first byte can reach the fake upstream. The intake/validation
gate passes only bounded canonical data to the owner. The owner process creates and holds
the sole outbound fake-connection writer FD. It never duplicates or transfers the FD or
forks with it open. Mark it close-on-exec and keep it inaccessible to child processes,
including the intake gate, backend and holder. Verify unique custody against the trusted
process and FD inventory while the connection is open. Ensure no automatic replay or
downstream buffer can submit request bytes on the owner's behalf. Apply this ownership to the
metadata link as well as the inference link, and prove the fake accepts only the reviewed
owner path.

After durable read-back, recheck stop, deadline and lineage under the same fence immediately
before the first nonblocking physical write. If the write is partial, close the connection
without sending the remainder or reopening it. A partial write, lost acknowledgment or
canceled in-flight request counts as possibly sent. Treat every subsequent native request
as a denied attempt even if the first failed with auth, quota, network or service errors.
The upstream ledger records accepted connections, request bytes and complete attempts
independently of the ACP client and gate. Force hard owner death after read-back and
before the first physical write while the holder/gate remain alive. Require zero request
bytes at the fake, closure of the writer FD, durable spent state and refusal to replay on
recovery. Repeat at a forced partial send and require only the already-issued prefix,
including after the surviving processes and recovery try to continue. Late telemetry or
a missing receipt leaves the attempt held.

Supply no ACP client capabilities or MCP servers. Bind effective native deny settings
to this exact build and placement and deny filesystem, process and network effects in the
namespace. Cover built-in files/read/write, shell/process, fetch/search/browser, MCP/plugins,
hooks/skills and subagents. Require the reviewed tool contract to enumerate every tool family
available to this build and identify a trusted source for attempted calls, including denied
ones, plus execution. For every distinct dispatch path, exercise inert controls that prove
observation of the denied call and of execution. An execution control may use a separate
sealed fixture explicitly permitting only its inert operation. Reuse one control across
paths only when reviewed evidence shows all paths necessarily cross the same instrumentation
point before any attempt can be denied or executed. Keep the production-shaped positive
fixture on the reviewed deny policy.

Require loss-free accounting from observer arm before native startup through retirement of
all attested tool-capable descendants. Use a trusted run-bound terminal watermark from the
producer side after tool dispatch has closed and all events have been accounted for. If
several independently sequenced sources are needed, require a closed inventory and a final
watermark from every source. Before publication, drain and reconcile through the watermark:
every expected sequence must be present and unique and the source must report no drops,
overflow or incomplete shutdown. Empty queues and quiet intervals cannot seal accounting.
Exercise a delayed last event, a dropped event including a dropped tail, and observer
saturation. Require correct drained counts for delayed delivery within the deadline and a
closed failure for a missing event, gap, integrity fault, timeout or saturation. An ACP
terminal cannot stand in for this watermark. A positive fixture turn requires
zero ACP callbacks, zero native tool attempts including denied attempts, zero executions,
zero upstream tool declarations/invocations, and zero external tool effects. Inspect the
native request at the gate and fake peer and reject a nonempty or unrecognized tool schema.
Fake responses requesting a tool must never cause a tool grant or delivery. Treat unknown,
missing, saturated or unproven native observer coverage as a qualification failure even
where OS confinement prevented execution. ACP callback refusal and `permissions` settings
alone do not supply native observability.
[Antigravity ACP](https://antigravity.google/docs/cli/acp/) ·
[Antigravity CLI permissions](https://antigravity.google/docs/permissions?tab=cli)

## One-turn walkthrough

```text
arm the trusted host controller's continuous policy before boot; bind the boot to this run
load reviewed pins and verify clean guest, fake endpoint, owner and generation
arm owner deadline, custody record and trusted tool observer before native spawn
startup permits metadata only
start one attested native holder and private credential backend; verify exact scope
send initialize and session/new with empty tools and trusted empty cwd
require measured ACP v1 replies and exact model from session config
select the fixed advertised model using the measured setter and verify acknowledgment
recheck lineage, owner, cancellation, deadline, settings and tool observer coverage
stage one fixed synthetic prompt with a fresh prompt challenge in its text
reserve the one local write; write the whole bounded ACP prompt frame once
after the full write only, allow the fixture gate to consider an inference request
gate verifies exact canonical request and holder identity under the owner fence
durably record and read back the possibly-sent attempt
after the final fence check, only the owner writes the request on its unshared FD
fake independently checks the request and its own one-attempt budget
fake releases a fresh private response challenge only in the bound model response
require the entire response challenge in the first ACP text event; buffer exact answer
accept one session/request terminal; close egress and retire gate, holder and backend
seal and drain the trusted tool observer through every terminal watermark
validate fake receipt, tool counts, verified retirement and host evidence through retirement
read back the guest settlement and seal provisional evidence under the guest owner fence
reconcile the private guest seal with the final host enforcement record through destruction
under the host stop fence, atomically publish the durable result in the one-use result slot
```

Use two independent OS-random 256-bit challenges. Reveal the prompt challenge to the
holder only in the complete ACP prompt frame, bounded to the pipe's verified atomic write
limit. Set the fake's expected prompt binding through a private supervisor channel before
the frame write. The fake upstream accepts the challenge from the holder only through
the measured native request schema and compares the
expected prompt content, leaves all unrelated data outside the request, and binds a private
receipt to the exact request digest, holder, generation and attempt. The unrelated response
challenge is reserved by the fake upstream, withheld from the holder and ACP driver until
the fake has accepted the matching request. Return the challenge in the synthetic model's
exact text (for example, `<challenge> ok`). The ACP driver checks the complete buffered
answer against the independently obtained fake receipt. Export only `ok`, counts and
sanitized receipts. Require the first text event to start with the entire fresh response
challenge in that single event, in the exact measured text variant. Reject an empty event,
a partial challenge, or any text or terminal before the fake release. Later text may
complete the exact fixture answer if the measured chunk shapes permit it. Compare the
first event independently against the bound fake receipt before accepting the turn.
Use a deterministic regression with a test-only challenge source and barriers. An adversarial
fixture peer queues a matching prefix before fake release while the owner cannot drain ACP.
Then release the fake response and queue the rest so the concatenated answer would pass.
The turn must fail on its first event even when that event becomes readable to the owner
only after the release. The real CLI case uses the private random challenge source. Keep the corresponding complete-challenge
first-event positive. This verifies the native/fake text chain without a native ACP
challenge extension. Live inference requires an independent causal binding at its own gate.

Set one monotonic dialogue deadline of 15 seconds from holder start and a separate cleanup
grace of at most 5 seconds. Propose at most 16 KiB per ACP frame, 64 KiB and 64 frames
total, 4 KiB of stderr, 4 KiB of buffered text, and 64 KiB each for a single fake request
and response. Measure the exact native ACP schemas, terminal sequence and injected response
layout in the sealed fixture before enabling the positive turn. Reject unknown variants,
callbacks, wrong or duplicate IDs, wrong session, non-text events, excess bytes, malformed
UTF-8/JSON and data after terminal. Bound quiescence/EOF and retain no raw transcript.
If the build cannot provide a closed and bounded terminal/exit sequence, the turn stays
unqualified pending a reviewed lifecycle change.

Owner loss, stop or deadline first closes admission for new bytes, then cancels outstanding
I/O and terminates the whole attested scope. A native `session/cancel` may be a courtesy,
never proof of retirement. Require verified gate shutdown, holder pidfd and unit invocation
retirement, empty owned cgroup/namespace descendants, private bus/backend termination,
and closure of listeners, connections and scratch descriptors. Closing a pipe or killing
the supervisor alone cannot settle custody. Reconcile after a crash from durable
possibly-sent and custody records. Until confirmed, leave a private hold for that attempt
and generation, retain identified scratch, and permit no reuse or response. Never signal
an unverified replacement process. Keep cancellation distinct from a successful fake
settlement. The guest owner fence guards native operations and the provisional seal.

## Final result and stop fence

Before boot, the trusted host owner creates the run's durable stop record and empty one-use
result slot. The supervised fixture uses the host owner as its only stop entry point.
The host records stop as sticky under the fence used for final publication, then propagates
it to the guest owner while the guest is active. A stop wins against a native write when
the guest owner observes it under its write fence before the physical write. The host
record blocks publication immediately when committed, including while guest stop delivery
or teardown is pending. Guest-local failure or revocation precludes a successful seal.

The guest owner seals provisional evidence only after verifying retirement and reading
back its own terminal settlement. The private handoff binds the seal to the run, guest boot,
reviewed source and policy, credential generation, attempt, and settlement digest. It may carry
the sanitized candidate value to the trusted host owner. The seal has no public result authority.
Once the guest is destroyed, the host owner validates the seal and final host policy evidence
against the same run. Under the host fence, atomically check the sticky stop record and an
empty result slot, then commit and expose the sanitized result in that slot. That single
transaction is the release point. Readers see only the committed slot. The run identifier
keys the slot across exporter restart or duplicate seal delivery. A stop committed before
release leaves the slot empty. A stop arriving after release cannot retract the committed
result or cause another publication. Missing, inconsistent or unreadable state leaves
the result held. Recovery reads back the durable record and never republishes a committed
slot or treats an ambiguous state as an empty slot.

Test with barriers after the guest seal and before the host transaction, including a cut
after guest destruction. Commit a stop at each barrier and require an empty slot with
zero projected text after exporter restart or duplicate seal delivery. In the positive
control, release first, then submit a stop and a duplicate seal. Require one durable
result and no additional publication.

## Shared admission boundary

[PR #133](https://github.com/gorban/opencode-sandbox/pull/133) owns the prepared route and
stock worker path. The eventual Google adapter uses `PreparedTurnProviderSessionAdapter`
at `ProviderSessionAdapter.open_slot`, with the opaque `PreparedRouteGrantRef` provided by
the broker. The workstation owner retains `PreparedRouteBinding`, grant, stop fence,
deadline, exposure and terminal settlement. Bind the provider registration/generation,
auth mode, exact model, policy, config, placement, epoch and job incarnation, along with
the owner-validated request digest, at the shared boundary. The adapter owns ACP, private
native custody and Google-specific verification; it cannot mint or extend a route grant.

Use the same contract shape in the private fixture. The local ACP write gets a single-use
owner reservation distinct from `dispatch_once`. The latter guards the first *physical
inference request write* to the fake peer under the stop fence, using the canonical
request digest and durable possibly-sent receipt. Keep the local reservation spent even
when a native request never arrives. Ensure cancellation between local prompt and physical
write fetches no inference. The native holder and transport never see a worker bearer or
grant reference. The test driver can inject an equivalent owner in scratch when #133
is absent from main. It may not ship a second public registry, grant authority or recovery
store. Review any shared signature or accounting change with #133 before production
integration. Keep shared original-worker authentication, delivery and read-back settlement
as later integration gates.

## Gate 2 evidence checklist

| Negative case | Required observation |
| --- | --- |
| Same-version wrong binary, executable/path swap, mutable stage, altered loader or fixture manifest | Zero native exec, zero prompts and zero upstream requests. |
| Known-present ordinary and sibling credentials | The holder-equivalent probe reads its own generation and fails to read both sentinels. Worker and relay denial and readable job-data controls are verified separately. |
| Swapped generation/account/cache/keyring item, D-Bus credential mutation, restart during use, expiry, overridden key/ADC/proxy/credits/model | Refuse or retire stale authority, with zero unauthorized writes and zero projected text. Deny the mutation before backend dispatch and verify the unchanged synthetic credential and item. Accept the exact synthetic credential after a permitted pre-holder backend restart. |
| Direct egress, wrong authority or path, CONNECT, redirect, connection reuse, second or parallel inference, transport ambiguity, 401/403, 429, 5xx or lost acknowledgment | Zero requests reach forbidden endpoints. After a permitted attempted inference, the owner has spent one attempt even if the fake observed zero complete requests. No second attempt, credits routing, fallback or output. |
| Native denied tool attempt without ACP callback, native execution observer event, upstream declaration/invocation, external marker, delayed or missing observer event, saturation | Each nonzero category independently fails the turn. Prove coverage of every distinct dispatch path or the common instrumentation point. Drain delayed observations through the producer watermark, and fail on drops, missing tail evidence, unclosed sources or saturation. |
| Prequeued `ok` and terminal before the local write, pre-release split-prefix barrier, stale or incorrect challenge at fake ingress, stale response token, wrong session/model/terminal, post-terminal data, framing/size/deadline fault | Reject the turn and project zero text. Compare to the matching fresh chain with the entire response challenge in its first ACP event and require exact `ok` once after retirement. |
| Stop/revocation or subject change before prompt, between local write and inference, between durable record and first physical byte, or after send | Assert zero physical attempts where stop wins under the guest write fence before the write, otherwise one spent attempt, zero retries and zero output for every losing turn. |
| Host stop after guest seal or after guest destruction and before host release, replay or exporter restart | A stop committed under the host fence before release leaves the durable slot empty and projects zero text even after replay or restart. Release winning first yields exactly one committed result across stop and replay. |
| Hard owner death after durable read-back and before first physical byte, hard owner death after forced partial send, inherited writer | With holder/gate still alive, require zero request bytes for pre-send death and only the released prefix for partial-send death, no completed/reopened request, no retained writer, one durable spent attempt and no replay or output. An inherited writer fails custody qualification. |
| Transient share/device/service-channel attach, controller loss, evidence substitution across boot/source/run | The host controller prevents every out-of-inventory attachment. Treat policy loss or unbound evidence as a qualification failure with zero output. |
| Reused PID or changed unit, cleanup timeout, missing ledger/read-back or unavailable witness | Zero text, no unsafe signal, retain exact hold and scratch, refuse reuse. A successful run independently proves retirement and unchanged ordinary profile/receipt state. |

Freeze exact source, build, policy and sanitized evidence. Gate 1 requires general and
security review of the proposed design and the remaining vendor measurement plan before
implementation. Gate 2 requires reciprocal and named review of the exact diff and sealed
evidence, the repository's applicable real Podman/parallel gates and green CI/SonarCloud.
An unimplemented or unobservable tool/egress boundary leaves the positive milestone open.

## Vendor facts required to qualify the positive case

- Identify, acquire and independently pin the exact CLI release bundle. Measure what
  credential backend and secret fields it actually reads, and prove a fixture provisioner
  can produce its native representation with no running OAuth browser or external identity.
- Determine whether the reviewed CLI can authenticate and issue inference solely through
  the observable local gate, using a fixture CA or the build's supported explicit local
  transport configuration. Record the effective model setter, endpoint/protocol, field
  allowlists and model-response shape. Opaque or externally pinned traffic cannot qualify.
- Identify an effective native tool deny policy and loss-free attempt/execute observation
  surface for that build, including the producer-side terminal watermark and coverage for
  every distinct dispatch path. Measure whether the real text dialect can deliver the
  complete response challenge in its first event. For Secret Service, verify the actual
  method surface can be held to the immutable credential projection.
- Any missing pin or unproved boundary leaves the text turn unqualified. Record only
  the largest independently proven signed-out or authentication-only subset, keep
  inference closed, and return to Gate 1 before changing the design. This gate uses
  synthetic credentials and local fake inference only.

## Deferred rollout

Qualify real protected enrollment, refresh/revocation and independently verified account,
subscription and billing mode under I4c. Review the exact real provider egress, authoritative
usage and causal witness separately, then use I4f/I4fa's attended orchestrator-first and
managed-Full-second authorization. Public Google registry activation, single-route stock
delivery, combined picker, selection/epoch and conversation isolation, standing approval and
arbitrary text, and Mini parity each retain their existing gates. Leave PRD I Human review open.
