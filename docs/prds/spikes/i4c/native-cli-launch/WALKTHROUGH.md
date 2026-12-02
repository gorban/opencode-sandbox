# Google Antigravity CLI launch · Gate 1 walkthrough

Parent [I4c sign-in and custody](../../../prd_i4c.md) · [I4f staged rollout](../../../prd_i4f.md) ·
[I4fa shared launch](../../../prd_i4fa.md)

## First implementation slice

Prove that a rootless fixture launcher can execute a reviewed, inert ELF entry with its exact
runtime from an immutable projection, and that only the owner can retire it and release its
fixed result. Exercise the loading and custody boundary in one sealed guest, with an empty
profile and no holder network or provider transport. The inert program has its own identity
and contains no vendor code, credentials or inference. The walkthrough is ready for design review. It
supplies no authority to implement or run the vendor path.

Review the [readback-only verified projection](VERIFIED_PROJECTION_GATE1.md) before
building or attaching the image. Keep the entry release and mapping review separate.

The later target is one real, pinned Antigravity CLI holder with one synthetic credential,
one inference-free model discovery, and one challenge-bound ACP prompt to a fake upstream.
A stock OpenCode response depends on that holder and the shared launch path qualifying in
separate stages.

## Source and prerequisites

Source base for this walkthrough: `ddb54bde1fcb23ffb6bfbcaedbc57edf328edb12`.
These prerequisite PRs were open at inspection. Recheck their exact approved revisions and
their inclusion in the implementation base before taking a dependency.

| Dependency | Relevant evidence and remaining work |
| --- | --- |
| [#134 rollout](https://github.com/gorban/opencode-sandbox/pull/134) and [#136 fake subprocess](https://github.com/gorban/opencode-sandbox/pull/136) | Reuse the bounded ACP dialogue and retirement pattern. The bundled fake dialect cannot qualify the vendor protocol. |
| [#137 holder](https://github.com/gorban/opencode-sandbox/pull/137) and [#139 offline owner](https://github.com/gorban/opencode-sandbox/pull/139) | Reuse the single-write, sticky stop, spent-state, retirement and one-use result contract. The offline owner supplies ordering evidence with inert peers. |
| [#140 artifact pin](https://github.com/gorban/opencode-sandbox/pull/140) and [#142 verifier](https://github.com/gorban/opencode-sandbox/pull/142) | Merge the pin plan before the verifier. The verifier returns synthetic evidence after verifying a caller-owned tree. Transfer to an immutable launch mount, real loader resolution and native admission are outside that evidence. Preserve the hard refusal on the native verifier entry point. |
| [#133 shared admission](https://github.com/gorban/opencode-sandbox/pull/133) | Required for eventual shared dispatch and stock launch. The private launch fixture can use its own inert owner with the reviewed contract shape. Add no second production grant or registry. |

The [standalone editor staging](../../../../../oc_google/native_artifacts.py),
[namespace](../../../../../oc_google/native_namespace.py) and
[service](../../../../../oc_google/native_service.py) on main pin a different ACP artifact and
support signed-out, enrollment and cold metadata. Use the service's attested invocation,
pidfd and control-group retirement as precedents. Its whole `/usr` mount, PATH, and writable
profile projection cannot supply the CLI closure below. Keep the metadata path intact. The
[registry](../../../../../oc_providers/registry.py) and [public launcher](../../../../../oc-sandbox)
currently refuse the Google route. Leave both closed in this slice.

## Immutable projection and exact closure

Use one dedicated disposable SELinux-enforcing guest with rootless owner and holder.
The trusted guest provisioner can mount a root-owned, dm-verity-verified read-only runtime
image in advance. Pin the image digest, verity root and parameters, guest image and kernel,
enforcing policy, source, and entry-point manifest independently of the stage. The trusted
host controller owns a closed guest configuration from before boot through destruction.
Use an isolated controller-owned QEMU process with no management listener accessible to
the guest, no network device, workstation shares, device passthrough, guest agent or
unapproved services. The allowlist names exact boot, runtime and protected control-config
disks, the controller console and the one owner-only stop and evidence link described below. Restrict availability of management capabilities at the host,
test denied transient attachments, and bind initial and final inventories and continuous
enforcement evidence to source, policy, run and boot ID. A controller unable to prove that
boundary leaves the fixture unqualified.

Before building the image, copy the independently pinned bytes from a descriptor-relative
source into a fresh provisioner-owned stage. Reject symlinks and unintended aliases in the
source, descendant mount crossings, entry replacement, unlisted members or mode and owner
drift. Use the same captured bytes for hashing, ELF inspection and image input. Image
members may include exact, reviewed relative loader aliases when required. Record and
verify both the alias and resulting path and inode. The runtime image contains only the
inventory. Bind the projected view by its mount and verified superblock identity before
spawn and at the holder's launch barrier. Private mount propagation stays locked and no
writable alias or alternate executable tree enters the holder's namespace. Refuse loss of
verification or identity before exec and close admission on any later drift. A mode check
or a fresh path lookup after hashing does not establish immutable execution.

The versioned Linux x64 release receipt in #140 identifies `antigravity` 1.5.20, build
`6722198040346624`, ELF SHA-256
`f4fd2a6b777d25a19f08a48c6959908fd1fbb3bd63d918d4937ae8f925e59b48`, and
`PT_INTERP=/lib64/ld-linux-x86-64.so.2`. The ordered direct dependency list is
`libresolv.so.2`, `libpthread.so.0`, `libm.so.6`, `libdl.so.2`, `librt.so.1`,
`libc.so.6`, and `ld-linux-x86-64.so.2`. This is static release evidence. The exact
runtime file digests, lookup resolution and late-loaded modules for a vendor run remain
unmeasured. There is no native admission pin.

The inert executable uses a separately reviewed runnable-capsule profile with a closed
manifest for one ordinary ELF64 x86-64 glibc entry and its loader. The synthetic verifier in
#142 exercises a reduced ELF dialect and has no launch authority. In particular, normal
glibc program headers and dynamic tags need a verifier that understands the runnable form.
Keep #142's schema, caps, evidence type and native refusal intact. The runnable profile
has a separate manifest kind, parser contract and inert-only admission pin. Fix the profile's
exact supported headers, dynamic tags, flags and size limits against the artifact inventory
at design review. Permit only reviewed runtime metadata needed by the pinned entry and
loader, including any required relocation, version or GNU hash records. Refuse unsupported
or ambiguous constructs and resolver redirection. A trusted build-time static inventory and
launch-time verification must agree on the same immutable image bytes. Vendor launch will
require a separately reviewed manifest, eligibility check and pin for the measured release.

The inert closure manifest must supply these facts before a candidate can qualify:

- Exact entry, interpreter, transitive dependency graph with resolved path and identity for
  each edge, every permitted runtime-loaded object, and literal final argv, cwd and
  environment. Record sizes, hashes, ELF identities, permissions and file roles for the
  fixed supervisor tools and projected members. Derive the graph with bounded static
  inspection, including cycles, and compare it to an independent inventory of mapped objects
  during the sealed run. Exercise headers and tags that the runnable profile admits
  and confirm that malformed or duplicate records and resolver redirection fail.
- Exact runtime inputs for library lookup and startup, including loader cache/preload,
  search directories, hwcaps variants, glibc tunables and any NSS, locale, trust or
  timezone dependencies. Use one flat projected library directory, no cache or preload,
  no hwcaps alternatives, sterile `C` locale and no `LD_*` or `GLIBC_TUNABLES` overrides.
  The projection omits ambient host configuration. A vendor runtime file or module beyond
  this closure requires an explicit pin and reviewed reason before qualification.
- The trusted guest-root supervisor owns a nondelegated cgroup v2 leaf for the entire
  holder scope. Pin its live identity under the guest boot and arm the policy before
  creating the bootstrap directly in the leaf with `clone3(CLONE_INTO_CGROUP)`. Refuse
  kernels without that operation. The bootstrap drops to the rootless holder identity before
  reaching the entry barrier. The cgroup owner never delegates hierarchy or migration
  authority. The holder has no cgroupfs mount or descriptor, hierarchy write access,
  or manager socket, bus or control-plane authority. Deny post-barrier moves into or
  out of the leaf and creation of delegated descendants. Bind the leaf to the launch
  scope, prevent cgroup namespace creation and confirm continuity until verified
  retirement. The rootless guest owner requests retirement only for its recorded scope.
- One guest-root-controlled BPF LSM policy scoped to the reserved cgroup, using exec,
  file map and protection-change hooks. Arm it before entry. Identify permitted entry
  and file-backed executable mappings by verified filesystem and inode identity and role,
  including the kernel's interpreter load. Evaluate effective protections after kernel
  translation and disable personality-based implicit executable permission. Deny executable
  shared or private mappings with write permission, including a copy-on-write mapping of a
  permitted inode. Deny anonymous executable memory, adding execute to existing mappings
  and adding write to executable mappings. Keep the executable backing immutable and deny
  process-memory writes and injection through ptrace, proc memory, process VM operations,
  remote descriptor access and equivalent permitted interfaces. SELinux, syscall
  restrictions and namespace isolation also deny arbitrary helpers, new namespaces or
  mounts, privilege gain and execution from writable storage. Scope write-to-execute and
  injected-write negative controls to the effective policy on the reviewed guest kernel.
- Pin the guest kernel and boot policy with x86 vDSO and legacy vsyscall disabled for
  the inert fixture. Verify actual absence in the pinned entry and descendants from
  trusted maps and auxv before accepting the marker, including `AT_SYSINFO_EHDR`.
  Include a control boot where the runtime mapping is present and the check fails.
  A kernel without verifiably effective disable controls leaves this profile unqualified.
- Assign one sequence number at the trusted mapping-event producer before each verdict
  can be queued. Keep a producer-owned drop counter. Once the exact cgroup is empty
  and can admit no new tasks, quiesce the producer and publish its final watermark
  and drop count through trusted readback, independently of the event queue. Bind both
  to the run, boot, policy and cgroup identity. Drain every expected sequence through
  that watermark exactly once and require zero drops. Missing tail evidence, producer
  loss and timeout fail closed. Verify each required hook on the pinned kernel using
  inert controls and exercise delayed tail delivery, dropped tail and saturation.
  Missing interpreter evidence or unsupported hook semantics fail qualification. A
  future executable helper or JIT needs its own reviewed confinement and observation plan.

The launcher clears inherited descriptors and environment, uses the fixed inert
`/bin/holder-fixture` entry inside the verified projection with no arguments, and never
resolves an installed command via PATH. The holder gets empty cwd, private HOME and XDG
state, no ordinary credential dirs, no workstation services and no workspace. Writable
scratch is private, bounded, disposable and non-executable. Build the inert ELF outside
the run from reviewed fixture source and obtain its distinct success marker from its pinned
dependency. Corroborate the mapped loader and library identities with a trusted observer.
The launcher itself may use only separately pinned prerequisites. A read-only image plus
a post-launch map snapshot alone cannot prove the closure.

## Bounded launch and cleanup

The host controller reserves a unique, single-use host manager unit for the exact run. A
separate host guardian, supervised by the host manager independently of the fixture owner
and guest, opens the owner's pidfd, arms monotonic deadlines, and records its readiness
before any QEMU creation is permitted. The durable launch intent binds the owner, host boot
ID, reserved unit, run and expected image. The manager-started bootstrap reads back the
arm receipt. Start QEMU with its CPUs paused. The guardian binds the live invocation,
cgroup and QEMU pidfd, then permits the exact guest to start through a private host-only
QEMU management channel. That channel accepts only the start operation and is sealed
after use. It carries neither guest stop requests nor guest evidence.
Only this unit may create QEMU for the run. The independent manager applies a hard lifetime
cap of 120 seconds as a backstop if the guardian or owner fails. No timeout depends on
response from QEMU, the guest, or an owner-held IPC connection.

Propose fixed phase ceilings of 45 seconds for boot, 20 seconds for pre-scope verification,
15 seconds for scope and dialogue, five seconds for guest retirement and 30 seconds for
verified destruction. Start each timer before its phase can allocate resources or block,
advance each phase once, and enforce the hard lifetime cap throughout. The owner cannot
extend a timer or reuse an invocation. A phase timeout, owner death, or lost guardian
evidence commits sticky host stop and begins teardown. The guardian cancels any pending
launch under the same host launch fence, then stops and if needed kills only the exact
manager-owned invocation. Require confirmed launch-job closure, exact pidfd exit, empty
owned cgroup and closure of the guest's channels. Only confirmed removal of the identified
disposable resources can complete a successful run. Retain them in private custody when
destruction is uncertain. Prove no spawn by fenced launch cancellation with no pending job or child. If
any identity, ownership or retirement evidence is unavailable, retain a non-reusable
durable hold, with zero published result. A reused PID or unrelated unit is never a
cleanup target. Recovery checks the exact run and recorded invocation. It leaves an
ambiguous hold closed.

### Stop and evidence link

Provision one dedicated virtio-serial link for the guardian and the trusted guest owner.
Its host end is a private controller-created socketpair endpoint, with no listening socket.
The guest end is the exact allowlisted `org.oc-sandbox.google-fixture-control` port.
The trusted guest provisioner pins its device identity and hands the already-open endpoint
to the guest owner outside the holder leaf. The host and guest owner pin the link,
endpoint identities and per-run control key identifiers in the guest controller receipt.
A separately pinned read-only control-config disk in the closed guest inventory provisions
fresh per-run directional authentication keys to the trusted guest owner. That disk and
the guest end are inaccessible to the holder, worker and relay principals. Reject any
inherited control descriptor or reachable device/manager endpoint at the entry barrier.

The host sends only bounded stop records. The guest owner sends only bounded readiness,
stop acknowledgments and provisional evidence. Mutual challenge authentication binds
the link to the run and exact guest boot before accepting operational messages. Each
direction authenticates its record type, run, boot and strictly ordered sequence under
its own key. A stop acknowledgment names the exact stop sequence and is sent only after
the guest owner has latched it under the guest stop fence. Evidence contains no keys,
credential bytes or native transcript. A stale, substituted, reordered or unauthenticated
record, or an endpoint failure, closes approval and invokes exact guest teardown or
durable hold. This link is separate from host-only QEMU management. The holder receives
only its private bootstrap release and workload stdio. It has no transport to the
guardian, owner evidence link, or upstream in the inert slice.


```text
host owner creates the durable run, sticky stop state and empty result slot
arm and attest the independent host guardian and manager cap before guest creation
seal guest settings; start one bound QEMU invocation under the guarded host launch fence
guest owner verifies source, policy, immutable projection and closed manifest
guest owner records launch intent and arms observer, dialogue deadline and teardown
place the rootless bootstrap in the armed nondelegated leaf; pause it before exec
verify invocation, cgroup, pidfd, mounts and policy; holder transport stays closed
under the guest stop fence recheck identity, admission, deadline and sticky stop
if the fence permits release, spend its sole release and signal the exact waiting bootstrap
bootstrap execs the immutable entry; only the guardian-to-owner control link remains open
verify one inert result and terminal state within the dialogue deadline
close admission, retire the exact scope and verify absence of owned descendants
seal provisional evidence and read back the guest terminal record
after destruction validate host continuity and retirement against the same run and boot
under the host stop fence release once if the result slot is empty and no stop won
```

The host commits stop under the publication fence and then relays it to the guest through
the authenticated guardian-to-owner link. Commit immediately closes host publication, including
when the guest is unreachable or the stop has yet to arrive. The guest latches received stop
under the same fence as entry release. Stop winning there before release results in zero
entry execs. Release winning there reserves the one exec and allows no reuse. A later
guest stop closes further admission and tears down the scope. For the later holder, the
guest fence also orders stop against physical writes as in #137. A host stop committed
before final publication blocks release even when an entry or physical write already won
at the guest fence. If propagation or acknowledgement fails, the host guardian stops the
exact guest and leaves the result slot empty. The host records observed delivery and
retirement before settling the run.

Cap fixture stdout and stderr at 4 KiB each. Check fixed invocation and process identity
before signalling and require the pidfd and owned cgroup to settle. Close pipes and
listeners and confirm descriptor, mount and scope cleanup. A stop, timeout, owner death
or evidence gap closes admission before cleanup, yields no text and prevents reuse of
uncertain custody. Preserve only identified private custody records and scratch on such
failure. The result slot remains empty after a winning host stop, including between guest
seal and publication.

## Proposal A image build component

The [candidate image builder](build_projection_image.py) turns the four verified retained ELF
members into canonical USTAR, checks its inventory and padding, and passes it to two separate
offline formatter capabilities. It assembles each immutable result as contiguous EROFS data and
an exact-size dm-verity tree. It offers a candidate only after byte-for-byte repetition and
independent readback of the same raw bytes, recipe, geometry and interpreted EROFS extent.
Adoption still uses the separately pinned manifest and the existing image comparison.

The [component tests](test_build_projection_image.py) use pinned inert inputs and fake
formatter and verifier capabilities. Running the actual formatter and full independent image
verification requires exact review of the confined tool package, its readback and its cleanup.
The [guest projection readback](VERIFIED_PROJECTION_GATE1.md) and the later entry release
retain separate reviews.

## Later native holder prerequisites

1. **Signed-out characterization.** Separately review the exact vendor launch capsule
   and the fixed native entry argv. An empty-profile startup with external destinations
   closed must establish actual namespace, loader behavior, config precedence, startup
   requests and update behavior. Pin the resolved settings, argv, environment and
   configuration sources. Resolve the vendor build's documented update-disable mechanism
   if available. Require immutable executable, loader and configuration, no update agent,
   install target, package manager or updater socket, non-executable writable scratch,
   and no updater route through the transport. Include a deliberately enabled update
   control in a sealed fixture with effects denied. If updates are attempted with the
   supported disable setting, or effective updater behavior cannot be observed, leave the
   holder closed.
2. **Private synthetic credential.** Establish the measured build's native cache or
   keyring backend and enroll one synthetic generation with an offline provisioner or
   the reviewed local fake. Revoke the writer before opening the holder. Pin a read-only
   file cache, or use a dedicated private bus and backend with a default-deny mediator
   outside holder control and no persistent write authority. Bind the exact item, backend
   identity, subject, generation and fake's expected authorization. Prove readback after
   both private services restart where applicable. Refuse expiry, substitutions, mutation,
   in-run restart and stale authority. Holder-equivalent controls read the selected
   synthetic item and cannot read known-present ordinary and sibling profile sentinels.
   Inert worker and relay principals each read ordinary job data while failing to read
   or invoke known-present provider paths, executable, socket, process state or ACP stdio.
   Verify the actual principal, resource inventory and endpoint policy in the same run.
3. **Scoped fake upstream.** Keep the holder namespace free of routable interfaces,
   external DNS, public trust roots and ambient sockets. A reviewed private connector is
   the sole path, using exact peer identity and one terminating fake protocol with a
   fixture-only trust anchor when needed. Deny transparent forwarding. Pin exact
   readiness/catalog method, authority, path, wire schema, canonical account and model
   fields and bounds to the build. Allow at most two distinct startup operations and
   one inference attempt. Refuse refresh, redirects, credits, API-key or ADC fallback,
   retries, alternate routes and unknown input. Require `useG1Credits` effectively off.
   Only the owner holds the fake-link writer. Recheck generation, prompt, model, stop
   and deadline under the write fence after durable read-back of spent state. A partial
   physical write closes the connection without retry. Fake-side counters independently
   cover connections and bytes, including incomplete attempts.
4. **Zero-tool catalog and turn.** Open ACP with no capabilities or MCP servers in a
   trusted empty cwd. Accept only the measured catalog and setter for the exact model,
   with no prompt or inference during discovery. Enforce native denies for files,
   shell/process, web, MCP, plugins, hooks, skills and subagents, with OS confinement as
   an independent control. Prove attempted and executed calls are observable for every
   native dispatch path, including denied attempts, and reconcile loss-free producer
   watermarks after closing and draining all tool-capable descendants. Require zero ACP
   callbacks, native attempts, executions, upstream tool declarations or invocations,
   and external effects. A catalog or prompt run with unproved observation cannot
   qualify even when no external effect is seen.
5. **Publish one earned result.** After catalog selection, consume a separate local ACP
   reservation for one bounded atomic prompt write. Bind independent prompt and response
   challenges as in #137. Verify lineage on the fake's exact inference request, the full
   response challenge in the first ACP text event, a closed transcript and retirement
   before releasing sanitized `ok` only. Use #137's dialogue, frame and stream limits,
   strict reply and terminal checks, independent fake ledger, and host/guest final
   settlement. Keep all credentials and raw transcript out of retained evidence.

## Acceptance and review

| Control | Required result |
| --- | --- |
| Pinned inert entry, dependency and loader; clean guest and scope | One measured launch, exact dependency marker released once after confirmed teardown, and zero holder network or provider connections. |
| Same-version entry swap, mutated source between capture and projection, changed loader, extra library/module, writable alias, mount or image substitution | Refusal before entry when the binding is invalid. Zero result in every failing case. Preseeded dependency search and writable-exec probes are refused. |
| Private RWX mapping of pinned inode, W-to-X transition, proc or process-memory mutation, kernel executable mapping present, unknown mapping or lost observer records | Deny executable modification or creation outside the exact profile. The deliberately enabled vDSO control fails qualification. Close admission and release zero text on any control failure. |
| Attempted post-barrier cgroup migration, nested delegation or manager access by a holder-equivalent principal | Refuse the move, delegation and access. Pin the continued leaf identity, generate a policy event after the attempts, and verify it is sequenced through the final watermark. |
| Attempted control endpoint access, substituted link identity, stale or forged stop/ack/seal, or stop/evidence link loss | Holder-equivalent, worker and relay principals cannot acquire an endpoint or keys. A trusted guardian/owner positive control exchanges authenticated stop and acknowledgment. Bad or absent evidence leaves zero publication and exact teardown or a durable hold. |
| Controller drift, pre-scope startup hang, owner death | Denied transient-attach controls establish that no resource became visible. Kill the owner before QEMU request delivery, while the launch is pending, during boot and during pre-scope verification. Prove exact guest retirement or a durable hold. At all cuts the result slot remains empty. |
| Stop after attestation and before barrier release, scope substitution, stop after guest seal, duplicate result or owner restart | Hold at the entry barrier and deliver stop before release. Require zero entry execs. Also delay stop delivery until after the guest releases entry, with host stop durably recorded first. Allow one entry at most and require zero publication. Prove no unsafe signal and no reuse or replay. |
| Future credential and native controls | Verify known-present denial with a positive readable data control; repeat the #137 independent tool counters, challenge, owner-death and partial-write controls, listener and credentials retirement, and exact `ok` only after one settled fake attempt. |

Record source tree, image and policy pins, boot/run bindings, sanitized receipts and
exact test results. Require dedicated High security and general review of this Gate 1
before implementation. Before committing any implementation, run the real Podman security suite and applicable
parallel acceptance and obtain dedicated High exact-diff review. Require named and reciprocal
review and green hosted CI and SonarCloud on the exact PR head before merge.
Keep final Human review open.

The sealed native synthetic turn precedes protected sign-in and the shared stock route.
Before live use in each placement, qualify the actual launch and selector under I4fa with
the fake upstream and sentinel credentials. Verify the exact configured picker route,
fresh conversation, no sibling dispatch, zero unintended tools, and verified cleanup.
Separately qualify protected sign-in, fresh-process readiness, refresh/revocation and exact
account, subscription and billing evidence before any attended live inference. I4f orders
the attended orchestrator canary before the public managed Full canary. Mini parity and
the combined picker retain separate qualification.
