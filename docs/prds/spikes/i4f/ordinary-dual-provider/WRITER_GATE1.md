# I4f Gate 1 · Production writers for ordinary GPT and Gemini text

Parent [I4f ordinary dual-provider acceptance](../../../prd_i4f.md#ordinary-gpt-and-gemini-launch) ·
[I4fa dispatch policy](../../../prd_i4fa.md#first-inference-and-model-switches) ·
[ordinary launch walkthrough](WALKTHROUGH.md) · [I3a worker credential isolation](../../../prd_i3a.md).

This is the proposed production writer design for the ordinary launch in
[PR #158](https://github.com/gorban/opencode-sandbox/pull/158).
Gate 1 security and general review and production feasibility are open. The operator's choices
for the six writer decisions are recorded under [open decisions](#open-decisions-and-feasibility-gates).
The runtime source references are pinned to the
[audited main revision](https://github.com/gorban/opencode-sandbox/tree/6bbb3110897d0fe11cc8e5fb83fef3347c27884c)
with #152 merged. Integration starts from the reviewed main containing #158 and the
subsequent named-set admission changes. Refresh the participant audit against that
base before implementation.

Qualify Full first, then qualify the exact Mini build separately. Start with one configured
subscription instance and one eligible model per provider. Preserve the frontend contract,
placement and route narrowing. This local admission boundary covers supported workstation
dispatchers and their reachable credentials and transports. Activity from other devices can
affect authoritative billing or quota evidence. It is outside local admission control.

## Open decisions and feasibility gates

The frontend choices in the [ordinary launch walkthrough](WALKTHROUGH.md#dependencies-and-decisions)
also apply. The recommended options are the proposals carried through this design. The operator chose
differently for GPT model qualification and the Google writer; the table marks each choice. These rough
single-engineer estimates cover each slice's implementation and focused synthetic tests after
the relevant prerequisites. They exclude external review and live qualification. Options
that depend on an unproven provider or platform capability are contingent on that feasibility.

| Decision | Option | Benefit | Cost or limitation | Estimated effort |
|---|---|---|---|---|
| Deployment and egress | Dedicated host service and exclusive phase connectors (recommended, chosen) | Fits the workstation launch and binds credential custody and egress to protected principals. | Requires root-owned deployment, SELinux policy and proof that existing connections and predecessors are closed. | 3–5 weeks |
| Deployment and egress | Isolated workstation VM, verified exclusive connector and separate vault (not chosen) | Provides a separate operating-system boundary when host policy is unavailable. | Adds VM provisioning, updates, launch integration and connector verification. | 4–7 weeks |
| Rollback protection | Separately protected host supervisor and rollback-resistant monotonic store (recommended, chosen) | Keeps continuity checks local and bounds dependency on network availability. | Requires platform-specific crash consistency, reset and hardware availability qualification. | 2–4 weeks |
| Rollback protection | Independently hosted monotonic witness (not chosen) | Preserves continuity across workstation data restoration and host replacement. | Adds a service dependency with privacy and deadline constraints. Unavailable witness blocks entry. | 3–5 weeks |
| Retirement | Deny-only service operation with mandatory cleanup receipts (recommended, chosen) | Serializes denial with writes and serves both active and detached cleanup owners. | Active-generation cleanup remains blocked when the service cannot attest denial. | 1–2 weeks |
| Retirement | Add an independent recovery-only supervisor to the deny operation (not chosen) | Enables verified retirement after service loss. | Must prove old-cohort quiescence and publish a matching receipt, with additional authority to secure. | 2–3 additional weeks |
| Policy API | In-authority validation returning held-context evidence (recommended, chosen) | Releases policy leaves before reservations and transport writes. | Adds typed state and explicit revalidation on each use. | 2–3 weeks |
| Policy API | Transaction callback under the participant locks (not chosen) | Gives the callback a single locked view of the participating stores. | Extends lock holds across durability work and requires proof against inversions and recovery stalls. | 3–5 weeks if feasible |
| Standing rule | Versioned stable lineage with a separate monotonic token revision (recommended, chosen) | Allows new submissions after verified same-lineage refresh with existing assent. | Requires independent lineage evidence, revision fencing and attended schema migration. | 2–4 weeks |
| Standing rule | Exact token-generation assent (not chosen) | Simplifies the approval binding. | Requires new assent at every refresh and fails the ordinary-launch experience. | 1–2 weeks for the rule change |
| GPT model qualification | Prequalified account- and revision-bound snapshot (recommended, not chosen) | Keeps ordinary dispatch free of credential-bearing model lookup. | Stale evidence makes a row unavailable until a separate refresh of qualification. | 1–2 weeks |
| GPT model qualification | Separately fenced metadata request before activation, then refreshed on a TTL while the UI is open (chosen) | Shows the current model list without a prebuilt snapshot. | Adds a credential-bearing phase and activation latency. | 2–3 weeks |
| Google writer | Service-owned explicit I/O and independent verifier (recommended, not chosen) | Keeps physical writes and exact request and reply checks under one authority. | Requires measured native wire and ACP semantics and explicit TLS staging. | 4–6 weeks if feasible |
| Google writer | Pinned in-namespace authority writer with a syscall-spanning fence (not chosen) | Retains the necessary namespace placement if the service cannot own the physical edge directly. | Adds supervisor coordination, attestation and process-loss proof for every write. | 5–8 weeks if feasible |
| Google writer | Unmodified workstation `agy acp` harness behind oc-sandbox as an interface for harnesses (chosen) | Uses the subscription through the supported harness with OpenCode's full tool suite. | Puts a harness with its own agent loop on the trusted workstation, so the revised design must state and confine that boundary. | About 8–11 weeks for text-only plus 4–6 for the tools step, on top of the shared baseline, per the revised design |
| Quota window | Authoritative provider-window evidence (recommended, chosen) | Enforces the current aggregate cap and permits verified rollover. | Depends on independently attributable usage and window evidence, including late settlement. | 2–4 weeks if feasible |
| Quota window | Disclosed persistent local cap with manual reconciliation (not chosen) | Retains a conservative bound when reliable window evidence is unavailable. | Adds operator work, provides no automatic rollover and still requires provider charging evidence. | 1–2 weeks |

The operator chose the options below on 2026-12-01. Each item stays open until its
qualification is done.

- [ ] Decided: a dedicated host service with exclusive phase-specific connectors for the
  [deployment principal and egress isolation](#separate-principals-and-cohort-migration).
  Qualify the host-managed service and connector. The isolated workstation VM with its
  separately administered vault stays the documented alternative, but it is not pre-approved: if
  the host service fails qualification, the choice returns to the operator. Prove predecessor retirement,
  quarantine and revocation of old credentials before activating a new cohort.
- [ ] Decided: a separately protected host supervisor and rollback-resistant monotonic store for
  [independent rollback protection](#separate-principals-and-cohort-migration). Demonstrate
  continuity across restored data, crash, lost identity and reset. If the store fails
  qualification (crash consistency, reset or hardware availability), the choice returns to the
  operator; the hosted witness is not pre-approved.
- [ ] Decided: the recommended [deny-only retirement interface](#common-teardown-protocol),
  [in-authority policy API](#production-policy-api-and-exceptional-lock-order) and
  [versioned standing-rule schema](#approval-lineage-and-current-token-revision). Prove exact
  deny readback, lock order, held-context evidence and same-lineage refresh with no grant reuse.
- [ ] Decided: a separately fenced, independently qualified credential-bearing metadata lookup
  for the [GPT qualification and metadata phase](#gpt-phases-and-physical-writers), not a
  prequalified snapshot. The picker shows each provider's current models from a live lookup, and
  the product does not prequalify provider behaviour. The lookup decides what the picker shows.
  Dispatch to a model still needs standing assent for that exact model and the
  [I4f](../../../prd_i4f.md) placement qualification. The lookup result has a TTL and is
  refreshed while the UI stays open. Every refresh is a new fenced lookup with the same
  constraints as the first: one exact bearer-bound `GET /v1/models` to the qualified API origin,
  a current qualified registration, its own bounded metadata permit and stand-alone readback, no
  worker grant or inference authority, no credential or token refresh, and never between a
  validated body or claim and the first inference bytes. The host service performs the lookup
  and every refresh, and they give the stock frontend nothing: no grant, bearer or listener. The
  discovery frontend remains as [I4f](../../../prd_i4f.md) describes it and makes no probes of its
  own. I4f's zero-automatic-probe rule binds the frontend; the host's TTL refresh is a separate
  automatic, credential-bearing host operation, bounded here. The refresh also needs a TTL floor
  and rate bound, at most one lookup in flight per account, no refresh while an ordinary attempt
  on the same account is between claim and settlement, serialization against the token refresh
  and retirement fences, and fail-closed picker behaviour: a row whose lookup has expired or
  failed is unavailable until a fresh lookup succeeds. Neither the frontend nor the worker can
  request a lookup or shorten its interval. A 401 never triggers a token refresh from this phase. Demonstrate bounded physical writes for each
  GPT phase, including every refresh.
- [ ] Decided: the unmodified `agy acp` harness runs on the workstation for the
  [Google physical writer](#google-phases-and-physical-writers). oc-sandbox is an interface for
  harnesses. This replaces both options in the table above and the text-only ACP handoff below.
  That section needs a revised design, and Google stays closed until the revised design passes
  Gate 1 review. The independent
  [Google live gates](../google-live-route/WALKTHROUGH.md#live-gates) for subscription billing, no
  paid fallback, bounds, request attribution and terminal usage still apply, as do the I4f
  parent's independent Google wire and usage evidence before live admission; their tool counts
  are reconciled in requirement 7. I4f milestone 3, "Tools and continuation", also still applies:
  live tools on the Google route need its separately reviewed and authorized step after live text,
  unless the operator records that this decision replaces the text-first order. The revised design
  must show, each with its evidence:
  1. The harness keeps its own agent loop. oc-sandbox is neither a separate agent loop driving it
     nor an inference backend built on it. Name the exact harness artifact and how it is pinned
     and verified as unmodified.
  2. OpenCode's full tool suite stays available in the session, and every tool call runs inside
     the sandbox. The harness's own tools cannot act on the workstation.
  3. The trust boundary on the workstation: what the harness process can read, write and
     execute, including other providers' credentials and host-trusted state, and what confines
     it.
  4. All LLM traffic, including Gemini under its subscription, leaves from the workstation
     through a named proxy, with evidence that the bytes that leave are the approved ones under
     the subscription. State how that proxy relates to the chosen exclusive phase connector, and
     whether the harness or the service holds the Google credential and ends the TLS session.
     This replaces the baseline's exact ACP prompt and reply attribution and authenticated egress
     proofs, which stand until it does.
  5. Credential custody, authority fencing and retirement or revocation hold across the
     harness's multi-step loop, not only for a single prompt. State how one claim's worst-case
     reservation, request count and usage ceilings bound the whole loop, and how a tool round is
     told apart from a retry or fanout.
  6. Provider terms change, so recheck this pattern against the current terms before each
     qualification, and record the date and the terms page checked in the qualification record.
  7. Reconcile the live gates' tool counts. Their five zero counts were written for the text-only
     handoff. The revised design restates all five counts and defines "native" so that the
     channel carrying OpenCode's tools does not break it. It keeps zero native or host-side tool
     attempts and executions by the harness, and states how sandboxed OpenCode tool calls are
     mediated, bounded and counted in both directions. Tool results come from the sandbox, so it
     also restates the no-bytes-before-settlement rule for mid-turn tool traffic.
- [ ] Decided: authoritative provider-window evidence for
  [aggregate scope and window evidence](#aggregate-exposure-and-recovery). Review retention and
  bounded growth. If that evidence proves infeasible, the choice returns to the operator; the
  disclosed local cap is not pre-approved and remains subject to provider charging requirements.
- [ ] Obtain security and general review of the proposed production design and record the
  accepted decisions. Qualify the deployment, continuity, scope and physical writers before
  production wiring or live activation. Qualify Full and Mini separately at the exact
  implementation revision.

## Participants and ownership

### Config publication

[`oc_providers/config.py:166,201,517,534`][source-1] reads trusted TOML and parses a single
captured byte buffer. [`oc_providers/standing_approval.py:299,469`][source-2] owns the v1
approval lock and can replace config. [`oc_openai/proof_gate.py:157`][source-3] also reads the
config digest.

A workstation installation operation adopts operator TOML into a service-owned immutable
snapshot. Bind epoch, digest and protected ancestry/identity. Install through durable blocking
begin and verified commit, advancing the epoch even for same-byte replacement. Include or
exclude every v1 writer and every supported manual/provider management entry point. Installer
input and old config files cannot mutate the effective snapshot. Witnessed mismatch, uncertain
observation or snapshot integrity failure denies the affected scope.

### Approval and continuity

[`oc_providers/standing_policy.py:86,127,263,534,549,559,587,599,609,732`][source-4] defines
permits, provision/entry, publication, revocation, synthetic use, drift and recovery.
[`oc_providers/standing_policy_fs.py:107`][source-5] pins the permanent policy lock.

The public workstation owner obtains attended exact-rule assent once. The authority service
implements the independent durable continuity, protected writer identities and reset protocol
required by that store. The policy and observation stores provide in-fence state. An approval
receipt, CLI selection and a catalog row confer no write authority. Exact subtractive revocation
remains possible when config, billing, account or exposure cannot be read.

### GPT account and credentials

[`oc_openai/profiles.py:313,354,401`][source-6] fences selected/profile state and disconnect.
[`oc_openai/profile_backend.py:189,315,348`][source-7] composes registry, connection and lease
work. [`oc_openai/connection.py:747,1248,1305`][source-8] has local connect/retire transitions
and generation-bound operations, with durable records in
[`oc_openai/connection_state.py:364,518,531,561`][source-9].

Service owns publish, rotate, select, retire and reconcile, preserving original narrowing.
Separate stable attended approval lineage from the verified monotonic token revision used by
each dispatch. Token exchange or refresh network wait runs outside authority after a durable
blocking prefix. Seal accepted tokens and commit their generation before they can participate.
Bind each dispatch to the actual request credential.

### Gemini account and credentials

[`oc_google/registration.py:625,643,652,913,1095,1107,1153,1198`][source-10] handles pinned
profile, binding, registration and cold paths.
[`oc_google/account_binding.py:61,89,98`][source-11] binds subject proof to metadata bearer and
operations. [`oc_google/connect.py:376`][source-12],
[`oc_google/native_namespace.py:79,83,88`][source-13] and
[`oc_google/native_transport.py:78,132`][source-14] cover enrollment/cold custody and metadata
ingress.

Treat enrollment, cold readiness, OAuth exchange and any profile/credential mutation as
participants. Commit block before a mutable observation or refresh may change effective
authority. Bind the exact held process, credential lineage, generation, auth mode and request
credential independently at inference egress. A native holder that can change its credentials
during the grant without the egress authority detecting it is ineligible.

### Lease and custody

[`oc_openai/connection.py:470,529,576,623,1281`][source-15] owns worker/session lease
installation, release and retirement. [`oc_openai/connection_job.py:51,128,152`][source-16] and
[`oc_openai/managed/relay.py:118,148`][source-17] check grant, fence and lifetime identity.
[`oc_openai/session_admission.py:316,501`][source-18] and
[`oc_openai/shell_cleanup_owner.py:475,945,1067`][source-19] cover #125 shell/controller
creation and recovery. The [`oc_openai/session_broker.py:3503–3584`][source-64] multi-slot
path opens slots at lines 3573–3577 and calls attach at line 3584.
[`oc_openai/session_broker.py:3446–3476`][source-20] verifies the prepared receipt and
releases the creation guard during attach.

Use inert #133 placement under lifecycle guards. Existing multi-slot code opens slots before
releasing the creation guard. Give this route an inert creation path and activate only after
independently verified custody and both guard releases. Commit lease denial under dispatch
serialization before host cleanup or grant removal. Split synchronous lease teardown out of
disconnect's registry/connection transaction. Verified resource cleanup and later lease/custody
settlement are separate steps.

### Exposure and competing writers

[`oc_openai/exposure.py:303,516,550,557,622,629`][source-21] owns existing root-level holds,
reserve, settle and diagnostic writes. [`oc_openai/scoped_exposure.py:93,196,243`][source-22] is
an offline first-write/settlement primitive with a compatible-writer assertion.
[`oc_openai/live.py:178,222,263,385,468`][source-23],
[`oc_openai/canary.py:647,668`][source-24],
[`oc_openai/canary_ledger.py:518,567,599,663,683,709`][source-25],
[`oc_openai/recovery.py:175,220,226`][source-26], [`oc_openai/worker.py:181`][source-27] and
[`oc_openai/managed/broker.py:170,216`][source-28] identify competing dispatcher, accounting and
delivery paths.

Authority owns admission, reserve, settle, hold mutation/recovery and canonical scope mapping.
Review every supported launcher, legacy interactive/managed worker, diagnostic, canary, recovery
and alternate registration as a possible competitor. Migrate exact old reservations/holds
conservatively and retain ambiguous scope as a block across all candidates. Admit known-disjoint
scopes only on independent proof. Claude and other dispatchers require proven disjoint exposure
and authority or enforced exclusion.

### GPT physical ingress/egress

[`oc_providers/prepared_route.py:196,283,302`][source-29] supplies prepared grant and one-turn
binding. [`oc_providers/worker_handoff.py:97,121`][source-30] passes the original worker socket.
[`oc_openai/connection.py:708,1135`][source-31] and
[`oc_openai/responses.py:700,732–743`][source-32] fence the first TLS write and then use a tail
`sendall`. [`oc_openai/session_broker.py:598,642,661,717–783`][source-33] checks the lease for
streamed sends and can send success before verified final settlement. The independent error and
catalog writes run through line 754, with error handling through line 777 and terminal usage
recording at line 783.

Retain original descriptor validation. Put every possible application write of the ordinary
executable generation through the authority. Replace the partial-write continuation path.
Collect one bounded reply and verify usage/terminal status before any worker success bytes.
Route an error through the same fence or give the workstation UI the status.

### Gemini physical ingress/egress

[`oc_google/text_adapter.py:62,222`][source-34] is fixture-only.
[`oc_google/text_turn.py:153,165,187,219,257`][source-35] uses a private fake peer and fixture
claim. [`oc_google/text_broker.py:112–119`][source-36] submits the worker response before
fixture settlement. [`oc_google/native_proxy.py:15,91,122`][source-37],
[`oc_google/metadata_destination.py:369`][source-38] and
[`oc_google/native_enrollment_acp.py:73`][source-39] expose existing forwarding/metadata and
enrollment writes.

Introduce a distinct production authenticated inference egress path with exclusive access to its
network socket. Retain metadata/auth channels with independently constrained operations and
endpoints. Both native handoff and inference attempt consume distinct states of one reservation.
ACP evidence and metadata receipts are insufficient. No production activation before the Google
live gates prove account, wire semantics, billing, all five tool counts and attributable
terminal usage.

## Authority entry, transaction and release order

The [dispatch and recovery flow](WALKTHROUGH.md#dispatch-and-recovery-flow) defines
the public launch sequence. The production writer operations in that flow use the
authority and lifecycle ordering below.

1. Use one protected workstation authority service and one serialization domain across the initial
   pair of scopes. Give the foreground owner an authenticated, process-bound registration. An effect
   permit exists for one operation and one bounded critical section. Bind it to the authority/cohort
   incarnation, owner and generation, effect type, exact route and observation revisions, and deadline.
   Keep it within the service; no transferable write permit or usable transport passes to a worker,
   relay or file helper. Pin persistent authority and protected root identities to independent durable
   continuity and verify entry, current names and incarnation. Bind the worker connection to the
   original passed descriptor, job and generation. Pin the precise native holder separately.
2. Before enabling this service, durably close entry for predecessor writers, freeze their cohort,
   and drain each old permit or prove the holder has lost the ability to act. Reconcile holds and
   install scope mapping before authorizing new entry. Authorize new entry only after verifying an
   old binary, daemon, process or restored path cannot regain usable credentials, grant or inference
   egress. Deployment must enforce this at both custody and physical egress. A lock convention, process
   list or new launcher path alone cannot cover a nonparticipating writer. If an old path cannot be
   enrolled, drained or excluded, leave the affected route closed.
3. Acquire the outer authority fence before any effect-capable local store operation. Recheck owner,
   epoch and deadline. Read the protected config and sealed observations, then policy, registration,
   lease and canonical exposure in that order. Subtractive policy operations may use the protected
   policy records alone. The policy suboperation enters its permanent lock and then its independently
   registered store permit. Its evidence callbacks read sealed authority values, so they never
   reacquire outer authority or perform network I/O. Release that permit and policy lock before the
   next store suboperation. Use bounded leaf calls for registration and lease and close each before
   canonical exposure. Where a legacy multi-lock operation must be preserved, the only permitted
   nested branch is registry/profile → connection state → grant/lease → canonical exposure →
   slot-local leaf. Release in reverse. Establish the exact permitted branch by code review and
   instrument it in tests. No legacy lock holder may call up into authority. Exclude long-held
   Google registration/cold and OpenAI run/lifetime paths until their effectful transitions can use
   this ordering. Create a pinned, existing-lock canonical ledger primitive that consumes an
   already-held context. Avoid recursively acquiring today's `ExposureLedger._locked`, whose
   legacy open uses `O_CREAT`, and today's `ScopedExposure.first_write` callback ordering.
4. For a mutable observation, publish and verify a blocking prefix under authority, release the
   fence and obtain restricted evidence within a deadline. Reenter, compare the exact pending
   operation, and durably publish compatible current evidence, a new epoch or a stale marker.
   Observers need independent continuity for account, credential and billing. Unknown or overlapping
   account/quota scope denies. Unknown authoritative billing/overage evidence closes Google. Verify
   local request, concurrency, usage and attempt bounds against current headroom. Admission and
   settlement share one canonical scope derived from authoritative account/quota/window evidence.
   Labels, policy generations and model switches cannot create new headroom.
5. Lifecycle and authority never nest. Record and bind lifecycle intent and role identities before
   effects, transfer verified cleanup custody before `CREATED` and read back both guard releases.
   Only then use the authority fence to install a live lease, one-use grant and readiness, after
   verifying exact placement and custody. On stop, commit denial under authority before host waits
   or teardown. Once authority is released, prove exact worker, relay, frontend, holder and
   delegated writer quiescence under lifecycle. Read back custody release. Any surviving or
   unverified execution custody blocks replacement across providers. A verified-disjoint dispatch
   can proceed past an exposure hold only after custody has been released.
6. First validated request atomically consumes the generation's one-use claim and reserves
   worst-case local exposure. Bind the digest of the approved request, original descriptor,
   generation, route and current evidence. Persist and read back spent/possibly-sent before the
   first native handoff or direct inference slice. Google separately validates the exact lowered
   operation, endpoint, credential/account, model and complete body, including deterministic
   invariant fields. Spend its single attempt substate in the same canonical claim before the
   first authenticated inference slice. No second reservation. Use the same checks on reused
   transports and close all fallback, auto-inference, hidden retry and fanout paths.
7. Prepare bounded transport buffers outside the fence. Reenter for each physical write, compare
   current authority and every bound revision, claim/offset and pinned recipient, check the sticky
   stop and absolute deadline, and perform one finite nonblocking socket submission before release.
   Qualify explicit TLS staging and sole ownership of the underlying writer, or a measured equivalent
   that prevents later implicit flushes from reads, TLS continuation, background writers or close.
   Would-block waits outside. Retain only digests of request and reply content in receipts.
   Commit revocation or retirement by durable closure plus readback under the same fence.
   A pending signal can race the one already checked syscall. After committed closure, there
   are zero later application socket submissions. Kernel delivery of bytes accepted earlier
   has its own timing.
8. Verify terminal provider and holder disposition, request binding, authoritative usage, tool
   counts and bounded reply. Commit exact settlement and verify readback before the first success
   byte to the original worker. Recheck current authority and settlement on each worker slice.
   Record separate final delivery disposition. Failure to deliver cannot erase a charge or reopen
   a spent claim. Recovery may settle accounting after retirement without re-enabling delivery.

## Separate principals and cohort migration

Recommended Gate 1 decision is a host-managed authority under a dedicated UID and mandatory-access
control domain, plus a separately administered boot, network and continuity control plane. On the
target Fedora topology qualify a root-owned systemd deployment with SELinux enforcing. Pin unit and
binary provenance. The launcher user, devbox, jobs, relays, old CLIs and sandbox Chromium have no
credential file/FD access and cannot join the authority or holder's cgroup or namespaces, trace them,
or manipulate their executable or principal. Its restricted local IPC authenticates the caller and
returns only redacted status and bounded delivery over the verified job channel. Broker credential
files are service-owned, absent from workstation user and worker-visible mounts. The pinned
Gemini holder, where it must have native credential state, uses a distinct constrained principal
and private exact-profile mount and gets only the current phase connector. Disable inherited
descriptors, coredumps and credential-bearing debug interfaces across all participants. Root and
the separately administered control plane are outside the workstation-user/shared-job threat model.

Deny direct provider/auth/inference egress from the managed worker, old sandbox routes and native
holder. Enforce on the host outside those principals, across IPv4/IPv6, TCP/UDP, re-used connections,
proxy/direct/alternative network paths and nested sidecars. Allow only the authority-owned,
authenticated phase-specific network writer to reach each applicable provider destination. For
migration, separate an old user's ordinary interactive login traffic from authority-owned managed
inference. Where browser OAuth needs HTTPS, use a bounded attended authentication path whose
permitted endpoints and leak surface are independently verified. If a retired writer can still use
an old credential over an allowed path, access is still open and the route cannot activate. A
same-UID daemon or voluntary wrapper is a fixture alternative only. An isolated workstation VM
with a host-verified exclusive connector and separately administered vault is the production
alternative if the service principal and egress policy cannot be deployed.

Cut over in this order:

1. Publish and read back a deployment freeze at the independent continuity anchor before
   identifying the predecessor cohort. Install default deny for old egress and ensure it takes
   effect for existing connections as well as new ones. Stop and verify predecessor processes,
   holders, leases, writers, cgroups and descriptors, including background credential, custom
   root and legacy canary/diagnostic paths. Retire pinned units and verify their closed entry
   across restart. A paused process with an old FD or restored directory must remain unable to act.
   Fixed attended proofs also default to denied after cohort retirement. If a fixed proof is
   needed after migration, port it to a separately typed, one-use service operation and test its
   exact wire/ACP and retirement fences before cutover. The old proof binary, review or receipt
   supplies no exception to the retired credential/egress rules and no standing approval.
2. Quarantine discoverable legacy token/profile files, canary and abandoned or alternate roots,
   copies and backups inside the supported installation. Quarantine means changing principal
   access or migrating to protected custody, with exact identity/readback, rather than moving
   the pathname under the same user. Revoke or supersede all old bearer and refresh credentials
   at provider authority and prove the old access is ended, including old access tokens until
   verified invalidation or expiry under blocked egress. A local file inventory cannot establish
   absence of undiscovered copies. Handle any legacy roots or tokens whose ownership/revocation
   is unresolved as a hold on that candidate authority. Import only redacted, verified historical
   controls/holds. Freshly provision a service-owned credential after verified quarantine and
   use an attended approval for the new registration.
3. Anchor the cohort, canonical scope and store incarnations, accepted generations and exact dirty
   transaction prefixes independently from broker data directories. Recommended qualification
   is a separately protected host supervisor with a monotonic checkpoint in independently
   rollback-protected storage, such as an attested TPM-bound counter plus an authenticated
   protected commit record. Prove crash-safe agreement, platform availability and reset behavior
   before adopting that implementation. An independently hosted monotonic witness is an alternative
   if the deployment can meet the privacy and local-operation deadline constraints. No prompt,
   credential, raw response or private account identifier goes to a witness. A second file copied
   or restored with the broker's ordinary backup has no independent authority. Identity/counter
   loss leaves closed entry and attended reconciliation.
4. Verify the new principal, loaded access controls, exact credential custody and protection of
   the anchors, then publish and verify the new cohort entry. Test a genuinely fresh process with
   the prior binaries, restored old files and alternate root, and attempt old unit restart and
   reuse of a retained synthetic bearer/FD. Require both protected store denial and inability to
   reach authenticated inference. Failed migration retains deny and every imported hold.

## Common teardown protocol

The audited [`oc_openai/shell_cleanup_owner.py:1028,1067,1099,1129`][source-40] reconciles slots
before the lifecycle lock, can proceed from grant revoke failure to container removal, and
conditionally deletes released roots. Both explicit RPC and detached lifeline/control EOF
([`oc_openai/shell_cleanup_owner.py:1285–1346`][source-41]) call that same teardown. The host
recovery lane ([`oc-sandbox:1290–1378`][source-42] and [`oc-launch-recovery.py:183,205`][source-43])
can remove exact Podman resources and clear receipt state. The launcher has a separate
[`oc-sandbox:3085–3093`][source-65] handoff that sends placement, receives `CREATED`, clears the
recovery receipt when applicable and releases the launch guards. Route RPC, EOF and host recovery
through the same persistent generation-disposition protocol, keyed by protected run, epoch, exact
grant/lease and custody incarnation. A local grant lock or an old cleanup-owner reply cannot
attest production denial.

1. Before creating any effect, persist the cleanup owner and the generation's disposition
   domain. Creation may be under lifecycle only after establishing the service-owned durable
   generation state as inert with zero possible grant. Give the detached cleanup owner a
   restricted, authenticated retirement/readback interface, never dispatch credentials.
2. EOF or explicit teardown requests a deny immediately, even if the foreground owner is gone.
   Recovery does the same before a bound host action. The service serializes closure against
   every physical write and durably reads back its deny plus receipt for this exact generation.
   A dead or unavailable service leaves deployment egress fenced and preserves all cleanup
   state. An independently attested recovery authority can close the old cohort and prove old
   writers permanently unable to act before publishing equivalent deny. Without exact readback
   take no active-generation Podman, root deletion or lease settlement step. Pre-`CREATED`
   guarded rollback may remain lifecycle-only only when the original verified handoff evidence
   proves the generation was never activatable. Otherwise publish/verify deny first.
3. Release authority before taking lifecycle guards. Stop and verify exact worker, relay,
   holder and delegated writers using pinned identities and completion evidence. Preserve grant,
   lifetime and lease witness roots. The cleanup owner publishes exact physical absence and
   durable custody evidence, then releases the lifecycle barriers.
4. Under authority, verify denial and matched quiescence evidence before settling the lease or
   marking the slot released. Record lease tombstone and matching release in both journals with
   readback; reconcile instead of synthesizing an ack if either side is ambiguous. Exposure
   settlement is independent and can remain pending. Only verified resource retirement and
   durable lease settlement permit a separate lifecycle-only pass to remove exact residual slot,
   grant and session roots. Verify absence and release final custody under authority afterward.
   Keep independent receipts for any held exposure and for unfinished cleanup. Either route
   stays blocked from replacement while an old execution writer or resource is uncertain.

Recommend an explicit deny-only service endpoint and mandatory receipt checks in both shell and
detached helpers. An independent recovery-only supervisor may do that operation after proving
prior authority quiescent. Retaining the present fallback to best-effort grant revocation would
leave the cross-writer ordering unproved.

## GPT phases and physical writers

The operator chose the fenced credential-bearing metadata lookup with a TTL refresh while the UI
is open (see [open decisions](#open-decisions-and-feasibility-gates)). The alternative in the
second half of the "Qualification or dedicated credential-bearing metadata" row below, and in
the decisions table, describes one such lookup before activation. The decision repeats it on a
TTL while the UI is open, with the same constraints and the added refresh bounds on every
refresh, and the picker shows the result. "Refresh" in the table below still means the
credential or token refresh, which the lookup never performs. The prequalified snapshot is not
used. That row's first half and the GPT row of the [test matrix](#test-matrix), which requires
zero `/v1/models` writes from ordinary discovery, predate the decision and must be revised
before Gate 1 review to cover bounded, fenced TTL lookups.

[`oc_openai/connection.py:1069–1074,1136–1154`][source-44] performs an authenticated
`GET /v1/models` before constructing the ordinary attempt's write fence. The public
`models` entry at line 1097 can refresh as well. [`oc_openai/connection.py:884–951,1017–1063`][source-45]
performs issuer keys fetch, code exchange and refresh, and [`oc_openai/connection.py:1341–1369`][source-46]
performs issuer discovery and remote revocation after local retirement.
[`oc_openai/responses.py:16–25,695–743`][source-47] allows fixed origin/path pairs and an
issuer-provided revocation path, then sends the partial-write tail outside the first
dispatch callback. A connection lock or authenticated hostname alone cannot restrict
an operation to its intended phase.

Use the same exclusive service principal, sole physical writer, partial-send accounting
and authority fence as the inference path for every GPT application write. The classifier
must match phase, method, exact destination/operation and pinned credential or challenge
at the physical writer. A typed phase has its own absolute deadline, bounded send count
and verified durable spend where consumption is possible. The service validates frames
and limits before first byte and rechecks retirement state, owner or operation authority,
phase, credential and offset for each slice. Do not follow redirects or let ordinary
dispatch initiate refresh on 401, retry or fall back. Only applicable case below is allowed.

| Phase | Allowed effects and transition |
|---|---|
| Attended connect | Protected generation with a bounded browser handoff and matched callback, including authority-fenced local redirect/acknowledgement associated with that transaction. Exactly one code/PKCE exchange at the fixed issuer token endpoint and one qualified issuer signing-keys retrieval as needed. Bind returned account and scope before publishing tokens. No inference, grant or catalog bearer on this phase. An ambiguous callback, partial exchange or lost readback preserves the pending hold and cannot replay the code. |
| Qualification or dedicated credential-bearing metadata | Recommend removing the `_interactive_attempt` model lookup from the ordinary path. Publish a bounded current model/qualification snapshot, pin it to the same account, token revision, route and configuration, and keep the discovery frontend inert. If evidence is stale, decline that row until a separately scheduled service operation is verified. An alternative is a distinct fenced metadata step before activation with one exact bearer-bound `GET /v1/models` to the qualified API origin. It needs a current qualified registration, separate bounded metadata permit and fresh stand-alone readback. It has no worker grant or inference authority, may not refresh implicitly, and cannot occur between validated body/claim and first inference bytes. |
| Same-lineage refresh | A single restricted token-endpoint write with exact refresh ticket, expected lineage/revision, scope and pinned issuer. Durably block inference and write the refresh spend first. Verify the returned account and revision increment and commit readback before a new generation. An unverified result preserves hold or requires attended recovery. Stale tickets and sessions cannot publish authority. |
| Ordinary inference and delivery | One measured `POST` to the reviewed subscription Responses endpoint with the exact body and current credential revision. Require current standing policy, qualification, original descriptor and durable canonical spend before any wire byte. No model discovery, authentication, refresh, retry or revocation traffic through the inference writer in this phase. After verified terminal usage/settlement, allow only the bounded delivery to the original job. |
| Retiring or retired | Deny and read back ordinary authority first. With a separate, exact retirement-only operation, permit bounded issuer discovery (no token) and one refresh-token revocation to the pinned, validated issuer endpoint. Use only the exact retired credential moved into isolated retirement custody. It is never usable in a general API transport. A revoke permit derives from the verified deny and retirement journal and remains valid after foreground loss solely for that bounded action. Bind the endpoint to the exact qualified issuer and approved revocation method/path with no redirects, bound the deadline and spend, and record confirmed result, failure or uncertainty. A lost or failed remote result can leave revocation unresolved. It cannot reinstate selection, grant, local credential or dispatch. |

## Google phases and physical writers

The operator chose the unmodified workstation `agy acp` harness behind oc-sandbox as an interface,
with OpenCode's full tool suite and all LLM traffic leaving from the workstation
(see [open decisions](#open-decisions-and-feasibility-gates)). The design below predates that
decision and is kept as the audited baseline until the revised Google writer design replaces it.
These also predate it and assume one text-only attempt per turn: ordering step 6's single attempt
and reservation, the "Gemini physical ingress/egress" participant, the Google row of the
[test matrix](#test-matrix), and the ordinary launch [walkthrough](WALKTHROUGH.md)'s text-only
scope, which keeps worker tools out of the slice, rejects tool declarations, allows one inference
attempt and requires the five zero tool counts.
The [revised design](GOOGLE_HARNESS_WRITER.md) is proposed for Gate 1 review. It answers each of the
seven requirements in the decision item and states which of the baseline proofs below it keeps and
which it replaces. Until that review passes, Google stays closed and this section stands.

The audited [`oc_google/registration.py:960`][source-48] orders selected outbound metadata writes; enrollment
[`oc_google/enrollment_session.py:86,136,170`][source-49] separately publishes native replies and manages channels.
The proxy pump ([`oc_google/native_proxy.py:76–91`][source-50]), native CONNECT reply/TLS
([`oc_google/native_transport.py:204–232`][source-51]), [`oc_google/native_browser.py:54–97`][source-52] browser/loopback callback
forward and input helper, [`oc_google/auth_offer.py:497–571`][source-53] callback and browser acknowledgments,
[`oc_google/native_enrollment_acp.py:61–78`][source-54] native stdin and fixture ACP
([`oc_google/_offline_acp.py:149,174–214`][source-55], [`oc_google/text_turn.py:219`][source-56]) are distinct physical edges.
A callback gate on one end does not serialize the final callback write on the other end.

The service owns every bearer-bearing or credential-bearing writer, including OAuth codes,
PKCE, refresh tokens and replies, native profile installation, native TLS metadata replies,
forwarded callback and ACP IPC. It also owns phase-specific CONNECT, tunnel and control sends
that can enable those writes. The OAuth browser may produce input on the attended path, but it
has no broker credential or privilege to forward, replay or approve a callback. Pin the actual
native cgroup, namespace, unit, process/descriptor identity, operation, expiry and phase epoch.
Allowlist exact typed frame, route, direction and bounded count for each reviewed phase:

| Holder phase | Allowed effect classes |
|---|---|
| Signed-out bootstrap and attended enrollment | Pinned initialize, reviewed session and authentication ACP commands only. One exact OAuth callback with matched state, one code exchange, subject and narrowly scoped metadata checks only. No inference. Bind callback socket to the enrolled invocation before consuming the code. |
| Cold verification and credential refresh | Approved pinned metadata/catalog operations and refresh ticket once, under the pending credential transition. OAuth browser callback and enrollment operations are absent. Bind returned credentials to the current lineage or close it. No inference. |
| Ordinary holder startup | Measured configure/metadata operations whose exact semantics and credential binding are qualified. No callback or refresh write through the ordinary holder. Retire and re-prepare after any validated revision change. No inference before the claim. |
| Ordinary handoff and egress | One epoch-bound `session/prompt` with exact session, ACP request ID and approved text. Accept only the exact response ID and session on the admitted invocation. One separately fenced authenticated inference attempt with independently checked envelope and terminal usage. Compare the actual ACP prompt's exact text against the trusted submission and measured projection even if all IDs and final wire bytes match. Verify actual ACP reply text against the independently observed upstream reply's measured rendering projection, including any approved deterministic transformation, before settlement can authorize delivery. No other ACP methods, refresh, auth, tool requests, automatic calls, retries or sibling egress. |
| Stop, drift or retirement | No later application bytes on any prior phase channel. Discard queued writes and revoke exact connections, holders and staged reply state. |

For every credential-bearing edge use the same authority serialization and one finite syscall per
slice, with current phase/offset check and verified durable spending before the first consumable
operation. Holds survive partial writes or lost readback. Recommend replacing credential-bearing
opaque copy pumps with service-owned, explicit record/staging I/O and exact provider verifier.
If a small in-namespace writer is unavoidable, it may be a pinned part of the authority principal
with a supervisor-mediated operation fence that actually spans its syscall and holds until completion
or independently verified process loss. A pre-approved asynchronous relay, TLS socket with hidden
flush or process with unchecked alternate channel is not equivalent. If neither topology qualifies,
Google stays closed. Provider-side billing/usage and no-paid-fallback remain independent gates.

## Approval lineage and current token revision

The current v2 record uses exact `CredentialIdentity.generation`
([`oc_providers/standing_policy_records.py:74,153,183,278`][source-57]) and `_route_rules` compares
the whole credential in [`oc_providers/standing_policy.py:456`][source-58]. OpenAI refresh replaces
the token pair inside the existing connection binding ([`oc_openai/connection.py:1017–1063`][source-59]).
Neither record forms the full attestation required for routine refresh without a prompt.

Recommend a new explicitly versioned rule schema. Bind standing assent to stable provider,
stable instance ID, verified account identity, credential lineage and its approval epoch,
subscription mode, placement, exact model/config and billing scopes. Separately track a
monotonic token revision and generation-bound credential fingerprint in the protected
registry, with independent continuity and exact current session/dispatch binding. Claim,
native handoff, authenticated egress and worker delivery require that precise current revision.
A verified refresh first commits a blocking transition and retires any executable grant bound
to the old token. Outside the fence, a dedicated restricted writer obtains and independently
verifies the same account, instance, lineage, auth mode, claim scope and applicable charging
terms. Commit exactly one newer revision with durable readback, and invalidate all old
credentials and holders locally. A fresh operator submission under unchanged standing assent
then needs no extra approval prompt. Pending refresh can finish before opening the fresh
generation; a refresh interrupting a submitted generation stops that turn and never replays it.
Reconnect/reauthorization changing the lineage, account, scope, or mode, an ambiguous
refresh or revision rollback denies use. Account change cannot rebind a rule by switching
back. A new verified identity requires fresh attended rule publication. Treat v2 rules as
requiring attended schema migration with exact carried scope and no automatic authority.
Exact token-generation consent after every refresh is simpler but violates the ordinary
experience. If same-lineage evidence is insufficient, close eligibility rather than weaken it.

## Aggregate exposure and recovery

Define a stable quota-pool identity from verified subscription account, charge/usage pool,
units and provider-anchored window scheme. Account aliases, credential versions, route and
provider labels do not create independent pools. Support overlapping rules by charging every
proven applicable pool (including a shared cross-route pool) atomically under the common
authority. An uncertain overlap blocks. For each current pool/window, count request-attempt
and usage headroom separately as cap minus settled committed consumption minus outstanding
worst-case reservations. Count outstanding active claims against concurrency independently
of whether the upstream request is already accepted. A single attempt envelope may consume
multiple measured units. Reserve every dimension with one deduplicated operation ID and
retain the attempt debit for any possible send unless there is authoritative no-send proof.
Cross-policy rules cannot enlarge the pool cap, and separate rule-local bounds may only
narrow it. A settled claim replaces its reserve with attributable actual usage atomically,
retains the charged attempt count and cannot refund twice. Out-of-bound or contradictory
usage persists the evidence and blocks further dispatch. Ambiguous or late claims retain
the conservative worst case until separately reconciled.

A window change must be independently verified and monotonic; local wall clock, route changes
and restarts cannot replenish headroom. Keep historical window records and all unresolved
claims. Late settlement attaches to the original reserved window; if actual provider attribution
can cross the boundary, debit or hold all candidate windows conservatively until confirmed.
Keep the unresolved claim in any active concurrency calculation until terminal disposition.
Compact only verified final history with retained summaries and operation tombstones, within
a reviewed retention and bounded growth policy. A coherent old ledger-and-anchor backup
cannot roll back a pool's high-water mark. The independent witness commits pool/window
epoch, journal revision and digest and unresolved prefixes; on mismatch or lost continuity,
hold possible pools without resetting capacity. If no reliable provider window evidence is
available, a separately disclosed conservative persistent local cap without automatic
rollover is an alternative, subject to existing provider charging requirements. The current
[`oc_openai/scoped_exposure.py:31,93,196,243`][source-60] checks individual claim bounds, not
settled + outstanding aggregate requests, concurrency, rolling budgets or independent
continuity; use only verified filesystem primitives where their contracts fit.

## Production policy API and exceptional lock order

Recommend a production-only in-authority `validate_for_use` operation with a branded internal
authority context. It returns ephemeral typed evidence bound to the current policy head/rule,
stable approval lineage, token revision, config/observation epochs, exact placement/model,
canonical pools and current claim. Its only consumer is the authority while the outer fence
remains continuously held. It does not invoke reserve or the socket writer under the policy
or observer leaf locks. Use a sealed observation-only adapter backed by already verified values
inside outer authority, with local bounded protected identity/digest reads. At first claim,
check projected headroom under the canonical ledger and reserve after policy leaves unlock but
before outer release. For continuation/delivery, validate the specific already-reserved/settled
claim and current authorization instead of requesting new headroom. No network call, prompt,
participant reentry or mutable observer begin inside policy callbacks. A separate authority
observation transaction handles mutable reads. Existing `synthetic_use` at
[`oc_providers/standing_policy.py:587`][source-61] calls arbitrary fixture callbacks inside policy locks
and supplies no production capability. An alternative is a transaction callback under all
locks, which risks inversions and makes blocked durability operations affect store recovery.
Do not promote that fixture callback.

Normal order is **outer authority → existing pinned policy lock → short continuity operation**.
Release policy/observation leaves before registry/lease or canonical exposure. The existing
[`provision` method][source-62] enters a continuity provisioning context before opening the
store lock. Make provisioning an exceptional closed-incarnation path. Under outer authority
reserve the unused root and durably record a provisioning-pending permit with the continuity
operation lock held briefly, then release the continuity lock. Open and pin the new store/lock with no
ordinary entry possible. Under the store lock use short continuity verify/bind/finish operations
for exactly that permit. Verify protected no-grant contents, control and continuity completion
before exposing entry. Do not retain a mutex across entry into `PinnedStore.open`. If existing
context semantics require that retention, change the interfaces before wiring.

Reset ([`oc_providers/standing_policy.py:310–320`][source-63]) uses independently protected entry to close old incarnation
and freeze its live permits without requiring the old policy lock. Commit/read back closed entry
under outer authority and a short continuity operation, then release both before draining so
holders can finish or acknowledge termination. Reenter authority to verify old incarnation
retirement under continuity; only then provision a successor through the closed path above.
Unresolved or unaccounted holders block reset and use. At no point wait for or reacquire outer
authority holding a policy, continuity, native, lease or lifecycle lock. Recover ordinary
publication under normal ordering. If continuity cannot authorize the exact recovery instance,
keep all grants closed. Use explicit assertions and multiprocess lock-order tests for publish,
revoke, validate, settle, provision and reset.

## Deadlines and interrupted writers

Wait for sockets, processes, evidence and the foreground operator outside the authority fence.
Use bounded acquisition/operation deadlines with a supervised file-only helper for durability I/O.
The helper has no socket, credential or permit and is bound to one transaction and pinned writer
identity. A caller deadline abandons the request. It does not unlock a critical section while a
stalled helper or old actor could still act. Preserve a durable blocking prefix, possible exposure
and custody. Allow independent recovery only after proving old mutators and their write capability
are gone and reading back exact state. Unknown lock identity, lost response, missing readback or
rollback gap remains closed. An interrupted claim or partial write is never replayed. Never infer
quiescence from a PID number or elapsed timeout. Recovery verifies only exact owned resources and
may settle exposure only against independently attributable usage or exact evidence of no send.
In Gate 2, stall the durability helper while the caller still owns its critical section, then
trigger emergency sticky-stop and egress denial from an independent actor. Both fences must take
effect within their bounded deadline without waiting for the stalled helper or acquiring its
blocked lock; the abandoned writer must remain unable to resume a physical write.

## Test matrix

| Risk | Test and required result |
|---|---|
| Legacy writer or two authorities | Pause each applicable old interactive, managed, canary, recovery, diagnostic, refresh and registration path before entry or while holding a permit. Race freeze/drain, restart, old binary invocation, protected directory/lock replacement and numeric inode reuse. Use alternate roots, a backed-up synthetic token, inherited FD, live connection, wrong UID and a broker-data-plus-ledger rollback. Require both credential access denial and egress denial. Probe pinning and independent control-plane continuity before opening the new cohort. |
| Stale observations or authority restoration | Exercise same-byte install, A → B → A and ancestor swap, refresh, account switch, instance recreation, paid terms drift and expiry. Fail begin before read and interrupt after each durable transition. Require zero mutable reads when begin cannot be confirmed and no resurrection of old evidence after a witnessed drift. Revoke with every unrelated observation independently unavailable. Prove same-account refresh advances token revision and supports fresh submit without reapproval, while same-label account change, reconnect, stale instance and old prepared request give zero writes. |
| Reservation and shared limits | Race two differently labelled routes sharing a scope and exhausted budgets. Include old unresolved claims, unknown or overlapping scope, quota/window changes, restart and disjoint positive control. Require one scoped reservation, durable worst-case charge on uncertainty and no replenishment through route/config/credential changes. Test account aliases sharing a pool, settled usage + outstanding reservations over cap by one unit, rollover and late settlement straddling the boundary, duplicate settlement, wrong window and coherent old-file restore. Test conflicting, missing and over-bound terminal usage. |
| Mutation vs physical byte | Independently count actual application socket submissions. Race both orders of config, approval, observation, lease, exposure, owner and retirement mutations against claim and first/later/final native, upstream and worker slices. Inject prefixes, would-block, TLS want-read/write, transport reuse, later implicit flush and sticky stop at the syscall boundary. Require no bytes after verified commit, no uncounted writes, no second attempt and no success before read-back settlement. |
| Crash, lock order and custody | Interrupt before/after both lifecycle releases, grant activation and journal begin/install/fsync/readback/settlement. Inject stalled helper, owner loss, PID reuse, stale descriptor and lost final response. Repeat explicit teardown, lifeline EOF, control EOF and recovery-only entry with forced missing deny or lease readback. Count real mutations and require deny before any cleanup, physical proof before lease release, retained witness roots until both release receipts, and exact residual cleanup afterward. Race provision/reset and normal validation with paused holders. Require no inversion, replay or replacement with unaccounted resources. |
| GPT credential-bearing physical writes | Count actual socket submissions and independently observe complete wire operations. Positive controls verify one bounded qualification models read, one attended exchange, one same-lineage refresh, one healthy inference, and one exact remote revocation after locally verified deny. Ordinary discovery and inference make zero `/v1/models` writes. Pause at first, partial and final slice of every credential phase and race wrong phase/destination/credential, owner loss, cancellation, refresh revision change, deadline and retirement. Require zero cross-phase bytes, no post-deny inference or worker delivery, and no credential-bearing continuation/retry or fallback. Test stale refresh/exchange tickets, bad issuer metadata, alternate revocation paths and lost remote acknowledgment; verify remote revoke authority cannot access ordinary API or reactivate the retired generation. |
| Google authenticated boundary | Use genuine-looking fake ACP and independently count what reaches the fake upstream. Try wrong authenticated subject, credential generation, build, endpoint, model/body/context, retries, fanout, invalid bounds, missing billing/usage, and each of the five independent tool signals. Count actual ACP pipe/frame writes independently of method parses or provider calls: zero prompt before claim or after denial, one bounded prompt after claim, no unlisted startup command, and no extra prompt or credential-bearing write from retry or cancellation. Inject a valid-looking reply with wrong ACP request ID and separately wrong session ID. With correct IDs and independently correct upstream request/reply bytes, separately substitute actual ACP prompt and actual ACP reply text. A prompt mismatch blocks handoff; a reply mismatch blocks success settlement and delivery even with verified upstream terminal evidence, while retaining or conservatively reconciling accounting for the attempted turn. Require zero stock success and reject later success receipt replay. Probe every bearer-bearing proxy/callback/TLS/ACP direction after phase retirement. Verify zero disallowed inference bytes and no success without verified settlement. |
| End-to-end and qualification | In the exact sealed guest, exercise two-route ordinary launch with fake peers, isolated credentials/state sentinels, positive readable job data, and verified teardown. With unique synthetic raw prompt/reply markers and exact byte-level request/reply digests, scan journals, receipts, logs, spool/temp files, crash artifacts, and prior or migrated roots after success, failure, and restart. Scan raw and supported encodings; require absent raw sentinels and present exact digest fields in the expected receipts. Specify any controlled ephemeral stock display state in the reviewed topology and independently verify it never becomes a durable artifact. Demonstrate retired fixed-proof binaries and receipts give zero credential access or physical writes after cutover. Where a fixed proof is required, port and test the one-use service phase before cutover and independently authorize any live canary after Gate 1. As applicable run syntax, diff, real Podman security and parallel gates, hosted checks and exact-head reviews. Leave Human review open. |

Gate 1 requires security and general review of the actual authority/cohort deployment plan,
independent continuity and scope evidence, bounded OpenAI writer, and Google verifier/egress
feasibility. Fixture-based evidence can guide implementation. Production wiring and live
activation require separate clearance.

[source-1]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_providers/config.py#L166-L534
[source-2]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_providers/standing_approval.py#L299-L469
[source-3]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/proof_gate.py#L157
[source-4]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_providers/standing_policy.py#L86-L732
[source-5]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_providers/standing_policy_fs.py#L107
[source-6]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/profiles.py#L313-L401
[source-7]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/profile_backend.py#L189-L348
[source-8]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/connection.py#L747-L1305
[source-9]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/connection_state.py#L364-L561
[source-10]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_google/registration.py#L625-L1198
[source-11]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_google/account_binding.py#L61-L98
[source-12]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_google/connect.py#L376
[source-13]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_google/native_namespace.py#L79-L88
[source-14]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_google/native_transport.py#L78-L132
[source-15]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/connection.py#L470-L1281
[source-16]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/connection_job.py#L51-L152
[source-17]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/managed/relay.py#L118-L148
[source-18]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/session_admission.py#L316-L501
[source-19]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/shell_cleanup_owner.py#L475-L1067
[source-20]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/session_broker.py#L3446-L3476
[source-21]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/exposure.py#L303-L629
[source-22]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/scoped_exposure.py#L93-L243
[source-23]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/live.py#L178-L468
[source-24]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/canary.py#L647-L668
[source-25]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/canary_ledger.py#L518-L709
[source-26]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/recovery.py#L175-L226
[source-27]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/worker.py#L181
[source-28]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/managed/broker.py#L170-L216
[source-29]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_providers/prepared_route.py#L196-L302
[source-30]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_providers/worker_handoff.py#L97-L121
[source-31]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/connection.py#L708-L1135
[source-32]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/responses.py#L700-L743
[source-33]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/session_broker.py#L598-L783
[source-34]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_google/text_adapter.py#L62-L222
[source-35]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_google/text_turn.py#L153-L257
[source-36]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_google/text_broker.py#L112-L119
[source-37]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_google/native_proxy.py#L15-L122
[source-38]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_google/metadata_destination.py#L369
[source-39]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_google/native_enrollment_acp.py#L73
[source-40]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/shell_cleanup_owner.py#L1028-L1129
[source-41]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/shell_cleanup_owner.py#L1285-L1346
[source-42]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc-sandbox#L1290-L1378
[source-43]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc-launch-recovery.py#L183-L205
[source-44]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/connection.py#L1069-L1154
[source-45]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/connection.py#L884-L1063
[source-46]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/connection.py#L1341-L1369
[source-47]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/responses.py#L16-L743
[source-48]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_google/registration.py#L960
[source-49]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_google/enrollment_session.py#L86-L170
[source-50]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_google/native_proxy.py#L76-L91
[source-51]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_google/native_transport.py#L204-L232
[source-52]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_google/native_browser.py#L54-L97
[source-53]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_google/auth_offer.py#L497-L571
[source-54]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_google/native_enrollment_acp.py#L61-L78
[source-55]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_google/_offline_acp.py#L149-L214
[source-56]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_google/text_turn.py#L219
[source-57]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_providers/standing_policy_records.py#L74-L278
[source-58]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_providers/standing_policy.py#L456
[source-59]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/connection.py#L1017-L1063
[source-60]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/scoped_exposure.py#L31-L243
[source-61]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_providers/standing_policy.py#L587
[source-62]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_providers/standing_policy.py#L278-L284
[source-63]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_providers/standing_policy.py#L310-L320
[source-64]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc_openai/session_broker.py#L3503-L3584
[source-65]: https://github.com/gorban/opencode-sandbox/blob/6bbb3110897d0fe11cc8e5fb83fef3347c27884c/oc-sandbox#L3085-L3093
