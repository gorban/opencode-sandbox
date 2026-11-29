# I4f Gate 1 · Authorize one stock worker tool and one continuation

Parent: [I4f](../../../prd_i4f.md#offline-stock-tool-proof) ·
[I4fa first-write boundary](../../../prd_i4fa.md#first-inference-and-model-switches) ·
[I3a worker credential isolation](../../../prd_i3a.md) ·
[M1 provider-side tool restrictions](../../../prd_m1.md)

Review base is main at `ddb54bde1fcb23ffb6bfbcaedbc57edf328edb12`.
Security and general design reviews are pending. This walkthrough scopes the second of
two offline stages on one OpenAI Responses route. The first stage qualifies prepared
text-only admission through the public launcher. The second adds one stock Full `patch`
call and one continuation on the same route. Use a fresh synthetic named subscription,
a disposable job, and a sealed guest. An independent fake upstream sends a single Add
File call for a fixture-owned path and then returns exact terminal text `ok`. The test
checks exact file bytes and the stock session export to corroborate execution by the
measured client. Existing zero-tool admission and live defaults stay in force.

## Prerequisites and ownership

- [#107](https://github.com/gorban/opencode-sandbox/pull/107) is merged. Its fixture measures
  the cumulative stock wire shape. Draft [#121](https://github.com/gorban/opencode-sandbox/pull/121)
  owns durable handoff evidence for the tool batches. Refresh its diff against current main,
  resolve its conflict, clear exact-head review, and repeat the sealed run before reusing
  its evidence. This walkthrough proposes broker admission beyond that fixture delta.
- [#125](https://github.com/gorban/opencode-sandbox/pull/125) owns failed-launch retirement.
  [#133](https://github.com/gorban/opencode-sandbox/pull/133) supplies private prepared
  text-only admission and a separate original-worker descriptor fixture. Its [public
  launcher follow-up](https://github.com/gorban/opencode-sandbox/blob/be35f730a613b9a3f2f11dcaff956064aa509941/docs/prds/spikes/i4f/shared-provider-admission/IMPLEMENTATION.md#public-launcher-follow-up)
  supplies the basis for the text-only predecessor below.
- [#127](https://github.com/gorban/opencode-sandbox/pull/127) and
  [#128](https://github.com/gorban/opencode-sandbox/pull/128) own synthetic stock picker evidence.
  [#131](https://github.com/gorban/opencode-sandbox/pull/131) observes earlier transcript data on
  the newly selected synthetic route. Phase 1 retires the launch and obtains a fresh selection
  for a fresh conversation. The route is fixed for the lifetime of this proof.
- [#129–#130](https://github.com/gorban/opencode-sandbox/pulls?q=is%3Apr+129+130)
  cover synthetic reply or text grant binding. #132 and #134–#142 cover provider-specific
  text qualification and holder or artifact work. The proof begins with OpenAI Responses.
  Claude, Google, Mini tool parity, shell, and live grants each need their own qualification.
  Native holder tooling, provider-executed tools, paid fallback, and persistence of a
  tool permission across launches are outside this slice.

## Text-only predecessor

Land a separate, reviewed synthetic text-only slice based on the #133 public launcher
follow-up before implementing the tool slice. Record its exact merged revision and
sealed acceptance evidence here. Its security and general Gate 1 walkthrough must
cover all of the following and its Gate 2 must verify them together.

1. The ordinary attended `oc-sandbox` launcher owns the prepared-route factory. Resolve
   the choice on the workstation. Bind the config digest, foreground owner, placement,
   route and credential generation, lease, worker and relay incarnations, selection
   epoch, billing and exposure authority to one approved synthetic text turn. Verify the
   pinning and lifetimes before admitting the route. Keep provider registration synthetic.
2. Create and retire the socket-only relay through the verified launch lifecycle. Check
   the relay image, command, socket inode, SELinux contexts and process lifetime. Verify
   authenticated transfer of the original worker connection. Apply the bearer check and
   one bounded parser to that descriptor. Reject invalid framing and input queued past
   the first declared request before admission, bind the exact consumed bytes, and close
   after the first response or refusal. A later arrival on the same descriptor cannot be
   parsed as another request.
3. Durably record the possibly-sent claim before the first credential-bearing send. Use
   the common fence for physical writes and revocation. Authenticate the provider
   terminal outcome, durably settle it, and read it back before writing any response
   bytes to the original worker. Confirm exact response submission before releasing
   the turn. Preserve claims on uncertain delivery or settlement. Prove exact `ok`
   and zero tool calls through the ordinary Full launcher with independent physical-write
   evidence, a positive control and verified teardown.
4. Prove the copied-bearer, wrong peer/job/incarnation, and queued pipeline refusals in
   the table below. A hostile request may carry the genuine bearer. The authenticated
   original descriptor and its verified relay and job identity must still match.

The predecessor leaves the broader Full and Mini picker matrix and other providers to
their existing lanes. Reconcile actual interfaces and lock ordering at its merged source
before approving the tool implementation. A material change in authority or ordering
returns the tool walkthrough to Gate 1.

## Review choices

- **Authority**. Use a host-issued, one-launch grant approved through the existing foreground
  workstation owner. The approval displays the configured instance, exact model, billing policy,
  sandbox placement, one local `patch` operation and one continuation. Bind it to the
  provider instance, upstream model, credential generation, billing and exposure authority,
  configuration, lease, job incarnation and selection epoch. The worker bearer and picker
  metadata carry discovery and request identity. They cannot issue a grant or approve a switch.
- **Request projection**. Stock Full advertises several function definitions even when only one
  will be admitted. Measure and verify the pinned client's exact stock request shape before
  lowering it. Forward only the trusted `patch` definition and required canonical request
  fields. The fake peer emits the Add File operation. The broker compares the assembled
  call to the trusted test definition, including the exact relative path and bytes.
  Refuse unexpected fields or schemas, provider-hosted tools, custom tools, parallel calls,
  and external tool routes. Require authenticated terminal completion and end of stream.
  The worker-facing response stays buffered through settlement and pending handoff readback.
- **Tool execution**. Pinned stock OpenCode executes the call inside the worker, under the
  job's existing filesystem and tool permissions. The independent test checks the actual
  file and session export. Worker-supplied tool output is untrusted job data. A schema match
  or handoff receipt alone cannot prove a worker executed a tool. The grant bounds what this
  broker can send and hand off. Worker filesystem isolation supplies the credential boundary
  even when an already-running worker can perform arbitrary filesystem operations.
- **Continuation**. Accept exactly one continuation that repeats the accepted canonical history
  and appends the single handed-off call and bounded expected result in order. Bind the handoff
  to its exact response identity, call ID, canonical arguments, launch binding and original
  worker connection. Require a new, separately authenticated original TCP descriptor from
  the same admitted relay and job incarnation. Record the originating and continuation
  request identities. The final hop offers zero tools and allows only the expected terminal
  text. An accounting or handoff uncertainty retires the grant for the rest of the launch.

## Walkthrough

```text
preflight:
    verify the sealed source and pinned Full binary, isolated scratch config and guest
    use the sealed fixture transport seam, a fake provider peer and one synthetic lease
    keep fixture activation private to the measured guest source
    deny provider network access from worker and relay
    preflight trusted catalog and route before starting inference
    resolve the exact route on the workstation, then obtain foreground approval
    attach OpenCode with inference closed until the launch identity and grant are installed

first canonical request:
    authenticate worker peer and verify all current route and launch bindings
    validate fresh fixed prompt, empty prior chat and pinned request shape
    lower to the single trusted patch capability
    under the common route, owner, connection, lease and exposure fence:
        durably reserve and consume the initial slot before the first upstream write
        recheck current authority and submit the first credential-bearing bytes in the fence
    fence any subsequent physical submission when finishing the request
    buffer and authenticate the complete response, exact call, terminal usage and EOF

worker handoff:
    under the same authority and journal/version fence:
        verify the exact grant, request, response and original worker connection
        durably settle the initial request and publish a pending handoff
        read back the current durable settlement and pending handoff together
    for each physical worker submission before the final slice, including headers:
        under the same fence verify authority, connection, pending evidence and journal version
        submit the exact next bounded byte slice on the original worker stream
    under the same fence, serialized against continuation admission:
        submit the final slice, including the response terminator
        durably record full submission and read back the exact published evidence
        open the single continuation slot

continuation:
    authenticate a new original worker descriptor from the admitted relay and job
    validate one canonical request and exact ordered history extension
    under the common fence:
        require live authority and verified settled and fully submitted handoff evidence
        durably reserve and consume the continuation slot before the first upstream write
        recheck current authority and submit the first credential-bearing bytes in the fence
    fence subsequent physical upstream submissions for this tool-free turn
    authenticate the exact terminal text and usage, settle durably and read back
    deliver the final worker response under the same physical-write fence and close the grant

recovery:
    handle only the measured startup title locally with zero provider writes
    retire on approval decline, disconnect, lease loss, revocation or owner loss
    cancel active streams and refuse further sends on the retired grant
    retain unresolved claims and handoff evidence if delivery or settlement is uncertain
    after restart, retire the old launch and require fresh authority before a new attempt
    use existing owned-resource retirement and preserve evidence of uncertain cleanup
```

Use atomic, mutually exclusive claims for both slots. Record the pending handoff with
the exact request and response identities, original worker descriptor identity, batch and
digest of the bounded worker response bytes including the terminator. Bind the matching
settlement and pending row to one verified journal version. Persist each transition and
verify durable file and directory publication or equivalent transactional durability.
Read back that exact version from the trusted store. A partial or uncertain publication
closes the grant and preserves the owner-only journal. The submitted row records full
socket submission of the bounded response. Bytes accepted by the kernel can arrive later.

Wait for socket readiness outside the fence. Each bounded nonblocking credential-bearing
upstream send and original-worker send must execute while the common fence is held,
including sends that return a prefix. Claim before any inference request bytes are
submitted. Keep buffered transport writes inside this boundary through the actual
credential-bearing socket submission. Retry a blocked send only after reacquiring
the fence and rechecking authority and the journal. For the final worker slice, keep the
fence through the successful final syscall, durable submitted publication, readback,
and slot opening. If the final slice only partially sends, release the fence without
opening admission and repeat the physical send checks on the remaining bytes. Bound
lock holding and journal work. A waiting continuation can claim only after observing
the committed handoff under that fence. If a commit fails or its result is uncertain,
retire the grant even if the worker received the terminator. Restart cannot recover a slot.

Revocation linearizes under the same fence. A check immediately before a syscall
without carrying the fence across it leaves a race. A send fenced before revocation
can submit a prefix whose bytes arrive later. Once revocation has won the fence, there
must be zero additional physical worker or upstream submissions. After any bytes may
have been written, keep the claim until authoritative settlement. Consider crediting
a proven unsent claim only with independent evidence and separate review.

## Verification on the exact candidate

| Case | Observation |
| --- | --- |
| Sealed positive Full launch | Two complete inference requests and two witnessed first credential-bearing submissions, one settled and fully submitted tool handoff, and one continuation claim. Exact fixture file bytes and one stock tool part. Exact final `ok`. Report the local title, TLS setup, and any discovery or metadata traffic separately. |
| Before authorization, decline, wrong model, other instance, wrong incarnation or stale epoch | Zero claims, zero physical inference submissions, and zero complete inference requests for the rejected case. A separate positive control shows the synthetic peer is reachable through the correct route. |
| Copied genuine current bearer | Copy the valid bearer onto a reachable test path outside the admitted relay, an independent job's relay, and a later launch incarnation. Witness off-channel delivery to the appropriate rejection boundary. Only the admitted original channel succeeds. The failures add zero claims and physical inference sends. |
| Pipelined descriptor | Queue two requests in one transferred descriptor before parsing, including a syntactically valid continuation or another valid bearer. Require refusal before any claim or send. A second request arriving after parsing begins must never be processed as a second request. Verify the bounded close. |
| Extra tool, wrong fixture path, hosted tool, malformed call, second call or incomplete upstream stream | Zero worker tool dispatch. Bad worker declarations add zero inference submissions. A bad upstream response keeps the already-sent initial claim and adds zero continuation claims or sends. |
| Mutated history, mismatched result, duplicate and racing continuations | Invalid requests add zero claims and sends. Pause between the final worker syscall and durable publication and race the exact valid continuation. It cannot claim a pending or uncertain row. After verified full submission, two valid copies can collectively claim at most once. A matching forged result can satisfy the shape check and remains untrusted. |
| Settlement and handoff failures | Fail settlement, pending publication, readback and journal verification before the first worker write. Observe zero worker response submissions in each case. Fail submitted publication or readback after the last slice. The worker may already have received the response, while the continuation stays closed and evidence is retained. |
| Revocation or lost owner at physical write boundaries | Insert a barrier after final validation and before the actual syscall, covering the first credential-bearing upstream send on each hop and each class of worker submission, including the terminator. Exercise both orders. If the holder of the write fence wins, revocation waits and later writes stop. If revocation wins, revalidation refuses the send. Also force a blocked send, then revoke before its readiness retry. Witness zero post-revocation submission of bytes even when earlier bytes arrive later. |
| Partial sends and journal recovery | Force a credential-bearing prefix to be accepted before disconnect or abort. Historical peer parsing can report zero complete requests, while physical send instrumentation must report the first submission and prefix. Do the same on the worker response. Neither case may release unsettled accounting, enable a continuation, or replay on restart. |
| Delivery, report or cleanup failure | Keep the bounded owner-only journal without raw bearer or credential data. Confirm retirement by identity and retain recoverable evidence for uncertain resources. |
| Credential custody and job visibility | A synthetic credential sentinel is known present to the host credential owner. OpenCode, its tool subprocess and relay cannot read the host sentinel through their mounted filesystems, process environment, arguments or inherited descriptors. The stock tool can read job-owned data in a separate containment control. Verify no external provider egress and no original workstation profile mounts. |
| Text-only and billing controls | The existing zero-tool path still makes exactly its separately authorized write. The new grant cannot select a different registration or paid route, carry prior conversation history across a new launch, or authorize another tool. |

Report the base, candidate source and tree hashes, pinned binary and sealed guest inventory,
redacted event counts, and owned-resource cleanup. At the physical writer, record ordering,
byte counts, route/request identity and fence outcomes for first and partial submissions,
without logging raw credential-bearing bytes. Corroborate independently with the fake peer's
prefix receipt and complete-request counters and the original worker socket's accepted bytes.
Peer parse counts alone cannot establish zero credential-bearing sends. Separate discovery and
metadata counts from inference. Run focused fake transport tests with forced fence races, then
the guest proof with real rootless Podman and SELinux enforcing. Record the repository Bash syntax, diff and real Podman security checks.
Run the real Podman parallel gate when instance, pod, port, Postgres, or sidecar code
changes, as required by [AGENTS.md](../../../../../AGENTS.md). Both design reviewers must
clear this walkthrough before coding. Both implementation reviewers must clear the exact
candidate and evidence before merge. Live provider grants require separate approval and keep
their own text-first placement gates. Human review remains open.
