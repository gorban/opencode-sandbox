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
  See the [fixture date replay addendum](DATE-NORMALIZATION.md) for a proposed way to
  preserve the pinned stock prompt check across calendar days.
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
   authenticated relay transfer of the original job connection. Apply the bearer check and
   one bounded parser to that descriptor. Reject invalid framing and input queued past
   the first declared request before admission, bind the exact consumed bytes, and close
   after the first response or refusal. A later arrival on the same descriptor cannot be
   parsed as another request.
3. Durably record the possibly-sent claim before the first credential-bearing send. Use
   the common fence for physical writes and revocation. Authenticate the provider
   terminal outcome and complete the effective settlement and durable readback protocol
   below before writing any response bytes to the original worker. Confirm exact response
   submission before releasing the turn. Preserve claims on uncertain delivery or settlement.
   Prove exact `ok`
   and zero tool calls through the ordinary Full launcher with independent physical-write
   evidence, a positive control and verified teardown.
4. Prove the copied-bearer, wrong peer/job/incarnation, and queued pipeline refusals in
   the table below. A hostile request may carry the genuine bearer. The original
   descriptor and its authenticated relay and job binding must still match. Exercise
   the same-job control to measure what that binding establishes.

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
  metadata carry discovery and request identity. The bearer plus the authenticated relay
  transfer establish a job-scoped capability. Another process in the admitted job that
  obtains the current bearer and can reach the admitted relay can present that capability.
  The broker makes no process-origin guarantee. The capability cannot issue a grant or
  approve a switch.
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
  worker connection. Require an authenticated transfer of a new original TCP descriptor
  from the same admitted relay and job incarnation. Record the originating and continuation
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
    verify the bearer, authenticated relay transfer and current route and job bindings
    validate fresh fixed prompt, empty prior chat and pinned request shape
    lower to the single trusted patch capability
    under the common route, owner, connection, lease and exposure fence:
        durably reserve and atomically claim the initial slot before the first upstream write
        recheck current authority and submit the first credential-bearing bytes in the fence
    fence any subsequent physical submission when finishing the request
    buffer and authenticate the complete response, exact call, terminal usage and EOF

worker handoff:
    under the same authority and journal/version fence:
        verify the exact grant, request, response and original worker connection
        durably publish and read back provisional terminal evidence and a pending handoff
        atomically settle the initial claim only if pending stop is clear
        durably record and read back the winning settlement bound to the pending handoff
    for each physical worker submission before the final slice, including headers:
        under the same fence verify authority, connection, pending evidence and journal version
        submit the exact next bounded byte slice on the original worker stream
    under the same fence, serialized against continuation admission:
        submit the final slice, including the response terminator
        durably record full submission and read back the exact published evidence
        open the single continuation slot

continuation:
    verify the bearer and authenticated transfer of a new descriptor for the admitted job
    validate one canonical request and exact ordered history extension
    under the common fence:
        require live authority and verified settled and fully submitted handoff evidence
        durably reserve and atomically claim the continuation slot before the first upstream write
        recheck current authority and submit the first credential-bearing bytes in the fence
    fence subsequent physical upstream submissions for this tool-free turn
    authenticate the exact terminal text and usage
    apply the same provisional evidence, atomic settlement and durable readback protocol
    deliver the final worker response under the same physical-write fence and close the grant

recovery:
    handle only the measured startup title locally with zero provider writes
    on foreground SIGINT, SIGTERM or SIGHUP, immediately latch pending stop in the signal path
    retire on pending stop, approval decline, disconnect, lease loss, revocation or owner loss
    cancel active streams and refuse further sends on the retired grant
    retain unresolved claims and handoff evidence if delivery or settlement is uncertain
    after restart, retire the old launch and require fresh authority before a new attempt
    use existing owned-resource retirement and preserve evidence of uncertain cleanup
```

Use atomic, mutually exclusive claims for both slots. Record the pending handoff with
the exact request and response identities, original worker descriptor identity, batch and
digest of the bounded worker response bytes including the terminator. Bind the matching
terminal evidence and pending row to one verified journal version. Persist and read back
each required record from the trusted store. Verify durable file and directory
publication or equivalent transactional durability. A partial or uncertain publication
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

Each foreground stop signal handled by the attended owner (`SIGINT`, `SIGTERM`, and
`SIGHUP`) sets the same sticky pending-stop bit in the launch's atomic state. The signal
path sets it immediately with a signal-safe operation without waiting for the cancellation
worker or common fence. Check that bit at every physical send's final authority check and
before writing provisional terminal or handoff evidence. If the latch is set after a
send's final check, that one in-flight syscall may submit a prefix or the full bounded
slice. Keep any unsettled exposure claim spent and held for reconciliation. Preserve an
already settled outcome and retain evidence of interrupted worker delivery and handoff.
Keep continuation admission closed. Recheck before any later send or effective settlement,
including when the syscall submitted the worker terminator.

Effective terminal settlement, opening the continuation slot, claiming either slot, and
releasing a slot or claim each require an atomic conditional update of the same launch
state under the common fence. The update must require the expected state with the stop
bit clear.
The signal path must set the bit without overwriting concurrent slot or claim state.
A check before a separate state update is insufficient.

On both hops, durably publish and read back provisional terminal evidence before the
atomic settlement. That update decides effective settlement and its exposure hold
disposition together. If the latch wins, retain the claim and hold. A journal write or
readback that races the latch cannot settle the claim by itself. If settlement wins, durably
record and read back proof of the winning transition bound to that exact claim and
journal version. A later stop preserves that outcome and stops further sends and
admission. Finishing that record documents the earlier atomic disposition. It performs
no new release or admission. Live and restart readers treat provisional evidence,
or ambiguous or missing proof of the winning settlement, as still held for retirement
and reconciliation. Require durable proof and readback before any dependent response
submission, continuation admission, or accounting credit.

Complete any required journal publication and readback before the atomic slot or
claim release transition. If the latch wins, refuse that transition. Journal evidence
published during the race remains available to retirement for reconciliation. A new
launch starts closed and cannot resume the previous launch's effective state.

## Verification on the exact candidate

Run each foreground stop case in both orders separately for `SIGINT`, `SIGTERM`, and
`SIGHUP`. In both orders, keep the cancellation worker from acquiring the common fence
until the competing send or state transition and its required observations have been
checked. Verify the signal path sets the latch while cancellation is delayed.

| Case | Observation |
| --- | --- |
| Sealed positive Full launch | Two complete inference requests and two witnessed first credential-bearing submissions, one settled and fully submitted tool handoff, and one continuation claim. Exact fixture file bytes and one stock tool part. Exact final `ok`. Report the local title, TLS setup, and any discovery or metadata traffic separately. |
| Before authorization, decline, wrong model, other instance, wrong incarnation or stale epoch | Zero claims, zero physical inference submissions, and zero complete inference requests for the rejected case. A separate positive control shows the synthetic peer is reachable through the correct route. |
| Copied genuine current bearer | Copy the valid bearer onto a reachable test path outside the admitted relay, an independent job's relay, and a later launch incarnation. Witness off-channel delivery to the appropriate rejection boundary. A separately tested request on the admitted job channel succeeds. The failures add zero claims and physical inference sends. |
| Same-job bearer control | A different process in the admitted job presents the current bearer through the admitted relay in an independent synthetic launch. With a matching request and a fresh grant it can consume the same job-scoped slot. Without a usable grant or with mismatched request data, it adds zero claims and sends. Account for the stock execution proof separately through the measured client, file bytes and session export. |
| Pipelined descriptor | Queue two requests in one transferred descriptor before parsing, including a syntactically valid continuation or another valid bearer. Require refusal before any claim or send. A second request arriving after parsing begins must never be processed as a second request. Verify the bounded close. |
| Extra tool, wrong fixture path, hosted tool, malformed call, second call or incomplete upstream stream | Zero worker tool dispatch. Bad worker declarations add zero inference submissions. A bad upstream response keeps the already-sent initial claim and adds zero continuation claims or sends. |
| Mutated history, mismatched result, duplicate and racing continuations | Invalid requests add zero claims and sends. Pause between the final worker syscall and durable publication and race the exact valid continuation. It cannot claim a pending or uncertain row. After verified full submission, two valid copies can collectively claim at most once. A matching forged result can satisfy the shape check and remains untrusted. |
| Settlement and handoff failures | Fail settlement, pending publication, readback and journal verification before the first worker write. Observe zero worker response submissions in each case. Fail submitted publication or readback after the last slice. The worker may already have received the response, while the continuation stays closed and evidence is retained. |
| Revocation or lost owner at physical write boundaries | Insert a barrier after final validation and before the actual syscall, covering the first credential-bearing upstream send on each hop and each class of worker submission, including the terminator. Exercise both orders. If the holder of the write fence wins, revocation waits and later writes stop. If revocation wins, revalidation refuses the send. Also force a blocked send, then revoke before its readiness retry. Witness zero post-revocation submission of bytes even when earlier bytes arrive later. |
| Foreground stop with cancellation delayed | Pause after the final authority and latch check and before a physical send, deliver the signal, and hold the cancellation worker before it acquires the fence. The in-flight syscall can submit only the already-checked bounded slice. All later sends, settlement or handoff publication, continuation admission and release observe the latch while cancellation is still delayed. Exercise the first upstream send on each hop and the final worker slice. Verify an unsettled claim stays spent and held. After settlement, the outcome stands and interrupted delivery and handoff evidence are retained. The continuation stays closed even if the worker received the terminator. Also deliver the signal before the final check and witness zero submissions for that send. |
| Foreground stop during terminal settlement | On each hop, pause after final settlement validation and before the atomic settlement update, with provisional evidence durably published and read back. Deliver the signal while the cancellation worker waits for the fence, then resume the update. The stop-winning order keeps the claim and exposure hold and blocks later sends and admission. Verify live and restart readers preserve the hold with only provisional evidence or uncertain proof. In the settlement-winning order, deliver the signal after the update and before recording its outcome. The durable record preserves that outcome. Later sends and admission still observe the stop. In a separate run, crash after settlement wins and before its proof is durable. Restart must retain the hold and retire the launch. |
| Foreground stop while opening continuation | Pause after final validation and before journal publication or the atomic opening update. Deliver the signal while the cancellation worker waits for the fence, then resume. If stop wins, the slot never opens, the initial settlement stands, and the journal retains handoff evidence even if publication and readback succeeded. If opening wins first, the later stop still blocks claims. |
| Foreground stop while claiming either slot | On each hop, pause after final validation and before journal publication or the atomic claim update. Deliver the signal while the cancellation worker waits for the fence, then resume. If stop wins, observe zero new effective claims and sends. Retain provisional reservation evidence and reconcile any ambiguity. On the continuation hop the prior initial settlement stands. If the claim wins first, preserve the committed claim and verify the later stop blocks sending. |
| Foreground stop during release | Pause after final validation and before journal publication or the atomic release update. Deliver the signal while the cancellation worker waits for the fence, then resume. If stop wins, the release does not occur. A live unsettled claim whose release lost remains held. If release wins first, preserve that disposition. Both orders preserve any prior proven settlement and block later use of the stopped launch. |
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

## Stock-free held marker calibration

The [synthetic adapter](held_marker_calibration.py) and its [focused tests](test_held_marker_calibration.py)
compose the unchanged #191 observer with independent fixture-owner evidence. The observer
receives a private request writer. A single owner fence models forwarding one byte at a time
in the fixed D, O, W, C, E sequence and closing admission on stop. The independent owner
joins the original descriptor's observed scratch device and inode to the expected scratch
identity before forwarding, when staging the observation and in the retirement readback.
The fence accepts only the original immutable staged object, once after exact retirement
and clean request EOF. The source tests check both orders
of stop and owner loss at every phase and run the actual observer with synthetic operations.
They provide a bounded calibration result for the fixed marker subject only.

The later physical package must prove exclusive actual-writer custody, bounded reads that
detect multi-byte requests, and independent scope and mount retirement even after controller
loss. It must fit the unchanged subject's five-second window and corroborate any IPC, UTS
and cgroup namespace placement in the independent owner's proof. Real fixture execution
requires a separately reviewed package and coordinated disposable scope. The exact stock
Add File preflight and Human review remain open.
