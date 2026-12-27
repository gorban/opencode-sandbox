# I4f Gate 1 · GPT and Gemini in one ordinary sandbox invocation

Parent [I4f ordinary dual-provider acceptance](../../../prd_i4f.md#ordinary-gpt-and-gemini-launch) ·
[I4fa dispatch policy](../../../prd_i4fa.md#first-inference-and-model-switches) ·
[I3a credential isolation](../../../prd_i3a.md). Review base `7ff15ff4c63fba4991ce048e67d0c773ecfac812`.
Security re-review, general review and operator decisions are open.

## Operator experience

After one-time workstation connection and standing approval, run bare `oc-sandbox` once. The
stock model picker displays an eligible configured GPT row and Gemini row with their scoped
profile labels and subscription terms. Choose either, open the workstation-owned composer
within the foreground command, and enter a short text prompt. The composer renders the exact
route. Enter submits that text to a fresh stock conversation and the reply appears in OpenCode.
Afterward, choose the other row and submit different text the same way. The foreground command
and workspace stay open. A successful submission replaces any previous managed generation and
opens the requested stock row with a visible new-conversation indicator. The same new-conversation
action works on the current row. Each conversation admits one text turn, up to 512 UTF-8 bytes.
Conversation follow-ups, worker tools and replacement within a worker are outside this slice.

No trial flag, fixed trial prompt or recurring confirmation is required. Selection, canceled
composition and empty submission leave the current conversation available. If a saved or default
row is unavailable, show its status and wait for a deliberate choice. A requested row becoming
unavailable results in an error for that row, with zero fallback. Full is the first acceptance
target. Apply the same contract separately to Mini after its stock Commands attach prerequisite
[#152](https://github.com/gorban/opencode-sandbox/pull/152) lands.

## Dependencies and decisions

1. Use [#125](https://github.com/gorban/opencode-sandbox/pull/125) for rollback and durable
   custody, and [#133](https://github.com/gorban/opencode-sandbox/pull/133) for prepared identities,
   verified relay and original worker-socket handoff. Separate the inert discovery catalog from
   each generation's one executable row and one-use prepared grant. A discovery row carries
   scoped display metadata only. Inactive rows get no slot, relay, listener, bearer or grant.
2. Complete the sealed [#153 stock-envelope measurement](https://github.com/gorban/opencode-sandbox/pull/153)
   and [synthetic public Full predecessor](../public-text-admission/WALKTHROUGH.md). The static
   OpenAI projection does not qualify the picker or the Google envelope. Separately measure a
   fake pair on the exact stock Full and Mini builds. Capture picker identity, labels,
   proposal, submission, displayed conversation and first request for both routes, as well as
   startup and automatic traffic. Prove duplicate-label disambiguation, unavailable default,
   explicit new conversation on the same row, and the separation between discovery and prepared
   grants. Require zero automatic inference probes or fallback. Unsupported stock interfaces
   stay closed and any necessary contract change goes through Gate 1.
3. Use isolated fake standing-policy and exposure stores for synthetic feasibility. After
   separate production writer review, wire the
   [standing policy store](../standing-subscription-policy/WALKTHROUGH.md) into the trusted
   public owner with durable publication, revocation and recovery. Use one trusted
   config snapshot for enabled instances, default and exact model IDs. Start with one
   `openai` and one `google` instance and one eligible model each. Preserve placement and
   original kind and instance narrowing. A named set also needs the
   [I4fa named-set pre-admission gate](../../../prd_i4fa.md#named-provider-sets).
4. Do not release a route until the exact pinned adapter, holder and placement qualify.
   Require current authoritative account, credential generation, auth mode and applicable
   policy evidence at dispatch. Cached sign-in and catalog readiness supply discovery evidence.
   Google also requires independent verification at authenticated upstream egress as specified
   below. [Google live gates](../google-live-route/WALKTHROUGH.md#live-gates) ·
   [I4c native placement](../../../prd_i4c.md#native-cli-launch-placement)
5. Qualify exact routes and placements first with fake peers, then through separately authorized
   orchestrator and public canaries in I4f order. Keep the fixed attended `ok` proof on a separate
   one-use authorization. After cohort cutover, any fixed proof that is still needed must use
   the [qualified one-use service operation](WRITER_GATE1.md#separate-principals-and-cohort-migration).
   Ordinary admission requires current qualification and protected standing approval. A canary
   grant cannot become standing approval.

Estimates cover design and synthetic implementation after prerequisites. Live qualification and
external review are additional.

| Decision | Proposed path | Alternative |
|---|---|---|
| Generation replacement (decision needed) | Keep the command and owner. Replace the generation after trusted submission, including on the same route. Reuses Phase 1 isolation and keeps the workspace. The frontend briefly reattaches. Estimate 3–5 engineering days. | Replace the conversation within a worker. Avoids reattach but requires separately reviewed projection, mount custody and conversation isolation. A stock spike forwarded old history. Estimate 1–2 weeks. |
| Trusted input (decision needed) | Use a workstation-owned composer with a dedicated trusted action and isolated worker PTY. It attests one actual submit and the exact displayed route. Text entry moves outside the worker pane. Estimate 3–5 engineering days. | Bind stock submission to authenticated workstation input. Keeps in-pane typing but needs a measured trusted path through editing, paste and focus. Raw keystrokes and stock output are insufficient. Estimate 1–2 weeks. |
| Stock stream identity (decision needed) | Scope compromised-job enforcement to one exact approved text and route. This reuses #133's job binding. A competing job process submitting the identical permitted request can win the claim and affect availability or reply placement within the job. Estimate 2–3 engineering days for the boundary and tests. | Require independently authenticated stock process, stream and conversation binding. Strengthens endpoint attribution but requires a new client boundary and separate review. Estimate 1–2 weeks after feasibility. |
| Google egress evidence (decision needed) | Qualify an independent authenticated egress verifier for the pinned native holder. Preserves the native subscription route and verifies every final wire request. Feasibility is unproven. Estimate 1–2 weeks for a synthetic feasibility probe. | Keep Google ineligible while testing any supported separately verifiable subscription interface. Avoids reliance on opaque lowering but blocks dual-provider acceptance. Estimate 1–2 weeks for interface investigation, with qualification dependent on the result. |

## Foreground input and the stock boundary

The workstation owner is the sole reader and renderer of the real terminal. Run the worker on an
isolated PTY with no real TTY descriptor or path to write to it. In stock mode, the owner relays
operator input and presents worker output through a bounded renderer that suppresses terminal
queries and unsafe mode, clipboard, focus and control sequences. Discard worker-controlled
render state at the trusted boundary and redraw using owner-provided data only. A trusted action recognized
directly at the real terminal opens the composer. A picker proposal alone cannot enter trusted
input mode. Selection events come through a bounded, coalesced proposal-only channel as exact
scoped row IDs from the current frontend epoch. Treat even a correctly formatted event from the
admitted worker as forgeable. Reject stale, unknown and out-of-scope rows. A proposal can update
only a pending suggestion. It cannot stop the old generation, close its grant, create resources,
consume a slot, inject input or change approval or exposure state.

For the handover, suspend all worker rendering and input forwarding, reset terminal state, discard
queued input, partial escape sequences and any terminal replies, and establish a clean,
workstation-rendered prompt. Arm an owner-only input epoch once the prompt is visible and
only accept a fresh input sequence after that boundary. Measure clean mode and queue boundaries
before taking input. Input already queued across a mode change or originating in the worker
PTY is ineligible. A terminal transport that cannot establish this boundary stays closed. Pin the
resolved exact route and displayed billing disclosure when the composer opens. Later proposals
are ignored until it exits, and neither pending events nor worker output can overwrite that
surface. Enter from the real terminal authorizes the displayed route and the exact accepted
text together. Revalidate the pinned route and policy at submit. Esc, unsent EOF, empty input,
foreground loss or stale policy discards the draft, clears input queues and grants zero authority.
Restore terminal mode and resume old UI on cancel where its binding is still current. Committed
policy revocation acts independently of picker and composer state.

Define the composer as one line of well-formed UTF-8 with a 512-byte limit after decoding terminal
framing. Retain accepted Unicode bytes exactly, including spaces, with no silent normalization,
truncation or newline substitution. Reject C0 and C1 controls (`U+0000`–`U+001F`, `U+007F`–`U+009F`),
Unicode line and paragraph separators (`U+2028`, `U+2029`), the full Unicode `Bidi_Control`
set (`U+061C`, `U+200E`–`U+200F`, `U+202A`–`U+202E`, `U+2066`–`U+2069`), and malformed
or incomplete UTF-8. Validate before display
and again before submission so rendered route and accepted bytes cannot diverge.
Bracketed paste inserts one validated single-line value into the draft. Its delimiters and payload
cannot trigger Enter, Esc or other owner actions. Reject multiline, malformed, oversized or
incomplete paste as a unit. A separate operator Enter submits once. Require a clean ownership
and input transition both when opening the composer and when returning control to stock. If
these boundaries or the stock submit interface cannot be demonstrated, do not release the route.

Measure how the owner conveys the attested bytes to the exact pinned stock build, submits once
and displays the reply in the new conversation in honest-stock operation. #133 authenticates
the original admitted job socket and scoped bearer. It does not authenticate which process
in the job uses the bearer, or attest a stock HTTP stream or session. For the proposed first
slice, a compromised job can at most cause the one approved request to be used once on its
approved route. A competing stream carrying identical permitted bytes can win and disrupt
the honest stock UI. The binding never authorizes changed text, changed context or destination,
a second dispatch, or a cross-job response. Publish that scope before Gate 1 clearance. Stronger
process/stream identity requires independent evidence and review.

## Initial discovery

Verify the trusted configuration, placement, scope and standing approval before launch.
Reserve a discovery-only incarnation and fresh proposal epoch under the #125 lifecycle
barriers. Publish role-specific intent and verified resource identities. Use isolated
stock OpenCode with a fresh PTY, HOME, XDG and session state, and only the inert approved
catalog. Guard startup with the same durable custody handoff and release acknowledgments
as generation creation below. Start stock OpenCode only after verifying both guard releases.
This frontend has no provider slot, grant, relay,
listener, bearer or credential, and direct inference egress is denied. Stock startup,
restore, title and other automatic activity have no route that can submit inference.
Only bounded proposals on its current epoch reach the owner. Exit or failure uses
verified discovery-resource teardown under custody.

If the saved or default row is unavailable, show its status and leave the proposal
unset. The stock picker awaits an explicit eligible scoped row. With no eligible rows,
abort before discovery startup. A valid trusted submit pins the approved text and
selected target and closes the discovery epoch. Verify discovery frontend exit and
cleanup under custody before preparing the first executable generation. Invalidate
both the old proposal channel and queued events. The first executable generation has
a new proposal epoch, fresh session and one route grant. No stock state carries over.

## Lifecycle and first write

Use one workstation authority owner for the launch and its successive epochs. Keep the
[prepared launch ordering](../public-text-admission/WALKTHROUGH.md#placement-before-authority).
A verified, authorized submission is the earliest a proposal may stop the current
generation. Recheck the target and preserved scope, commit retirement under the
dispatch fence, stop writes and delivery, and preserve the prior disposition.

Unresolved execution custody blocks replacement across all providers. Require verified
retirement of the old worker, relay, frontend, dispatch/native-holder processes and
delegated host or journal writers. Check exact teardown and release of old custody by
durable readback. A surviving or unverifiable process, resource, receipt or writer
retains a custody hold and bars creation of any replacement, even with an unrelated
target. After custody and quiescence are established, a durable exposure hold can
remain. Block sends in its canonical scope, including shared account/quota scope.
A deliberate replacement may proceed only if independent evidence proves its target
is outside every remaining exposure hold. Unknown or overlapping scope bars dispatch.
An exposure claim never substitutes for evidence of retired execution custody.

A failure after committed retirement stays closed and reports a workstation recovery
action. No automatic retry, fallback or reactivation of the old generation. Each first
body has a fresh monotonic epoch, incarnation, private frontend state and single-use grant.

Publish generation and role-specific creation intent before effects and persist verified
full resource identities. Under the #125 lifecycle barriers, prepare inert #133 placement
with no authority objects, provider slots or usable listener and bearer. Transfer durable
cleanup custody to the pinned workstation owner before `CREATED`. Verify both lifecycle
guards are released and acknowledged through the verified channel, then revalidate custody
and identity before opening a slot, constructing the grant, publishing readiness or starting
the stock frontend. Pre-`CREATED` failure uses guarded rollback. Interruption after
`CREATED` with missing acknowledgment stays closed under the live receipt. After activation
failure, retire authority before taking the lifecycle locks for teardown. No path nests
lifecycle and dispatch locks. Release custody only after verified teardown and durable
readback. Recovery proves prior host mutators and journal writers quiescent with pinned
process identity, then retires only exact verified resources. Preserve ambiguous receipts
and claims. Durable journals and receipts retain only SHA-256 bindings of submitted text and
provider replies, never their raw bytes. Recovery never restores authority or replays text.

### Synthetic dispatch and production writer review

The synthetic fixture uses a single workstation dispatch and claim writer, one authority
fence and isolated fake observation and exposure stores. Its revision-checked observations
and invalidations are published under that fence. No live config, policy, exposure, lease
or credential writer participates. Pin observation revisions before claim and recheck
revisions and expiry under the fence. Reserve worst-case exposure, durably publish and
read back spent/possibly-sent, then recheck stop and bindings before physical submission.
Apply this order at the native handoff and independently at each authenticated upstream
attempt. A helper can publish only on the writer's behalf and owns no dispatch authority
or socket. A lock timeout or unconfirmed claim permits zero writes. Preserve an uncertain
journal or writer identity under custody.

Stop watchers latch stop and wake the writer. Readiness waits, process waits and transport
preparation run outside the dispatch fence. Submit nonblocking finite slices under a fresh
fenced check and a deadline. Hidden TLS flush, retry and background writes are disallowed.
After would-block, wait outside the fence and recheck on retry. An already checked syscall
can race a pending stop. Committed revocation or retirement permits zero later upstream,
native handoff or worker delivery bytes.

Production writer composition is a separate Gate 1 prerequisite to any wiring or live
activation. Synthetic feasibility proceeds with its isolated stores once this walkthrough
clears review. Review the separate [production writer walkthrough](WRITER_GATE1.md), which
maps concrete participant paths for trusted
config publication, policy approval and revocation, account and credential observations,
lease mutation, canonical shared exposure admission and recovery, and all dispatchers that
can affect the same authority or scope. Include existing competitor writers, authenticated
Google egress, native handoff, and worker delivery. Specify the permit and exact acquisition
and release order, which writer owns each transition, how mutation commits serialize with
reservation and every physical write, and bounded behavior on timeout, missing readback,
owner loss and recovery. An asynchronous notification cannot establish precedence. Obtain
security and general review of that walkthrough before connecting any of these production
paths. Synthetic results supply no production writer qualification.

### Google first-text lowering and usage

The native Google holder constructs the final wire body after ACP. A verified ACP input proves
only what entered the holder. Independently observe and enforce the exact authenticated
upstream operation, endpoint, subscription account, model and body before every inference
attempt, including on reused transports. Use a reviewed closed schema for the pinned build.
Compare the exact first user text and its measured deterministic lowering, including any
reviewed invariant fields. Reject added instructions, history, session or response references,
cached context, tools, continuation, unknown fields, changed text and unexpected endpoints
with zero upstream inference bytes. Enforce request and usage bounds across native retries
and fanout. Start with one inference attempt and refuse further attempts. ACP callbacks or
post-dispatch telemetry alone cannot establish this boundary. Any build, egress path or
request envelope that cannot be independently verified is ineligible.

Carry forward the Google live gate for independently authoritative billing, no overage or paid
fallback, and attributable terminal usage, including usage and exposure of possible failed
attempts. Standing consent cannot waive that gate. Verify the subscription billing state and
enforceable bounds before handoff. Missing or changed evidence closes the route. A missing
or ambiguous terminal result preserves the full unresolved reservation and any exposure hold,
with no worker success delivery or new dispatch under that hold. Require the five independent
zero tool counts from the Google live route gate.

### Dispatch and recovery flow

```text
start workstation owner:
    verify trusted config, standing approval, original placement and narrowing
    under lifecycle reserve a discovery-only incarnation and proposal epoch
    create isolated stock discovery frontend under durable custody and release guards
    expose inert eligible rows with no slot, grant, relay, listener, bearer or inference egress
    if saved or default row is unavailable, leave proposal unset and wait for an explicit row
on picker event:
    accept only a bounded current-epoch row suggestion, with zero lifecycle or dispatch effects
on trusted composer submit:
    bind actual UTF-8 bytes and exact displayed target to current authority
    recheck target and old disposition, close prior proposal epoch and commit retirement
    verify exact frontend/worker/relay teardown, quiescence and custody release
    if custody is uncertain, retain hold and block all replacement
    if exposure remains, verify target is outside every held scope before proceeding
    reserve a newer epoch and prepare inert placement
    transfer custody before CREATED, verify release of both lifecycle guards
    revalidate resource identities, activate single-route grant with sends closed
    attest clean frontend and job incarnation, bind exact first-request projection
    submit once through measured stock interface
on authenticated original job descriptor:
    strictly parse the measured first request and compare exact approved projection
    deny unknown fields, history, continuation, tools and automatic inference
    under authority recheck current observations and serialized canonical exposure
    reserve worst-case work, durably publish and read back possibly-sent and spent
    persist only the request digest in journals and receipts, never raw text
    recheck stop and binding, perform first bounded physical write or native handoff
    gate every provider attempt and later bounded write under current authority
on complete result:
    verify holder and peer disposition, exact route, bounded reply and authoritative usage
    persist only the reply digest in journals and receipts, never raw text
    durably settle and read back before delivering bounded slices to original descriptor
    recheck owner, epoch, stop and settlement before each slice and final readback
on exit, drift, revoke, death, timeout or ambiguous I/O:
    latch stop, commit retirement, preserve uncertain exposure and custody
    recover under lifecycle only after dispatch is fenced and prior mutators are quiescent
```

## Deployed topology gate

Before live admission, audit actual Full and Mini launches, including effective process and Podman
identities, exec and image provenance, mounts, inherited descriptors, IPC and network egress.
Use fresh generation-owned HOME, XDG and frontend session state. Exclude shared `oc-home`,
workstation login, native provider runtime, host config and project-supplied config, plugins or
hooks that can change routes or start tools. Disable bridge/tool exposure in this slice and
verify bridge sockets and overrides cannot escape the topology. Keep job data readable across
generations through the verified workspace mount. Workers, relays, alternate clients including
shell processes and sandbox Chromium, and any retained sidecars have no direct provider
login, token exchange or inference egress. Test the actual network enforcement even if a
particular client is disabled. Verify the scoped broker route and the isolated holder's
approved egress at the physical boundary. Environment, API keys, alternate endpoints,
redirects, browser traffic, shell and project settings cannot enable paid or direct fallback.
Include known-present credential, native state, keyring/config and socket sentinels for
negative reads and credential access attempts, with a positive readable job-data marker.
An unproved path closes eligibility for the affected placement.
[I3a credential isolation](../../../prd_i3a.md)

## Acceptance

| Stage | Evidence |
|---|---|
| Stock fake-pair feasibility | Run the three-row probe (one GPT and two Gemini rows) on exact Full and Mini builds. Start the guarded discovery-only frontend with an unavailable saved/default row. Verify no implicit selection or provider slot, grant, relay, listener or bearer, and zero startup/title/restore or fallback inference. Verify scoped duplicate labels, model-first display and exact row IDs. After a trusted submit verify discovery exit, release of custody and rejection of old proposals before the first executable generation. Capture exact stock submit and first-request envelopes for GPT and Gemini independently of #153. |
| Foreground boundaries | Forge an eligible proposal and terminal output while an old stream is active. Assert zero retirement, grant creation or dispatch from that proposal. Race competing proposals with composer entry, pinned display and submit. Exercise queued Enter and paste across mode changes, terminal replies, C0/C1 controls, Unicode separators, every `Bidi_Control` code point including `U+061C` and `U+200E`–`U+200F`, a multibyte size boundary, malformed UTF-8, cancel/EOF and revoked or unavailable target. Verify valid paste plus separate Enter and same-target new conversation. Test two same-job streams with identical approved request and a changed-text competitor. Measure at most one approved upstream request, delivery only to the winning original descriptor, and honest-stock attribution separately. |
| Dispatch and recovery | Reject cross-job or copied bindings, stale epoch, history, alternate model, modified first body, tool declarations and continuation. Independently inspect native hidden output with wrong text, context, replay, alternate endpoint, extra attempt and missing usage even with broad approval. Test revoked and stale observations in both orders against partial physical writes, would-block and native handoff and worker delivery. Count physical submissions independently, including prefixes and final slice. Inject interruptions before/during and after CREATED, withheld release, failed replacement, owner death, journal writer or PID uncertainty, and revocation during durable readback. Require zero grant while lifecycle is guarded, zero bytes after committed retirement, verified cleanup or recoverable holds, and no replay. Fixed proofs separately reject text substitution and a second send. |
| Exact sealed guest | In a rootless Podman, SELinux-enforcing guest use one ordinary foreground command. Run GPT → Gemini → GPT and reverse with distinct input and empty conversations. Repeat same-target and cancel transitions. Run both Full and Mini on their qualified builds. Independent fake peers verify complete wire bodies, unique replies, terminal usage and zero sibling inference, fallback and native or worker tool calls. Compare with redacted broker receipts and honest stock session exports. Test the deployed topology and sentinels above, including Chromium and project settings. Leave a GPT worker, relay or delegated writer unverifiable after retirement and try a Gemini replacement. Require zero Gemini placement, activation or sends until custody recovery. As a positive control, verify retired GPT custody with a durable GPT-only exposure hold, then allow an independently verified disjoint Gemini target. Cover a shared or uncertain scope denial. Verify owner and resource cleanup. |
| Separately authorized live | Require the separate production writer Gate 1 and qualify each fixed provider and placement under the separately authorized opt-in proof for the deployed cohort before ordinary runs. With current standing approval, use disposable workspaces and distinct non-sensitive short text. Record exact route, reply in stock UI, request and terminal attribution, authoritative usage, tool counts, zero sibling or fallback requests, topology and verified teardown. Never retain submitted text or credentials in review artifacts. |

Gate 2 records exact source, stock and native build identities, redacted guest evidence and both
reviews. Run changed-script syntax and diff checks, real-Podman `tests/security.sh` and
`tests/parallel.sh`, and required CI and SonarCloud against the reviewed head. Final Human review
stays open.
