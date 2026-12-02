# Google Antigravity subscription text · Gate 1 walkthrough

Parent: [I4f rollout](../../../prd_i4f.md) · [I4c sign-in](../../../prd_i4c.md) ·
[I4d provider settings](../../../prd_i4d.md) · [I4fa launch contract](../../../prd_i4fa.md) ·
[I3a worker credential isolation](../../../prd_i3a.md)

The product target is bare `oc-sandbox` with named Google subscription models beside OpenAI in
the stock model picker. A valid standing approval permits an authorized Google text turn
without a per-launch trial prompt. Qualify Full first and Mini after parity checks. This
walkthrough specifies the first offline slice. The live holder, catalog and one-turn binding
have separate gates. Review is open.

## Integration order

| Input | What this slice takes from it |
| --- | --- |
| Main `ddb54bde1fcb23ffb6bfbcaedbc57edf328edb12` | Trusted config and workstation launch owner, managed worker, provider factory with Google unqualified, and Google metadata-only enrollment. |
| [PR #129](https://github.com/gorban/opencode-sandbox/pull/129) `1b46f7b7903cc2340344dff06b665ba64631722a` | Strict stock worker text parsing, one-turn claim and original-worker delivery regression cases. Its anonymous synthetic ACP peer and handoff receipt are fixture evidence. |
| Staged shared tree `e5e35e6fec4ece31a7a5dab9c4270035b35b9db1` | Private prepared-route factory, one-route projection, and detached descriptor proof. The shared lane owns the public factory wiring, SELinux relay custody, running broker handoff, and settlement integration. |
| [PR #131](https://github.com/gorban/opencode-sandbox/pull/131) `02bd16270991867f03b6bac63b270d0012d5787e` | Stock Full and Mini can change rows with a read-only directory projection. A → B → A in the same conversation also sends prior history across providers. The dedicated config-directory projection, trusted selection and fresh conversation guard require their own implementation and tests. |

1. After both Gate 1 reviews, branch from then-current main for the private fake-ACP slice
   below. This work can proceed while #129 and shared admission are reviewed. Retain #129
   fixture coverage and the unqualified Google factory.
2. Once reviewed provider-local delivery and shared prepared admission are available on main or
   an explicit reviewed base, integrate the Google adapter at the existing registry boundary
   with a fixture-only factory. Qualify the complete enforcing-guest public path with fake
   Google and OpenAI. The first integrated slice has one active workstation-selected route.
3. Independently qualify the exact real holder topology and verify cached subscription readiness
   without inference. I4f requires the authorized workstation orchestrator canary first, then
   the managed Full canary. Review both caller placements and their egress before dispatch.
4. The combined picker and ordinary no-prompt acceptance require the reviewed proof of
   trusted route selection and the public standing-approval wiring. Until then the single
   prepared route proves Google delivery and the other rows are host-side discovery. Qualify
   both stock frontends with the same trusted config before advertising Mini.

## First slice with a finite fake ACP process

Use one bundled, inert test subprocess with hard-coded synthetic IDs and no provider
profile, network, or public factory route. The private client can be called by its offline
test harness only. The harness starts the fixed executable from reviewed source with a
minimal environment, empty scratch home and cwd, closed inherited descriptors except stdio,
and a private PID and network namespace. The subprocess sees fixture source, its interpreter,
and empty scratch. It has no host profile, keyring, agent sockets, relay or registry.

```text
start the fixture and begin one monotonic five-second dialogue deadline
before each phase write, reject unexpectedly pending stdout and recheck owner/cancel state
send initialize (integer ID 1); require the exact v1 fixture reply in that phase
send session/new (ID 2); require its bounded opaque session ID and exact fixture model option
send session/set_config_option (ID 3); require acknowledgement of the selected exact model
check test owner/cancel state and claim the fixture latch
generate a fresh private challenge and atomically write session/prompt (ID 4) with it
close stdin after the full write since the fixture accepts no further requests
accept only plain-text assistant updates bound to that session and prompt frame
require ID 4 result with end_turn and the same prompt-frame binding; accumulate text privately
drain stdout and stderr to EOF, accept no stdout data after terminal completion
require zero exit status, reap the exact child and prove all namespace descendants retired
recheck authority and deadline; project the complete text once
```

The fixture dialect uses newline-delimited UTF-8 JSON. Require closed schemas,
`jsonrpc: "2.0"` and unique JSON keys. Reject wrong types, including a Boolean
request ID, unknown notification kinds, cross-session updates, duplicate or out-of-phase
replies, any server-to-client request, and malformed or trailing data. Bound an individual
frame to 16 KiB, total stdout to 64 KiB and 64 frames, accumulated assistant text to 4 KiB,
and drained stderr to 4 KiB. Poll nonblocking pipes under the same monotonic deadline and
keep stderr out of projected text and diagnostics.

Place a fresh 256-bit OS-random challenge only in the fixture prompt frame. Never expose it
in arguments, environment, scratch, logs, prior frames, or the test barrier. Write that
frame, including its newline, in one nonblocking write at or below the pipe's verified
atomic write bound. Treat anything other than the full write as a failed turn. The good
fixture reads and validates the complete prompt frame before emitting any turn update.
Each update and the terminal result carry the exact session ID, challenge, and SHA-256 of
the full newline-terminated prompt bytes. Verify all three against the owner's submitted
buffer on every frame before keeping any text. An absent, stale, or wrong binding fails
the entire turn. A polling check for pending stdout gives an early refusal. The challenge
provides evidence of access to the one submitted frame even if stdout becomes readable
between the poll and the write.

A short write, missed deadline, callback, cancellation, unexpected exit, post-terminal
byte, or uncertain retirement projects zero reply. Use a bounded cleanup grace period of two
seconds, then terminate the private namespace through its pinned owner and verify exit.
If custody is still uncertain, fail the test and retain identified scratch for inspection.
Closing a pipe alone cannot prove retirement. Include a negative case with an owned inert
descendant that retains stdout, and verify that the supervisor retires both processes.
Use synthetic in-memory claim accounting for this slice. The fixed schemas, atomic prompt
frame and challenge echo are fixture choices. Real ACP admission needs distinct measured
and reviewed evidence for prompt causality, catalog, tool controls and usage.

## Google source seams and choices

- Use `oc_google/native_artifacts.py` for the artifact identity expectations and
  `native_namespace.py`/`native_service.py` as custody precedents. Their current launchers
  are scoped to signed-out, enrollment and cold metadata. Add a separate prompt-capable
  workstation holder for the reviewed CLI build. Keep `NativeEnrollmentAcp` metadata-only
  and the `connect.py`/`registration.py` enrollment lifecycle independent.
- Google documents that a fresh `agy acp` subprocess uses cached sign-in and also inherits
  native settings and tools. Reuse an already authenticated workstation registration through
  the vendor's cache semantics. Prefer an existing dedicated provider profile. An ordinary
  profile needs an explicit I4c placement review that measures which cache/keyring objects are
  needed, proves a confined credential-only presentation and detects profile switches,
  replacement and refresh. The holder's private settings, keyring access and trusted empty
  cwd must be independent of the ambient home and project. If current native cache semantics
  cannot meet that boundary without copying reusable auth state, keep ready=false and use
  existing attended enrollment in the qualified placement. [Google ACP setup](https://antigravity.google/docs/cli/acp/)
- Measure the pinned executable's supported ACP model enumeration and model configuration
  on an authenticated fresh session. Prefer the model-category config option returned by
  `session/new` and its acknowledged setter. Qualify a different advertised model control
  explicitly if the measured build uses one. Verify the selected model before arming.
  Use the bounded model IDs and sanitized labels from that exact session
  and intersect with operator policy. `cold_catalog.py` is the enrolled-account metadata
  precedent: its existence alone cannot establish selectable ACP IDs or inference entitlement.
  Preserve exact provider IDs separately from display labels. An absent, ambiguous or unverified
  model is ineligible. [ACP v1 session setup](https://github.com/agentclientprotocol/agent-client-protocol/blob/main/docs/protocol/v1/session-setup.mdx) ·
  [Google model selection](https://antigravity.google/docs/models/)
- Prove the effective native deny settings for every tool class on the pinned CLI, including
  built-in files, exec, web/search/browser, MCP, plugins, hooks, skills and subagents. Start
  with empty ACP client capabilities, `mcpServers=[]`, no workspace mount, no extra dirs,
  no automatic native execution mode, and native deny policy pinned independent of user,
  organization and workspace configuration. These ACP fields constrain client features.
  Native built-ins and upstream tool declarations need independent evidence. Confine holder
  filesystem, subprocess and egress authority as a second control. A native event observer
  must count denied attempts as well as executed effects. A fake upstream for the pinned
  native build must verify empty upstream tool declarations, disallowed native attempts,
  and zero tool executions. Require equivalent build-specific live evidence or reviewed
  upstream enforcement. Lack of complete visibility or effective disablement blocks live.
  [Google CLI permissions](https://antigravity.google/docs/cli-permissions)
- Resolve the executable by the trusted I4d policy before even a version check. Bind its
  digest, interpreter if applicable, reviewed holder sandbox and worker image to the exact
  candidate manifest. Construct the holder environment from an allowlist. Strip API-key,
  ADC, cloud project, custom model gateway and ambient proxy inputs. Explicitly disable
  `useG1Credits` and verify account overage policy, effective auth and approved endpoint and
  billing mode. Qualify quota-denial behavior on the fake upstream. An ACP ready verdict
  alone cannot establish subscription tier or absence of paid fallback.
  [Google authentication](https://antigravity.google/docs/cli/install/) ·
  [Google CLI credits](https://antigravity.google/docs/cli/credits/)
- Use the shared `oc_providers/prepared_route.py` binding and one-use host grant through the
  `oc_openai/session_admission.py` → `session_broker.py` → `ProviderSessionAdapter.open_slot`
  seam. Registry acceptance belongs in `oc_providers/registry.py` after qualification. The
  adapter borrows the grant reference and cannot issue or extend authority. Adapt the strict
  worker request lowering and result projection from #129 `text_protocol.py` and `text_turn.py`.
  A production ACP client has different framing from the fixture's private socket and uses
  the actual ACP session ID. It parses a measured, closed native transcript from bounded stdio.
  Keep original-worker identity, fence, and release evidence in the verified shared path.
  #129's submitted-worker receipt follows the send, so it cannot stand in for the separate
  durable terminal settlement required before the first worker byte.

## Walkthrough

```text
owner reads and pins providers.toml once and acquires the exact foreground launch lifetime
resolve registration, credential generation, source, effective settings, policy and placement
if trusted inputs fail integrity checks: abort before starting any process
if fresh readiness fails integrity checks: retire its holder and abort before worker or relay
if a route is cleanly disabled, disconnected, held or unqualified: typed exclusion
abort if no admitted routes or if an explicit target was excluded

holder readiness uses the measured executable and private provider state in a fresh instance
initialize ACP, open empty session; discover supported model IDs and close without a prompt
pin catalog to registration, settings, generation and placement; check again on use
in the first slice show the workstation-selected row in stock OpenCode
the owner checks attended test authority for this exact canary
prepare one route, model, epoch, job incarnation, turn, deadline and exposure scope

authenticate one original worker descriptor and read one bounded request
check exact model, bearer, current owner, grant and request shape
in the fixed canary require the first user content to equal "Reply with exactly: ok"
reject prior history, tools, tool results, title, continuation, restore and retry
open one confined agy acp holder; initialize, make empty session, select exact admitted model
verify actual holder, enrolled subject and generation at the dispatch/egress boundary
consume the one-use grant and durably record possibly-sent before one bounded prompt write
under the lease, exposure and owner fence, recheck exact request and route immediately before write

accept only the measured text updates and matching terminal success for this ACP session/request
deny every native callback; any callback or tool event fails the turn
confirm holder retirement, exact terminal text and usage/evidence; durably settle and read back
send bounded stock-compatible reply on the original worker descriptor under owner/stop fence
confirm submission, close and record exact handoff; retire lease and verified owned resources
```

## Live gates

- An independent workstation authority verifies the actual dispatch holder's enrolled
  subject, exact credential generation and effective auth mode at egress. Bind the startup
  evidence to the holder process and the authenticated requests in the same reviewed
  placement. A readiness process or a cached catalog supplies no dispatch authorization.
  Exercise readiness on A followed by dispatch on B, native account switch and credential
  refresh before and during dispatch. An unverified or changed binding closes egress and
  retires the grant. Resume only after reviewed re-verification and a new grant.
- An independent egress owner holds inference closed before the claim. Allow only approved
  authentication and catalog requests during startup. At dispatch enforce approved
  subscription destination, operation, account/model binding, finite request count,
  input/output/usage ceilings and no fallback or overage billing. Check each request,
  including on reused connections. When the grant closes, refuse every subsequent
  request on those connections. Require authoritative billing and usage evidence
  independent of ACP before durable settlement.
  One ACP prompt is one local write. The authority must bound internal retries and
  fanout, including any cancelled or unacknowledged upstream request. Disclose the
  exact approved bounds and billing before authorizing the live canary. Exhaustion,
  missing telemetry, or unverified enforcement blocks activation or closes the route.
- Require five independent zero counts for every admitted successful live turn.
  The [writer decisions](../ordinary-dual-provider/WRITER_GATE1.md#open-decisions-and-feasibility-gates)
  require the revised Google writer design to restate these counts for OpenCode's tools.
  Count ACP callbacks, native tool attempts including denied attempts, native executions,
  upstream tool declarations or invocations, and external tool effects. Measure all
  five with fake upstream before any live run. Require evidence covering the same
  boundaries for the actual dispatch build and placement. ACP silence supplies evidence
  only about that ACP channel. If any count or exposure cannot be verified, the turn
  fails closed and ambiguous exposure remains held.

A recognized account or config change, owner loss, revocation, timeout, auth or quota
failure, unexpected native event, partial write, failed readback
or unconfirmed cleanup closes the route. Persist ambiguous exposure and cleanup holds until
existing reviewed recovery can reconcile them. No automatic provider/account switch or
retry. During delivery the shared fence arbitrates stop and the original worker write.
The canary bounds what a compromised worker can send to the authorized fixed text. The
worker's request provides no independent evidence of who typed it.
Keep raw provider transcripts and credentials outside the worker, relay and reusable artifacts.

Phase 1 authorizes the fixed canary only. Later no-prompt arbitrary text requires separate
review of trusted route intent and a canonical request-body binding, or a bounded standing
delegation whose route scope, eligible data and spend the workstation owner can enforce.
Both paths require authority independent of the worker picker. A stock row may propose a
route. Apply any standing receipt only after validating the authorized fresh conversation
and first request, settling the prior turn and retiring its epoch. A stale saved row or
worker request alone grants no authority. Routine launch uses the reviewed standing
authority without a per-launch live opt-in flag. The attended canary driver retains its
direct opt-in.

## Acceptance and gate outcomes

- [ ] On the finite fake subprocess, exercise every phase and limit, including framing,
      duplicate and wrong-phase IDs, model acknowledgement, callbacks and tool updates,
      stderr overflow, short writes, cancellation, late bytes, an inherited writer,
      and uncertain retirement. Require zero prompts before approval, one matching
      prompt after the claim, no replay, and zero projected text on every failure.
- [ ] Pause the owner after its last stdout poll and before its prompt write. Have the
      inert adversarial child queue plain-text `ok` and an otherwise valid ID 4
      `end_turn` for the negotiated session. Use a scratch barrier carrying no prompt
      data to confirm both frames were queued before allowing the write. Keep the child
      alive until stdin closes. Show a poll-only control accepts this transcript and the
      challenge-bound flow projects zero reply. Repeat with a stale challenge and a
      wrong prompt digest, including a bad update followed by a valid terminal binding.
      The good control reads the submitted frame and projects exactly `ok` once after
      EOF and verified retirement.
- [ ] Qualify the pinned native holder with test-account sentinels and controlled fake
      upstream. Prove the holder sees the expected synthetic login and the worker and relay
      cannot read its mounts, credential files, sockets, environment, argv or errors. Verify
      that ordinary job data remains readable and a sibling token or job incarnation cannot
      use the route. Test fake quota exhaustion, explicit alternate auth settings and stale
      enrollment/catalog. Count native callback, tool attempt, executed tool, upstream tool
      declaration and external effect separately. In the successful turn every count is zero.
- [ ] In a disposable enforcing Podman guest, use operator-owned `providers.toml` with enabled
      `openai/personal` and `google/personal`, both `auth_mode = "subscription"`, and a
      qualified `cli_path` for Google if needed. Run bare `oc-sandbox` from the disposable
      workspace. Select the approved row in stock OpenCode and type the fixed prompt. For
      the first slice verify the one active worker row and host-side sibling discovery.
      After combined picker qualification, use both named rows with colliding labels and
      overlapping exact model IDs. Run Google → OpenAI → Google and OpenAI → Google → OpenAI
      with an independently verified fresh conversation and new epoch at each step. Require
      exact `ok`, one selected-provider dispatch per authorized turn, zero sibling inference
      and verified cleanup. Reject stale saved defaults, stale epochs, title, replay and
      cross-provider history before dispatch. Exercise the full matrix again with `--mini`.
- [ ] After exact provider/placement approval and enforcing-guest fake acceptance, run the
      opt-in Google canary from `tests/e2e/live/` with the I4fa direct-argv and frozen source
      manifest checks. The driver invokes the public entry point with trusted real config
      and a fresh disposable conversation, orchestrator first and bare Full second.
      Select the approved identity and exact model in the stock UI. Require literal `ok`,
      matching terminal/native attribution, all five zero tool counts in
      [Live gates](#live-gates), zero other provider inference, held-on-uncertainty
      exposure and verified `SIGINT` cleanup.
      Record sanitized counts, source and build pins, and leave historical receipts intact.
- [ ] Gate 1 general and security approval of the walkthrough. Gate 2 reciprocal and named
      review of exact code and offline and approved live evidence. Real Podman security
      tests, real parallel tests for placement and relay changes, green CI and SonarCloud.
      Keep PRD I Human review open.
