# OpenCode 2.3.0 managed worker tool coverage

Parent plan: [PRD I4f](../../../prd_i4f.md#offline-stock-tool-proof). Human review remains open.

## Source and evidence

- Reviewed main snapshot `a1f481b6f89399554cf4a17f5ad5bcc29a89f577`
  (tree `66123395ad080fb65357f6e3aa818ea9805da23f`). The capture pins
  the stock binary SHA-256
  `9e0cb0e096666f955c3f72d1b517fd2cb5cca65c2876e1012492d955fc974a7b`
  and the synthetic Responses row `openai--harbor/gpt-6.2-sol`. The
  eleven declarations apply to this binary, configuration and first chat
  envelope. Other model rows, stock builds, tool plugins and stock
  configurations need independent inventories. Treat the eleven wire names
  as exact strings. An alias, different schema, or same-named capability on
  another row remains unqualified until measured under its own pin.
- `tests/e2e/stock_worker_tools_history.py` pins canonical digests of all
  eleven declarations, checks the exact set, then projects only
  `patch`, `read` and `shell`. The historical aggregate fixture pins
  all eleven on every worker chat ingress and projects all three
  through its model-facing capture projection on each chat hop,
  including the final hop. The final synthetic reply chooses no
  further call. Its model-facing request still has a nonempty tool
  list. The same file's call grammar and
  `stock_worker_tools_protocol.py` admit only these three. These files
  are byte-identical on main, on the #107 evidence head
  `1a7e42955204181a2b630d1ba44effec55f484be` (tree
  `e993cf512dfe6d103ad1d71a8c3022108ec76f9f`), and in the locally
  available #121 draft `10fc7f5c295a09d3d2551eb8c7718b687827eaa2`.
  Their SHA-256 digests are `2aced7931ecb6b4139c3c4079b7223c519ffcc05f6075578ab00a30bcdeb7b56`
  and `03c1d2ad09c486dda3ae05786d9508ac4035db9451781a3dbcb1818dc8c5948a`.
- `docs/prds/prd_i4f.md#offline-stock-tool-proof` records #107's
  sealed positive as patch/read/shell, three linked continuations,
  synthetic TLS and independent test-resource cleanup. The redacted
  summary SHA-256 is
  `6b2e5a94bb6f4891b53bbb9956b70bf0b4f683a02259af1c2340be9dd6abce4e`.
  The existing fixture also checks mutation of accepted history and
  local title traffic. The fixture suite and runbook specify rejected
  hosted and undeclared responses, including zero stock tool parts and
  unchanged job bytes for failed cases.
- I4f separately records a private synthetic sealed proof at tree
  `f62fb4106cba61de6e22d194083c7a552df500a1`, with redacted report
  SHA-256 `055646826beb32ca7a1e769674032c72c36e000f61ab89aeb03a9f0ec7aa54d6`.
  It corroborates the same three tools, five-request cases, visible
  effect bytes, peer retirement and zero secrets. Its original TLS
  terminal-read observation does not establish exact closure time or
  causal ordering. I4f still requires final exact-source requalification
  for #121 after the predecessor changes. The R9 review record names
  candidate `4e61add3b1526d3dcaa0ba2eceda7636f8870476`, tree
  `eb07216855f7ef00b1f471b8614685132ad8df38`, and records pre-boot
  review only. This audit had the R9 review record and earlier #121
  source locally. No R9 execution result is credited.
- #144 merged design at `5f1d04b5961ab5bb802698c3f4dbe52b770133d4`
  specifies a narrower public-launch pilot: a single reviewed fixed
  Add File `patch`, then a tool-free continuation through the selected
  original worker transport. Qualify it after #145 and the exact stock
  text evidence. Existing sealed fixtures do not qualify that runtime.

## Coverage matrix

Every row has a declaration digest in the pinned fixture. “Measured”
below means synthetic native stock execution with job evidence. One
reviewed declaration and one fresh fixture generation per row keep the
effect and continuation attributable to that tool.

| Declared name | Repo execution evidence | Next job-local measurement |
| --- | --- | --- |
| `patch` | Measured Add File and independently checked exact bytes. | First #144 pilot. Later qualify each supported mutation shape under its own reviewed scope. |
| `read` | Measured bounded readback of the fixture file. | Fresh independent read arm with a known input, exact result and no file change. |
| `shell` | Measured foreground command, fixed output and file readback. | Fresh independent foreground arm that writes and reads scratch; check the subprocess holds only job scope. Background, longer-lived descendants and other command profiles need their own observations. |
| `glob` | Declaration only. | Search a fixed job subtree for two known matching names and one excluded name; compare the returned relative names and unchanged scratch. |
| `grep` | Declaration only. | Search fixed files for a unique public marker, with a nonmatching file, and independently check expected matches and unchanged scratch. |
| `question` | Declaration only. | Feed one fixed operator answer through the stock terminal, corroborate exact UI/answer and require precisely one parent continuation. Exercise cancel or no answer separately. |
| `skill` | Declaration only. | Load a pre-seeded approved job-only skill. Verify exact resolved bytes and reject an unapproved skill before a continuation. |
| `subagent` | Declaration only. | Qualify a same-job child with bounded output, inherited placement, permitted route and separate budget. If it performs model inference, count that in a separately approved child scope and measure it independently of the parent's two requests. Keep it blocked by the one-roundtrip pilot. |
| `webfetch` | Declaration only. | Establish where it runs and measure against an isolated fake approved destination. Default-deny unmanaged network, redirects and provider sign-in destinations. |
| `websearch` | Declaration only. | Determine whether stock uses a separately brokered search service, a job process, or an external provider. Use a fake endpoint and evidence of invocation, destination and scope. Apply separate route, data and billing review if the service is external. |
| `execute` | Declaration only. | Establish interpreter and placement, then use a small deterministic synthetic job task to check output, bounded completion, and effective file, tool and HTTP authority. No assumption of JavaScript support or confinement from the name. |

### Provider capability boundary

A model may propose a local function. The broker projects its exact
declaration and returns a fully buffered call, and the admitted stock
job performs the effect. A stock declaration called `websearch` or
`execute` does not identify a provider-native search or code service.
Measure both the declaration class and where execution occurs. A
provider-hosted capability runs on an external service and brings its
own authorization, data boundary, entitlement and billing. Keep it
outside this local-only grant, including when it has a familiar name,
appears as a server-managed response item, or returns a result without
a local call. An authorized external job tool would need its own broker
route and egress qualification.

Use the declared wire type and exact schema digest together with independent
placement evidence to classify a capability. No name-based alias, case-folding,
or text equivalence can combine coverage across providers or declaration types.

The OpenAI synthetic Responses evidence is the only positive provider
wire shape in this fixture. Repeat the exact declaration, streamed
response classification, one local call and one continuation check on
each independently permitted Claude or Gemini route before claiming
parity. Use route-native fake envelopes and explicit hosted/unknown
response controls. A picker result, native text reply, or provider
documentation cannot establish a local tool lifecycle for that route.
I3a and M1 retain the placement, credential-custody, and local-only
provider request gates.

## One-call qualification pattern

1. Preserve the #144 and #145 dependency order. Start with the fixed
   patch pilot. Grow coverage with separate read and shell generations,
   then side-effect-free glob and grep, then the remaining capability
   rows. Reuse applicable transcript parsing, bounded history
   validation, refusal guards and the sealed launch driver. Keep the
   historical aggregate tool contract intact. Its three-tool projection
   and multi-continuation scope cannot qualify the single-call pilot.
2. For each admitted row, bind the binary, tool class, route and
   generation. Measure and approve the exact arguments, bounded result
   and independent job effect. Keep two independent observations for
   each of the pilot's two chat hops:

   | Hop | Stock worker ingress | Model-facing request sent to the fake provider |
   | --- | --- | --- |
   | Initial | Measure and pin the complete emitted declaration inventory, types and schema digests on the exact pilot build. | Exactly one locally executed function with the approved declaration digest. |
   | Continuation | Separately measure and pin the complete emitted inventory and schemas on this hop, and validate the ordered history plus one approved call/result. | Zero tool definitions and the reviewed tool-free envelope. Preserve the exact approved absent/empty field shape and field set. |

   The pilot's ingress inventory requirements come from the corresponding
   stock capture, even if it continues to advertise all eleven. Require
   each admitted ingress declaration to use the exact `function` class,
   pinned schema and wire name. Treat aliases, case variants, hosted
   names or classes, and hosted or unknown response items as refusals.
   Ingress declares a capability but cannot establish where it runs.
   Verify execution placement separately. Stock `websearch`, `webfetch`
   and `execute` can involve external delegation. Qualifying them requires
   independent runtime placement and egress evidence for their exact
   configuration. Verify ingress and projection separately even for a
   text-only final response. Verify exactly two model-facing inference
   requests independently of the ingress report. The separate startup
   title has zero upstream writes.
3. Reuse #144's settled and durable buffered handoff. Authenticate terminal
   completion, usage and EOF before settling and delivering on the original
   worker descriptor. Open the continuation only after the terminator
   is fully submitted and durably read back under the same fence.
   Reuse the existing tests for malformed frames, hosted responses,
   extra calls, partial writes, lost ownership and stop/revocation.
   Report physical submissions independently of parsed fake-peer counts.
4. Bind the initial and continuation descriptors through trusted transport
   receipts. They are distinct original transport connections, each
   independently proved as transferred by the **same admitted relay and
   job incarnation**. Record each connection's trusted lifetime identity,
   not its reusable descriptor number. Match both to the same approval ID
   and window, exact provider registration and route, model, selection
   epoch, lease/grant and launch generation. Bind the initial request and
   authenticated response to the exact handoff and call ID, canonical
   arguments and submitted-response digest. The continuation repeats
   that accepted prefix and appends that exact call and result once.
   Check the continuation's own request identity, transfer provenance,
   accounting and eligible time. Refuse an off-connection, reused, stale,
   ambiguous, or partially observed transport binding even when all
   worker-provided fields match.
5. Pair independent job effect with role-matched visibility controls.
   Use trusted records that bind the source and stock binary, approval
   window and route, generation, job and relay identities, exact call,
   and both transport receipts. Independently stage known readable job
   input and check exact readback and expected written bytes against the
   launch's approved scratch identity. Witness the effect and probes in
   the active run, with immutable run/call correlation. A matching worker
   result or later file with the right bytes is insufficient on its own.
   Capture complete control records with method, subject identity,
   effective context, observation window and outcome.

   - **Credential owner presence.** Before and after the relevant
     launch/window, the trusted synthetic credential owner must actually
     read and verify the same known sentinel through its private
     storage, with matching storage identity and digest. A missing,
     unreadable or changed sentinel makes the negative control
     inconclusive. The sentinel stays outside tool traffic and logs.
   - **Worker and actual tool child.** Observe the admitted OpenCode
     process and the child that executed the measured call, pinned by
     verified process incarnation, credentials and namespaces. For
     each role use the approved job marker as a benign positive via the
     same method and effective context used for the private sentinel
     negative. For the shell case the independently observed child is
     mandatory. A built-in without a child needs verified in-process
     execution and cannot count as the shell child control.
   - **Relay.** Observe the exact admitted relay incarnation. Use a
     benign marker in the relay's own allowed context as the positive
     control. Verify the relay still has no job data mount or visibility
     of the synthetic host sentinel. Reuse the same observation method
     for positive and negative and keep the relay's job and credential
     boundaries distinct.
   - **Probe qualification.** Record matched positive and negative
     observations through actual mounts/files, effective environment
     and arguments, and inherited descriptors where applicable. Test
     that each relevant enumeration or read method can see an allowed
     benign object in that same role. Distinguish policy denial or
     verified absence from a missing process, failed probe, incomplete
     enumeration, observation loss or missing data. The latter outcomes
     fail qualification. Cover the separately seeded legacy `oc-home`,
     keep provider networking sealed and direct-login unavailable.
6. Retain redacted identity and evidence digests, the two accounting
   outcomes, independent effect and paired controls, exact submitted
   call and continuation, and verified teardown. For question,
   subagent, egress and execution capabilities, require the additional
   observations in the matrix before making a coverage claim.

## Next offline unit

Proposed Gate 1 scope is a fixture-only tool qualification receipt
checker. Its trusted inputs are the approved binding, independent relay
transfer receipts, qualified call/handoff and continuation receipts,
independent captured ingress and model-facing inventories on both hops,
and separate effect and visibility records. It joins these on exact
identities, approved route and time window, distinct lifetime identities
for the two original connections, one generation and one ordered call.
The archived #121 fixture handoff row supplies only `sequence`,
`batch`, `frame_digest` and `state` (`stock_worker_tools_turns.py`,
`FixtureTurns._handoff_rows`). It contains no route, job, relay,
descriptor, call or generation authority. Join the row to independently
captured identities and exact response evidence through a trusted
run-specific journal binding. Verify the job, slot, generation, route and
model tuple together with the exact call ID, canonical arguments digest and
submitted-response digest across both hop receipts. Row fields alone cannot
supply that join.
Require complete, independently corroborated capture for every
applicable role and method. The checker returns fixture consistency
only. Its decoder requires exact field sets, bounded bytes and counts,
and exact scalar types. It rejects duplicate JSON keys and booleans in
integer fields. Refusals use fixed reason codes and omit journal bytes,
arguments and sentinel values. Qualification of native execution remains
a reviewed result from the measured run and its independent controls.

Use exact known patch declaration bytes as the first measured reference
when available and keep synthetic replay fixtures labeled synthetic.
Include a synthetic glob input to check receipt shape without assigning
native coverage. Refusal controls cover same-named hosted capabilities
or unmeasured aliases, declaration-only evidence, a missing ingress or
model-facing observation on either hop, an unmeasured changed ingress
inventory, multiple projected functions on the initial hop, a nonempty
final projection despite a text-only reply, a receipt that mistakes
ingress for projection, descriptor reuse or off-channel transfer, wrong
relay/job incarnation, stale or reused handoff rows, same-shape rows
copied from different generations, missing independent joins, stale
generation or approval window, route/call drift across hops, duplicate continuation,
effect from another call or scratch generation, sentinel absent or
unreadable at either owner check, relay using an inappropriate job
positive, wrong role or changed probe method, and broken or incomplete
capture despite a reported negative. Reuse the existing protocol, fence
and accounting test suites; this unit verifies the cross-evidence
identity and completeness needed to make a coverage claim.

## Offline worker ingress observer

- [x] Derive the V3 worker ingress observation from bounded request bytes on
  `codex/stock-pilot-raw-ingress`. Hash the original body and each complete
  declaration in its observed order. Distinguish omitted and empty tool lists
  and refuse malformed input with a fixed reason. The tests use synthetic bytes.
- [ ] Compose the observer with independently captured stock request bytes for
  both hops, an independently pinned expected manifest, and the existing V3
  receipt checker. Keep capture and transfer identity supplied by their owners.
  The model-facing projection and actual tool effects require separate evidence.
- [x] Join pretrusted V3 patch pilot and Add File workspace receipts
  (`codex/stock-pilot-workspace-v3`). The offline entry verifies the independent
  manifest pin, binds the workspace to the same placement, generation, call and
  both transfers, and checks the in-process effect and role-matched visibility
  receipts. V2 receipts retain their existing entry. Physical observation and
  capture custody remain open.
