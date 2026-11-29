# Claude native text in a managed shell · Gate 1 draft

Parent [I4f](../../../prd_i4f.md). Related [I4](../../../prd_i4.md),
[I4b](../../../prd_i4b.md), [I4fa](../../../prd_i4fa.md), [I3a](../../../prd_i3a.md),
[I4d](../../../prd_i4d.md), and [M1](../../../prd_m1.md).

The target is a configured Claude subscription row in ordinary `oc-sandbox` and
`oc-sandbox --mini`. After trusted workstation selection, the stock picker
shows the exact active model and configured instance. In a fresh conversation,
`Reply with exactly: ok` yields exactly `ok`, with zero tools and zero requests
through sibling routes. The workstation keeps Claude Code, its registration, and
its network access. The managed worker keeps its OpenCode session and worktree.
Stock tools and continuation have a separate gate.

## Base and ownership

- Design base is merged main `ddb54bde1fcb23ffb6bfbcaedbc57edf328edb12`. Its
  production registry refuses Claude. The isolated workstation synthetic proof
  in `oc_orchestrator/claude.py` supplies custody and owner-lifeline precedents.
- [PR #130](https://github.com/gorban/opencode-sandbox/pull/130), inspected at
  `ef6198ed5d662ee86a1315fb40042708ed191bfa`, supplies the stock text codec, fixture
  adapter and one-use turn kernel. Its challenge frames and usage witness are
  synthetic. Its fixture grants and host-consumer handoff do not prove native
  account attribution, provider attempts, or actual delivery to a worker.
- The shared prepared-route lane, inspected at staged tree
  `51b681e3d9cae522dd50ed4883ed7e6f3807d39c`, owns catalog, foreground approval,
  route grants, relay/accepted descriptor custody, durable delivery, and Podman
  lifecycle. Claude owns its native boundary and validates its own evidence.
  Integrate against reviewed merged revisions or explicitly stack dependencies.
  Leave public registry, shared approval, relay, picker, and launch code to
  their owners while the native fixture is built.

## Native route and limits

Use the operator-installed, unmodified Claude Code binary. Prefer its documented
non-interactive stdin and JSON stream interface for the fixed turn. Use a pinned
official Agent SDK wrapper only if its supported initialization and account
interfaces provide evidence the CLI stream lacks. The same isolated binary still
owns registration and provider connections. Do not ship a private SDK protocol
inferred from the old fixture.

- Native Claude.ai login happens in an attended, trusted workstation terminal
  using the dedicated profile. Anthropic distinguishes an end user signing into
  unmodified Claude Code from a third-party application routing requests on behalf
  of Free, Pro, Max, or Ultra users, or handling their Claude.ai credentials.
  Documentation for the former and the local I4b acceptance do not establish the
  exact split relay's Stage 0 qualification. Record this as an open authorization
  condition for live use. [Anthropic guidance](https://code.claude.com/docs/en/legal-and-compliance)
- `--bare` excludes subscription OAuth. Evaluate `--safe-mode` on the exact
  pinned version with measured settings, `--tools ""`, strict empty MCP, no
  permission prompts, no Chrome, no session persistence, and fixed model and
  system prompt. Managed policy can still apply, and startup can act before
  emitting init. Honor effective organization policy and refuse a profile whose
  effective restrictions and startup behavior cannot be established.
  [Claude Code CLI](https://code.claude.com/docs/en/cli-reference) ·
  [Headless usage](https://code.claude.com/docs/en/headless) ·
  [Settings precedence](https://code.claude.com/docs/en/settings)
- Require zero inference before authorization and exactly one observable
  inference attempt afterward, with measured tool use and data exposure bounded
  by the grant. Claude Code can internally retry
  or make additional requests. Evaluate the pinned build with
  `CLAUDE_CODE_MAX_RETRIES=0`, no retry watchdog, no streaming fallback, no
  alternate model or endpoint, and fast mode off. Check actual behavior on
  injected failures offline. An agent turn limit, `api_retry` event, token
  totals, or one TLS connection cannot witness every HTTPS inference request.
  The socket-only egress policy cannot independently gate each provider write.
  Keep live closed until a provider-supported mechanism supplies that evidence
  and sufficient revocation control. Any exception to exactly one attempt needs
  separate Gate 1 review of the proposed operation budget, measured calls,
  authorization, tool and exposure bounds, and cancellation. The offline
  fixture supplies no live provider-attempt evidence.
  [Headless API retries](https://code.claude.com/docs/en/headless#handle-api-retries) ·
  [Environment options](https://code.claude.com/docs/en/env-vars)
- Direct native Claude Code in an isolated workstation terminal is a sign-in
  and inference baseline. Trusted co-location of stock OpenCode and native
  Claude Code with a reviewed remote tool boundary is closer to the I4
  predecessor, with more host runtime and a different placement from this
  worker picker. A Claude API-key gateway offers documented per-request
  control and separate paid billing. It requires its own route, approval, and
  review. Keep every alternative independently selected and accounted for.

## Holder custody and billing

Use a fresh delegated Linux cgroup v2 non-threaded leaf and a workstation
custodian outside it. The custodian alone spawns its child, holds the pinned
leaf directory and kill/events descriptors, and polls the dispatch owner's
pidfd. Arm that watch before spawn. Start a trusted bootstrap inside the leaf
with `clone3(CLONE_INTO_CGROUP | CLONE_PIDFD)`. It blocks on a one-use release
pipe and has no profile mount or descriptor. Serialize spawn and kill in the
custodian. If the owner's pidfd signals during spawn or registration, close
the release pipe and kill the leaf before releasing any bootstrap. Stop
admitting spawns after owner exit or deadline. Keep the disposable test
supervisor outside the leaf with a pinned kill descriptor and a custodian
pidfd so custodian death also triggers cleanup. Run on the clean Linux guest
if the host lacks delegation or required syscalls. A skip gives no qualification.
[Linux cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html) ·
[Linux clone and PID descriptors](https://man7.org/linux/man-pages/man2/clone.2.html)

Pin the executable, interpreter/loader, read-only runtime, argv, source and
settings. Release the bootstrap into the trusted namespace launcher, which
sets up private mount, PID and network namespaces, cwd and scratch. It stops
at a second checkpoint before native exec. Only the verified read-only fake
profile and required runtime are visible in this namespace. Exclude host and
worker homes, writable host mounts, inherited sockets and cgroupfs. Drop
privileges and prevent cgroup migration or namespace joining. Inspect the
checkpoint process using its pidfd and trusted `/proc`. Verify namespace IDs,
mount source identities and options, cwd, UID, FD inventory and cgroup
membership, then recheck the owner's pidfd before granting the second release.
The fake executable is the first untrusted program with access to the profile.

Build the environment from empty. Supply only the measured locale, trusted
PATH if required, private HOME/XDG/temporary paths and `CLAUDE_CONFIG_DIR`, and
reviewed native feature limits. No ambient auth or model variables, API key
helpers, SDK or alternative provider profiles, gateway state, proxy, custom CA,
SSH, Git, desktop, browser, DBus, agent socket or supervisor credentials.
Expose only the dedicated native registration to the holder, with a private
keyring limited to that registration if required. Keep broker/supervisor outside
the registration mount. Define a supported split between durable registration
and ephemeral writable state before real use. An unexpected write, refresh,
keyring dependency or generation transition holds the route for workstation
re-qualification. Never read, copy or export native credential bytes to derive
a generation. Use the trusted lifecycle owner’s registration lineage/generation
and positively establish what changes invalidate it.

Give the native exec only its three pinned stdio pipes. Account for startup
descriptors at the checkpoint and prove they close before exec. Verify
expected endpoint inodes and directions in the native FD table. The dispatch
owner is the sole stdin writer. No custodian, test supervisor, relay or child
retains a writer or writable duplicate. The child has no broker control,
lifetime or signal descriptor. Use a verified OS boundary to
prevent it from seeing either workspace, unrelated host files/processes/devices,
or reaching arbitrary destinations. Deny executable payloads and unapproved
descendants with OS-enforced mount/execution policy verified on the exact
runtime. Namespace and process group membership alone do not establish
non-escape. On owner loss or failure the custodian closes the release pipes
and calls `cgroup.kill` using the pinned leaf. Prove holder exit by pidfd, reap
the direct launch child with `waitid(P_PIDFD)`, verify its status and check
`cgroup.events` for `populated 0` before settlement or scratch deletion.
A descendant left after normal native exit forces failure and verified tree
cleanup. A live holder, unreadable membership or unverified empty domain
retains the hold. Verify the lifetime controls through PID reuse and SIGKILL.
Real egress will require a separately reviewed allowlist with DNS/TLS identity,
default-deny IP/IPv6 and
loopback rules, and a clear distinction between credential maintenance and model
traffic. The fake native fixture has no egress. Do not expose provider login,
registration, holder sockets or external provider egress to the relay or worker.

Enroll and check readiness as separate workstation actions. A fresh
`claude auth status` uses JSON by default. Under the same verified environment
and profile, require successful exit, `authMethod == "claude.ai"`, the pinned
configuration directory and positive first-party and current-login evidence
from pinned-build outputs. The SDK's `accountInfo()` and stream init are
additional evidence where available. Do not assume the synthetic
`account.tokenSource == "claude.ai"` and `apiProvider == "firstParty"` live
at the same path in native output. The init `apiKeySource == "none"` alone
also covers non-subscription credentials. Require positive native provider,
account and exact model evidence, no configured fallback, and current separate
evidence that account usage credits cannot buy an overage. Account-side usage
credits can make the same OAuth route pay-as-you-go. Reject enabled, missing or
stale evidence until a supported same-account check and revocation policy is
reviewed. Model availability and current entitlement stay distinct from
inference-free sign-in and catalog readiness.
[Authentication precedence](https://code.claude.com/docs/en/authentication#authentication-precedence) ·
[Claude Code CLI commands](https://code.claude.com/docs/en/cli-reference) ·
[Usage credits](https://support.claude.com/en/articles/12429409-manage-usage-credits-for-paid-claude-plans) ·
[Agent SDK types and account methods](https://code.claude.com/docs/en/agent-sdk/typescript)

## One turn and exact delivery

```text
trusted owner validates source, all configured instances, exposure and eligibility
trusted workstation selects exact instance and model before stock Full/Mini attaches
shared owner seals active route + model + billing/auth + credential generation
  + config/source/exposure + worker/job + epoch + deadline + fixed prompt
shared relay hands original accepted worker socket to its sole workstation owner
owner parses/authenticates exactly one bounded stock request and hashes consumed bytes
Claude codec allows the exact fresh composer envelope and the fixed prompt
owner verifies holder confinement and authoritative fresh native readiness
owner takes the shared authority fence for the durable canary authorization
  verifies stop, full scope, eligibility and unspent one-use authority
  spends the grant and durably publishes/readbacks the possible-send claim
  resamples stop, deadline, binding, owner and the same native pidfd and stdin
  issues one bounded non-restarting nonblocking write to pinned stdin and closes it
bounded parser buffers only assistant text through authentic terminal success and EOF
retire and verify entire holder tree, then persist/read back the exact settlement
shared owner fences each write to the original worker socket and confirms submission
close worker socket, retire route and verify cleanup; never retry a spent grant
```

- Use the shared authority fence for dispatch, revocation and settlement. Bind the
  durable canary authorization ID to one immutable attempt budget and canonical
  account/registration lineage, provider mode, exact model, placement, source,
  exposure and fixed prompt. The shared owner resolves aliases to that scope
  and indexes the claim by the authorization ID. Worker, epoch, relay, PID,
  replacement owner and display alias further constrain admission and cannot
  create fresh authority. A new attempt needs fresh explicit workstation
  authorization after verified disposition of the previous hold. Shared durable
  pre-admission and restart recovery are mandatory before any worker grant can
  exist. The private fake fixture uses a single operator-independent synthetic
  authorization ID and pinned scratch journal. Before spawn or dispatch it
  records and syncs its active incarnation in that journal. A restarted fixture
  presented with the same journal and authorization refuses dispatch if that
  incarnation is unresolved even when the claim file is absent. Each fresh
  test case supplies its own newly authorized synthetic fixture. Neither the
  process launcher nor a request can create another authorization.
- Pin the claim directory and fence inode. Under the fence, mark the known live
  authorization spent, create the canonical potentially sent record without
  replacement, fsync file and directory, then reopen and verify exact contents
  and identity. Missing evidence, interrupted publication or a lost owner
  leaves pre-admission held and cannot be reissued on restart. Immediately
  after readback and before writing, recheck sticky stop, deadline/lease,
  full binding, foreground owner, holder custody/membership, exact live pidfd
  and stdin pipe. Use one syscall on `O_NONBLOCK` stdin bounded by `PIPE_BUF`,
  with SIGPIPE handled and no syscall restart or userspace retry on EINTR,
  EAGAIN, EPIPE or a short write. Use a primitive without automatic retries.
  Any ambiguous outcome remains spent and held even after local cleanup.

- Reuse #130's pinned Responses request envelope, including exact model,
  `store:false`, `stream:true`, known `include`, measured instructions hash
  and output-limit value, validated cache-key syntax and one user
  `input_text` item. Bind raw HTTP, exact route/bearer/port and original job
  through the shared parser and authority. Reject unsupported framing,
  pipelining, duplicate JSON fields, tools, history, attachments, saved
  continuation, automatic requests, or any other body. Drop stock instructions,
  cache key, retention hints and worker IDs before native stdin. Cover both
  pinned frontend shapes from real synthetic Full and Mini captures. Treat the
  worker as able to originate any matching request within its own one-use
  grant. A trusted attended canary authorizes the fixed text. Arbitrary
  composer text and distinguishing a human from a compromised worker require a
  different reviewed grant and origin decision.
- Use one host-generated native JSON user frame, UTF-8/LF, measured against
  the selected SDK/CLI's input schema. Candidate semantic body is one user
  `message` with one text block, `parent_tool_use_id:null`, fresh locally
  generated UUID and no resume identifier. Confirm the exact session field and
  framing from the pinned source and offline traces before implementing the
  live codec. No shell or prompt in argv. Keep the existing 512 UTF-8-byte
  input and min(`PIPE_BUF`, 4096)-byte frame limits. Verify EOF, startup phase
  and ordering. A CLI that cannot produce necessary ready evidence before
  consuming a prompt requires a supported SDK initialization path or remains
  ineligible. Use literal/verbatim input when qualified before general text.
  [Native stream usage](https://code.claude.com/docs/en/headless#stream-responses) ·
  [SDK user message](https://code.claude.com/docs/en/agent-sdk/typescript#sdkusermessage)
- Validate that stdout comes from the pinned private pipe and session, with
  exact expected init, model and no tools/MCP/plugins. Accept only the measured
  text stream and one consistent final assistant message and success result.
  Require exact request attribution, normal stop, one turn, no queued
  messages or permission denials, and independently verified successful child
  exit. Decode strict UTF-8 NDJSON with one object per LF-terminated line.
  Reject duplicate keys, non-finite values, malformed text or trailing bytes.
  Reject retry, tool attempt, remote/tool side effect signal, model
  drift, duplicate or trailing frame, or result/text mismatch. Bound bytes,
  frames, time, and stderr drain. Initial ceilings are 8 KiB per native
  line, 64 KiB total stdout, 16 KiB stderr and 4 KiB assistant text. Review
  measured deviations before expanding the allowlist or limits. Both fake and live
  fixed canaries require the final text and concatenated deltas to equal the
  two UTF-8 bytes `ok`. Return fixed redacted failures. Check that sentinel
  data cannot appear in outward errors, stderr logs or durable evidence.
- Map nonnegative integer native input/output/cache counters from the
  qualified single-turn result and exact per-model row into a documented
  receipt and compatible SSE. Confirm whether the SDK fields omit cached
  input, count separate cache creation/read fields without duplication and
  retain their itemization. Reject missing, overflowing, contradictory,
  multi-model or nonzero provider-tool evidence, including web-search
  requests. Treat native spend estimates as estimates. Use the corroborated
  billing mode and keep unobserved provider attempts explicitly unknown.
  Record binding, digests, terminal classification and usage only. Keep raw
  input, native frames, stderr, account identity and credentials out of routine
  logs and durable receipts.
  [SDK result and usage types](https://code.claude.com/docs/en/agent-sdk/typescript#sdkresultmessage)
- Buffer native text up to completion. After reaping the holder and
  verifying the terminal and settlement, render the #130 Responses SSE
  event sequence with one host response ID, exact assistant text and bounded
  usage, a final zero chunk and a stock-compatible connection close. This
  is post-settlement stock SSE, with delayed first output. The shared owner
  writes the settled bytes on the exclusive original socket. Intermediate
  writes and successful local send calls do not show stock UI acceptance.
  Corroborate exact received HTTP/SSE and the OpenCode visible result in the
  stock tests.
- On cancel, disconnect, timeout, generation drift or owner loss, latch stop
  before subsequent broker I/O, close admission and revoke local authority.
  Close stdin and bound termination with SIGTERM, then force-kill and verify
  retirement of the whole lifetime domain. Drain/discard bounded output,
  close the worker connection and suppress any remaining delivery. A signal
  may race a syscall or a provider attempt after stdin transfer. Retain the
  durable claim and hold ambiguous settlement or partial delivery for
  reconciliation. No reissue, automatic retry, model/account fallback or
  replacement connection may replay the turn. Verify cleanup or retain
  actionable, redacted ownership evidence.

## Review slices and evidence

1. **First change after Gate 1** (~1–2 engineering days). Build a provider-private,
   offline native-holder seam plus an injected fake native subprocess that
   emits documented-shaped init, stream, final result and EOF. Reuse custody
   primitives where verified. Test exact tty-free fixed-prompt stdin, clean
   environment, known-present fake credential confined to the holder,
   unexpected settings and capabilities, wrong auth/billing/model/usage,
   truncated and oversized transcripts, retry/tool and post-terminal frames,
   timeout and sticky cancel between sync, readback and the write. Kill the
   dispatch owner with SIGKILL during spawn registration, at the pre-exec
   checkpoint and while stdin is blocked. Check pidfd exit, wait status, empty
   leaf, scratch cleanup and no late profile access. Exercise a detached
   descendant and keep an unrelated control process alive outside the leaf.
   Verify no extra descriptors or mounts and zero writes on a substituted pipe
   or dead holder. Interrupt claim publication, simulate restart with missing
   and durable claims, and require denial when the same authorization is
   presented with a new owner, job, epoch or alias. Use synthetic markers and
   isolated scratch only. Keep fake code in tests, native route registration
   closed and shared lane untouched.
2. Separately measure the exact unmodified pinned CLI/SDK offline under the
   proposed pre-exec boundary, with no workstation profile or keys. Verify
   real flag and startup semantics where observable without credentials and
   preserve redacted traces. Resolve the startup evidence boundary,
   effective policy, end-to-end revocation and native attempt semantics,
   provider-supported egress, extra usage and usage counter mapping. SDK
   adoption, additional metadata commands, and any broader per-operation
   attempt budget return to Gate 1. Widening from an untrusted prompt window
   also returns to Gate 1.
3. When shared prepared admission qualifies, integrate against its reviewed
   exact revision. In a clean enforcing rootless Podman guest, exercise
   ordinary Full and Mini with at least two named routes and overlapping
   model IDs. Assert host-only inactive siblings, exact pinned row and
   original worker bytes, one fake native turn, zero sibling or external
   requests, zero tools, no native sign-in in worker, and clean teardown.
   Exercise untrusted-store failures and receipt preservation, owner loss,
   stale/crossed tokens, sibling and replacement job access, mounts, image
   layers, environment, process metadata, browser/keyring state and logs.
   Prove both positive readable synthetic job data and inaccessible
   known-present native credential material.
4. After Gate 2, qualify fresh attended sign-in/readiness and the already
   documented workstation/orchestrator acceptance sequence under exact source
   pinning. Then do separate explicit opt-in live Full and Mini checks on
   the actual public launch with a disposable worker and sealed receipt
   expectations. Existing I4f/I4fa requirements cover explicit CLI opt-in,
   exact source/version, teardown and separate live authorization. Record
   resolved Stage 0 and technical evidence before access to live registration.
5. In a later independent stock-tools walkthrough, admit one scoped worker
   tool request to write known synthetic bytes and one bound continuation.
   Keep built-in native host tools and arbitrary MCP disabled. Specify
   tool ID, result and continuation identity, generation/epoch and
   incarnation revocation, execution receipt and error recovery separately.
   Keep this route text-only until that proof clears review.
