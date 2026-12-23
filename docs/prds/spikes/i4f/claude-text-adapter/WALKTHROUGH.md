# Named Claude text adapter

Parent [I4f](../../../prd_i4f.md). Related [launch and selection contract](../../../prd_i4fa.md),
[Claude sign-in](../../../prd_i4b.md), [Antigravity ACP](../../../prd_i4c.md), and
[worker isolation](../../../prd_i3a.md). Gate 1 security and general review pending.
Design base `ea1d93456cfa4f6fb4ec7c38065211378cf3ed49`.
Shared contract inspected at `2380c264ffe85d412236e9e710d4848fe299b4e1` and rechecked
at `0bfd55b7128a6d272d026f03a2ad1411fa7e0c91` on [PR #120](https://github.com/gorban/opencode-sandbox/pull/120).

## First change

Build the provider-private codec, one-use turn kernel and metadata projection against
an explicitly injected inert host subprocess. Exercise two different ordinary messages
in two fresh fixture runs, each bound to one named model and one bounded physical
write. The test driver supplies the fake child and a fixture-issued opaque grant.
The first change requires the exact #112 fixture identified below. It is independent
of #120, real workstation credentials, and subscription or topology approval. Production
imports no test code. No registry wiring, ordinary launcher or adapter activation is part
of this patch.

Code ownership is `oc_claude/text_protocol.py` for stock request and reply translation,
`oc_claude/text_turn.py` for authority and bounded native handoff, and
`oc_claude/session_adapter.py` for metadata and a slot composition seam exercised only
through an injected test transport. Add a Claude-specific suite and coordinate only the
necessary CI inventory entries. The I4c account and keyring paths stay with Google.

Later integration uses the stock Responses-compatible provider package already allowed
for Claude. Each exact model ID is scoped by `claude--<label>` with explicit instance
disambiguation, a loopback relay and a job-scoped bearer. The intended normal flow is
`oc-sandbox`, config-first catalog, stock model picker and bounded tool-free text with
no routine per-launch confirmation. The separately opted-in live canary uses one exact
`Reply with exactly: ok` prompt. Conversations, tool continuations, and same-launch
authority changes have separate gates.

## Launch and dispatch

```text
workstation reads trusted providers.toml and verifies current instance metadata
preflight projects only qualified readiness, redacted billing/hold, and pinned model IDs
trusted owner verifies standing receipt and binds exact model, instance, placement and scope
launcher prepares job and verifies config, registry lineage, profile and completed placement
host coordinator puts every admitted relay in discovery-only mode, including live siblings
stock zero-tool profile uses the same initial route as the workstation selection
resolve picker proposal on a trusted workstation path within existing standing authority
host gives only the resolved slot a job-bound opaque grant for one bounded first message
broker verifies connected relay/job, bearer, HTTP framing, and bounded text request
verify effective native policy and establish process confinement before any native exec
verify native startup, exact model, unchanged credential generation and empty tool inventory
hold the host-owned cross-process dispatch fence for the stable grant and incarnation
  check positive current unspent authority, receipt, config/profile, owner, job, lease,
    epoch, billing, exposure, expiry, scope, process identity and effective native policy
  publish immutable possible-send claim at the grant-derived key, sync file and parent,
    verify exact readback
  keep claim spent, recheck fresh owner, expiry/deadline, child and write pipe
  make one bounded nonblocking physical write with no retry
for live operation require authoritative evidence for each attempt under the exact binding
consume bounded native frames through terminal result and EOF
verify child retirement independently, encode exact reply once
persist and verify immutable settlement for the same claim, then recheck delivery authority
commit the settled bytes once to the host consumer under the cancellation handoff lock
```

The standing receipt is established by an attended workstation setup action and binds the
configuration digest, allowed named instance/model/auth/billing/placement and exposure
scope, registration lineage and generation, and request limits. Routine startup rechecks
those facts, receipt integrity, revocation and expiry. It adds an incarnation and selection
epoch for this launch. Missing, stale, revoked or mismatched approval leaves inference
closed and directs setup to the workstation. The current standing-approval helper still
needs the reviewed revocation, publication recovery and launch wiring tracked in I4fa.

The stock picker may display all eligible routes. A worker-controlled picker proposal has
no grant authority. A trusted saved selection can supply the initial exact binding at
startup without a prompt. Choosing a different route must resolve through a reviewed
workstation-owned selector or an authenticated selection handoff within existing standing
scope, without a confirmation dialog for valid standing authority. Phase 1 retires the
old launch and its lease before activating a different route. A worker-visible picker row
or PTY output alone is insufficient. Public multi-provider selection stays closed until
that handoff is reviewed; defaulting the bound model is only an interim fixture.

Enforce discovery-only at a shared host gate before slot activation, including other
providers whose existing adapters can dispatch on ordinary `open_slot`. Prove that a
sibling using its own valid token receives zero upstream writes. A disabled UI control
or Claude-specific deny cannot close a sibling's broker.

Accept a single user-role text item with exact supported HTTP and JSON schemas. Start
with #112's synthetic limits of 512 UTF-8 prompt bytes, one frame no larger than
the measured pipe atomic-write bound, and 4 KiB of validated response text.
Disallow tools, reasoning items, history and continuation IDs, cached or stored
responses, attachments, alternate route parameters, and unbounded output requests.
Permit only the measured stock request's required inert fields. Verify and drop its
system instruction and cache/session hints before writing the native message.

Use an operator-owned read-only stock text profile for this route. Disable local tool
plugins and permissions, MCP including the normal Chrome DevTools MCP entry, native
Claude login, project configuration, other provider discovery and updates. Verify
the actual worker image environment and config, an empty /connect integration dialog,
and zero local, MCP, native and provider-side tools. Keep title, restore, summary,
compaction, and retries from triggering inference. Measure the pinned Full composer and
each automatic request through the exact normal launcher. If their supported envelopes
overlap, require an independently reviewed trusted origin signal or keep inference
closed. Worker-supplied role, session ID, instruction digest or prompt strings alone
cannot authenticate composer origin. A compromised worker on the original job channel
can spend the explicitly scoped grant on an accepted request, even if it was never
typed by a human. The fixed live canary additionally requires the exact approved prompt.

## Custody and failure

The holder owns the dedicated native registration and private workspace. Use a fixed
argument vector and allowlisted environment. Before executing even a native readiness
command, verify the executable and loader, credential and config directory identities,
working directory, negative mount and socket set, descriptor allowlist, namespaces and
owned process group/cgroup. Resolve effective local and managed settings, hooks, plugins,
MCP, connectors and callback sources before exec, since startup may already act on
them. Keep any unqualified native binary or unknown policy in a separate disposable
offline probe with synthetic credentials. Apply an OS boundary before releasing a
trusted launcher child to exec: no worker checkout or operator home, no unrelated
credentials or devices, no shell/child execution beyond the qualified run, default-deny
worker and sidecar egress, and only a verified provider path for the holder. Refuse an
unmeasurable pre-exec policy or confinement. Recheck the executing identity and
descriptors immediately before send.

The adapter receives redacted binding metadata and a bounded data channel. Relays
mount only scoped channel, proof and grant files. The worker sees only its own
disposable workspace, model and scoped grant. The native home, tokens, keyring,
unrelated accounts and raw native logs stay outside both.

Treat clean signed-out and expired state as unavailable. Perform attended sign-in and a
fresh inference-free status check separately. For a real build, corroborate first-party
subscription mode with measured native evidence from the owned status/initialization
path. Distinguish top-level `claude auth status` fields from native initialization
`account.tokenSource` and `apiProvider`. Reject ambiguous auth, alternate endpoints,
billing and fallback, profile/executable drift, and conflicting or untrusted config.
Native refresh or rotation that changes the binding requires re-verification.

### One-use claim and write fence

The host authority issues a stable grant ID once for an exact launch incarnation
and route. The canonical pair `(incarnation, grant ID)` determines one lock and
one claim location under a pinned host-owned registry. Every writer, including a
separate owner process, independently opens and verifies the same pinned lock inode
and takes its exclusive OS file lock. Do not share a lock file description across
owners or let a writer select or recreate the lock key. In-memory object locks,
fresh process identities and random claim filenames cannot establish exclusivity.
A per-attempt nonce may corroborate receipt identity within the single grant record.

The authoritative host owner must positively establish that this grant was issued,
is in its currently live incarnation and is unspent. Hold the shared dispatch fence
across that check, publication and physical write. Mark the grant non-reusable in
the live authority before starting publication. Create the immutable possible-send
record without replacement at the grant-derived location. Bind the exact grant and
incarnation, route authority, verified child and pipe, and input frame digest and
length. Sync file and parent directory, then reopen through the pinned directory
and verify identity and exact canonical contents. No input bytes can be written
until both syncs and readback succeed. A durable claim stays spent even if no bytes
reach the child.

Missing evidence does not grant a new send. If a registered writer is interrupted
or disappears during claim publication and the authority cannot prove its state,
poison the grant even if its canonical record is absent. A survivor cannot reopen it
because the file lock was released. Lost or replaced authority, lock or registry
evidence fails closed. Restart never resumes a grant issued by a prior owner
incarnation, including when its directory is missing or the filesystem lost an
unfinished publication. Only a freshly issued grant in a fresh, independently
verified launch incarnation can become eligible after required recovery. Retain
available evidence and outstanding usage holds for the old grant.

After readback and immediately before sending, positively recheck the same child and
live pidfd, ownership and direction of the pinned stdin pipe, the atomic frame limit,
the owner lifeline, revocation, lease and deadline. The owner can publish a sticky
cancellation or close its lifeline without waiting for the dispatch fence. Revocation
and resource retirement synchronize with the fence. If cancellation arrives during
the pause after claim readback but before the final check, write zero bytes and leave
the claim spent. Invoke exactly one nonblocking physical write under the fence, with
no EINTR, EAGAIN, short-write or timeout retry. A loss of authority after the last
check or an uncertain write retains possible-send, suppresses delivery and forbids
a replacement attempt. Claim recovery never reopens a spent or ambiguous grant.

### Live provider attempt evidence

An authorization or readiness failure establishes zero sends only when the pre-write
state and retirement can be proved. After a claim or uncertain write, refuse retries
and fallback. Record per-attempt
request identity and verify actual model, destination, authentication and billing mode,
usage or unknown usage, and retry/fallback disposition through supported, authoritative
provider or qualified transport evidence. One physical local write, a configured alias,
or a terminal result cannot account for native retries or model substitutions. Qualify
the exact pinned deployment against success, refusal, overload, retry/fallback and
lost-terminal faults using measured egress and independent attempt counts. The first
live grant allows one provider attempt. Live dispatch stays closed if the native
client can make a second or different attempt outside the host fence, or if the
deployment cannot expose authoritative per-attempt evidence without accessing raw
credentials. For a previously authorized send with incomplete settlement evidence,
retain the conservative usage hold and require operator recovery before re-admission.

### Settlement before delivery

Buffer bounded output through canonical terminal completion, EOF and successful exit.
Require independent retirement evidence tied to the host-observed child/process lineage.
A child announcing completion, closing stdout or providing a retirement field does not
prove process or descendant retirement. Encode the stock-compatible reply bytes once
and keep them private. Write an immutable, non-replacing settlement linked to the same
spent claim and its digest. Bind the validated terminal identity and digest, the exact
encoded reply SHA-256 and byte length, usage and its evidence class, and the verified
retirement evidence. In this slice the fake child's usage counts are synthetic protocol
data. They prove neither real account billing nor provider usage.

Sync the settlement file and parent directory and reread it through the pinned directory
before releasing any response bytes. Verify identity, exact record, parent claim, reply
digest and length against the bytes held for delivery. Missing, mismatched, substituted,
unsynced or ambiguous settlement or still-live descendants gives zero response bytes
and leaves the claim spent.

For this inert slice, delivery means a one-use in-memory handoff to the bound host
consumer. Keep the immutable encoded bytes private after the normal final authority
checks. The owner serializes sticky delivery cancellation and handoff using the same
short-lived lock. At commit, acquire that lock, recheck sticky cancellation and current
delivery authority, then publish the exact immutable bytes and mark the handoff
committed in one critical section. No consumer can observe bytes before this transition.
If cancellation commits first, including while paused after the initial final authority
check, the handoff publishes zero bytes and cannot retry. A cancelled or committed
handoff is terminal. Cancellation after a completed commit does not retract bytes
already handed to the host consumer. Physical writes to a public relay and incremental
delivery have separate gates.

Malformed native output, any tool attempt, errors, timeout, revocation and owner loss
suppress delivery. Close access and delivery, revoke the relay grant, and retire native
descendants, relay and lease by verified identity. Delete only verified scratch. Keep
independent recovery evidence and block reuse while retirement or settlement is uncertain.

## Test and integration checkpoints

### First slice, inert child only

- Verify the exact fake executable/process identity and pipe direction and identity.
  Exercise descriptor allowlisting, wrong model, lease, job, registration generation,
  owner, epoch, exposure digest, stale receipt, invalid JSON and unexpected features.
  Use two independent owner processes with separate object state and distinct lock
  descriptors for the same issued grant and incarnation. Require one claim and at
  most one physical write across both. Verify a distinct matched reply for each of
  two fresh ordinary prompts.
- Fault claim file sync and parent directory sync independently. Substitute the claim
  before readback. Require zero writes and fail closed on uncertain claim publication.
  Pause a writer after durable claim readback and before its final check, publish
  owner revocation while it is paused, then resume. Require zero bytes on the
  instrumented stdin pipe, a spent claim, and zero writes on retry. Kill a registered
  writer while publication is uncertain and prove a second process cannot use the
  old grant even when no claim file is visible. Restart the host owner with an exact
  visible claim, with an unsynced or substituted record, and with the grant directory
  missing. Each replay of the old grant must give zero writes. Test a fresh incarnation
  as the positive control following verified recovery. Exercise owner EOF, SIGINT,
  loss after the final check, and EINTR, EAGAIN, and short writes with no retry.
- Fault settlement file sync and parent directory sync independently. Substitute a
  valid-looking record for another claim or change terminal, encoded reply digest or
  length, usage class or retirement evidence. A child that emits a valid terminal,
  closes stdout, and remains alive must not settle. Require zero reply bytes at the
  host consumer and unchanged spent state for every failure. Reject tool events,
  extra/malformed frames and unverified retirement. Pause after the normal final
  authority check and before the in-memory commit, publish sticky cancellation, and
  resume. Verify the host consumer receives zero bytes and a later handoff is refused.
  Verify the successful consumer receives exactly the encoded bytes described by the
  same-claim record, once.
- Assert no production registration, runtime activation, or production import of any
  test module. Run the applicable repository gates on the exact candidate.
- Required fake-child test input is [PR #112](https://github.com/gorban/opencode-sandbox/pull/112)
  at `c4a3df62838d5f57d6a805894b1d915855004d55`. Use the reviewed merged fixture on
  refreshed main, or explicitly stack the test branch on that reviewed commit until it
  merges. Reuse its `tests/e2e/claude_named_text_{launcher,child,protocol}.py` from tests.
  Its inert child returns `fixture: <the submitted text>`, allowing exact ordinary
  input/output checking with two distinct prompts. Its sealed child SHA-256 is
  `629a67ca5b0e6f2912eb0a4bdd2adf44c16df37253bd00280474e0c94f49914d`.
  The pinned fixture's public turn wrapper owns the entire subprocess exchange.
  Instrument its actual stdin write in the fixture owner with a narrow test-only
  seam so the shared claim fence spans the physical syscall. A wrapper around the
  entire existing turn cannot substitute for that test. Keep the pinned child and
  independent owner-side retirement evidence.
  Do not implement a second fixture or import these files in production. A change of
  fixture revision or proof contract requires requalification before the fake-child
  acceptance checkpoint. [PR #100](https://github.com/gorban/opencode-sandbox/pull/100)
  at `d5a0d44` is separate synthetic custody, pre-write identity and cgroup evidence.
  [PR #72](https://github.com/gorban/opencode-sandbox/pull/72) and #78 provide synthetic
  orchestrator evidence. Public launch requires its own test.

### Later public-launch gate

- Compare a known-present synthetic holder credential, accessible to the fake holder,
  with a deliberately readable worker job marker. Verify negative access from worker,
  relay, sibling and later incarnation, including their mounts, environment, proc
  view, channels, and logs. Test owner loss and supervisor death with independent
  containment and retirement evidence. Run the exact review candidate's portable and
  real Podman gates and the real parallel gate for changed shared runtime paths.
- #120 provides config-first planning, strict slot handles and proof cutover. At both
  inspected heads public admission supplies no proof options and opens ordinary slots
  without passing exact selected route or epoch. Normal qualified OpenAI siblings
  remain capable of dispatch, so the mixed route does not meet the discovery-only
  requirement. Relay reachability is not inference authorization. The relay and lease
  factory remains private to OpenAI. Hold public fake acceptance and live activation
  for a separately reviewed AGY seam that composes those resources, closes all sibling
  sends and passes standing exact-selection authority separately from relay activation.
  Repeat against the frozen shared base through the normal Full command, config-first
  launch and stock picker with synthetic registrations. Verify no routine confirmation
  for valid standing authority and zero writes for missing/revoked approval, an untrusted
  picker proposal, and a sibling using its own valid token. Claimed Mini support needs
  its own measured envelope. Google joins live only after I4c qualification.
- Review real enrollment, holder profile/credential lifecycle, effective egress and
  policy, real attempt evidence and recovery, the source/image manifest, and exact
  provider authorization separately. Live I4f order is a separately opted-in orchestrator
  canary followed by the corresponding managed sandbox canary. Each authorizes a fixed
  prompt and reviewed route by direct opt-in. Ordinary launches use the standing receipt.
  Final Human review remains open.

## Native tool disablement

The published current Claude Code release checked for this walkthrough was
[v2.1.332](https://github.com/anthropics/claude-code/releases/tag/v2.1.332). The cited
flags are candidates for a pinned-build qualification. Pass an empty built-in
tool set using `--tools ""`, a verified empty MCP config with `--strict-mcp-config`,
a deny rule for MCP tools, and disable automatic claude.ai connectors. The CLI
documents removal of `EndConversation` when the tool list is empty and no MCP tools
remain. `--restricted` still leaves some built-ins and managed settings. `--bare`
does not read subscription OAuth. `--safe-mode` keeps built-ins and some managed
settings active. `disableAllHooks` from ordinary settings does not disable managed
hooks. Qualify the actual effective managed-policy view without overriding a deployed
restriction. Refuse the placement if hooks, plugins, connectors, callback routes,
native/server tools, or model fallback remain effective. Bound the noninteractive
process to one input with no persistence, permission callbacks or browser access.

For qualification, run the unmodified pinned binary in an offline disposable holder
with a local recorder and synthetic authentication. Measure the native initialization
and available-tool inventory, and inspect the recorder's model request for the absence
of native or server tool declarations. Use a scratch-only harmless tool and hook as
positive controls for the inventory and hook side-effect checks. The qualified policy
must produce an empty inventory, no hook side effects and no callable or advertised
tools. Independently inspect effective settings and establish confinement before the
credentialed native executable runs. Verify the qualified placement can determine and
respect all managed hook and MCP policy. An unavailable pre-exec policy, unknown
pre-write inventory, or provider event stream without per-attempt evidence blocks
live activation.
[Claude Code CLI reference](https://code.claude.com/docs/en/cli-reference#cli-flags)
[Programmatic and bare mode](https://code.claude.com/docs/en/headless#start-faster-with-bare-mode)
[Settings reference](https://code.claude.com/docs/en/settings-reference#disableallhooks)
[Model fallback](https://code.claude.com/docs/en/model-config#fallback-model-chains)

Anthropic's published terms distinguish native own-account sign-in and third-party
subscription routing. I4 Stage 0 still requires coverage for this exact routing
topology, entitlement and billing before a real prompt. The synthetic adapter has no
provider account, live service or terms dependency.
[Authentication and credential use](https://code.claude.com/docs/en/legal-and-compliance#authentication-and-credential-use)
