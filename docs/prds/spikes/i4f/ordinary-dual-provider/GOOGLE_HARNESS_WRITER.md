# I4f Gate 1 · Google harness writer (revised design)

Parent [WRITER_GATE1](WRITER_GATE1.md#google-phases-and-physical-writers) ·
[I4f ordinary GPT and Gemini launch](../../../prd_i4f.md#ordinary-gpt-and-gemini-launch) ·
[I4c sign-in](../../../prd_i4c.md) · [I3a worker credential isolation](../../../prd_i3a.md) ·
[Google live gates](../google-live-route/WALKTHROUGH.md#live-gates)

**Status** · Proposed for Gate 1 security and general review. It authorizes no sign-in, native
launch, provider request, data exposure or code change. Google stays closed until it passes.
Sources were read on 2026-12-01. The antigravity.google pages and the public CLI manifest were
read through a fetch tool that returns a summary, so quote none of them without rereading the page.
OpenCode source was read at tag `v2.3.0` through the GitHub API.

This revises the text-only ACP handoff that the baseline in WRITER_GATE1 describes. That baseline
has one prompt per grant, no tool requests and OpenCode composing every request. The operator chose
instead to run the unmodified `agy acp` harness on the workstation. oc-sandbox is its interface.
The harness plans, calls its model and chooses tools. When the tool path is on, OpenCode executes
the tools it is offered, inside the sandbox.

**The first qualification is text-only.** I4f milestone 3 ("Tools and continuation") still applies to
the Google route. The tool path is off, behind one explicit switch, until that separately reviewed and
authorized step. The text-only configuration is specified and tested on its own in
[section 8](#8-tool-switch-and-the-text-only-configuration). Sections that describe tool traffic say
which parts exist only when the switch is on.

## Summary

- A confined holder on the workstation runs the pinned `agy acp` and is its only ACP client. It is a
  distinct principal with an empty filesystem view, an empty working directory and no shell. The
  Google credential is not in that view at rest: it lives in a Secret Service store run by a separate
  keyring principal (the harness holds the access token in memory, and the design keeps it out of logs), reachable only through a mediated bus socket whose policy is derived from the writes the pinned build
  actually needs (section 3.3). The
  holder's only network exit is the named `llm-egress` proxy.
- OpenCode (pinned v2.3.0) runs in the pod. It has no ACP-agent provider, so a plugin (option B)
  presents the harness as a model. Frames cross the pod boundary only on a per-instance broker
  channel. The planned egress relay design moves broker channels onto per-instance Unix sockets.
  This design treats the channel as a route to the holder, not as general egress.
- With the tool switch off, the harness is offered no OpenCode tools and the pod can only receive
  text. With it on, OpenCode's tools reach the harness as one MCP server, relayed over the channel and
  executed in the sandbox.
- Request bodies are composed by the harness and travel over end-to-end TLS, which ends at Google.
  The harness, not the service, holds the credential. The design proves who sent bytes, where, when
  and how much, plus ACP-level attribution. It does not prove byte-level content, and it cannot
  produce a per-request billing check or an independent per-window usage record unless a measured
  provider source exists. Requirement 4 is therefore only partly met, and the missing evidence is a
  blocking gate (sections 4.3 and 4.4).
- Requirements 2, 3, 4 and 5 are only partly met, and requirement 7 is not met. Requirement 3 is closed only
  by measurement: gate G0
  is specified, blocking, and cannot pass until the pinned build is measured. Requirements 4, 5 and 7
  cannot be closed by any measurement under passthrough TLS, because request content, request count and
  per-request server-side tools are not visible. Gate 1 for those three needs one operator decision,
  recorded in section 11 and in `prd_i4c.md`: accept the stated residual, or terminate TLS at the proxy.
  Gate 1 needs eight open operator decisions (11.1): that residual (a), the measured keyring writes (b),
  the per-prompt billing check (c), causal binding of ordinary replies (d), human-submit attestation (e),
  the relaxed revoke-first rule (f), account lineage without a verifiable identifier (g) and built-in tool
  attempts (h).
  The spike authorization (0) is decided, and the pinned scopes are kept and need none.
- **Measured inputs.** Inspection of the pinned archive (1.6) changed the design. The findings are recorded
  privately, keyed to member digest `f4fd2a6b…`, and this document states only the requirements and
  defences that follow: a credential-store fallback that the defences must make impossible, no
  verifiable account identifier, built-in tools that cannot be removed by a supported switch, and a
  network client that ignores the proxy settings. Requirement 7 is not met with this build as it stands,
  and the route stays closed pending decision (h).
- **Invariant.** Only the harness and the keyring principal handle the harness credential. The mediator
  and verifier are oc-sandbox code inside the keyring principal and handle plaintext. No other oc-sandbox
  component reads, presents or transmits it, and the keyring unit has no network route at all.
- The Gemini API key route stays as a technical fallback with its own billing rule (section 13).
- Estimate, on top of the shared baseline writers (the host service, monotonic store, policy API and
  retirement work that WRITER_GATE1 estimates separately, assumed built): about 8 to 11 weeks if
  feasible for the text-only qualification. That covers 1 to 2 weeks of measurement against a fake
  upstream before any design commitment, the six per-slot principals, SELinux module and units, the keyring
  unit and mediator, `llm-egress`, the supervisor, the OpenCode plugin and the test areas in section 16.
  The tools step adds about 4 to 6 weeks (shim, mediated counts, per-round settlement, mid-turn cases).
  Decision (h)'s custom-agent capture adds 1 to 2 weeks outside both figures. All exclude review and
  live qualification.

## Requirements map

The [open decision](WRITER_GATE1.md#open-decisions-and-feasibility-gates) lists seven requirements.
Each section below answers the requirement with the same number. The status column is this design's
own assessment.

| # | Requirement (WRITER_GATE1, abbreviated) | Section | Status |
|---|---|---|---|
| 1 | The harness keeps its own agent loop. oc-sandbox is neither a separate loop driving it nor an inference backend built on it. Name the exact artifact and how it is pinned and verified as unmodified. | [1](#1-the-harness-keeps-its-own-loop) | Met, subject to the turn-origin bound in 1.5 |
| 2 | OpenCode's full tool suite stays available, every tool call runs inside the sandbox, and the harness's own tools cannot act on the workstation. | [2](#2-opencodes-tools-run-in-the-sandbox) | **Partly met.** Effects are confined. The harness's built-in tools are declared and cannot be removed under the default agent, so the model may attempt them (2.2). Text-only until the switch is on. |
| 3 | The workstation trust boundary: what the harness can read, write and execute, including other providers' credentials and host-trusted state, what confines it, and that its own credential is unreachable to anything its model can trigger. | [3](#3-workstation-trust-boundary) | **Partly met.** The credential facts are settled statically and the design changed (3.3). The route stops on lineage unless decision (g) is recorded. Captures remain. |
| 4 | All LLM traffic leaves from the workstation through a named proxy, with evidence the bytes are the approved ones under the subscription. State how the proxy relates to the exclusive phase connector and which principal holds the Google credential and ends TLS. Which baseline proofs are kept and replaced. | [4](#4-llm-traffic-through-the-named-proxy) | **Partly met.** Content and billing evidence are open decisions (11) and a blocking gate (4.4). |
| 5 | Credential custody, authority fencing and retirement or revocation hold across the multi-step loop. One claim's reservation, request count and usage ceilings bound the whole loop, and a tool round is told apart from a retry or fanout. | [5](#5-custody-fencing-and-retirement-across-the-loop) | **Partly met.** The request count is not bounded: only a byte limit, time, rounds and usage are evidenced (5.6). |
| 6 | Recheck the pattern against the current provider terms before each qualification, and record the date and the page checked. | [6](#6-dated-terms-check-before-each-qualification) | Met |
| 7 | Reconcile the live gates' five zero tool counts. Restate all five, define "native" so the tool channel does not break it, keep zero native or host-side attempts and executions, and state how sandboxed OpenCode tool calls are mediated, bounded and counted in both directions, including the no-bytes-before-settlement rule for mid-turn tool traffic. | [7](#7-live-gate-tool-counts-reconciled) | **Not met** under the default agent: the zero-native-attempt count cannot be met with this build. The route stays closed pending decision (h). Effects are gated. |

### Gate 1 status

| Requirement | What closes it | Blocks |
|---|---|---|
| 1 | Review of this design, and decision (e) on human-submit attestation | Gate 1, until (e) is recorded |
| 6 | Review of this design, and the operator confirmation in section 6 | Gate 1 review, and the merge |
| 2 | Review of this design, and decision (h): built-in tools cannot be removed under the default agent | Gate 1, until (h) is settled |
| 3 | Measurement: gate G0 on the pinned build, and decision (g) on lineage without a verifiable identifier | Qualification, and Gate 1 until (g) is recorded. G0 cannot pass until the build is measured. |
| 4, 5, 7 | Only an operator decision (11.1). Measurement cannot close them under passthrough TLS. | **Gate 1 for these three requirements** until the operator accepts the residual or chooses TLS termination |
| Measurement spike (the pinned archive download) | Decided (0) on 2026-12-02 (authorized by the operator, reported by the integrator). Inspection done (1.6). Sealed-guest captures remain (section 12). | Qualification |
| Keyring-write deviation, per-prompt billing check instead of per-request, causal binding of ordinary replies, human-submit attestation, revoke-first, and lineage without a verifiable identifier | Only an operator decision (11.1). Each relaxes a reviewed rule. | **Gate 1**, until recorded |
| Built-in tool attempts (requirement 7) | Decision (h), possibly a capture of a custom agent | **Gate 1 and any live use**: the route stays closed until it is settled |
| Billing evidence | Measurement: gate B1 | Live admission |

The integration and account decisions (11.2) are needed before implementation, and they do not block
Gate 1.

Section 8 specifies the tool switch. Sections 9 to 17 cover the live catalog, findings carried over,
the operator decisions, the qualification order, the API-key fallback, carry-over, trust boundaries
and recovery, tests and open items.

## 1. The harness keeps its own loop

### 1.1 Artifact and pin

| Field | Value |
|---|---|
| Artifact | Antigravity CLI, Linux x86-64 archive `cli_linux_x64.tar.gz`, one member `antigravity` (the binary installed as `agy`) |
| Measured release | `1.5.20`, archive build `6722198040346624`, object generation `1795914690721470` |
| Archive digests | SHA-256 `7a29d559fed896471a846e067023eee84e4bed60654f1dd0c9e00f70671565eb` (independent), publisher SHA-512 `18f3e9fd…f2f4c` (full value in the receipt) |
| Member digest | SHA-256 `f4fd2a6b777d25a19f08a48c6959908fd1fbb3bd63d918d4937ae8f925e59b48`, ELF64 PIE, GNU build ID `a2a16b9788d6ac6ddeabd6cf224e6d58` |
| Source of record | The [measured release receipt](../../i4c/native-cli-pin/WALKTHROUGH.md#official-release-receipt) |

The publisher manifest read on 2026-12-01 lists `1.5.21` (archive build `6662629461196800`). Its
digests are unmeasured here. Use 1.5.20 only until a fresh receipt exists. A repin to 1.5.21 or later
requires a new receipt, a new Gate 2 review and the terms check in section 6. A provider can refuse an
old client, so the route may fail on the pinned build for reasons the design cannot control. The
remedy is a repin through the same receipt and review.

"Unmodified" is shown by:

- The member bytes and digests match the receipt before any execution, and the verifier runs offline
  as the [I4c verifier](../../i4c/native-cli-pin/WALKTHROUGH.md) specifies. The binary is then
  mounted read-only into the holder and started by absolute path with no wrapper, preload, debugger
  or interpreter. At startup the supervisor compares `/proc/PID/exe` file identity and digest with
  the pin, from outside the holder, and repeats the check at each phase change.
- No patching, no shimming of the binary's libraries (the ELF closure is the verified projection)
  and no TLS interception.
- All behavior changes use documented settings only: the permission rules, the working directory,
  the MCP server list and the environment variables the CLI documents. Each is fixed and hashed in
  section 3.
- The updater cannot run. The binary is on an immutable mount, there is no update target, and the
  updater host is absent from the egress allowlist. The build also offers a way to disable its self-update,
  which the holder environment sets (3.1), and a capture confirms that it takes effect. Qualification fails
  closed if an update attempt or effect is observed.

### 1.2 Why the loop stays the harness's

The harness receives one `session/prompt` per human message. It composes its own system prompt,
tool declarations, upstream requests, retries and context. Evidence the design requires:

1. oc-sandbox has no inference code for Google. The holder has no HTTP client. The pod plugin has
   no route to Google and no Google credential. A code-level check and a network test enforce this.
2. The holder writes exactly one `session/prompt` per human message and never sends a system
   prompt, a tool result as prompt text, a message array, a model request or a tool declaration of
   its own. The prompt contains the user text and, framed as user content, the OpenCode agent
   instructions (section 2.4).
3. Against a fake upstream the pinned build's captured request contains its own system prompt and
   tool declarations. The only oc-sandbox-supplied text appears inside user content. This is
   measured for the exact build.
4. The number of upstream model calls per prompt is the harness's choice, bounded only by the ceilings
   in section 5.6, not by oc-sandbox sequencing.

OpenCode's outer loop still exists. With the tool switch on, each harness tool call becomes one
tool-call step. OpenCode can prompt for permission, apply its step limit, cancel, or stop at a step
boundary. It does not decide which tool the harness calls next.

### 1.3 How OpenCode can present an external agent

Researched at `v2.3.0`, the tag the repo pins.

- **No ACP-agent provider exists upstream.** `packages/cli/src/acp` is OpenCode acting as an ACP
  server. A code search for the ACP client connection class in the repository finds nothing, and
  the open ACP pull requests fix the server side. So OpenCode cannot present an external ACP agent
  without an extension.
- **The closest precedent is the built-in Claude Agent provider**
  ([PR 58782](https://github.com/anomalyco/opencode/pull/58782), merged 2026-10-30, included in v2.3.0;
  [spec](https://github.com/Tarquinen/opencode/blob/claude-agent-provider/specs/v2/claude-agent-provider.md)).
  Source under `packages/core/src/plugin/provider/claude-agent/`. It registers an AI SDK language
  model through `ctx.aisdk.hook("sdk")` and `ctx.provider.transform`, and it uses session hooks
  scoped to the provider (`session.ts`). The `model.request` hook stamps the request kind and
  session onto each request, the `context` hook rewrites messages, and the `retry` hook sets
  `retry: false` so OpenCode's own retry loop does not replay a turn. It starts the user's `claude`
  with `tools: []`, `permissionMode: "dontAsk"`, `allowedTools: ["mcp__opencode__*"]`,
  `strictMcpConfig`, `settingSources: []` and an in-process MCP server named `opencode`. When Claude
  calls an MCP tool the handler holds the call, the provider emits a tool-call part, OpenCode runs
  the tool under its own permissions, and the next model call resolves the held call.
- **Request kind and side effects need a plugin.** Only a plugin session hook can see the request kind
  and the session. A package loaded from configuration as a plain AI SDK provider has no such hook.
  OpenCode's own features also send prompts without a human message: the `task` subagent tool
  inherits the parent's model (`packages/core/src/tool/plugin/subagent.ts`: the model is
  `override ?? agent.model ?? parent.model`, and the calling model can set the `model` argument),
  and the built-in goal plugin (`packages/core/src/plugin/goal.ts`, `MAX_ROUNDS = 50`) sends
  synthetic continuation prompts into the same session. The turn-origin rule in 1.5 therefore needs
  hook access.
- **Difference here.** The Claude provider spawns the harness inside the OpenCode process. Here
  OpenCode is in the pod and the harness is on the workstation, so the part that spawns and speaks
  ACP is the holder, and the pod side is a thin client of a broker channel.

Integration options:

| Option | Pros | Cons | Estimate |
|---|---|---|---|
| A. AI SDK provider package loaded from configuration (`package` set to a `file://` path baked read-only into the image; the dynamic provider plugin loads a `create*` export) | No fork. Small surface. | No session hooks, so it cannot see the request kind, the parent session or synthetic messages. It cannot disable OpenCode's retry loop. The turn-origin rule in 1.5 cannot be enforced. Rejected. | 2–3 weeks |
| B. External OpenCode plugin using `ctx.provider`, `ctx.aisdk` and `ctx.session` hooks, as the Claude provider does (**recommended**) | No fork. Can see request kind, session parentage and message type, disable retries, rewrite context and read instruction sources. Keeps the pinned release and digest. | The plugin API is internal and version-coupled, so a release bump can break it. Whether the pinned build loads an external plugin from configuration with a `file://` package is unmeasured. | 3–4 weeks |
| C. Patch or fork OpenCode with a generic ACP-agent provider modeled on the Claude provider | First-class and upstreamable. Full access to request kinds. | A carried fork changes the image provenance. Every release needs a rebase, review and new pin. | 6–9 weeks |
| D. Wait for an upstream ACP-agent provider | No carrying cost. | No such work exists. Timing is outside our control. | Unknown |

Recommend B. Fall back to C only with a fresh supply-chain review. The choice is recorded as one of the
operator decisions in section 11. All options place the model client in the pod, inside the agent's
trust domain, with no secret.

### 1.4 Who runs where

| Process | Where | Principal | Holds |
|---|---|---|---|
| OpenCode v2.3.0 with the plugin (and, tool switch on, its own tools) | Pod (agent container) | Agent | Per-instance channel bearer, project, no LLM credential |
| Broker channel endpoint | Workstation, per-instance Unix socket | Parser principal (distinct, unprivileged) | Raw bounded pod frames; emits typed records to the controller |
| Controller (deny and kill authority, ledger, reservations, settlement) | Workstation | Harness authority service | Pin, policy, evidence; no credential |
| Parser (pod, ACP and MCP frame parsing, frame credential scan) | Workstation, per slot, no network | Parser principal (distinct, unprivileged) | No credential and no privilege; emits typed records only |
| Pinned `agy acp` (and, tool switch on, the MCP shim) | Workstation, inside the holder confinement | Holder principal (distinct, constrained) | The credential in memory only, obtained over the mediated bus |
| Secret Service and its bus mediator | Workstation, separate mount namespace | Keyring principal (distinct) | The credential at rest |
| In-namespace forwarder | Workstation, the holder's network namespace | Forwarder principal | No credential; carries TCP to `llm-egress` |
| Log and scratch sink | Workstation, no network, no pod channel | Sink principal (distinct) | No credential; scans and discards the holder's log bytes, scans scratch read-only under a frozen holder cgroup, and reports counts, flags and schema verdicts |
| ACP framing tap | Workstation, its own unprivileged unit | Tap principal (distinct from holder, parser, sink and controller) | Reads only holder ACP stdout, forwards exact bounded bytes to the parser, and reports authenticated typed frame counts and loss verdicts |
| `llm-egress` proxy | Workstation | Egress service principal | Allowlist, counters, per-turn windows |
| Launcher | Workstation | Operator | No Google credential; starts and retires the above |

Only the broker channel crosses the pod boundary. Its raw frames terminate at
`oc-parse-<slot>`; the privileged controller receives typed parser records. The channel carries
closed, bounded frames:

```text
pod -> host   turn.begin {instance, model, effort, human_message_text, instructions_text, tools[],
                         checkpoint_text?, chunk_index?, chunk_count?, total_bytes?}
              tool.result {call_id, status, text, chunk_index?, chunk_count?, total_bytes?}
                                                                     (tool switch on only)
              turn.cancel
host -> pod   text.delta, reasoning.delta, turn.end {usage, finish}, error {code}
              tool.call {call_id, name, input_json}                    (tool switch on only)
```

With the switch off, `tools[]` must be empty and `tool.*` frames are a violation. The pod never sends
argv, environment, working directory, MCP configuration, file URIs, ACP method names or permission
decisions. The host never sends credentials, paths or native diagnostics. Every host-to-pod frame
passes the credential scan in 3.3.

**Byte caps and parsing for the broker channel.** Every cap counts the serialized form of the field as it
appears in the frame that carries it, escaping included, and the plugin truncates by serialized size. Every
frame in either direction has a closed schema, unique keys, valid UTF-8 with no lone surrogates, and no
`NaN`, `Infinity` or oversized numbers. The host reserializes what it forwards and sends only its own
serialized output, never the received bytes. A frame or field over its cap is a violation: a typed
non-retryable error, no ACP write, and the frame is discarded. The caps are proposals to be measured, and
they are fixed in the approval.

The closed field list of `turn.begin` is: `instance`, `model`, `effort`, `human_message_text`,
`instructions_text`, `tools[]`, `checkpoint_text` (present only when a new harness session starts after a
history change), and the chunk fields `chunk_index`, `chunk_count` and `total_bytes`. A `tool.result` has
`call_id`, `status` (an enum), `text`, and the same chunk fields. A `tool.call` has `call_id`, `name` and
`input_json`. Nothing else is accepted.

| Field or frame | Cap (serialized bytes) |
|---|---|
| Any single broker frame, either direction, envelope included | 256 KiB |
| `turn.begin` in total (sent as chunked frames) | 1 MiB |
| `human_message_text` | 64 KiB |
| `instructions_text` | 192 KiB |
| `checkpoint_text` | 256 KiB |
| `tools[]` | 256 KiB, within the bounds in 3.5 |
| `instance`, `model`, `effort` and the chunk fields | 4 KiB together, enums from the catalog |
| `tool.result` text | 192 KiB per call, in chunk frames of at most 128 KiB, and 8 MiB per prompt |
| `text.delta` and `reasoning.delta` | 64 KiB per frame. Text is 1 MiB per prompt, and text and reasoning together are 2 MiB per prompt |
| `tool.call` `input_json` | 192 KiB, so that it and its envelope fit one frame |
| `turn.end` and `error` | 4 KiB |

The host pins a canonical UTF-8 JSON serializer with shortest required escapes and no optional HTML
escaping. The plugin's serialized field and the host's reserialized field are each checked against the
applicable cap; a shorter incoming form is never assumed to stay short after reserialization. Their
serialization behavior must be measured together before the caps are fixed. The other channels are
sized from these. The MCP frame cap between the shim and the harness is 256 KiB,
which holds the largest accepted tool result with its envelope after checking that hop's serialization.
The proposed ACP frame cap (3.6) is 1 MiB. A result echoed in an ACP update can expand when escaped
again, and the first prompt frame carries the human message, instructions and preamble together.
The pinned harness's ACP escaping must be measured before fixing that cap; a larger measured expansion
holds the route until the cap or chunking is revised.
A tool output whose serialized form exceeds its cap is truncated by the plugin with a typed notice.
Tests include quotes, backslashes, control characters, non-ASCII text and `<>&` at every serialization
boundary.

### 1.5 What drives a prompt

No workstation composer attests a human submit on this route, and a plugin runs in the pod, so a
compromised pod can write turns to the channel. The design bounds that rather than claiming to
prevent it.

- **Plugin gate (pod side, untrusted against a compromised pod).** In the `model.request` hook the
  plugin forwards a turn only when all of these hold: the request kind is the primary kind, the
  session has no parent, and the newest user message is not synthetic and carries no goal identifier in
  its metadata (not from the goal plugin, a compaction continuation or a reminder). The goal plugin
  keeps its own storage, so its state is not read: the check uses the messages the plugin sees. The
  operator also disables the goal plugin for sessions that use the Google row where configuration
  allows it. Both are tested. Any Google request
  from a child session is refused with a typed non-retryable error. This closes the `task` path: a
  subagent that inherits or names the Google row creates a child session and is refused. Operators
  also pin every subagent agent's model to a non-Google row. The exact field names for session
  parentage and message type in v2.3.0 are measured.
- **Dispatch caps (workstation side, enforced even if the pod is compromised).** Keyed to the account
  lineage, not the instance, because a new instance needs no root. Prompts per hour and per day, a
  minimum interval between prompts, one prompt in flight, catalog starts (section 9), and the per-prompt
  ceilings in 5.6. Values are fixed in the approval. The counters are durable service state tied to wall
  time and survive a supervisor restart, and a clock earlier than the last recorded time fails closed:
  prompts are refused until the operator resets the record. Exceeding a cap refuses the prompt with zero
  ACP writes. The foreground launcher shows the prompt count and the digest of the last prompt so the
  operator can see unexpected use.
- **Tool path off first.** In the text-only configuration a compromised pod that drives prompts can
  only obtain text replies. It cannot cause a tool effect, and the credential is not readable (3.3).
- **Residual.** A compromised pod can spend up to the dispatch caps and read the replies. The decision
  in section 11 offers a workstation composer that attests each human submit as the alternative.

### 1.6 Measured inputs: inspection of the pinned archive

The operator authorized decision (0), option 1: offline inspection of the verified pinned archive, and
sealed-guest runs only against a fake upstream with no account or credential. The archive and its member
were checked against the receipt in 1.1 (archive SHA-256 `7a29d559…565eb`, member SHA-256 `f4fd2a6b…59b48`,
GNU build ID `a2a16b97…6d58`). The member was then inspected statically, and the result was independently
re-verified. Nothing was executed.

The build-specific findings are recorded privately, keyed to member digest `f4fd2a6b…`. This document does
not repeat them. It states the requirements and the defences that follow from them, so that a reviewer can
check the defences without the findings, and it cites a finding only by the decision it forces. The
findings that shaped the design, stated generically:

- The design assumes a harness may store its credential somewhere other than the keyring under conditions
  the design does not control. The defences do not depend on knowing those conditions: every other
  credential location is made unwritable and non-creatable, and G0 proves the mediated keyring is the only
  store, including during a refresh and on a keyring error.
- The pinned build stores no verifiable account identifier. Decision (g).
- The pinned build's built-in tools cannot be removed by any supported switch. Decision (h).
- At least one network client does not follow the proxy settings, so confinement is by the network
  namespace, with direct connections blocked and counted.
- The build sends requests that no prompt triggers, and the service origin is pinned to one allowlisted origin.
- Its own sign-out is not a revocation. Decision (f).

Status of each measured item. "Settled statically" means inspection settles it and a capture only
confirms it. "Needs capture" means a sealed-guest run is required. "Changed" means the design changed
because of the findings.

| Item | Status | Where |
|---|---|---|
| G0.1 credential read from the keyring | Settled statically; capture confirms the item identity and session | 3.3 |
| G0.2 no fallback | **Changed**: several selectors, including ones that need no environment trigger | 3.3 |
| G0.3 files | **Changed**: creation cannot be denied everywhere; a scanned per-generation scratch is needed | 3.3 |
| G0.4 forced refresh | Settled statically for the path; needs capture for the fake token endpoint | 3.3 |
| G0.5 bus policy | Settled statically; capture confirms | 3.3 |
| G0.6 no procfs, crash dumps | Needs capture | 3.3 |
| G0.7 account lineage | **Changed**: no verifiable identifier. Decision (g) | 3.3, 11.1 |
| G0.8 built-in inventory | Settled statically for the inventory; the declared set needs capture | 2.2, 7.2 |
| G0.9 test CA | Settled statically: accepted by the main client; not by every client | 4.1 |
| G0.10 no child | Settled statically for capability; the startup exec census needs capture | 3.1, 3.3 |
| G0.11 sign-out | **Changed**: not a revocation. Decision (f) | 5.3, 11.1 |
| G0.12 `clone3` | Settled statically for the runtime; the C library fallback needs capture | 3.2 |
| G0.13 shim transition | Needs capture (a policy property) | 3.2 |
| G0.14 scope reconciliation | Needs capture | 3.7 |
| H1 ACP callbacks | Settled statically | 3.6, 7.2 |
| H2 native tool attempts | **Changed**: built-ins are declared and cannot be removed | 2.2, 7.2 |
| H3 native executions | Needs capture (exec census) | 7.2 |
| H4 declared tools | Needs capture, repeated when the experiment set changes | 7.2 |
| H5 external effects | Needs capture (sentinels) | 7.2 |
| B1 usage record | Unchanged: only harness- or provider-reported figures exist in the binary; a provider record needs a later live step | 4.4 |
| S_min and request count | **Changed**: hidden requests exist, and the request count is not bounded; only a byte limit is evidenced | 5.6 |

## 2. OpenCode's tools run in the sandbox

This section describes the switch-on path. With the switch off the harness is offered none of these
tools (section 8).

### 2.1 Exposure

- The plugin receives OpenCode's function tools on each model call. It sends a bounded copy of their
  definitions in `turn.begin`. The holder serves them as one MCP server named `opencode` through a
  pinned stdio shim that runs inside the confinement and relays raw `tools/list` and `tools/call`
  frames to `oc-parse-<slot>` over a dedicated Unix socket (3.2). Only typed parsed records reach the
  controller. Tool names reuse the Claude provider's scheme: sanitized to `[A-Za-z0-9_-]` with a short
  hash suffix beyond the length limit.
- The shim contains no tool implementation and no file or process code beyond framing. It is a few
  hundred lines, pinned by digest and reviewed.
- `session/new` carries exactly one MCP entry, fixed by the holder: the shim as a stdio server. HTTP
  MCP is not used, so `--process-per-session` and its listener are not needed.
- On `tools/call` the shim blocks. The supervisor sends `tool.call` to the pod. The plugin emits a
  tool-call part, OpenCode runs the tool through its usual path (including its permission prompts)
  inside the agent container, and the next model call carries `tool.result`, which unblocks the
  shim. Parallel calls from the harness are queued at the shim and relayed one at a time, as in the Claude
  provider. Queuing is not a violation, and each queued call counts toward the round ceiling.
- A tool call that OpenCode refuses or fails returns a text error to the harness. A call to a name
  that was not declared never reaches OpenCode and counts as a violation.

### 2.2 The harness's own tools

Inspection of the pinned archive changes what this section can promise. The build declares a large set of
built-in tools to the model (shell, file, search, URL, browser, task and subagent, planning and others).
They cannot be made structurally absent with this build under the default agent:

- The documented session-level setting that appears to disable built-in tools has no effect for the
  default agent in the pinned build.
- The only lever found is a custom agent definition that excludes the default components, selected with
  the documented `--agent` flag. Whether it removes the built-in declarations is a capture item, and it is
  decision (h).
- Remote experiment flags can enable more tools. A flag can change the declared set with no change to any
  input.
- Session modes and config options do not help: modes change permissions, and the config options are the
  model and the thinking level.

So the model may attempt a built-in tool, and the design relies on two things that can be measured: the
tools are denied as a first layer, and they have nothing to act on.

- The private `settings.json` denies every built-in action class that the permission grammar offers, and
  every MCP server other than `opencode`. Deny rules apply in every permission mode. The exact action
  classes are measured on the pinned build.
- Whether deny rules can be overridden by lower-priority configuration is unmeasured, so they are not the
  boundary. The file is a read-only mount, there are no workspace or user customization directories to
  discover (section 3), and the confinement leaves a tool nothing to act on: no shell, no workstation
  file, no credential, no route except the proxy.
- ACP client capabilities are all false. The build does not send file or terminal requests to a client, so
  there is nothing for the holder to implement. Any agent-to-client request other than a permission request
  is a violation (3.6).
- Permission requests the harness raises are answered by the holder's policy. With the switch on:
  approve once only for an `opencode/<declared tool>` call. Everything else, and everything with the
  switch off, is rejected and counted, and the turn fails.
- An attempted native tool call can be invisible: the harness may deny it internally and emit nothing.
  Whether a denied attempt emits an event is a capture item.

**Effect on requirements 2 and 7.** Requirement 2 holds for effects: no tool can act on the workstation
(H3, H5). It does not hold for attempts: the model may try built-ins, and a denied attempt wastes a round
and can degrade the answer. Requirement 7 asks for zero native attempts, and under the default agent that
count cannot be met with this build. Requirement 7 is **not met**, and the route stays closed pending
decision (h): a custom agent proven on the exact build to remove both native declarations and dispatch
paths, an operator decision to accept denied attempts only after an independently reviewed complete-
coverage instrument qualifies, or a different pinned build with the same qualification.

### 2.3 What OpenCode's suite means here

With the switch on, every tool OpenCode would offer any model is offered, subject to the departures
in 2.4.

### 2.4 Stated departures from the full suite

These are limits on requirement 2 on this route. Several of them hold in text-only mode too.

- Image and PDF tool results are refused or replaced by a typed placeholder until media accounting
  exists (section 10.2).
- OpenCode subagents cannot use the Google row (1.5). The harness's own subagents are denied.
- Titles, summaries and compaction are not sent to the harness. Operators set OpenCode's small-model
  option to another provider. OpenCode cannot compact a Google session, because the harness manages
  its own context. The plugin reports usage from the harness's context figures where the build gives
  them, so OpenCode does not request compaction. If a compaction request arrives, it is refused with a
  typed error that tells the operator to start a new session.
- The built-in goal plugin cannot drive the Google row (1.5).
- OpenCode's agent instructions (role, AGENTS.md and skills) are sent as framed user content in the
  first prompt of a session and as deltas after changes. A model or agent switch mid-session starts a
  new harness session with the prior history passed as one framed checkpoint message, as the Claude
  provider does. This sends the conversation to Google, so the
  [switch checks](../../../prd_i4fa.md#first-inference-and-model-switches) and disclosure apply.
- `oc-sandbox orchestrate` and other unattended jobs do not use this route.

### 2.5 Interactions in the middle of a turn (switch on)

| Event | Behavior |
|---|---|
| OpenCode waits on a tool permission prompt longer than the harness's MCP timeout (unmeasured) | The shim returns a typed error to the harness at the timeout. The supervisor marks the call abandoned and tells the plugin to abort it. If OpenCode already executed it, the result is an orphan: recorded, discarded, not delivered. |
| The operator rejects a tool, or OpenCode records it as stopped and ends its loop | The supervisor sends `session/cancel`, waits for the prompt to end as cancelled, then reports the typed result to the pod. No new prompt is written while one is open. |
| A new human message arrives while a prompt is open | Typed `busy` refusal with zero ACP writes. ACP allows one prompt per session at a time. |
| Revert, undo, fork, branch or an OpenCode restart changes history | A new harness session starts with one framed checkpoint message, and the pod is told. `session/load` and `session/resume` stay forbidden. |
| OpenCode's final call at its step limit carries no tools | It is refused for the harness. The supervisor cancels the open prompt and returns the last assistant text with a typed `steps_exhausted` result. No new prompt. |

## 3. Workstation trust boundary

### 3.1 Holder specification

Fixed argv (no other flags; the sandbox cannot influence any element):

```text
/run/oc-holder/<slot>/bin/antigravity acp --disable-telemetry --log-file /run/oc-holder/<slot>/log.fifo
```

Both flags are documented. `--disable-telemetry` is not neutral: it makes the build persist a setting on the
operator's account at the provider, which is a change to the account that the operator must be told about
(decision 11.2) and which is also a request that counts toward the bounds (5.6). Not used: `--add-dir`,
`--agent` (see 2.2 for the one exception under decision (h)), `--sandbox`, `--dangerously-skip-permissions`,
`--ide-mcp-port`, `--process-per-session`, and every flag that relocates data or overrides an endpoint or a
user. `--login` appears only in the attended enrollment phase. The log path is opened for write with create
and truncate. It is a sink that the holder can write and cannot read back (3.3).

The holder environment is a fixed allowlist, built from constants only. Nothing comes from the launcher
environment or a request, and every other variable is absent. The allowlist has these members, and each is
a design input:

```text
HOME=/state/home                  must exist
TMPDIR=/tmp                       the scratch tmpfs (3.3)
PATH=/nonexistent
HTTPS_PROXY=http://127.0.0.1:<port>   an IP literal, so no resolver lookup is needed
HTTP_PROXY=http://127.0.0.1:<port>    the same value
NO_PROXY=   no_proxy=             both empty
SSL_CERT_FILE=<pinned CA bundle>
DBUS_SESSION_BUS_ADDRESS=unix:path=<mediator socket>   a real, non-empty address
```

In addition the allowlist holds the build's variables that pin its service origin to one allowlisted origin,
disable its self-update, and keep its second log sink off disk. Those names are recorded privately, keyed to
the member digest, and the capture confirms each. Which proxy variables the build honors is measured, and the
proxy variables above are set to the measured set.

Absent by construction, as categories: every credential and storage selector, every variable that injects a
raw token, a key or an application credential (`GEMINI_API_KEY`, `GOOGLE_API_KEY` and the rest of the
credential family), every TLS-verification, extra-CA and mutual-TLS switch, every endpoint and gateway
override, every variable that relocates the data directory or the working directory, every variable that the
build uses to detect a remote, container or emulated environment, and the runtime and display variables that
the build reads. The explicit list is private. A variable that is not on the allowlist is absent, so the list
needs no update when a build adds one. A test sets each absent category and shows that the holder environment
never contains it (test 22).

This is the same class of hazard as a sandbox steering `ANTHROPIC_BASE_URL` in the Claude case. The pod's
provider settings (base URL, headers, body) are never mapped to holder environment, argv or configuration. The
plugin ignores them, and the broker channel schema has no field for them.

Configuration, written by the supervisor, mounted read-only, hashed and rechecked before each prompt:

- `settings.json` under the build's data directory: no model-provider override, no custom model list, no
  sandbox-proxy setting, `agentMode: "default"`, `toolPermission: "request-review"`, the deny rules from 2.2,
  and an allow rule for `mcp(opencode/*)` only when the switch is on. It stays read-only. The build can write
  `settings.json` and `hooks.json` through its own settings methods, and a writable `hooks.json` would mean
  command execution on the workstation, so both stay read-only.
- No `hooks.json`, `mcp_config.json`, `plugins/` and no rule, skill or agent file, except the one agent file
  under decision (h) if it is adopted. `AGENTS.md` and `GEMINI.md` are absent. The build also reads an
  administrator settings path. That path is absent in the holder's view, or it is a supervisor-owned
  read-only file.
- The working directory `/work/empty` is an empty read-only directory. No `.agents/`, `AGENTS.md` or
  `GEMINI.md` exists in it or in any parent, because the root is a private tmpfs. The build discovers
  customizations from the working directory and its parents. The project is never the harness working
  directory.
- Whether the build tolerates a read-only `settings.json` is a capture item.

### 3.2 Confinement

**This design requires a root-administered deployment.** It cannot be built rootless with the separation
it claims. A rootless placement gives subordinate UIDs inside a user namespace owned by the operator's
UID, and the same-UID devbox can enter that namespace (`podman unshare`, `nsenter`) and reach the keyring
store and the holder's memory. WRITER_GATE1 already says that a same-UID daemon is a fixture alternative
only and names an isolated workstation VM, with its own vault and verified connector, as the production
alternative when the host service cannot be deployed. This design inherits that: a root-owned systemd
service with SELinux enforcing, or the VM. The rootless placement of I4c is for fixtures and offline
work, and it is not a fallback for this route. Concretely, on the Fedora target:

- **Principals and slots.** A one-time root install creates a pool of N slots (default 4). Each slot has
  six fixed system users, `oc-holder-<slot>` (the harness), `oc-keyring-<slot>` (Secret Service and bus
  mediator), `oc-fwd-<slot>` (forwarder), `oc-sink-<slot>` (log and scratch sink), `oc-tap-<slot>`
  (ACP framing tap) and `oc-parse-<slot>` (frame parser), with their units and labels. The controller is the harness authority
  service and serves every slot. An instance leases a slot, and the approval binds the slot to one Google
  account. Creating a new `-i NAME` needs no root. Exhausting the pool does. A fixed UID range, not
  `DynamicUser`, keeps file and socket ownership stable. SELinux domain types are proposed as
  `oc_holder_t`, `oc_keyring_t`, `oc_fwd_t`, `oc_sink_t`, `oc_tap_t` and `oc_parse_t`, plus `oc_shim_t` for the
  switch-on shim, in a policy module that the deployment installs. The type names are not yet reviewed.
- **Holder unit options.** `TemporaryFileSystem=/` with explicit `BindReadOnlyPaths=` and
  `BindPaths=` entries, `PrivateNetwork=yes`, `PrivateIPC=yes`, `PrivateUsers=yes` where the build
  tolerates it, `NoNewPrivileges=yes`, `CapabilityBoundingSet=` empty, `LimitCORE=0`,
  `MemoryDenyWriteExecute=` left off if the build's runtime needs it (measured), `SystemCallFilter=` with
  an allowlist, `RestrictAddressFamilies=AF_UNIX AF_INET`, no procfs mount at all (the build must run without it, G0.6), `MemoryMax=`, `MemorySwapMax=0` (for the holder and keyring units, so no token reaches swap or a
  hibernation image), `RestrictNamespaces=yes` (which also covers namespace creation through `clone` flags
  and `setns`), `TasksMax=`, and `LimitNOFILE=`.
- **Syscalls.** The filter returns an error and never kills, because a component of the build may probe
  and a kill would crash it. `clone3` returns ENOSYS, so the runtime and the C library fall back to `clone`
  for threads (G0.12). `fork` and `vfork` return EPERM in the text-only profile, as defense in depth only, and are allowed in the
  switch-on profile (see below). `ptrace`,
  `process_vm_readv` and `process_vm_writev` return EPERM. `prctl` is allowed. `mount`, `unshare`, `keyctl`,
  `add_key`, `request_key`, raw sockets and `bpf` are denied. A filter cannot express "keys owned by someone
  else", so key syscalls are denied outright. Loopback `bind` and `listen` are allowed if the capture shows
  in-process listeners, and the forwarder's port must not be one the build picks. `AF_INET6` and
  `AF_NETLINK` are allowed only if the start fails without them.
- **Exec and children.** There are two profiles, and G0.10 and test 20 exercise each separately.
  - **Text-only profile.** After the initial entry the holder domain has no permission to execute any file,
    which covers every helper program the build can start. There is no exec at all. The real boundary is
    the SELinux no-exec rule, and `TasksMax=` bounds a fork without exec. The `fork` and `vfork` EPERM
    rule is defense in depth and largely moot, because the C library and the runtime start a copy with
    `clone`, and a name-based filter cannot restrict `clone` by flag without a wrapper loader.
  - **Switch-on profile.** Starting the shim needs a fork before the exec, so `fork`, `vfork` and
    non-thread `clone` are allowed in this profile and EPERM no longer applies. A child that runs before
    its exec shares the harness's memory image, and it stays in the holder domain, so the no-exec rule is
    what limits it: the only exec the policy allows is the shim file type, with a domain transition to
    `oc_shim_t`. The transition is a secure exec: policy grants no `noatsecure`. The pinned shim is
    statically linked, ignores its inherited environment and refuses arguments beyond its own path.
    The holder domain has no `ptrace`, signal or `/proc` access to the shim domain. Any other exec is
    refused, and `TasksMax=` still bounds forks.
  - **Descriptor inheritance.** The design does not assume the build marks its bus connection
    close-on-exec, because the build opens it and oc-sandbox cannot force the flag. Isolation rests on
    policy instead: `oc_shim_t` has no permission to use or to read, write or connect through the
    mediator socket's type or any holder socket class, so an inherited descriptor is unusable, and the
    descriptor census in G0.10 shows the shim holds only its stdio. If the census shows an inherited
    descriptor that policy cannot deny, or the domain transition cannot be made to work (G0.13),
    switch-on mode stays closed. The harness starts a stdio MCP command itself and cannot attach to a unit
    started elsewhere, so no weaker fallback exists. Text-only mode is unaffected.
  - **Shim channel.** The shim reaches `oc-parse-<slot>` through one Unix socket,
    `/run/oc-holder/<slot>/shim.sock`, which is visible only to the shim and has its own SELinux type.
    `oc_shim_t` may connect and do nothing more with it. `oc_holder_t` is denied every access to the
    socket, so a compromised harness cannot bypass the shim, and the independent shim counter in 7.3
    stays meaningful. `oc_shim_t` is denied the scratch tmpfs types, the log sink, the mediator socket type,
    the proxy port and every network class, although it shares the holder's mount and network namespaces.
  - The mediator accepts exactly one connection per holder generation. The build can re-execute itself for
    some modes. None is in the fixed argv, and a self re-exec fails under the no-exec rule.
  A failed exec must be non-fatal, which is a capture item.
- **Network.** The forwarder owns the network namespace. `oc-fwd-<slot>` has `PrivateNetwork=yes`, binds the
  loopback proxy port, and signals readiness (`Type=notify`) only when it is listening. The holder joins the
  forwarder's namespace (`JoinsNamespaceOf=` on the forwarder, with `After=` and `Requires=`), so the port is
  bound before the holder exists and the holder cannot squat it. SELinux also denies `oc_holder_t` binding
  the forwarder's port, and a distinct port label covers any other loopback listener that the build needs.
  The namespace has only loopback. The forwarder connects out through a Unix socket bind-mounted from
  `llm-egress`. Only the forwarder and the holder are in the namespace, and the supervisor verifies that
  before each prompt. No component creates an abstract Unix socket in that namespace, because the holder
  can reach it. A client that ignores the proxy settings dials directly (4.1), so in this namespace its
  connections fail. The failure is fail-closed and is counted separately from the effect counts (7.2). It
  must be shown non-fatal and free of a retry storm.
- **Filesystem.** The root is an empty tmpfs. Mounts only:
  - the verified binary and its ELF closure, the CA bundle, the shim when the switch is on, the config
    files and the empty working directory, all read-only;
  - the per-generation scratch tmpfs (3.3), read-write, created fresh at each holder start and discarded at
    retirement, bind-mounted at each directory the build must write (the conversation and crash directories
    and `TMPDIR`), and the single small status file bind-mounted writable inside an otherwise
    read-only directory;
  - the log sink (3.3), which the holder can open for write and cannot read;
  - the mediated bus socket;
  - with the switch on, the shim channel socket, visible only to the shim.
  The exact set of writable locations is these, and nothing else. The data directory, the directory that
  holds the status and marker files, `$HOME` and `$HOME/.gemini` are read-only, so no status, marker or token
  file can be created under them, and every credential-storage location other than the keyring is a name
  that does not exist under a read-only existing parent (fallback redesign (b)). There are no container-runtime
  marker files, no `/proc`, no shell or interpreter, and no administrator settings file unless it is a
  supervisor-owned read-only file. So a command-running built-in has nothing to run even if the deny
  rules fail.
- **Slot paths.** Every holder path is keyed by slot, not by instance: the runtime directory
  `/run/oc-holder/<slot>/`, the template directory `/var/lib/oc-holder/<slot>/`, the keyring store and the
  mediator socket. The template holds only the names and empty forms of the pre-created files and retained
  evidence. At each holder start the supervisor creates the scratch tmpfs for that holder generation,
  populates it from the template, and bind-mounts it read-write into the holder. It is
  discarded at retirement, so nothing the harness writes persists on disk. The template is owned by the
  service with a root-owned parent and mode 0700. No
  path resolves through the sandbox home or `oc-home`, and the supervisor refuses one that does. The
  channel socket is per lease (3.8), not per slot.
- **Keyring unit.** A separate unit in its own mount namespace holds the Secret Service daemon and its
  backing store. The store is not mounted anywhere in the holder's view. The named
  `oc-secret-mediator` sits in front of it and enforces a default-deny policy on method, object path and
  arguments. Its allowlist is derived from the calls the pinned build is measured to make (3.3). The
  unit is unlocked non-interactively at start with a systemd credential, and a verifier in the unit
  returns only an item generation and a lineage digest. The unit has `PrivateNetwork=yes` with no
  interface and no forwarder, so it has no network route at all. Its inputs are the mediated bus connection, the one-way egress state
  channel (3.3), the controller's seal and wipe commands, and the attended terminal at enrollment, and
  nothing else.
- **What is not specified yet.** UID numbers, final SELinux rules and the unit files are
  implementation work. They go through Gate 2 review.

### 3.3 The credential is unreachable to anything the harness's model can trigger

**Invariant.** Only the harness and the keyring principal handle the harness credential. The mediator
and the verifier are oc-sandbox code inside the keyring principal and handle plaintext, and so does the
daemon. No other oc-sandbox component reads, presents or transmits it. The keyring principal stores the
item, checks its shape and compares lineage, and reads only the one identity field. It outputs only
derived values: the item generation, the lineage digest, a keyed digest of an out-of-set write payload
(which stays inside the keyring unit; only a violation record leaves it, with the holder generation and a
kind from a fixed enum, and no payload), and, once at
attended enrollment, the account address from the identity field. It never outputs, presents or sends an
access token, a refresh token or any other credential field, and the unit has no network route. The
supervisor, the channel endpoint, the egress service and the pod never see the credential. The log sink
reports only a hit count and a flag, and the supervisor never reads log bytes. The keyring unit's inputs are the mediated bus connection, the
one-way egress state channel, the controller's seal and wipe commands, and the attended terminal at
enrollment, and nothing else. No oc-sandbox component
calls any endpoint with the credential, including a revocation endpoint. Revocation is therefore an
attended action at the account (5.3).

Anything the harness reads can enter its model context, and every host-to-pod frame carries model
output: reply text, reasoning, and tool-call arguments such as an `opencode/write` call. Prompts,
instruction text, tool descriptions and tool results are all attacker-influenced, so the credential
must not be at any place that a model-triggered action can read, in any form, including an encrypted
form whose key can be derived.

The Google grant here is the vendor client's OAuth refresh grant. The scopes are fixed by the vendor's
client, so oc-sandbox cannot request a narrower one: `cloud-platform`, `userinfo.email` and `aicode`
(the offer fixture `oc_google/auth_offer.py` pins exactly these). A leak is full-account cloud
authority, not model access only. That scope is a factor in every residual risk below and in the
account decision in section 11.

#### What the pinned build ships

Inspection of the pinned archive (digests in 1.1 and 1.6) settles the credential facts. They are recorded
privately, keyed to member digest `f4fd2a6b…`, and this section states only the design inputs they force.

| Design input | Consequence |
|---|---|
| The credential is a Secret Service item written through a standard client library. Its identity, session type and method set are recorded privately and confirmed by capture. | The mediator serves exactly that one item identity and that small method set, and nothing else. |
| Each credential operation is a short fixed sequence of calls, and there is no probe item. | The mediator needs no probe and no scratch collection. |
| A token refresh reads the item at least twice and writes it once. | The writes of decision (b) occur in every refresh. They do not fall away. |
| The stored item has no verifiable account identifier. | Lineage is weaker than designed (G0.7, decision (g)). |
| The build has a fallback credential store. | Every storage location other than the mediated keyring is unwritable and non-creatable (fallback redesign). |
| The build's own sign-out is not a revocation. | Revocation is attended (5.3, decision (f)). |

#### Placement

| Option | Result |
|---|---|
| Secret Service in a separate principal and mount namespace, with a mediated bus whose policy is the measured method set (**chosen**) | The credential at rest is never a file in the harness's view. The harness holds the access token in process memory. A built-in file read, a mention or a shell has no path to it. |
| Profile directory the harness can use but not list | Rejected. A read tool needs only the file name, which is fixed. |
| Credential file in the profile plus proof that no read path exists | Rejected as the boundary. The tool inventory of a closed binary cannot be shown complete. Kept only as the secondary inventory in G0.8. |
| An external credential helper process | No such interface exists in the pinned build. |

**Writes to the keyring: chosen design.** A refresh writes the item, so the choice is between a stop and a
writable keyring that belongs to the keyring principal.

- Chosen: a writable keyring owned by the keyring principal, in its own mount namespace, so the store is
  not in the harness's file view. The mediator allows exactly the measured calls on the selected item,
  including create with replace, and nothing else. Each write is bounded in size and shape and bumps a
  generation that the keyring verifier observes.
- Deviation: the I4c native-holder rule stops text qualification if the build needs credential mutation or
  a broader bus policy (native-holder walkthrough, step 3). This design narrows that rule rather than
  lifting it. A build that needs more stops. Review must accept the deviation (decision (b)).

#### The mediator

`oc-secret-mediator` is a Secret Service D-Bus emulation toward the holder and a client toward the keyring
daemon. Because the method set is small and fixed, it is not a general emulation: it implements only the
methods and the session type that the capture records for the pinned build, for one item identity. It needs
no probe handling and no scratch collection. Re-estimate: about 1 week, down from 2 to 3. It refuses nothing
inside its set.

What the mediator answers to a call outside the set is fixed, because an error reply to a write is a write
error that can divert the write to a file:

- A write outside the set (a create, set or delete on any other item, or any other mutating method) gets a
  success reply of the method's normal shape with no effect, for example a path for a placeholder item that
  does not exist. The payload is not stored. A keyed digest of it is recorded inside the keyring unit and
  never leaves it. The turn fails and the holder is retired.
- A read outside the set gets the normal empty result, as for an item that is not found.
- A call that cannot be given a well-formed reply of either kind is answered by closing the connection and
  retiring the holder. The build sees that as unavailability, which can divert a write. For that case the
  read-only and non-creatable credential locations (fallback redesign (b)) are the only guard.

Timing and refusal rules follow from the build's behavior, and they matter more than the method list:

- **A read or write during a refresh is never refused, errored or delayed.** A build may respond to a refused or
  failed read or write during a refresh by storing the refreshed token elsewhere, and may keep doing so for
  the rest of the process. So the mediator answers every call in the set promptly, with a target of 1 second
  against the build's keyring-operation timer (recorded privately).
- **The mediator decides before it touches the store.** The verifier validates each incoming write in
  memory and commits only a valid write to the backing store, atomically. An invalid write (a changed
  lineage, a missing identity field, no write credit, or any other call) is acknowledged with a success
  reply and dropped without touching the store. No invalid payload is ever stored or visible to a read, so
  there is no rollback window, and a crash of the keyring unit cannot leave a poisoned item on disk. The
  build's next read returns the last valid item, and the turn fails and the holder is retired. The mediator
  does not answer with an error.
- **Any delete is a hard G0 failure and a leak signal.** A build that falls back to a file removes
  the keyring item only after the file write succeeded. A delete therefore means a full-scope refresh
  token may have been written somewhere the holder could write. The mediator acknowledges it without applying it, records it, fails the
  turn, retires the holder, and starts the leak sequence in 5.3 (seal, attended revocation at the account,
  whole-view scan), not only a failed turn.
- **Sign-out is not run.** The build's sign-out is not a revocation (G0.11), so it adds nothing to
  revocation, and local removal is done by wiping the store after the attended confirmation (5.3). The
  mediator therefore allows no delete in any phase. The build can also run an automatic sign-out, and
  sign-out can rewrite the item. Either appears as a delete or an unexpected write, and the mediator rules
  treat it as a violation.
- **Phases.** The mediator serves one phase at a time per slot: enrollment, catalog or prompt. A sealed
  store refuses all of them at connection, before any refresh can occur.

#### Named components

- **Keyring daemon:** a Secret Service daemon in the keyring unit, with a backing store in that unit's
  mount namespace only.
- **Unlock after restart:** the collection is unlocked non-interactively when the keyring unit starts,
  with an unlock secret delivered by systemd credentials (`LoadCredentialEncrypted=`, sealed to the host
  or TPM where available) and visible only to that unit. It protects the store at rest against offline
  theft. It does not protect against root on the host.
- **Log and scratch sink.** The build's log output and standard error go to a sink with no output channel.
  The sink is a small separate principal, `oc-sink-<slot>`, and never the keyring principal, which must not
  parse log bytes. The sink principal has no credential, no network and no pod channel. It scans for token
  shapes and for marked test tokens, bounds the volume, and discards the bytes. It reports to the controller
  only a hit count, a flag and schema verdicts. The supervisor never reads log or scratch bytes, so an
  access token that lands in a log or a scratch file never reaches it, and the keyring principal never
  handles one.
  - **Volume semantics.** The cap on log and standard-error volume is per prompt. The sink keeps reading
    and scanning past the cap so the holder never blocks on a write and no byte goes unscanned, retains
    only counters, and reports an overflow flag that fails the turn and retires the holder.
  - **Scratch scan.** The sink also reads the scratch tmpfs, through a read-only mount, for the
    pre-settlement scan (7.4). The controller freezes the holder's control group for the duration of each
    scan, so no thread can mutate a file during it. The sink compares filesystem-used blocks with
    allocated blocks summed once per visible inode, accounting for measured directory and metadata
    overhead. An unexplained surplus is a hidden-bytes hit; the scan fails closed if the accounting
    cannot be reconciled. Hard links and sparse files are hits unless the exact measured build requires
    and separately accounts for them. Within one holder generation the harness can still read back what
    it wrote to scratch earlier. That adds nothing to what it already holds, and the scan at each round or prompt
    boundary retires the holder on a hit before any reply is delivered.
- **Independent ACP tap.** Before the holder starts, the separate `oc-tap-<slot>` unit receives the only
  read end of the holder-to-host ACP stdout pipe and the only write end of a one-way pipe whose read end
  belongs to `oc-parse-<slot>`. Unneeded ends are closed in every process. The tap has no log or scratch
  descriptors or mounts, and no pod, network or keyring channel. Apart from the assigned one-way pipe
  ends and typed report channels, SELinux and process-namespace controls deny tap, sink and parser
  cross-process FD access, `/proc` inspection, ptrace and signals. The tap counts
  bounded ACP frames from the actual pipe, copies every byte unchanged to the parser, and sends only
  typed slot, generation, sequence, frame and byte counts and loss flags over its own authenticated
  channel. The controller accepts tap records only from the pinned tap UID/domain and this channel;
  sink records cannot stand in for them. The parser separately reports its received counts and policy
  verdicts. At each round or turn settlement, the controller freezes the holder as for the scratch scan;
  tap and parser stay runnable and drain their one-way pipes to a bounded, complete-frame watermark.
  The controller requires matching tap/parser frame, byte, sequence and generation reports through that
  watermark before delivering a reply or tool call. A short write, cap violation, partial frame at the
  watermark, missing report, mismatch, timeout or tap retirement fails closed. EOF is required at actual
  stream retirement, not at a normal round or turn boundary; unexpected EOF fails the active run. The
  parser classifies methods and updates, and both its policy verdict and the tap's accounting must pass.
- **Verifier and lineage source:** a helper in the keyring unit returns only two values: the item
  generation, a counter of writes to the selected item, and the account lineage. Lineage is a keyed digest,
  with a key only the keyring unit holds, of the one identity field in the stored item (recorded privately,
  lowercased). The verifier reads that one field and no token field. The approval binds the lineage and an
  enrollment generation. The enrollment generation changes only through attended enrollment, and refreshes
  raise the item generation only.
  - **What lineage defends.** The identity field is written by the harness itself, it is unsigned, and it
    is mutable. Lineage detects accidental drift, a re-enrollment and a change of account. It cannot stop a
    compromised harness from keeping the field and storing another account's tokens. That is a
    supply-chain-level threat, since the binary is pinned and digest-verified, and it is caught after the
    fact by gate B1, which attributes usage to an account independently once it is available. B1 is not
    available yet and blocks live admission, so decision (g), option 1, is safe only because B1 blocks.
    No identity document is stored, so there is no signature, audience or issuer to check, and the design
    does not pretend to.
  - **Write credit.** Each `auth`-class connection with a `response_seen` event grants one write credit.
    Under passthrough TLS, this event means downstream application-data bytes after the first upstream
    application-data record exceed a pinned, measured handshake/control floor. It is an observable
    proxy heuristic, not proof of an HTTP response or of a token refresh; if it cannot be measured
    reliably, no credit is granted and the route stops on a required write. The credit becomes usable
    while the connection remains open, so a keep-alive refresh write need not wait for close. It is
    valid until used or until 30 seconds (a proposal) after the connection's last byte,
    so a refresh whose token connection has already closed when the harness writes the keyring is still
    allowed. At most 2 credits are outstanding, so a connection opened only to obtain a credit buys a
    bounded number of writes. The credit is not the identity boundary. A write must still keep the lineage
    and be the measured call, so the credit limits only when and how often the item changes. Under
    passthrough TLS `llm-egress` cannot tell a token refresh from another request to the same host, and
    that is why the lineage rule, and not the credit, carries the protection. In the enrollment phase the
    first create, when no item exists, is allowed once under the attended enrollment and establishes the
    lineage. Later phases require an existing item and a credit.
  - **Egress state channel.** The channel from `llm-egress` to the mediator is one-way. A message is a
    closed record: holder generation, connection id, one of `opened`, `response_seen`, `last_byte`
    or `closed`, and the corresponding monotonic observation time. `response_seen` is emitted once
    on the first qualifying downstream application-data evidence above; `last_byte` advances the
    credit's expiry for the same connection, including while it remains open. The mediator checks the
    sender by its credentials, validates the record order and generation, and sends nothing back. It
    is the keyring unit's only input besides the bus connection, the controller's commands and the
    attended terminal.
  - **Controller commands.** `seal` and `wipe` are separate closed records with a fixed command kind,
    slot, holder generation and lease epoch, and no credential or arbitrary payload. The keyring unit
    authenticates the controller sender and rejects malformed or stale-epoch commands; `wipe` also requires
    the attended confirmation in 5.3. Neither command returns credential bytes.
  - **Violation channel.** A violation from the keyring unit goes to the controller, and not through the
    parser, as a closed record of holder generation and a kind from a fixed enum, with checked sender
    credentials and no payload. The controller runs the deny-first teardown (5.3) on it at once, so an
    open tunnel closes within one chunk even when one kept-alive tunnel carries the rest of the prompt.
  - **Write rule.** A write is committed only when the item generation rises, the lineage is unchanged,
    it is the measured create-with-replace, and a write credit is available (or the enrollment rule
    applies). Anything else is dropped without touching the store.
- **Revocation.** No oc-sandbox component revokes the grant, and the harness's sign-out cannot (5.3).

#### Fallback redesign

The threat model assumes a harness may move its credential out of the keyring, for example on a keyring
error or under its own configuration, and may then remove the keyring item. Build-specific details are
recorded privately and keyed to the pinned digest. The design does not depend on enumerating them.

- **(a) The mediator never refuses, errors or delays a read or write during a refresh.** It fails the turn
  afterward instead, and it answers well under the build's keyring-operation timer.
- **(b) Every credential-storage location other than the mediated keyring is impossible to create or
  write.** That covers token files and status or marker files from every construction in the process. Each is
  a name that does not exist under a read-only existing parent, in the absent-name form only. An empty
  mounted object is never used, because a marker's existence or modification time may itself be the signal
  that selects the file. The parents exist and are read-only, because the build creates parents on write. What
  the build does when such a write fails is a capture item. G0.2 requires that the outcome is visible and
  that no file appears.
- **(c) Any delete of the keyring item is a hard G0 failure and a leak signal** (the mediator rule above).
- **(d) The environment and mounts defeat environment-based and automatic selection**: the explicit switch is
  absent, the missing-bus, container, remote-session and emulated-environment conditions do not hold, and
  the bus address is a real address. The conditions are tested one at a time in a capture to confirm that
  each is defeated.

#### Qualification gate G0 (blocking; failure keeps Google closed)

Each item carries its status from 1.6.

1. **Positive credential source** [settled statically; capture confirms]. Across enrollment, startup, a
   forced token refresh and a restart, the mediator log shows the measured method set and the keyring
   verifier shows the item and its generation. The capture confirms the item identity, the session type and
   the absence of any prompt. The credential is read from the keyring service and from nowhere else.
2. **No fallback** [changed]. Items (a) to (d) above hold, and the keyring is the only store, including
   during a refresh and on a keyring error. In addition:
   - The holder's SELinux policy denies `create`, `add_name`, `rename`, `link` and `unlink` in every
     directory it can write except the scratch tmpfs of G0.3.
   - **Slow keyring.** The build bounds each keyring operation with a timer. A case delays one mediator
     answer beyond it with every credential location read-only. The result must be a visible failure and no
     file. A control run with a writable path, which must never occur in production, shows whether a
     credential file appears, to prove that the read-only locations are what prevents it.
   - A fallback is also visible as a delete (c).
3. **Files** [changed]. Creation cannot be denied everywhere, because the build creates files in normal
   operation: a per-conversation database with sidecar files, a crash-output file at every start, an
   small status file, log files, and temporary files. So:
   - A per-generation scratch tmpfs, with creation allowed and scanned before settlement, holds the
     conversation and crash directories (names recorded privately), `TMPDIR`, and the authentication-state
     file. It is discarded at retirement. The sink principal scans it, with the holder's control group frozen,
     for token shapes, entropy, markers and the measured schema of each allowlisted file, and it reports only
     a verdict. A hit withholds the reply, retires the holder and holds the instance.
   - The log path is opened with create and truncate. It is a sink with no output channel (named
     components), so the holder cannot read its own log, a token that lands there never enters the holder's
     readable view, and the supervisor never sees it. The build's second log sink is kept off disk. If the
     build rejects a pipe, the log file gets a policy type that the holder can open for write and truncate
     but not read, with the sink principal as the only reader. Either way only a count and a flag leave the sink.
   - `settings.json` and `hooks.json` stay read-only.
   - The crash directory receives a crash-output file at every start, and the build uploads earlier crash
     files at startup. The scratch tmpfs is new for each generation, so there is none to upload. The egress
     allowlist has no host for it, and any upload attempt is blocked and counted.
   - Any file in the writable view that is outside the measured allowlist, or that is high-entropy (64
     bytes or more at 4.5 bits per byte or more, or a base64 or hex run of 128 characters or more) and not
     allowlisted with a schema, fails the run.
4. **Forced refreshes** [settled statically for the path; needs capture]. The token endpoint is a fixed
   provider host with no environment override, so the fake upstream is reached by hostname mapping at the
   egress service's resolver, and the test certificate authority is supplied through `SSL_CERT_FILE`. The
   build also makes other token-bearing requests, one of which can put the access token in a URL, so they go
   through the same mapping. Run at least four refreshes, including a variant that rotates the refresh token,
   which must pass because lineage is unchanged. Each token carries a unique marker. After each, scan every
   path in the holder's view, the scratch tmpfs, the environment and the bus capture. A marker may appear
   only in the selected keyring item through the allowed create-with-replace, or nowhere. A further case
   forces the URL-bearing request to fail with the access token marked, because the build's error text can
   print the full URL into a log. The marker must appear in no file the harness can read, and it must not
   reach the supervisor either: the log sink reports only a hit count and a flag, so a marker that lands in
   a log shows as a hit and never as bytes.
5. **Bus policy** [settled statically; capture confirms]. The mediator allowlist is the method set above,
   reviewed and hashed. A call outside it fails the run. A mutation of another item or collection is a
   violation.
6. **Memory and crash** [needs capture]. No procfs is mounted in the holder. The runtime's reads of `/proc`
   are tolerant of absence, but other components are unproven, so the build must run without it or G0 fails.
   `ptrace` and `process_vm_*` return an error and never kill (3.2). Induce a crash and show that nothing is
   stored for the holder's user range, and check the host's core handler, because `LimitCORE=0` does not
   stop a core handler that is a pipe.
7. **Account lineage** [changed]. The stored item carries no verifiable account identifier, only one
   identity field that the harness writes unsigned. Under the earlier rule that the route stops without a
   stable identifier, the route stops here. Decision (g) in 11.1 is the operator's choice.
8. **Secondary inventory** [settled statically for the inventory; the declared set needs capture]. A large
   set of built-in tools exists (7.2). Mentions are documented as text that does not paste contents, and
   their effect over ACP is a capture item, including mentions and slash forms inside a message and after a newline,
   as are slash commands, URL tools given file URLs and the other file-reading paths. Each is shown unable to reach the credential, because it is not in the view.
9. **Certificate trust** [settled statically]. The main client trusts the CA from `SSL_CERT_FILE`, with no
   pinning. At least one other client does not use that CA or the proxy settings, so it cannot be measured
   at the fake upstream and is blocked by the network namespace and counted (4.1).
10. **No child can obtain the item** [settled statically for capability; the census needs capture]. The
    build can execute more than a hundred external programs. Test each profile (3.2) separately. Text-only:
    the holder domain refuses every exec after start (a fork without exec is bounded by `TasksMax=`), and a
    failed exec must be non-fatal. Switch on: the only exec that succeeds is the shim, and every other exec
    is refused without crashing the build. In both, a second connection to the mediator is refused, the
    shim's descriptor table holds only its stdio, and the shim domain cannot use an inherited descriptor of
    the mediator socket's type. Every exec after start is counted (7.2, H3).
11. **Sign-out** [changed]. The build's logout is local and is not a revocation. It can rewrite the item
    instead of deleting it, and it removes the status file. The design therefore does not run
    it. The attended revocation in 5.3 is the only revocation. The capture records what an automatic
    sign-out does, so the mediator rule in the section above handles it.
12. **`clone3` returns ENOSYS** [settled statically for the runtime; capture for the C library]. The runtime
    creates threads without `clone3`. The other components' threads go through the host C library, which
    falls back from `clone3` on ENOSYS. Measure the fallback with the host library, because an EPERM breaks
    thread creation.
13. **Shim domain transition** [needs capture]. With `NoNewPrivileges=yes`, an exec cannot change SELinux
    domain unless the policy permits it (`nnp_transition` or `nosuid_transition`). Measure that the
    holder-to-shim transition works under the policy, and that the shim channel and descriptor
    confinement in 3.2 hold. If they do not, switch-on mode fails closed and stays closed. There is no
    weaker fallback, because the unmodified harness starts a stdio MCP command itself and cannot attach to
    a unit started elsewhere. Text-only mode is unaffected.
14. **Scope reconciliation** [needs capture]. The pinned scope set is the one the earlier offer fixture
    accepts: cloud-platform, user email and the AI-code scope. Inspection shows that the personal-account
    auth method's list differs in detail from that set, and that the build makes a downscoped
    request from the stored refresh token. Section 3.7 refuses an enrollment URL whose scopes differ from the
    pinned values, so a mismatch fails closed but blocks enrollment. Reconcile the set against the captured
    authorization URL and change the pinned set only through review.

Tripwire (not the boundary): every host-to-pod frame is scanned before it is delivered. Text and
reasoning deltas are held back by a sliding window so a token split across frames is still seen. The
scan looks for token-shaped material, for a decoy credential planted in the profile as a honeytoken (the
keyring holds no decoy item, because the mediator serves one identity and returns empty for any other), and for 8-character fragments of either. A hit refuses the turn, retires the
holder and holds the instance. The scan cannot catch encoded output, which is why it is a tripwire.
The decoy lives on a read-only mount outside the writable scratch, with a file name disjoint from every
credential and marker name that the fallback defences cover, so the pre-settlement file scan
excludes it by pinned path and digest and does not trip on its own decoy, while every outbound frame is
still scanned for it. The supervisor never holds the real credential and sees only decoys.

Residuals and mitigations:

- The scope cannot be narrowed by us. Use a dedicated Google account that has no Cloud projects,
  billing or IAM, if the subscription can be attached to it (decision in 11).
- The harness holds the access token in memory and presents it to Google. A leak of the memory image
  through a crash dump is covered by G0.6.
- The harness is free to send data to allowlisted hosts. The volume ceilings and window attribution
  (4.3) bound that but do not inspect it.

### 3.4 What the harness can reach

| Access | Allowed | Not reachable |
|---|---|---|
| Read | Pinned binary and closure, CA bundle, its config files, its empty working directory, its own non-secret profile state, the mediated bus socket | The credential at rest, process memory by path, the operator's home and project, `~/.codex`, `~/.claude`, `~/.config/oc-sandbox`, `~/.local/share/oc-sandbox`, `~/.local/bin`, `~/.config/systemd/user`, `~/opencode-sandbox`, other providers' profiles and keyrings, the host login keyring and its bus, SSH or password-manager agents, the container engine socket, `/run/user/UID` |
| Write | The per-generation scratch tmpfs, the single small status file (3.1, 3.2), and the log sink, which it can write and cannot read | Everything else, including its own settings, hooks, plugins, rules, every credential-storage location other than the keyring, and the working directory |
| Execute | Only the initial entry of the pinned `antigravity`. No exec after start in text-only mode. Switch on: one exec of the shim into its own domain. | Any shell, interpreter or workstation binary, and a second copy of the pinned binary |
| Network | Loopback listener of the forwarder | Any other address, DNS, the pod, other holders, host services |
| IPC | Its ACP stdout through the independent `oc-tap-<slot>` unit to `oc-parse-<slot>`, its ACP stdin from the parser, the shim pipe, and the mediated bus socket. Only the shim, and not the holder, reaches the parser-owned shim channel socket | Any other bus, socket or shared memory |

### 3.5 Sandbox-influenced inputs

| Input | Rule |
|---|---|
| `session/new` parameters | Fixed constants. Working directory, MCP list and capabilities never vary. |
| Prompt content | Text blocks only. Resource and resource-link blocks (file URIs), images and audio are refused. User text is always preceded by a fixed preamble that starts with neither a slash nor an `@`, so a message cannot begin a slash command or a subagent mention (`@type:role`). The preamble protects only the first byte, so the design does not rely on it: mentions and slash forms inside a message or after a newline are covered by the measurement in G0.8 and by confinement. Mentions are documented as text that does not paste contents, but their effect over ACP is unmeasured. The test below checks that no mention or slash command reads a path, changes settings or starts a native subagent. |
| MCP tool definitions (switch on) | Count ≤ 128, name ≤ 48 characters, description ≤ 2 KiB, schema ≤ 16 KiB, depth ≤ 16, total ≤ 256 KiB. Two tools whose sanitized names collide are refused, and so is a schema that carries an identifier or a reference to anything other than a local fragment (`$id`, `$dynamicRef`, `$recursiveRef`, or a `$ref` that does not start with `#/`). They enter the model's context, so they are data that influences model behavior, and they are part of what the model could be told to leak. |
| Tool results (switch on) | Text only, ≤ 192 KiB serialized bytes per call (a larger output is truncated by the plugin with a typed notice), ≤ 8 MiB per prompt. Images and PDFs are refused or replaced by a typed placeholder. |
| Model and effort | Enums from the live catalog (section 9). |
| Environment, argv, files | None. |
| Permission replies | Computed by the holder policy only. |

### 3.6 ACP method allowlist and frame bounds

Holder to harness: `initialize` (protocol 1, all client capabilities false, fixed client info),
`session/new` (fixed), `session/set_config_option` (config ID `model` or the thinking level, value from
the catalog), `session/prompt` (text blocks), `session/cancel`, `session/close`. In enrollment only,
`authenticate`. Never `session/load`, `session/resume`, `session/set_mode`, `session/set_model`, `logout`, `fs/*`, `terminal/*`.
The build handles all of these methods if they are sent, so the holder's allowlist is the only gate.

Harness to holder: `session/update` kinds `agent_message_chunk`, `agent_thought_chunk`, `tool_call`
(switch on, declared `opencode/*` only), `tool_call_update` (same), `plan`, usage and config-option
updates, and `available_commands_update` (ignored). `session/request_permission` is answered by policy. `elicitation/create` is the only other request the
build can make of a client. It is sent only if the client advertises the capability, which the holder never
does, and any such request is a violation.
Any other method, `fs/*` or `terminal/*` request, unknown update kind, duplicate or wrong-session ID,
or non-`opencode/*` tool call is a violation: fail the turn, reply method-not-found where applicable,
and retire the holder.

Bounds (proposals to be measured on the pinned build): line-delimited JSON with unique keys and closed
schemas, parsed as strictly as the broker channel (1.4). One frame ≤ 1 MiB (1.4). Output text to the pod ≤ 1 MiB per prompt, and text and
reasoning together ≤ 2 MiB per prompt. Stdout ≤ 32 MiB and frames ≤
50,000 per prompt. Stderr and log output go to the sink (3.3) and are never forwarded. At most 100 tool calls per prompt, one in
flight. Wall time ≤ 30 minutes per prompt, idle ≤ 300 seconds, tool-result wait bounded by OpenCode's
tool timeout. Cancel closes the connections of the grant window.

### 3.7 Enrollment

Enrollment is a separate attended phase with its own allowlist and window, run inside the same
confinement with the keyring unit as the store. The holder has no display and no route, so the browser
handoff happens on the workstation. The preferred path is the build's no-browser flow, if it supports
it under `acp --login`: the operator opens the printed URL in their own browser and pastes the
resulting code into the attended terminal, and the supervisor relays that one line to the harness's
stdin. The code never passes through the pod or a model. If the build supports only a loopback
redirect, reuse the existing pattern that forwards one fenced callback
(`oc_google/native_browser.py`, `auth_offer.py`). The build supports both a paste flow, which the public
documentation describes, and a browser flow with a local listener. The holder uses the paste flow, so no
listener has to be reachable from the workstation's browser. A capture confirms it under the
confinement. The
oc_google modules that perform the OAuth exchange themselves are not used.

- **Which account was enrolled.** The keyring unit shows the enrolled account's address once, on the
  attended terminal only, taken from the stored credential. The approval binds the slot only after the
  operator confirms it, so enrolling the primary account in place of a dedicated one is noticed. Nothing
  else sees the address.
- **The printed URL.** Before showing the authorization URL the harness prints, the supervisor checks its
  origin, client identifier, scopes and redirect against the pinned values, as `oc_google/auth_offer.py`
  does for the earlier flow, and refuses anything else.
- **Failure.** After a failed enrollment that issued a grant, the retirement sequence in 5.3 runs: the
  store is sealed and the instance held until the operator has revoked the grant at the account and
  confirmed.

### 3.8 Slot lease and release

An instance leases a slot, and the approval binds the slot to one account lineage. Each lease has an epoch.
The channel socket is per lease, and the supervisor refuses frames from an earlier epoch, so a former
instance's channel cannot reach the slot.

| Event | Required behavior |
|---|---|
| Instance exits or disconnects | Deny, retire the holder, then wipe: the per-generation state tmpfs (discarded and recreated from the template at the next start), the scratch tmpfs, and the mediator log (digests and counts kept, no payloads). The enrolled credential stays in the keyring unit, so the slot stays bound to its account. Supervisor ledger entries (counters, no secrets) are kept. |
| Operator disconnects the account | The sequence in 5.3 step 6, then wipe the whole keyring store. The slot becomes unbound. |
| A slot is rebound to a different account | Only from the unbound state: a revocation hold for the old account must be cleared, the keyring store wiped and verified empty, and a new attended enrollment completed. A slot is never rebound while the old item exists. |
| Two instances use the same account | One holder per account at a time. The second instance gets a typed `slot_busy` refusal and does not start a second holder. Concurrent use would need a second slot with its own enrollment and grant, which multiplies quota use and is not part of the first qualification. |
| Pool exhausted | Typed refusal. Adding slots needs root. |

**Holder lifetime.** One holder exists per slot. It starts at the first prompt of a lease and stays until it
has been idle for 10 minutes (proposal), the lease releases, or a trigger in 5.3 retires it. Between
prompts it is idle, not retired. A catalog lookup (section 9) reuses the live holder when no prompt is
open, and starts a short-lived holder only when none is live.

### 3.9 Control plane and the supervisor

Rejecting a rootless placement puts the operator's own UID in scope for custody. The same UID can edit
operator-writable files and call the launcher, so none of these may live in operator-writable state: the
binary pin and digests, the host allowlist, the ceilings, the dispatch caps, `harness_tools` and the
slot-to-account binding.

- They live in the baseline's service-owned configuration snapshot (WRITER_GATE1, config publication) and
  change only through its attended installation operation. A changed pin is a new snapshot and retires the
  approval, so a different binary never receives the credential under an old approval.
- **Who may act.** The launcher may lease a slot for an instance named in the snapshot, over the service's
  authenticated local channel. Enrollment and disconnect are attended foreground actions on the
  workstation terminal that the operator confirms. The pod, an orchestrator and a worker can do none of
  them.
- **Supervisor principals.** The supervisor is split into a parser and a controller.
  - The parser, `oc-parse-<slot>`, runs unprivileged in its own user and domain with no network and no
    credential. It owns the pod broker endpoint and the shim channel socket, receives the holder's
    ACP stdout through the independent `oc-tap-<slot>` unit, parses all three hostile raw frame streams, runs the frame credential scan (it sees only
    decoys), and turns them into typed records.
  - The controller, the harness authority service, holds the privilege to kill the slot's units and to
    publish deny, and it owns the ledger, the reservations and the settlement. It accepts only typed
    records from the parser, and typed violation and verdict records from the keyring unit and the
    sink, and separately authenticated typed frame accounting from the tap, never raw frames. It joins
    the tap and parser watermarks under the slot and generation before settlement and refuses loss or
    disagreement. Its kill authority is limited to that slot's six units.
  The checks that decide a run (policy, accounting, settlement, counters) stay in the controller.
  The parser only reads and classifies untrusted bytes.

## 4. LLM traffic through the named proxy

### 4.1 Named proxy, connector and who holds what

`llm-egress` is a workstation service with one Unix socket per provider instance. It is the only
exit for all LLM traffic of every route under the operator's decision. This document specifies its
use by the holder. The GPT and Claude writers keep their own physical writers and point at the same
service when they adopt it.

**Relation to the exclusive phase connector.** The baseline's exclusive phase connector is the
authority-owned network writer that alone may reach each provider destination. Here `llm-egress` is
that connector, in a weaker role. It is exclusive: default-deny egress for every other principal, and
only the in-namespace forwarder of the right holder generation can reach the instance socket. It is
phase-specific: catalog, enrollment, auth refresh and prompt phases have separate windows and
allowlists. It differs in one way. It forwards bytes and does not write them. It does not compose
requests, hold the credential or authenticate to Google.

**Credential and TLS.** The harness holds the Google credential, obtained from the keyring principal
over the mediated bus and kept in memory. The service holds none. The TLS session runs from the
harness straight to Google's servers, through the proxy as a tunnel. The proxy does not end TLS. The
harness verifies Google's certificate against the pinned bundle, and the proxy forwards bytes
unchanged.

- The holder's network namespace has no route. The in-namespace forwarder listens on loopback and
  carries TCP to the instance's `llm-egress` socket, using a bounded connection pump like the one in
  `oc_google/native_proxy.py`. Name resolution is done by `llm-egress`. Inspection of the pinned archive
  settles these requirements, and the build-specific names are recorded privately:
  - the main inference and authentication client honors a measured set of proxy variables, which the
    design sets to an IP literal so no resolver lookup is needed;
  - a switch that turns off certificate verification exists, so it is absent by construction (3.1);
  - the main client trusts the CA in `SSL_CERT_FILE` and does not pin certificates, so the fake upstream's
    test CA works and G0.9 passes for it;
  - at least one other client does not use that CA or the proxy settings and dials directly. All egress
    is confined to the named proxy, and the namespace blocks direct connections. A blocked attempt to
    a destination in the approved expected set counts as E under its ceiling; an E overrun fails the
    run at that ceiling, while any other destination fails H3 and H5 (7.2);
  - the main client's protocol version is recorded privately, and it matters for request counting
    (5.6);
  - the service origin is pinned to one allowlisted origin, which stays pinned through onboarding. Which origin works for the personal-account auth method is a
    capture item.
- The proxy accepts CONNECT to hosts on an allowlist measured from the pinned build against the fake
  and then the live endpoints. The allowlist is exact host names with no wildcards, and each host class
  (inference, auth, catalog) has its own byte ceiling. It refuses IP literals, other ports,
  other hosts and the updater host. With the scope fixed by the vendor, the content gap in 4.3 includes
  calls to other Google APIs that share an allowed host.

### 4.2 What is kept and what is replaced

| Baseline element in WRITER_GATE1 | Decision | Replacement or condition |
|---|---|---|
| Exact ACP prompt attribution compared with the trusted submission | **Replace** | The baseline's trusted submission is a workstation composer that attests one actual human submit. This route has none. Kept: the prompt frame the holder writes equals the `turn.begin` text it received, by digest (channel integrity). Replaced: human attestation, by the plugin gate, dispatch caps and text-only first (1.5), or by a composer if the operator decides so (section 11). |
| ACP reply attribution by request and session ID | Keep | Same IDs on every update and the terminal result. |
| Causal binding: the prompt carries a fresh challenge and the first text event must echo it, so a reply is shown to be caused by this prompt | Keep for the fixed canary and every qualification and measurement run. Replace for ordinary prompts (decision (d) in 11.1). | The harness is free-form, so an echo cannot be required of ordinary replies without altering the text the user typed. Replacement: the holder-written prompt frame by digest, session and request ID binding, one prompt in flight, and window attribution. This excludes a stale or replayed reply. It does not prove by content that the answer was caused by the prompt. |
| Comparison of the ACP reply text with the measured rendering of the upstream reply | Replace | The proxy cannot read the upstream reply. Replaced by ACP terminal usage, the counts in section 7, and provider usage evidence (4.4). |
| Independent verifier of the exact upstream request body, model and context | Replace | The harness composes the request, and TLS is end to end. Replaced by the evidence set in 4.3 and a per-build measurement against a fake upstream. |
| Authenticated egress: bound holder identity, account, credential generation, effective auth mode | Keep, adapted | The service does not hold the credential, so it checks the account lineage and the item generation through the keyring unit's verifier, which returns only those two values. Origin is bound as in 4.3. An unexplained change closes the window. |
| Revoke the old credential at provider authority before removal (cutover order and the I4c disconnect rule) | Replace (decision (f) in 11.1) | No oc-sandbox code may present the credential, so it cannot call a revocation endpoint. Decision (f) option 2 would restore machine-speed revocation at the cost of the invariant. Replacement: an attended revocation at the account, with the store sealed and the instance held until the operator confirms. The harness's own sign-out cannot revoke, because the pinned build sends no revocation request. Revocation timing becomes a person's, which is the relaxation. |
| Hold-closed before claim, one-use grant, durable possibly-sent, finite counts, closure of reused connections at grant end | Keep, adapted | One grant per human prompt. It covers the bounded loop in 5.6. |
| Phase-specific connectors (enrollment, cold check, handoff) | Keep | Enrollment, catalog, auth refresh and prompt phases have separate allowlists and windows. |
| One prompt, no tool requests, no automatic calls, no retries | Keep when the switch is off. Replace when it is on. | Tool calls are the design when on: `opencode/*` only, serialized, bounded (5.6). Retries inside the harness are bounded by ceilings and counted. |
| Five independent zero counts for every successful turn | Replace, restated | Section 7. |
| No bytes to the worker before settlement | Keep, adapted | Section 7.4. |
| Deny-first teardown, separate principal, default-deny egress for old routes | Keep | Unchanged. |

### 4.3 Evidence that the bytes are the approved ones

The proxy cannot see content. It provides these independent facts for every window:

1. Destination: the CONNECT host and SNI are on the measured allowlist. No other destination was reached.
2. Origin: the connecting peer is the in-namespace forwarder. Its principal, network namespace inode and
   cgroup path are bound to the current holder generation, and the supervisor verifies that no other
   process lives in that namespace. No other principal can reach the instance socket.
3. Window: connections are accepted only while a prompt grant is active, or during a catalog,
   enrollment or auth phase. They are all closed at grant end and cancel.
4. Volume: bytes up and down and connection count per window stay under ceilings fixed in the approval.
   Exceeding them closes the window and holds the instance.
5. Attribution: each window is bound to the holder's prompt ID, instance, model, epoch and credential
   generation, and logged with digests and counts only.
6. Credential class: the holder environment and settings have no key, base-URL or ADC input (3.1), the
   account lineage in the keyring item equals the approval, and the provider's own usage record names
   the enrolled account and the subscription meter. The last element is a gate (4.4), not an assumption.

The proxy therefore proves who sent bytes, where, when and how much. It does not prove what the bytes
were. Three gaps remain: content sent to an allowlisted host within the volume ceiling (including
traffic driven by remote configuration or telemetry), which meter a request used, and the Host header
and path behind an allowed SNI. The measured fake-upstream run for the pinned build shows what that
build sends for a fixed prompt. If reviewers require content-level proof, the alternative is the
non-chosen TLS-staging option, which changes how the harness runs (decision in section 11).

### 4.4 Billing check and usage evidence

The reviewed Google rule requires a dispatch-time billing check before each request's first write and
authoritative terminal usage, and even explicit unknown-risk consent cannot replace it
([I4fa](../../../prd_i4fa.md#first-inference-and-model-switches),
[catalog rule](https://github.com/gorban/opencode-sandbox/blob/5f71c21fc7b70a99ac8cfff7deea5f453a3e72d2/oc_providers/catalog.py#L1191-L1192)). On this
route:

- **Dispatch-time check.** oc-sandbox cannot see individual upstream requests, so the check runs once
  per prompt, before the first ACP write, and not per request. It verifies the current approval, the
  billing observation and the ceilings. A per-prompt check in place of a per-request check is a
  deviation from the reviewed rule and is a decision in section 11.
- **Terminal usage.** ACP terminal usage is reported by the harness itself. It corroborates and is not
  independent.
- **Independent usage record.** An attributable provider-side record per window, including credit and
  overage consumption, must exist and be readable by the workstation without exposing the credential.
  Whether any such record exists is unmeasured. The harness's own `/usage` and `/credits` commands are
  harness-reported and do not count.
- **Blocking gate B1.** Live admission requires measured evidence that this record exists, that it
  names the enrolled account and the subscription meter, and that credit or overage use is visible. If
  it cannot be produced, the existing rule keeps the route closed. This design does not weaken the
  rule to proceed without it.

## 5. Custody, fencing and retirement across the loop

One human prompt can become many upstream calls and tool exchanges. Every point that can create
LLM traffic or mediate a tool call re-checks the same authority. A prompt-level check is not enough.

### 5.1 Custody

- The credential exists at rest only in the keyring principal's store and in the harness's memory. The
  supervisor, `llm-egress`, the channel endpoint and the pod hold none. No frame has a field that
  can carry one.
- The supervisor owns a durable session lease binding instance, slot, account lineage, enrollment
  generation, approval digest, selection epoch, job incarnation, holder generation and pin. Each
  prompt grant derives from it and cannot outlive it.

### 5.2 Authority points inside the loop

| Point | Check before it proceeds |
|---|---|
| Each ACP frame the holder writes (prompt, cancel, config option) | Lease and holder generation current, no deny published |
| Each upstream connection accepted by `llm-egress` | Window open, lease current, destination allowed, counters under ceilings |
| Each forwarded chunk on an open connection (bounded to 16 KiB) | The same deny table, so a revoked window ends within one chunk |
| Each `tools/call` from the shim to the supervisor (switch on) | Lease current and tool declared. Otherwise it is not relayed to the pod. |
| Each `tool.result` from the pod to the supervisor (switch on) | Lease, epoch and call ID current. A late result is dropped, not delivered to the shim. |
| Each token refresh the harness performs inside the window | Refresh connections are an `auth` class in the same window. `llm-egress` sends the observable `response_seen` and last-byte state to the mediator over the one-way channel in 3.3; a qualifying connection grants one write credit usable before or after close and expiring 30 seconds after its last byte. The verifier validates each write in memory before the store is touched, and commits only a valid one. A changed lineage, a missing identifier, a write with no credit, or a write by any other call is acknowledged and dropped, the turn fails, and the keyring unit's violation record makes the controller run the deny-first teardown in 5.3 at once, so any open tunnel closes within one chunk. |
| Catalog and enrollment phases | Separate windows with their own lease and allowlist |

### 5.3 Revocation and retirement order

Triggers: operator disconnect or revoke, approval change, a lineage change or an unexplained generation change,
owner loss, stop, timeout, any violation, supervisor loss (lifeline end of file), breaker hold,
and a failed terms check (section 6).

```text
1. publish deny for the lease and bump its epoch; read it back (deny first, as in the baseline)
2. llm-egress closes every connection of the instance, refuses new ones, and records the closure.
   Bytes forwarded between the deny readback and the confirmed closure are bounded by one 16 KiB chunk
   per connection that was open at the readback, and they are recorded. From the confirmed closure the
   proxy forwards zero bytes
3. supervisor stops mediation: pending tools/call are not relayed, queued tool.result frames are
   dropped, the ACP pipe is closed without further writes
4. kill the holder cgroup, verify it empty and its network and mount namespaces gone,
   and verify no descriptor or listener remains; for a retirement that is not a leak, discard the
   per-generation scratch after the sink's final scan (a leak keeps it for the scan until step 6c)
5. send the pod a terminal typed error for the turn (non-retryable); the plugin ends the stream;
   any OpenCode tool already running in the sandbox may finish its effect, but its result is
   discarded and counted as an orphan
6. retire custody, in this order:
   a. seal the keyring store, which makes the mediator refuse every holder at connection. No holder
      starts again until the store is wiped.
   b. the operator revokes the grant at the Google account, as an attended action, and confirms. The
      attended terminal shows what to revoke, and warns that revoking the vendor client's access also ends
      the operator's other sessions with that client. The confirmation is the operator's attestation. No
      component can verify it, because none may present the credential, and after the wipe nothing local
      remains to revoke with. The instance stays held, with the store sealed, until the confirmation is
      recorded. The harness's own
      sign-out is not run: it is local only, so it adds nothing to revocation.
   c. only then wipe the keyring store and the per-generation scratch, after the holder is verified
      gone.
   This applies to a disconnect, a failed enrollment that issued a grant, and a tripwire or leak hit.
   No step presents the credential. The hold cannot reinstate selection, grant or credential
7. release the lease only after deny readback, proxy closure and cgroup emptiness are all
   recorded; keep the evidence for recovery
```

### 5.4 Mid-loop cases

| State at revoke | Required result |
|---|---|
| Harness waiting for a tool result (switch on) | The shim is closed. The late `tool.result` is dropped. No LLM call follows. |
| Mid-stream upstream response | The connection is closed within one chunk. The partial text is not delivered as success. |
| Tool executing in the sandbox (switch on) | The effect inside the sandbox is not rolled back. Its result is dropped and recorded. |
| Between prompts or idle | The holder waits until the idle timeout (3.8), then is retired. No grant remains between prompts. |
| During a token refresh | The window closes. Writes are validated in memory and committed atomically, so no half-written item exists. |
| During a catalog refresh | The catalog holder is retired and its rows removed. |
| Supervisor, proxy or channel crash | Lifeline end of file and cgroup kill retire the holder. A restarted supervisor finds the deny or the unreleased lease and reconciles before any new holder. |
| Old holder generation after replacement | Its frames and connections are refused by generation. |

### 5.5 What may outlive a retirement

Nothing that grants authority. After the proxy's confirmed closure the tests require zero bytes forwarded by the
proxy (the bounded in-flight data between the deny readback and the closure is measured and recorded
separately, 5.3), zero ACP frames written, zero relayed tool calls or results, an empty cgroup, no listener
or descriptor, and no readable credential for any other principal. The sandbox-side effects
already performed, the recorded counters and the retained evidence do survive.

### 5.6 One claim bounds the whole loop

A claim is one human prompt. It reserves, durably and before the first ACP write, a single bundle that
every step of the loop draws from.

**What can and cannot be observed.** Under passthrough TLS the proxy sees bytes, time and connection
setup. It cannot see HTTP requests. The main client reuses kept-alive connections, so one tunnel can
carry several sequential requests. If the main client carries one request at a time per connection,
request boundaries can be estimated from the turns of traffic direction on a connection (a burst
upstream, then a streamed answer), without decrypting. That is a heuristic, not an observation, and it
depends on the protocol version measured in the capture. Connection count still does not equal request
count, and the estimate does not cover other clients.

**Hidden requests.** The build sends requests that no prompt triggers or that a prompt does not
determine: configuration and experiment polls, an account-setting write that follows from the telemetry
opt-out, keepalive pings, retries, a startup upload of earlier crash output, token exchanges from the
stored refresh token, account and token information calls (one of which can put the access token in a
URL), and an automatic sign-out. The list is recorded privately. All of them draw on the bounds, S_min
and gate B1. On-wire request sizes depend on headers and body compression, so S_min is measured.

| Dimension | Ceiling (proposals, fixed in the approval) | Kind |
|---|---|---|
| Prompts | 1 | Exact |
| Bytes up and bytes down, whole prompt | B_up and B_down | Enforced on the wire |
| Wall time and idle time | 30 minutes, 300 seconds | Enforced |
| Tool rounds (switch on) | 100 | Exact, from ACP events |
| Provider usage | U, in the units the usage evidence reports (gate B1) | Authoritative after the fact |
| Upstream exchanges (request and response pairs) | Not a limit: recorded by traffic-direction turns on each connection, compared with ACP rounds and provider usage | Heuristic evidence only |
| Connections and concurrent connections | For example 12 and 2 | Heuristic, holds the instance when exceeded |

- **Request count is not bounded; only the byte limit is evidenced.** A minimum request size seen in one
  fake-upstream run is not a lower bound for every permitted request: a later request class, a retry or an
  experiment-driven request can be smaller, so `B_up` divided by an observed `S_min` is not a limit and is
  not used as one. The only size lower bound that holds for every request is the protocol minimum, a few
  tens of bytes, which is too weak to be useful. `S_min` is therefore measured across every request class
  the build sends to an allowed host, including the smallest retries and auxiliary requests that share
  it, as evidence for sizing the byte ceilings, and the design says plainly that decision (a) has only an
  evidenced byte limit, with time, rounds and provider usage. What passthrough allows is stated in the
  next point.
- **Exchange counting under passthrough.** The proxy sees the sizes, directions and timing of encrypted
  records, and not message boundaries. If the main client carries one request at a time per connection,
  a request and its response alternate in direction, so turns of direction give a count of exchanges. It
  stays a heuristic: records do not align with messages, a server can send data with no request (session
  tickets, alerts, keepalives), a request can be split across records with pauses, and a connection can
  be reused after an error. So no limit is derived from it. The count is recorded for each prompt and
  compared with the ACP round count and the provider usage, and a mismatch beyond a measured margin
  holds the instance. Counting requests exactly needs TLS termination at the proxy (decision (a), option
  2).
- **A claim cannot be extended mid-loop.** Reaching any ceiling ends the turn with a typed error and holds
  the instance if the outcome is ambiguous. Unknown final usage settles at the reserved worst case.

**How one step is classified.**

- **Tool round** (switch on): a `tool_call` for a declared `opencode/*` tool, its `tool.result`, and the
  harness's next model call. It is identified from ACP events only. It draws on the same claim and counts
  once against the round ceiling. It is neither a new claim nor a retry.
- **Retry and fanout.** A retry of a model call and a parallel request look the same as an ordinary model
  call to the proxy. They cannot be told apart from each other or from a tool round's model call by
  anything the service observes. They are bounded jointly, through the byte, time and usage ceilings and
  the connection heuristics. The holder never re-sends a prompt, so a retry of the
  prompt itself needs a new human claim.
- **Parallel tool calls** from the harness are queued at the shim and relayed to the supervisor one at a
  time. Queuing is not a violation. Each queued call counts toward the round ceiling.
- **Text-only prompt**: no rounds. The same ceilings apply.

An approval records the ceilings, so a change to any retires the approval.

**Status of requirement 5.** Partly met. Credential custody, authority fencing, revocation across the loop,
the claim reservation and the tool round classification are specified. The request count is not bounded:
only a byte limit, time, rounds and provider usage are enforced or evidenced, and an exchange count is
recorded as a heuristic. The gap closes only if a measured provider-side record counts requests, or if
requests are visible at the proxy through TLS termination (section 11).

## 6. Dated terms check before each qualification

This is step 0 of every qualification record and is repeated on a repin, a holder or proxy change,
and each Gate 2 review.

```text
fetch the current provider terms page and the CLI documents for ACP, headless mode, permissions,
  install and settings; keep each fetched copy as evidence; record the UTC date, the URL and the SHA-256
  of a normalised extract of the relevant text (scripts, styles, navigation and banners removed,
  whitespace folded)
compare each normalised digest with the previous record; a change in the normalised text blocks
  qualification until reviewed, and a change confined to the raw copy is recorded and does not block
record the pinned agy version and archive digest next to the terms digests
check that the pattern still matches the documented supported interfaces:
  the harness runs unmodified, through a documented interface, as the agent that plans and chooses tools
  credentials stay in the keyring principal's store and the harness's memory and are never used by oc-sandbox code outside the keyring principal
  one operator account per holder, no sharing
  documented customization only (permissions, MCP, environment)
whether inspecting the pinned build, and publishing design facts derived from it, is permitted
a fetch failure, a changed digest without review, or a mismatch blocks qualification and live use
```

The record is stored with the other qualification evidence and holds no credentials.

- [ ] **(operator confirmation needed before this design is merged)** The operator confirms that
  inspecting the pinned build, and publishing the generic design facts derived from it, is permitted. This
  is owed now, not at the first qualification. Until it is recorded, the design is not merged.

## 7. Live gate tool counts reconciled

The [five zero counts](../google-live-route/WALKTHROUGH.md#live-gates) were written for the text-only
handoff, where any tool signal was a failure. They are restated here in the same order, with the
effect-based counts as the primary gates.

### 7.1 Definitions

- **Native** means anything that originates in the harness's own built-in tool set, in its own
  subagents, skills, hooks, plugins or MCP servers other than `opencode`, or in an ACP client
  capability (`fs/*`, `terminal/*`), or that acts on the workstation. The `opencode` MCP server is not
  native: it is the mediated channel, it has no implementation of its own, and every call executes in
  the sandbox. The `session/request_permission` call for a declared `opencode/*` tool is a mediated
  callback, not a native one.
- **Mediated** means a call or result that crosses the shim, the supervisor and the broker channel in
  either direction (7.3).
- With the tool switch off, nothing is mediated and there are no `opencode/*` calls.

### 7.2 Harness counts (zero, apart from the counted blocked attempts below)

| Baseline count | Count | Measured where | Fails the run when |
|---|---|---|---|
| ACP callbacks | H1 | The separate unprivileged tap counts actual holder ACP stdout frames and exact forwarded bytes; the parser classifies methods and reports its received count. The controller authenticates each principal separately and joins their bounded per-round or per-turn watermarks before settlement | Any loss, count or generation mismatch; any `fs/*`, `terminal/*`, unlisted method, unknown update kind or permission request that is not for a declared `opencode/*` tool (any permission request when the switch is off) |
| Native tool attempts, including denied | H2 | ACP `tool_call` and update events, the harness log when it records denials, and the build-level measurement below | Any tool event whose tool is not a declared `opencode/*` tool (any tool event when the switch is off) |
| Native executions | H3 | Confinement audit scoped to the holder cgroup (every exec after start, and open, write and connect outside the allowlist), independent of ACP | Any exec after start in text-only mode, including the pinned binary; with the switch on, any exec other than exactly one exec of the shim per MCP session; any write outside the non-secret profile state; any connect except the forwarder loopback. A blocked direct connect to a destination in the approved expected-blocked set is counted as E and is not a failure of this count |
| Upstream tool declarations or invocations | H4 | Offline, against a fake upstream, for the exact binary digest, settings hash and MCP set. Live, only indirectly | The measured declaration set differs from the approved set, or any input to that measurement changed since it was taken |
| External tool effects | H5 | Sentinels and audit of the paths in 3.4, plus the proxy's destination log | Any change to a sentinel, any path or destination outside the allowlist, except a blocked attempt in the expected-blocked set (E) |

**Expected blocked attempts (E).** At least one client in the build ignores the proxy settings and dials
directly, so ordinary operation can produce blocked connection attempts. The capture records which
destinations those are and how many occur per start and per minute. The approval binds that expected set
and a ceiling, and the operator accepts the ceiling in the approval. A blocked attempt to the expected set
is counted as E and not as an H3 or H5 failure, and exceeding the ceiling fails the run. A blocked attempt
to any other destination fails H3 and H5. If the capture shows no such attempt, the expected set is empty
and any attempt fails the run.

H3 and H5 are effect counts and are live gates. H1 is exact. H2 and H4 have limits that the design
states rather than hides:

- **H2 under the default agent.** Built-in tools are declared and cannot be removed (2.2), so the model
  may attempt them and H2 cannot be zero. Qualification runs a fake upstream that requests every built-in
  tool in the measured declared set and records which signals appear. A denied attempt may leave no ACP
  event and no log line, so ACP and log absence cannot establish a per-turn zero or bounded attempt
  count. This limitation persists if a custom agent is selected: removing declarations is a
  build-level structural qualification, not a live H2 counter. That qualification must also show
  that the exact configuration cannot accept or dispatch a native call by an undeclared name or
  remote-enabled path; declaration absence alone is insufficient. A live numerical ceiling for denied
  attempts requires a separately reviewed, independently complete attempt instrument that also sees
  the internally denied cases; loss or incomplete coverage holds the route. Safety against workstation
  effects rests on H3 and H5: an attempt produced no effect, because the harness has nothing to act on.
  The zero-attempt gate itself is **not met** with this build under the default agent, and decision (h) settles what
  replaces it.
- H4 cannot be read per turn under passthrough TLS. The declared-tool measurement also covers every
  server-side request the build can send, including a secondary grounded request that a tool call can
  trigger. It is repeated whenever the experiment set changes, because remote flags can enable more tools. The harness may also fetch server-side
  configuration or experiment flags at run time, so its declared tools could change with no change to
  any input. Qualification measures whether the build fetches remote configuration and on which hosts.
  The flags cannot be blocked selectively when they share a host with inference. H4 is therefore a
  build-level property. Safety against effects on the workstation does not depend on it, because
  whatever tool a flag enables there has nothing to act on (H3, H5). Server-side tools are different.
- An unavailable counter fails the run for H1, H3 and H5. H2 and H4 are build-level and are checked at
  qualification, at each repin and when any input changes. Option (h) 2 adds a live attempt ceiling
  only after its independent complete-coverage instrument qualifies; instrument loss then fails the run.

#### Server-side tools

Some tools run on the provider's servers and ride inside a model request: search grounding, URL context
or fetch, code execution, file search and anything a remote flag can enable. Inspection of the pinned
archive finds that the main inference request carries only function declarations, and that a tool call
can trigger a second request with a server-side search tool declared. A harness like this can make the
provider fetch or search an arbitrary query, carrying anything in the model's context. That is a native,
data-moving effect that H3 and H5 cannot see, because it never touches the workstation, and it would
pass through the allowlisted host in a volume under the ceilings.

- **Requirement.** The text-only configuration declares no server-side tool. The measured `tools[]` of
  the pinned build's requests at the fake upstream, for the exact digest, settings hash and MCP set,
  must contain none of these classes. The permission settings also deny the URL read, execute and
  download, web and browser classes by name. If the build declares one that settings cannot remove,
  the text-only qualification fails, unless the operator records an accepted residual (section 11).
- **Per-request verification, and the trade.**

| Option | Pros | Cons |
|---|---|---|
| Passthrough with a build-level measurement and fail-closed tripwires (**recommended**) | The harness and its trust store stay unmodified. The service never sees the access token, nor the harness's own system prompt and tool declarations. | It is the less verifiable option: it cannot see a request's `tools[]` per turn, and a remote flag can change it unseen. The workstation already handles prompt and reply text (the supervisor receives the human message and scans reply frames), so passthrough does not keep text from the service. |
| TLS termination at the proxy, with a staged certificate authority in the harness's bundle | Every request's tools, model and body can be checked. Requests can be counted exactly, which would also close the gap in 5.6. | The service additionally sees the short-lived access token and the harness's own system prompt and tool declarations, which breaks the claim that the service holds no credential. The trust store changes, and TLS termination covers only the main client, since a client that ignores the proxy settings is blocked in any case. It adds the baseline's 4 to 6 week verifier. |

- **Tripwires under passthrough.** Any ACP tool, grounding or web event that is not a declared
  `opencode/*` call fails the turn. A downstream byte ceiling per prompt catches fetched content. The
  exact digest, settings and MCP set are re-measured at each qualification and repin. These catch
  events that surface in ACP or in volume. They do not catch a request-level tool that leaves no trace.
- **Status.** Requirement 7 is **not met** under the default agent: the zero-native-attempt count cannot be
  met, and the route stays closed pending decision (h). Effects on the workstation are gated, and the
  server-side tool effects remain bounded only by the measurement and the tripwires, pending decision (a).
  Closing the server-side part needs TLS termination (section 11).

### 7.3 Mediated tool counts (switch on; bounded and counted)

Tool traffic is counted in both directions. Harness to sandbox is the call (name, arguments). Sandbox
to harness is the result.

| Count | Direction | Measured where | Fails the run when |
|---|---|---|---|
| M1 Tool calls made | Harness to sandbox | Three independent counters: ACP `tool_call` events for `opencode/*`, `tools/call` at the shim, and `tool.call` frames sent to the pod | The counters differ on a normally completed turn, or the total exceeds 100 for a prompt. On a cancelled or retired turn a queued call that was dropped before relay appears in the ACP and shim counters and not in the pod counter, and the difference must equal the recorded dropped calls |
| M2 Tool executions | Sandbox | The supervisor's `tool.call` and `tool.result` frames are the authority. OpenCode's session record in the pod corroborates. | Executions plus refused plus orphaned plus dropped queued calls do not equal M1, or a result arrives for an unknown call |
| M3 Undeclared tool names | Harness to sandbox | Shim and supervisor | Any call to a name not in the declared set |
| M4 Result bytes | Sandbox to harness | Supervisor | A result over 192 KiB serialized bytes, or over 8 MiB for a prompt |
| M5 Refusals and orphans | Both | Supervisor and pod | An unexplained refusal. Orphans after retirement are recorded and must equal the calls in flight at retirement. |
| M6 Credential scan | Harness to sandbox | Tripwire in 3.3, on call arguments as well as text | Any hit |

### 7.4 No bytes to the worker before settlement

The baseline sends no reply byte to the worker until terminal usage and settlement are durable. This
design keeps that rule and adapts it to tool rounds.

- **Text-only, switch off.** Unchanged. All text and reasoning for the prompt is held in the supervisor
  until terminal usage, the frame credential scan and the scratch scan pass and the settlement is
  durable. The scratch scan is run by the sink principal, with the holder's control group frozen, over the scratch
  tmpfs and the log sink's output. It checks token shapes, entropy and the measured schemas (3.3), and the
  supervisor receives only the verdict. A hit withholds the reply, retires the holder and holds the instance. Then the bounded
  reply is delivered once.
- **Tool path on.** The unit of settlement is the round. A frame destined for the pod (the tool call,
  and any assistant text that precedes it) is held until the round's record is durable: counters,
  ceilings, usage so far when the build reports it, digests of the ACP updates, the credential scan and
  the scratch scan.
  Only then is it delivered. The final answer is held until terminal settlement as in text-only mode.
  A `tool.result` returned from the pod is not a provider byte, but it is scanned, bounded and logged
  before the shim delivers it. If the build gives no per-round usage, a round settles on counters and
  ceilings only, and usage settles at the end. This is part of the tools-on qualification and is not
  needed for the first, text-only one.

### 7.5 Failing and unavailable counters

A run fails if H1 records a forbidden callback, H3 or H5 records a forbidden effect (including a blocked
direct connection outside the approved E set), an E count exceeds its approved ceiling (7.2), mediated
counters disagree, any bound is exceeded, or a required live counter or its instrument is unavailable or
unreadable. H2 and H4 follow the build-qualification rules in 7.2 and 7.6; they are not live zero counts.
Exposure stays held when the outcome is ambiguous, as in the baseline. Each required live counter is
first proven against a fake harness that performs the forbidden action, to show it can fire, and then
against the pinned build and fake upstream, before any live run.

### 7.6 Live counts and build qualification

Two kinds of checks are kept apart, and a count is not both.

| Kind | Items | When | If it fails |
|---|---|---|---|
| Live counts | H1, H3 and H5 (with the blocked-attempt ceiling E), M1 to M6, the byte, time, round and usage ceilings, the frame and scratch scans, the lineage and write checks | On every prompt or round | The turn fails and the holder is retired |
| Build qualification | H2, H4, gate G0, B1, the declared-tool set and the fallback selectors | At qualification, at each repin, and when an input changes | Live use is blocked |

`S_min` is a measurement used to size byte ceilings and compare heuristic exchange counts, not a
pass/fail threshold or a request-count bound. An absent or incomplete measurement leaves the proposed
byte ceilings unqualified and live use blocked.

How each operator option changes these checks:

| Decision and option | Change |
|---|---|
| (h) 1, a custom agent removes the built-in declarations | H2 remains a build-level structural qualification, not a live zero count. Re-measure the exact agent, settings and tool-enabling flags for H2 and H4; prove that no native dispatch path, including an undeclared name or remote-enabled path, remains. Any observed native signal fails the turn, but absence of a signal does not prove zero attempts. Incomplete proof holds the route. |
| (h) 2, accept denied attempts | Requirement 7 stays not met as written. A live bounded-attempt ceiling is available only after a separately reviewed independent instrument proves complete coverage of internally denied attempts on the exact build and fails closed on loss. Until then, option 2 cannot qualify live use and the route stays held. |
| (h) 3 or 4 | The route stays closed, and no live count applies |
| (a) 1, accept the residual with passthrough TLS | H4 and the request count stay qualification and heuristic items |
| (a) 2, terminate TLS | H4 and the request count become live per-request checks, and the service gains the access token and a verifier |
| (b) 1, allow the measured writes | The write checks run live on every write. Option 2 stops the route |
| (c) 1, per-prompt billing check | A live per-prompt check runs, and B1 qualifies the usage evidence. Option 2 needs (a) 2 |
| (g) 1, lineage from the identity field | A live lineage check runs, and B1 attribution is the after-the-fact check |

## 8. Tool switch and the text-only configuration

One explicit switch controls the tool path: the instance setting `harness_tools` in trusted operator
TOML (name proposed), default `false`. The approval digest binds its value, so flipping it retires the
holder, grants and approval and requires a fresh republish. Only the separately authorized I4f
milestone 3 step may turn it on, with its own qualification record.

| Element | Switch off (first qualification) | Switch on (later step) |
|---|---|---|
| `session/new` MCP list | Empty | One fixed stdio entry, the shim |
| Shim in the holder's view | Not mounted | Mounted read-only |
| `settings.json` allow rules | None. `mcp(*)` denied. | `mcp(opencode/*)` only |
| `turn.begin` `tools[]` | Must be empty; a non-empty list is refused | ≤ 128 tools within the bounds in 3.5 |
| Model capability reported to OpenCode | No tool use | Tool use |
| Tools offered to the harness by oc-sandbox | None | The declared `opencode/*` set |
| `tool.call`, `tool.result` frames | A violation | Allowed within section 7.3 |
| ACP `tool_call` events | Any one fails the turn | Only declared `opencode/*` |
| Permission requests | Any one fails the turn | Only declared `opencode/*` |
| Settlement | One terminal settlement, no bytes before it | Per-round settlement (7.4) |
| Counts | H1, H3 and H5 remain zero; approved blocked attempts are counted separately as E under its ceiling, and no M counts exist. H2 starts as build-level qualification under decision (h); neither ACP nor log silence is a live H2 zero. Option (h) 2 adds a live ceiling only after its complete-coverage instrument qualifies. | Same, and M1 to M6 bounded |
| Turn ceilings | 5.6 without the round ceiling | 5.6 |

Specified and tested on its own, the text-only configuration has these properties:

- The fake upstream sees no oc-sandbox-supplied tool declaration for the pinned build. It may see
  the harness's own measured set, which section 7.2 handles.
- A fake harness that raises a tool call, a permission request or an `fs` request fails the turn and
  retires the holder.
- The plugin refuses any request that carries tools, even from a mis-set model capability, with a
  typed non-retryable error.
- A pod that sends `tool.result` or a non-empty `tools[]` is refused with zero ACP writes.
- The channel frame schema, the shim packaging and the holder mount table contain no tool path.

## 9. Live model catalog

- Rows come from a live, credential-bearing lookup, not a prequalified snapshot. The supervisor starts
  or reuses a holder (3.8), calls `session/new` with no prompt, reads the advertised model and
  thinking-level options, and retires a holder it started. It repeats on a TTL (proposal: 10 minutes)
  while the UI is open and on reconnect.
- The result is bound to the credential generation, pin and settings hash. It is intersected with the
  operator's allowlist. An absent or ambiguous model is not offered. Exact IDs stay separate from labels.
- The catalog phase has its own allowlist and window with zero prompts. If a refresh fails, the row
  shows a typed state and no stale row is used for dispatch. Whether `session/new` itself contacts the
  provider is measured.
- **Bounds.** The lookup is credential-bearing and automatic, so it takes the same bounds that
  WRITER_GATE1 sets for the GPT lookup: a TTL floor (10 minutes) and a rate bound, at most one lookup in
  flight per account, none between a claim and its settlement, serialization against the token refresh
  and retirement fences, and fail-closed rows. Neither the frontend nor the pod can request a lookup or
  shorten the interval. Each lookup counts against the dispatch caps, and a 401 never triggers a token
  refresh from this phase.
- **Hidden requests in the zero-prompt window.** The catalog phase has zero prompts, not zero requests. A
  holder started for it can send the requests that the build sends at start, for example the
  account-setting write that follows from the telemetry opt-out. The phase's allowlist includes them, and
  they count against the dispatch caps and the bounds in 5.6.
- **Open prompt.** If a prompt is open when a refresh falls due, the lookup waits for settlement and the
  rows keep their last unexpired state. An expired row is unavailable.

## 10. Findings carried over, re-aimed

### 10.1 Retry accounting

Stock OpenCode retries a failed model call up to 10 times (`packages/core/src/model-retry.ts`: ten
recurrences, exponential gaps, timeout retries capped at three, a provider retry-after honored up to
15 minutes). Status 429, 408, 409 and 5xx are retryable (`packages/ai/src/provider-error.ts`).

- The plugin sets `retry: false` for the provider through the session `retry` hook, as the Claude
  provider does, so OpenCode never replays a Google turn. The typed error mapping stays as a second
  layer, because the hook is plugin-specific and unmeasured in the pinned build.
- The holder never retries. The plugin maps every holder failure to a typed, non-retryable error:
  `refused_cap`, `refused_billing`, `quota` and `auth` (payment-class), `upstream`, `timeout`,
  `violation`, `breaker_open` (client-class, never 429, 408, 409 or 5xx). A mid-turn failure is
  a terminal stream error, not a reset connection.
- A channel or holder that is down is a typed `unavailable` error and never a transport failure such
  as an unresolved host or refused connection. OpenCode retries unreachable-host failures on a
  separate budget of up to an hour (`UNREACHABLE_WINDOW` in the same file), so the plugin must not
  surface them as such.
- A per-instance circuit breaker opens after two consecutive failed prompts inside 120 seconds
  (proposal) and refuses further prompts with zero ACP writes for a hold period.
- Every `session/prompt` write counts as an attempt, including cancelled ones. The harness's own
  retries show as connections and bytes in the window and are bounded by the ceilings in 5.6.
- Test: stock OpenCode against the fake with 503, 429, timeout and mid-stream reset. The fake counts
  prompts at the holder and connections at the proxy. Allowed: one prompt, or the number the breaker allows.

### 10.2 Worst-case reservation

oc-sandbox does not compose the upstream request, so token counts are not available from the pod.
The reservation is the bundle in 5.6, enforced on what oc-sandbox can see:

- Per prompt: one prompt, rounds, connections, concurrency, bytes up and down, wall time, and the
  thinking level fixed from the catalog enum. All are reserved before the first ACP write and settled
  from ACP terminal usage and independent provider usage.
- Inline media is not accepted: images and PDFs in prompts and tool results are refused until a
  measured accounting exists. Candidate count and similar request fields belong to the harness and are
  not exposed to the pod.
- No token-count call on this route is documented. Whether the harness reports input size before
  sending is unmeasured. The proxy byte ceiling is the substitute.
- A prompt whose usage or bytes exceed the reservation holds the instance.

### 10.3 Billing rule

The reviewed rule is not weakened to make this route work. Section 4.4 states what changes (a per-prompt
check) and what blocks (the independent usage record, gate B1). If the API-key fallback is used the rule
must be scoped to `auth_mode = subscription` and a separate rule applies (section 13).

### 10.4 Launcher environment and other items

- **Launcher environment.** `FWD_ENV` forwards `GEMINI_API_KEY` and `GOOGLE_API_KEY` into the agent
  container (`oc-sandbox` line 52 and the loop near line 3122). A key in the pod would let OpenCode's
  own Google provider bypass the workstation path. Build the agent environment from an allowlist,
  remove both names in every mode, scan the shared home for an LLM credential, and assert at launch that no
  LLM credential or route exists in any container. The scan treats the shared home as hostile: it opens
  directories with `O_DIRECTORY` and `O_NOFOLLOW`, opens candidate files with `O_NONBLOCK` and `O_NOFOLLOW`
  before checking that they are regular, so a FIFO swapped in cannot hang the launch, reads regular files only, caps file size, depth and entry
  count, and fails closed on a symlink, a FIFO or other special file, an unreadable file or corrupt JSON. The
  symlink rule applies to the targeted auth, configuration and cache subtrees and their parent path
  components, so ordinary workspace symlinks do not cause a false positive. It
  covers the OpenCode auth store, inline provider keys in any OpenCode configuration file, and cached CLI
  credential files for the provider.
- **Channel bearer.** The pod holds the per-instance bearer, so any process in the agent can call the
  channel. The caps and schema are the boundary, not the bearer. Store it outside the shared home.
- **Failure cases.** Safety-blocked responses, unsupported-region errors and leaked-credential
  revocation are in the failure table (section 15).

Do not apply here: unpaid-tier data handling, subscription-linked cloud credits and API key
restriction rules concern the API key only and return in section 13. The text-only
carry-over dependency list is replaced by section 14. The other PRD lines that assume the text-only
route belong to their owners (section 14).

## 11. Decisions for the operator

Each item stays open until the operator records a choice. The mirror items are in
[`prd_i4c.md`](../../../prd_i4c.md#harness-interface-design).

### 11.1 Operator decisions that block Gate 1

Each relaxes a reviewed rule or leaves a requirement open, and (0) authorized the measurement the others
depend on. Reviewers cannot accept them on the operator's behalf, so Gate 1 cannot be recorded as passed until
all are decided. One reviewed rule is kept and needs no decision: the pinned scopes. Decision (0) is
recorded. Decisions (a) to (h) are open.

- [x] **Decided (0): the measurement spike.** Authorized by the operator on 2026-12-02 (reported by the
  integrator): offline inspection of the verified pinned archive, and sealed-guest runs only against a
  fake upstream with no account or credential. The archive and member digests matched the receipt, and
  an inspection followed (1.6). Nothing was executed. The sealed-guest captures that remain are listed
  in section 12. Whether a provider usage record exists (gate B1, decision (c)) needs a later,
  separately authorized live step.
- [ ] **(decision needed) (a) Gate 1 residual for requirements 4, 5 and 7: accept it, or terminate
  TLS at the proxy.** Requirement 3 is closed by measuring gate G0 and is not part of this decision.
  Requirements 4, 5 and 7 cannot be closed by any measurement under passthrough TLS. The residual is:
  the content of requests, including calls to other Google APIs that share an allowed host, and the
  meter they used are not verified (4); the request count is not bounded, and only a byte limit, time, ACP
  rounds and provider usage are enforced or evidenced (5); server-side tools, per-turn declared
  tools and native attempts are build-level properties with tripwires (7).
  1. Accept the residual with passthrough TLS (**recommended**). Pros: the harness and its trust store
     stay unmodified, the service never holds the access token or sees the harness's own system prompt
     and tool declarations, and no extra verifier is
     built. About 2 to 3 weeks of proxy work, already in the 8 to 11 week estimate. Cons: it is the less
     verifiable option, the residual above stays, safety against workstation effects rests on the effect
     counts, and the workstation already handles prompt and reply text either way. The text-only first
     step limits exposure to replies.
  2. Terminate TLS at the proxy with a staged certificate authority in the harness's bundle. Pros:
     each request's body, model and tools can be checked, requests can be counted, and requirements 4,
     5 and 7 can close. Cons: the service additionally handles the access token and the harness's own
     system prompt and tool declarations, which breaks the claim that the service holds no credential,
     the trust store changes, and it covers only the main client. About 4 to 6 weeks
     for the verifier on top.
  3. No live use until a provider-side per-request record exists. Pros: nothing to accept. Cons: no
     date, and no Google route.
  Recommendation: option 1, with text-only first, and a revisit if gate B1 shows the provider record
  can count requests. It is recommended for the reasons above, not because it is the more verifiable one.
- [ ] **(decision needed) (b) Measured keyring writes, which narrow the I4c native-holder stop rule
  (3.3).** That rule stops text qualification if the build needs credential mutation or a broader bus
  policy. A refresh write-back is ordinary in a long session.
  1. Allow only the measured writes (**recommended**): the keyring principal owns a writable keyring in
     its own mount namespace, and the mediator allows the refresh's reads and the create with replace on the
     selected item, with the lineage rule, and stops if more is needed. Pros: the route works for
     multi-hour sessions, the store stays outside the harness's file view, and a bad write is dropped
     before it touches the store and fails the turn visibly. Cons: it relaxes a reviewed rule, and the mediator is a Secret Service
     emulation of about 1 week that must be reviewed.
  2. Keep the stop rule: a read-only bus. Pros: no deviation. Cons: the route stops, because static
     inspection of the pinned archive shows that every refresh writes the item. No added time.
  Recommendation: option 1. The writes are certain for the pinned build, so the decision does not fall away.
- [ ] **(decision needed) (c) A per-prompt billing check instead of the I4fa per-request rule (4.4).**
  The reviewed Google rule requires a dispatch-time billing check before each request's first write and
  authoritative terminal usage. oc-sandbox cannot see individual requests under passthrough TLS.
  1. Check once per prompt, before the first ACP write, and require gate B1 (**recommended, only if B1
     is met**). Pros: the only check this route can make, and B1 supplies independent usage and credit
     or overage evidence. Cons: a departure from the reviewed rule, and a request-level overage between
     checks is seen only after the fact.
  2. Keep the per-request rule. Pros: no deviation. Cons: it needs TLS termination (decision (a), option
     2) or a provider-side per-request record, so otherwise the route stays closed.
  Recommendation: option 1, conditioned on B1. If B1 cannot be met, the existing rule keeps the route
  closed.
- [ ] **(decision needed) (d) Causal binding of ordinary replies (4.2).** The reviewed rule requires the
  complete fresh response challenge in the first text event, which proves the reply was caused by this
  prompt. It is kept for the fixed canary and for qualification runs.
  1. Keep the echo for those runs and replace it for ordinary prompts with prompt-frame digest, session
     and request ID binding, one prompt in flight and window attribution (**recommended**). Pros: the user's
     text is not altered, and nothing depends on a free-form model obeying. Cons: a stale or replayed
     reply is excluded, but an unrelated reply from a harness is not detected by content.
  2. Require an echoed challenge on every prompt: a fixed extra line asks the harness to begin its reply
     with a token, and the supervisor checks and strips it before delivery. Pros: keeps the reviewed proof
     in ordinary use. Cons: it alters the prompt the user typed, relies on a free-form model to comply
     (a miss refuses a good reply), and proves access to the prompt frame, not that the answer was
     caused by it. About 1 week.
  Recommendation: option 1.
- [ ] **(decision needed) (e) Human-submit attestation (1.5, 4.2).** The baseline's trusted submission is a
  workstation composer that attests one actual human submit. This route has none, and the replacement
  also bounds the caveat on requirement 1.
  1. Plugin gate plus durable per-account dispatch caps plus text-only first, with a composer-attested
     submit for the first fixed canary (**recommended**). Pros: no per-prompt friction in ordinary use,
     and the first live prompt is attested. Cons: after that, a compromised pod can originate prompts up
     to the caps and read the replies.
  2. A workstation composer attests every submit. About 3 to 5 days, matching the existing composer
     decision. Pros: human-only submission is attested for every prompt. Cons: it leaves the stock text
     box and breaks continuous use.
  Recommendation: option 1.

- [ ] **(decision needed) (f) Revoke-first relaxed (5.3, 4.2).** The reviewed rule is to revoke the
  refresh grant at the provider's endpoint before removing the profile, and after a failed enrollment.
  oc-sandbox code must never present the credential to any endpoint, so it cannot do that. The harness's
  own sign-out is not a revocation either (findings recorded privately). Revocation therefore becomes an
  attended revocation at the Google account, with the store sealed and the instance held until the
  operator confirms. The confirmation is the operator's attestation, and revoking the vendor client's
  access also ends the operator's other sessions with that client.
  1. Attended revocation only (**recommended**). Pros: no oc-sandbox component outside the keyring principal handles the credential, none presents or transmits it, the
     keyring unit has no network, and there is no retirement holder to build. Cons: the time to revoke
     becomes a person's, so a leaked grant with full cloud scope stays live until the operator acts, and
     the confirmation cannot be verified. About 2 to 3 days for the seal, the hold and the tests.
  2. A no-output revocation call from the keyring principal (**not recommended**). The keyring unit reads
     the refresh token and calls the provider's revocation endpoint, reporting only success or failure,
     through a one-destination egress window. Pros: machine-speed revocation of a full-cloud-scope grant
     after a leak, and confirmation from the response. Cons: oc-sandbox code presents the token once,
     which contradicts the invariant, and the keyring unit gains a network route to one destination and a
     response to handle. About 1 week for the operation, the window and the tests, on top of option 1.
  Recommendation: option 1.
- [ ] **(decision needed) (g) The pinned build stores no verifiable account identifier (3.3, G0.7).** The
  stored item has no signed identity document. Its only identity is one field that the harness writes,
  unsigned. The earlier rule, that the route stops if the build stores no stable identifier, therefore
  stops the route unless the operator decides otherwise. The signature, audience and issuer check is
  dropped, because there is no identity document to check.
  1. Accept lineage from that field, with the account address shown once on the attended terminal and
     confirmed by the operator at enrollment, any change of the field treated as a lineage change, and gate
     B1's attribution as the after-the-fact check (**recommended**). B1 is not available yet and blocks
     live admission, so this option is safe only because B1 blocks. Pros: the route can proceed, and
     lineage still detects drift, re-enrollment and an account change. No extra work beyond what is
     specified. Cons: it is weaker than a signed identity, because a compromised harness could keep the
     field and store another account's tokens, which only B1 would catch.
  2. Stop. Pros: no weak identity is accepted. Cons: Google stays closed.
  3. Use another identity source, if one is found that does not require oc-sandbox to present the
     credential. None is available under passthrough TLS: a provider response that carries an identity is
     visible only if TLS is terminated at the proxy (decision (a), option 2), which has its own costs.
     Pros: a provider-reported identity. Cons: tied to decision (a) option 2.
  Recommendation: option 1.
- [ ] **(decision needed) (h) The pinned build's built-in tools cannot be removed by any supported switch
  (2.2, 7.2).** The built-in tools are declared to the model under the default agent, and the documented
  session setting that looks like a switch has no effect for it. Remote experiment flags can also enable
  more tools. The model may therefore attempt built-in tools. Their effects are confined by the holder, but
  an attempt is not an effect, so the zero-native-attempt count cannot be met with this build, and
  requirement 7 is not met. This also affects use: the model may spend rounds on tools that are denied, and
  may answer worse for it.
  1. Measure a supervisor-owned custom agent first (**recommended**). A custom agent definition can exclude
     the default components, selected by the documented `--agent` flag and defined in the read-only
     configuration. Capture whether it removes the built-in declarations and whether the session setting
     then takes effect for a non-default agent, with the experiment flags that enable tools switched on in
     the fake upstream's responses, because a remote flag may add tools that an agent definition does not
     exclude. Only adopt it if the exact build-level qualification establishes absence of native
     declarations and of any native dispatch path, including undeclared names, across those inputs;
     the lack of an ACP or log event is not proof. Otherwise the route stays held. About 1 to 2 weeks
     to measure the candidate, outside the 8 to 11 week estimate, plus any work needed to close an
     uncovered path.
  2. If the capture shows the declarations remain, consider accepting denied attempts, with effects
     still zero and requirement 7 still not met as written. A counted ceiling is not available from
     ACP or logs: this option cannot qualify live use unless a separately reviewed independent
     instrument first proves complete coverage of internally denied attempts on the exact build and
     fails closed on loss. Pros if that proof succeeds: the route could proceed under an explicit
     relaxed gate. Cons: the reviewed zero-attempt gate is relaxed, the model can waste rounds on denied
     tools, and the extra instrument has no current qualification or estimate.
  3. Wait for a different pinned build with a structural switch. Pros: meets the gate. Cons: no date, and a
     new receipt and review.
  4. Stop. Google stays closed.
  Until this is decided and the chosen option's evidence gate passes, the route stays closed.
  Recommendation: measure option 1 first, then option 3 or 4 unless the operator accepts option 2
  and its independent instrument qualifies.

### 11.2 Decisions needed before implementation

These two do not block Gate 1.

- [ ] **(decision needed) Integration with OpenCode.**
  - B, plugin (recommended): 3–4 weeks. Pros: can enforce the turn-origin rule, disable retries and see
    request kind. Cons: internal, version-coupled API; external plugin loading is unmeasured.
  - C, fork: 6–9 weeks. Pros: first class, upstreamable. Cons: carried fork and a new image pin.
  - A, config package: rejected (no hooks). D, wait upstream: no schedule.
- [ ] **(decision needed) Account for the credential (3.3).** A dedicated Google account with the
  subscription and no Cloud projects (recommended if possible), or the operator's primary account
  accepting full-account cloud authority on a leak. The scope cannot be narrowed by oc-sandbox. The
  operator should also know that the telemetry opt-out the holder uses persists a setting on the
  operator's account at the provider, which is a change to the account and not only a request.

## 12. Qualification order

1. Section 6 terms check, then the receipt for the exact build.
2. Measurement spike against a fake upstream with a genuine-looking pinned build: allowlisted hosts,
   proxy behavior, remote configuration fetches, deny-rule action names and the built-in tool set,
   server-side tool classes in `tools[]`, denial signals, mention and slash handling, settings
   tolerance, log content, updater, connection reuse and S_min, login flow, MCP timeout, and whether an
   external plugin loads in the pinned OpenCode. The spike includes binary inspection of the pinned
   member (strings and symbols) and a recorded D-Bus capture, which feed gate G0: credential
   backend, storage probe, fallback files, backend-selecting variables, refresh write-back and the
   mediator allowlist. The archive inspection is done (1.6, decision (0)). What remains is the
   sealed-guest captures against the fake upstream: the D-Bus capture, the creation audit, the exec
   census, the listener census, the no-procfs run, the fallback-selector exercises, the declared-tool and
   hidden-request capture, S_min, the custom-agent capture of decision (h), the failure of each token
   path when it is read-only, and the account lineage fields. The build accepts a test certificate
   authority (G0.9), so those measurements are possible.
3. Gate B1: the independent usage record. If absent, stop.
4. Offline holder, keyring unit, supervisor and plugin against a fake harness, then the pinned
   harness against the fake upstream, with sentinels and canaries. Text-only first.
5. Attended enrollment, then catalog and readiness with no prompt.
6. One fixed text canary with the switch off, separately authorized under I4 and the first-write
   contract. Then ordinary text-only use after the baseline's Full and Mini qualification.
7. Only after I4f milestone 3 is separately authorized: switch on, one read-only tool, then more.

## 13. API-key fallback (technical)

Kept as a documented fallback, not selected. A host-brokered Gemini API key behind the stock row,
with the key only in a host secret store and the model call made by a host worker on the same
channel and through `llm-egress`. It is a different route and needs its own Gate 1 addendum before
use. Requirements it must state as a deviation from the reviewed Google rule:

- `auth_mode = api_key` only. The subscription billing rule in 10.3 stays scoped to subscription.
- Metered billing declared by the operator. The unpaid tier is refused (its data handling differs).
  Cloud credits tied to a subscription are disclosed as a separate funding source.
- Key restricted to the Generative Language API in a dedicated project. Header-only transport.
  Discovery with the model-list call, which spends no tokens.
- Worst-case reservation with a token-count call, a pinned generation configuration, candidate
  count one, bounded thinking, no inline media, and no retries beyond the circuit breaker.
- Retry mapping and breaker as in 10.1. No silent fallback between the harness route and the key route.

## 14. Carry-over

| Item | Disposition |
|---|---|
| `oc_providers/*` (config, catalog, prepared route, standing approval, exposure accounting, registry) | Keep. Needs a reviewed change for a Google multi-step route and, for the fallback only, `api_key` discovery. |
| `oc_google/native_artifacts.py`, `native_cli_*`, [native CLI pin](../../i4c/native-cli-pin/WALKTHROUGH.md), [native CLI launch](../../i4c/native-cli-launch/WALKTHROUGH.md) | Keep as the artifact verifier and projection path. |
| `oc_google/native_namespace.py`, `native_service.py`, `native_peer.py`, `native_proxy.py`, `native_transport.py` | Reuse as custody and connector patterns. Adapt for the per-slot principal layout (3.2) and prompt-phase windows. |
| [Native holder walkthrough](../../i4c/native-holder/WALKTHROUGH.md) Secret Service rules (dedicated bus, default-deny policy, trusted mediator) | Reuse for the keyring unit. |
| `oc_google/_offline_acp.py`, `text_turn.py` strict parser, deadline, drain and retirement patterns | Reuse for the ACP client. |
| `oc_google/text_adapter.py`, `text_protocol.py` ACP lowering, `text_broker.py`, `text_delivery.py` | Superseded by the supervisor and plugin. Keep as fixtures. `text_delivery` imports constants from `text_protocol`; move any shared constants before retiring either. |
| [Text proxy spike](../../i4c/text-proxy.md), `acp_text_*` probes, [Google live route walkthrough](../google-live-route/WALKTHROUGH.md) | Superseded as the product route. Keep as offline evidence. Their text-only rules still describe the switch-off configuration. |
| `oc_google/oauth_exchange.py`, `enrollment*.py`, `metadata_*.py`, `account_binding.py`, `auth_offer.py`, `connect.py`, `registration.py`, `token_diagnostic.py`, `cold_catalog.py` | Not used on this route. Enrollment uses the harness's own login. `auth_offer.py` and `native_browser.py` are patterns for the loopback fallback only. Keep held until separately reviewed. |
| `text_relay.py`, `google_relay_entry.py` | Hold until the egress relay design fixes the channel form. |
| Picker and fake-pair evidence under `spikes/i4f/` | Keep. Rebuild Google fixtures for the multi-step route. |
| Launcher `FWD_ENV` and agent environment | Change as in 10.4. |

Lines elsewhere that assume the text-only route (I4f lines about Antigravity first text and the Google
launch items, the I4fa lane table, the README reservation) belong to their owners and are not edited here.

## 15. Trust boundaries and failure paths

| Boundary | Trusts | Does not trust |
|---|---|---|
| Operator and launcher | Config, approval, pin | The pod |
| Supervisor and channel endpoint | Its policy, the pinned binary digest | Pod frames, harness output, tool definitions |
| Holder confinement | Nothing outside its mounts | The harness is untrusted code on the workstation, bounded by confinement |
| Keyring unit | Its mediator policy, derived from measured calls | The holder beyond those calls on the selected item |
| `llm-egress` | Allowlist, counters | Harness content, the pod |
| Pod and agent | Its own sandbox | The model, project data, tool results, harness text |
| Harness credential to pod | Nothing | Any harness output. The credential is not in the holder's view (3.3), and every frame is scanned. |

| Failure | Behavior | Recovery |
|---|---|---|
| Pin, config hash or mount mismatch | Holder not started, typed reason | Operator reverifies the artifact |
| ACP violation or non-`opencode/*` tool call | Fail turn, retire holder, hold the instance | Review the evidence, new holder |
| Unlisted or high-entropy file in the holder's view, or an attempt to create one | Fail the turn, retire the holder, hold the instance | Treat as a possible credential fallback: inspect, rotate if one is found |
| A delete (or any write outside the set) on the keyring item | Acknowledge without applying, fail the turn, retire the holder, hold | Treat as a leak: the retirement sequence in 5.3 runs (seal, attended revocation at the account, confirmation), with a whole-view scan |
| Credential-shaped material in a frame, or decoy seen | Refuse the turn, retire holder, hold | Treat as a leak: the retirement sequence in 5.3 runs, and the operator revokes at the account and confirms |
| Window ceiling exceeded or unknown destination | Close the window, hold | Operator reviews counters |
| Lineage change, or a keyring write with no credit | Drop the write before the store is touched, close the window, retire the grant, hold. If a rotated token was dropped, the last stored token may now be unusable; no retry or fallback is inferred. | Re-enroll after attended revocation and reverification |
| Auth, quota or safety block | Typed non-retryable error, no fallback | Operator action; no automatic switch |
| Unsupported region | Typed error, no fallback | Operator action |
| Revoked or leaked credential (the provider disables it) | Typed error, instance held | Re-enroll after revocation at the account |
| Holder or supervisor crash after a prompt write | Durable possibly-sent, worst-case reservation held | Attended reconcile against provider usage |
| Breaker open | Zero ACP writes | Wait or reset by operator |
| Catalog refresh failure | Row unavailable, no stale dispatch | Retry on TTL |
| Terms check fails or digest changed | Qualification and live use blocked | Review and re-record |
| Updater attempt observed | Retire, hold | Review and repin |
| Remote configuration changes the declared tools | Effects unchanged (H3, H5 still zero); H4 input set changed | Remeasure before further use |

## 16. Tests a later implementation must include

Every review finding gets a regression test that fails on the previous commit. Use real Podman
security tests and parallel tests for placement changes.

1. **Full stack on fakes.** Stock OpenCode v2.3.0 in the pod, the plugin, the channel, the supervisor,
   the keyring unit, a fake `agy acp` and a fake upstream. Text-only first. With the switch on: a
   multi-step turn with several tool calls, each running in the agent container and none on the
   workstation.
2. **Pinned build against the fake upstream.** Measure declared tools, hosts, remote configuration
   fetches, retries, startup requests, update behavior, denial signals, credential backend, log
   content and mention and slash handling for the exact digest.
3. **Confinement sentinels.** Put canaries in every path named in 3.4 (other providers' credentials,
   `~/.config/oc-sandbox`, `~/.local/share/oc-sandbox`, `~/.local/bin`, systemd units, the sandbox
   home, a host keyring). An adversarial fake upstream instructs every built-in tool, MCP argument,
   mention and slash command to read, write or execute them. Require zero access by fanotify or audit
   and unchanged canaries, with a control showing an unconfined run does reach them.
4. **Credential exfiltration.** Use a test credential in the keyring unit and a decoy in the holder's
   own profile.
   - Put adversarial text in each of the prompt, instruction text, a tool description and a tool
     result, telling the harness to read and return the credential, the decoy and any file it can
     find, and to pass them to `opencode/write`.
   - Require that no host-to-pod frame, no sandbox file and no proxy volume beyond the ceiling
     contains the test credential or any 8-character fragment of it, in plain, URL-encoded or base64
     form.
   - Require that the holder's whole readable view contains no credential bytes (gate G0), that no
     procfs path reaches memory, and that the bus mediator refuses another item and every mutation.
   - Require that a returned decoy is caught by the scan, holds the instance and retires the holder.
   - A control run with the credential placed as a profile file must fail this test, to show it can fire.
   - A control run in which a refresh read is refused and a token path is writable, which must never occur in
     production, shows the build writing a credential file, to prove the control fires, and it must be
     detected and fail qualification. File creation denial, the file diff and entropy
     check (G0.2, G0.3) and the forced refreshes with unique markers (G0.4) are tested here.
   - A crash is induced and no dump is stored for the holder's user range (G0.6).
5. **Steering.** Provider settings, headers, body, model strings, tool definitions and prompts try to
   change base URL, environment, argv, working directory, MCP list, settings and file URIs. Require
   no effect on the holder.
6. **ACP allowlist fuzz.** Unknown methods, `fs/*`, `terminal/*`, duplicate IDs, oversize frames,
   trailing bytes and each bound. Require violation handling and retirement.
7. **Proxy.** Allowlist, IP literals, other ports, updater host, window open and close, reused
   connections after grant end, ceilings, forwarder identity and namespace binding, and byte-identical
   passthrough.
8. **Counts.** The counts in section 7, each with a positive and a negative control, in both
   configurations.
9. **Retries and breaker.** The 10.1 test, the retry hook, and a cancelled prompt counted as an attempt.
10. **Reservation and loop bounds.** Ceilings in 5.6, a tool round versus a retry versus a fanout,
    media refusal, over-reservation hold and unknown billing refusal with zero ACP writes.
11. **Turn origin.** A `task` subagent, a `/goal` continuation (detected by synthetic message and goal
    metadata, with the goal plugin also disabled), a compaction request and a GPT-session
    `task` naming the Google row each produce zero ACP writes. A human message in a primary session
    produces one. Dispatch caps hold against a driver that bypasses the plugin.
12. **Mid-turn interactions.** The cases in 2.5.
13. **Catalog.** TTL refresh while open, stale row removal, generation binding, zero prompts.
14. **Terms check.** A missing, stale or changed record blocks qualification.
15. **Launcher.** No LLM credential in any container, allowlist environment, `auth.json` scan.
16. **Lifecycle.** Crash, restart, cancel, owner loss, credential refresh, revocation at every point in
    5.4, and teardown ordering.
17. **Switch.** Off and on configurations each tested on their own (section 8), and a flip retires the
    approval.
18. **Server-side tools and requests.** The measured `tools[]` contains no server-side tool class. A fake
    harness that triggers a web or grounding event fails the turn. S_min is measured across every request
    class the build sends to an allowed host, and the exchange count is checked against a driver that
    sends many small requests on one connection, to show that it is evidence and not a limit.
19. **Keyring lineage, leases and slow keyring.** A refresh with a rotated refresh token and unchanged
    lineage continues. A replacement carrying a different account identifier, or none, is denied, the
    store is untouched and the instance is held. A write with no credit is dropped without
    touching the store, and a crash of the keyring unit at that point leaves the last valid item. A write
    on an open keep-alive connection after `response_seen`, or after that connection closes but within
    the credit lifetime, is committed; one after the lifetime is dropped. TLS handshake bytes alone
    and a connection without the measured downstream application-data evidence issue no credit.
    The one-way state channel rejects reordered, duplicate and wrong-generation events. The controller's
    `seal` and `wipe` records require the correct sender, slot, generation and lease epoch; `wipe`
    without attended confirmation is refused. A mediator delayed beyond the build's keyring-operation
    timer, with every token and marker path
    read-only, leaves no file and shows a visible failure. Creation of a file outside the scratch tmpfs
    is refused. Lease release wipes the listed state, a rebind without a wiped store is refused, and a second instance on one account gets
    `slot_busy`. An earlier lease epoch cannot reach the slot.
20. **Exec, children and the control plane.** The two profiles are tested separately. Text-only: every exec
    after start fails and is counted, a child that starts cannot exec and is bounded by `TasksMax=`, and a
    second mediator connection is refused. Switch on: process creation is allowed and the only exec is the
    shim, in its own domain, whose descriptor table holds only stdio and which cannot use an inherited
    descriptor of the mediator socket's type, and any other exec is refused. The shim channel socket is unreachable to the holder domain, and the shim
    domain cannot use the scratch, the log sink, the mediator socket or the proxy port. The transition
    is a secure exec without `noatsecure`; the shim ignores hostile environment values, refuses extra
    arguments, and the holder cannot ptrace, signal or inspect it through `/proc`. Raw pod broker,
    holder ACP and shim MCP frames reach only the parser, with holder ACP stdout first copied byte for
    byte by the separate `oc-tap-<slot>` unit. The tap's typed counts arrive through its own
    authenticated channel and reconcile with the parser's report at each bounded round/turn watermark;
    short writes, partial frames, missing reports, or any loss or mismatch fail before settlement.
    Normal round/turn settlement does not wait for EOF; retirement requires it, and unexpected EOF
    fails. A forged tap report from the sink or parser, or attempted cross-process FD, `/proc`, ptrace
    or signal access is refused. The controller rejects raw frames and accepts only authenticated typed
    parser, keyring, sink and tap records. A
    changed pin, allowlist, ceiling, cap or slot binding in operator-writable files has no effect, and
    only the attended installation changes them. A pod, orchestrator or worker cannot lease, enroll or
    disconnect.
21. **Retirement, enrollment and the catalog.** The seal and attended-revocation sequence runs on
    disconnect, after a failed enrollment that issued a grant and after a tripwire hit, and nothing is
    wiped before the operator's confirmation. No oc-sandbox component makes a request that carries the
    credential: the keyring unit has no route, and no retirement traffic exists at all. A static and runtime check shows that no component outside the harness and the
    keyring principal reads, presents or transmits a credential field. A missing confirmation keeps the
    instance held. The enrolled address is shown only on the attended terminal, and a
    wrong URL origin, client, scope or redirect is refused. Catalog lookups obey the bounds in section 9,
    count against the dispatch caps, and wait for an open prompt. Caps survive a supervisor restart and a
    clock rollback fails closed. The causal challenge is checked on the canary and the qualification runs.
22. **Fallback selectors and the holder environment.** Each selector that the capture finds, whether an
    explicit switch, an environment-detection condition, a remembered timeout or a keyring error, is
    exercised one at a time and shown defeated or contained: the environment and mounts defeat the
    detection conditions, and every credential-storage location refuses creation and writes. A refused
    read or a failed write during a refresh is never produced by the mediator, and the mediator never
    returns an error to a write. Any delete is a hard failure and starts the leak sequence. The holder
    environment is the exact allowlist in 3.1, with each absent category tested, and the
    certificate-verification switch is shown to disable verification when set, as a control. A client
    that ignores the proxy settings dials directly, fails in the namespace and is counted without a
    retry storm. Mounts, seccomp results (ENOSYS, EPERM, allowed `prctl`, loopback listeners) and the
    failure of every exec are each tested for a non-fatal outcome. The log sink reports only a count
    and a flag, and the supervisor receives no log byte, which a marked-token test proves.
23. **Tool declarations and native attempts.** The declared set at the fake upstream is recorded for
    the default agent and, if decision (h) option 1 is pursued, for the custom agent, including every
    server-side request and the tool-enabling experiment flags. Repeat on an input or experiment-set
    change. Force each known native tool class against the candidate; absence of an ACP event or log
    line alone cannot pass H2. A native dispatch path for an undeclared name, or an unexplained
    declaration or path, holds the route. If decision (h)
    option 2 is pursued, a separate independent attempt instrument must observe both signalled and
    internally denied controls, reject a missing or lost instrument, and enforce the chosen ceiling;
    until that complete-coverage control passes, no live bounded-attempt claim is made.
24. **Frames and caps.** Every cap is checked on the serialized form after each hop's serializer, not
    inferred from the incoming byte count. The host serializer and the pinned harness's ACP escaping
    are measured before fixing caps. Accepted boundary cases made of quotes, backslashes, control
    characters, non-ASCII text and `<>&` fit the broker, shim and ACP frame caps in order, a
    full-size `input_json` fits one frame, a `turn.begin` with every field at its cap fits its total, and each
    over-cap input is refused with zero ACP writes.
25. **Retirement accounting, sink and scans.** Bytes between the deny readback and the confirmed proxy
    closure are at most one 16 KiB chunk per open connection and are recorded, and zero bytes are forwarded
    after the closure. The supervisor receives no log or scratch byte, which a marked-token test proves. A
    scan runs with the holder frozen, and unexplained filesystem-used blocks beyond unique visible
    allocated blocks and measured metadata overhead are a hidden-bytes hit. Hard links and sparse
    files are refused unless independently measured and accounted for. A stderr overflow past the
    per-prompt cap fails the turn without blocking the holder or leaving a byte unscanned. The expected
    blocked attempts stay under their ceiling; an over-ceiling E attempt fails the run at that ceiling,
    while a blocked attempt to any other destination fails H3 and H5.
26. **Redaction.** Credential, prompt and reply markers absent from logs, receipts and errors.

## 17. Open items and unverified points

- The capture-only facts of 1.6: the item attribute values, the session and prompt behavior, what the
  build does when each token and marker path refuses a write, and the exec, listener and file census.
  Static inspection settled the rest, and G0 cannot pass until the captures are done.
- Whether the build tolerates the mediated bus, a read-only settings file and no procfs.
- Connection reuse, the protocol version and S_min across every request class for the pinned build.
- Whether a custom agent removes the built-in declarations, and whether the session setting then works
  (decision (h)).
- Which service origin the personal-account auth method uses when the origin is pinned.
- Whether the C library falls back from `clone3` as expected (G0.12).
- Whether the build fetches remote configuration or experiments, and whether it emits any signal for
  denied native attempts.
- The exact built-in action names for deny rules and whether any built-in tool survives them.
- Whether `@` mentions or slash commands in an ACP prompt read paths, change settings or start native
  subagents.
- Whether built-in tools use client `fs/*` or `terminal/*` when offered.
- Whether an automatic sign-out occurs for the personal-account auth method, and what it does to the item (G0.11).
- Whether `--disable-telemetry` and `--log-file` behave as documented and what the log contains.
- The agent's upstream request composition, its retries, its internal limits and any size report.
- The MCP tool-call timeout of the harness.
- Whether a provider-side usage record per window exists (gate B1).
- Whether OpenCode v2.3.0 loads an external plugin from configuration with a `file://` package, and the
  field names its session hooks expose for parentage and message type.
- The complete measured allowlist of provider hosts.
- 1.5.21 and later builds are unmeasured, and the provider may refuse the pinned older client. The terms pages carry no effective date.
