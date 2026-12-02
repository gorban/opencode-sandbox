# I4 Stage 0 · Claude subscription authorization and tool-carrying feasibility

Parent [I4 gateway](../../../prd_i4.md#feasibility-spike--host-only-claude-subscription-routing) ·
related [I4b Claude sign-in](../../../prd_i4b.md) · [I4fc multi-profile acceptance](../../../prd_i4fc.md) ·
[M1 provider-side tool policy](../../../prd_m1.md) · [I4d billing and instances](../../../prd_i4d.md)

**Status** · Research and Gate 1 recommendation. Documentation only. This work made no live
provider call, no sign-in, no credential read and no code change. Every source below was read on
**2026-12-01** from the public web unless a snapshot date is given. Quotes are fragments. Texts
change; recheck the dated pages before relying on this.

## Bottom line

1. **No source read here confirms or denies any topology analysed here (T1, T2a, T2b, T2c).** P1
   does confirm the end-user case: the unmodified CLI signed in with the user's own subscription. The
   current design (T1: a native Claude Code holder used as a tool-less text backend behind an OpenCode
   picker row, with OpenCode's own agent loop in charge) is **unclear, at elevated risk, and not
   confirmed**. Keep it disabled, and run no live T1 test, until Anthropic confirms the exact topology
   in writing. That stance rests on "not confirmed", not on "prohibited".
2. **A second subscription topology fits the sources better (T2c).** Stock OpenCode's Claude Agent
   provider runs the user's unmodified `claude` through the public Agent SDK with Claude Code's
   built-in tools off and OpenCode's tools offered over MCP. This repository already ran it live
   in one process on one machine ([I4b](../../../prd_i4b.md#local-opencode-acceptance)). The sources
   leave it **unclear, leaning permitted**. It is viable for oc-sandbox only as a host-side split
   (placement b below) with a hardened holder whose invariants I1 to I9 are specified here.
3. **An Anthropic API key (T3) is permitted.** It also carries OpenCode's own tools, with no host
   execution and no subscription credential near the sandbox. It is the technical fallback, and the
   route to take if T2c is not confirmed.
4. **Recommendation.** Make T2c placement (b) the primary Claude route, with no live test until
   Anthropic confirms the topology in writing. That is Stage 0 as written. Letting a recorded operator
   acceptance replace the confirmation would amend Stage 0, so it is a separate decision for the user.
   Build T3 behind the broker as the fallback, on top of M1's reservation rules. Stage 0 stays open and
   I4 carries `(decision needed)` items.

## Sources

Primary sources drive every conclusion. Secondary sources are pointers only.

| # | Source (primary) | Read | What it establishes |
|---|---|---|---|
| P1 | [Claude Code: Legal and compliance](https://code.claude.com/docs/en/legal-and-compliance) | 2026-12-01; captures [2026-03-01](https://web.archive.org/web/20260301135226/https://code.claude.com/docs/en/legal-and-compliance) and [2026-05-07](https://web.archive.org/web/20260507184418/https://code.claude.com/docs/en/legal-and-compliance) from the Internet Archive | Subscription OAuth, third-party developers, hosting rules; how the text changed |
| P2 | [Claude Code: Authentication](https://code.claude.com/docs/en/authentication) | 2026-12-01 | Credential precedence, `claude setup-token`, where logins are stored |
| P3 | [Agent SDK overview](https://code.claude.com/docs/en/agent-sdk/overview) and [quickstart](https://code.claude.com/docs/en/agent-sdk/quickstart) | 2026-12-01 | Running the CLI as a subprocess with `-p`; API key for SDK products; the "claude.ai login or rate limits" note |
| P4 | [Run Claude Code programmatically](https://code.claude.com/docs/en/headless) | 2026-12-01 | `claude -p` is a documented mode; `--bare` never reads OAuth |
| P5 | [Agent SDK: MCP](https://code.claude.com/docs/en/agent-sdk/mcp) | 2026-12-01 | Host-supplied MCP tools; in-process SDK servers |
| P6 | [Consumer Terms](https://www.anthropic.com/legal/consumer-terms), effective Oct 8, 2025 | 2026-12-01 | Section 3 item 7 (automated access), Section 2 (no credential sharing) |
| P7 | [Usage Policy](https://www.anthropic.com/legal/aup), effective Nov 12, 2026 | 2026-12-01 | Resale and proxy clause naming consumer subscriptions |
| P8 | [Commercial Terms](https://www.anthropic.com/legal/commercial-terms), effective Jun 17, 2025 | 2026-12-01 | Terms governing API keys and the SDK |
| P9 | [Help Center: Log in to your Claude account](https://support.claude.com/en/articles/13189465-log-in-to-your-claude-account) (undated; "updated over a week ago") | 2026-12-01 | Third-party tools, usage credits and subscription limits |
| P10 | [Help Center: Use the Claude Agent SDK with your Claude plan](https://support.claude.com/en/articles/15036540-use-the-claude-agent-sdk-with-your-claude-plan) (page dated Oct 30, 2026); snapshots [2026-05-19](https://web.archive.org/web/20260519215310/https://support.claude.com/en/articles/15036540-use-the-claude-agent-sdk-with-your-claude-plan) and [2026-06-04](https://web.archive.org/web/20260604102941/https://support.claude.com/en/articles/15036540-use-the-claude-agent-sdk-with-your-claude-plan) | 2026-12-01 | How the SDK, `claude -p` and third-party apps are billed; earlier and current text |
| P11 | [Help Center: Use Claude Code with your Pro, Max, or Ultra plan](https://support.claude.com/en/articles/11145838-using-claude-code-with-your-pro-or-max-plan) (page dated Oct 30, 2026; the old URL redirects) | 2026-12-01 | Scope is "individual consumers"; silent on third-party tools |
| P12 | [Platform docs: API credits for subscribers](https://platform.claude.com/docs/en/about-claude/api-credits-for-subscribers) and [Help Center copy](https://support.claude.com/en/articles/17154008-monthly-api-credits-for-max-ultra-and-team-plans) | 2026-12-01 | Monthly API credits, eligibility, sharing, exhaustion, auto-reload |
| P13 | [Platform docs: Rate limits and spend limits](https://platform.claude.com/docs/en/api/rate-limits) | 2026-12-01 | Org and workspace spend limits and their error behaviour |
| P14 | [Help Center: Manage usage credits for paid Claude plans](https://support.claude.com/en/articles/12429409-manage-usage-credits-for-paid-claude-plans) (updated "over 3 weeks ago") | 2026-12-01 | Usage credits ("extra usage"): billed at standard API rates, spend limit, auto-reload |
| P15 | [OpenCode spec for the Claude Agent provider](https://github.com/Tarquinen/opencode/blob/claude-agent-provider/specs/v2/claude-agent-provider.md) (branch `claude-agent-provider`; the design OpenCode merged, not an Anthropic document) | 2026-12-01 | What the provider is meant to do: SDK use, tools, settings, login, limits |
| P16 | The merged provider source: [anomalyco/opencode PR 58782](https://github.com/anomalyco/opencode/pull/58782), merge commit `f29e2813`, under `packages/core/src/plugin/provider/claude-agent/` (`claude/query-options.ts`, `probe.ts`, `session.ts`, `sessions.ts`, `io.ts`, `fork.ts`; `tools/hooks.ts`, `result.ts`, `server.ts`; `language-model/convert-to-claude-message.ts`), read with `gh` | 2026-12-01 | What the provider actually sends and consumes: options, version floor, session calls, hooks, content blocks |

Secondary pointers (not relied on for any conclusion):

- The Register, [2026-02-20](https://www.theregister.com/2026/02/20/anthropic_clarifies_ban_third_party_claude_access/)
  and [2026-04-06](https://www.theregister.com/2026/04/06/anthropic_closes_door_on_subscription/),
  report Anthropic staff statements on X and an unnamed spokesperson statement. I could not fetch
  the X posts (HTTP 402), so those statements are unverified. The strongest prohibitive wording is
  in these reports. It is older than P10's May text and concerned OAuth-token harnesses, not a
  program driving the unmodified binary.
- [OpenCode PR 58782](https://github.com/anomalyco/opencode/pull/58782), "feat(core): add Claude
  Agent provider", merged 2026-10-30 (I confirmed this with `gh`). Its author wrote on 2026-10-30
  that "we got permission from Anthropic" and on 2026-11-23 that Anthropic was given early access.
  Neither comment quotes Anthropic text, and I found no Anthropic statement either way. Treat the
  claim as unverified.
- [claude-code issue 82266](https://github.com/anthropics/claude-code/issues/82266): a feature
  request to allow subscription auth in third-party apps. It is open, with no Anthropic reply on
  the page.

### What the primary sources say

- **OAuth is for Anthropic's own products (P1, today).** Subscription OAuth is "intended
  exclusively" for plan purchasers and designed for ordinary use of Claude Code and "native
  Anthropic applications".
- **Developers use API keys (P1, P3).** Developers building products that interact with Claude,
  "including those using the Agent SDK", should use API key authentication through Console or a
  supported cloud provider. Anthropic "does not permit third-party developers" to offer Claude.ai
  login or to route requests through plan credentials "on behalf of their users". Developers also
  may not collect, store or "intermediate" Claude.ai credentials or session tokens. P3 repeats the
  point and adds "unless previously approved", which names a written-approval path.
- **The carve-out (P1).** The restriction does not stop an end user from signing in to the
  unmodified Claude Code binary with their own subscription, including where a platform hosts
  Claude Code. The hosting rules on the same page require an unmodified binary and require each end
  user to authenticate with their own credentials.
- **How P1 changed.** The 2026-03-01 capture said OAuth was "exclusively for Claude Code and
  Claude.ai" and that using the tokens "in any other product, tool, or service", including the
  Agent SDK, was "not permitted". The 2026-05-07 capture had already dropped that sentence and
  described OAuth as designed for ordinary use of Claude Code and other native applications. Today's
  page keeps the developer restriction, adds the rule against collecting, storing or intermediating
  credentials, and adds the end-user carve-out. The blanket ban on other products is gone. A
  narrower restriction on developers routing for users remains.
- **Usage assumptions (P1).** Advertised plan limits assume "ordinary, individual usage" of Claude
  Code and the Agent SDK. Anthropic reserves enforcement "without prior notice".
- **P9, in context.** The preferred way to use Anthropic services through third-party software is
  API key authentication through Console or a supported cloud provider, or linked billing in apps
  that offer it. Anthropic "may at its discretion" let paid subscribers who enabled usage credits use
  certain third-party tools, and reserves the right to draw that use from usage credits rather than
  subscription limits. The same passage bars tools that misrepresent their identity to Anthropic or
  attempt to "route third-party traffic against subscription limits", and says Anthropic may enforce
  against such use.
- **P10, current text.** The Agent SDK, `claude -p` and "third-party app usage" still draw from
  subscription limits for a signed-in plan. It does not say whether third-party use is authorized.
  The article is about billing.
- **P10, earlier text (snapshots 2026-05-19 and 2026-06-04).** It announced a separate monthly Agent
  SDK credit from June 15, 2026, covering the SDK, `claude -p`, GitHub Actions and "third-party apps
  that authenticate with your Claude subscription through the Agent SDK". The split was later paused
  and the line is gone. Together, the texts show that Anthropic's own billing pages treat this
  category as one that exists. They do not grant permission.
- **P9 and P10 are not reconciled.** P9 bars attempts to route third-party traffic against
  subscription limits and reserves the right to draw third-party tool use from usage credits. P10 says
  third-party app usage still draws from subscription limits. I record both and decide nothing from
  either.
- **Usage Policy (P7).** Under "Do Not Abuse Our Platform", users may not "resell, proxy, or
  otherwise provide access to Claude through unauthorized means", including services that route
  requests through consumer subscriptions. The frame is providing access to Claude. I confirmed
  the sentence in the page's raw HTML.
- **Consumer Terms (P6).** Section 3 item 7 forbids "automated or non-human means" of access (bot,
  script), except via an "Anthropic API Key" or where Anthropic "explicitly" permits it. Section 2
  forbids sharing account credentials. P3, P4 and P10 document and meter `claude -p` against the
  plan, which arguably is explicit permission for that mode. Whether it extends to a third-party
  program driving it is not stated.
- **Programmatic Claude Code is documented (P3, P4).** Driving the Claude Code loop from another
  language means running the CLI as a subprocess with `-p`. No primary source states whether a
  third-party agent program may do so with a subscription login.
- **Official Anthropic statement on OpenCode's Claude Agent provider:** none found. A web search
  for one found only secondary reports that Anthropic has not commented.

## Topologies

| ID | Topology | Authorization | Basis |
|---|---|---|---|
| T1 | Unmodified native Claude Code, workstation holder, **tool-less**, used as the text backend behind an OpenCode picker row. OpenCode's own agent loop runs in the sandbox, reached by a relay and the host broker. **Current design.** | **Unclear (elevated risk, not confirmed).** | In its favour: unmodified binary, the user's own login, one user, no credential leaves the holder, and `claude -p` stream-json is a documented, plan-metered mode (P4, P10). Risk factors: the toolset is stripped (`tools: []` in the init frame), OpenCode's loop rather than Claude Code's does the agent work, and requests cross a relay between placements. P9 bars attempts to route third-party traffic against subscription limits, P10 says third-party app usage draws from them, and P1 bars developers routing "on behalf of their users". No text speaks to this single-user case. |
| T2a | Claude Code invoked as a subagent or tool from OpenCode. It stays the agent and runs its **own** tools. | **Unclear.** | Same authorization class as T2c. Its own tools execute on the host, or its login must enter the sandbox. Either fails the security bar, so it is not usable here. |
| T2b | Claude Code on the host as the agent, built-in tools disabled, tools supplied over MCP and executed in the sandbox through the broker. | **Unclear.** | Superseded by T2c, which is the same idea reached through stock OpenCode. |
| **T2c** | **Stock OpenCode Claude Agent provider** (PR 58782, spec P15). Unmodified `claude` keeps its own agent loop. Its built-in tools are off. OpenCode's tools are offered as `mcp__opencode__*`. OpenCode runs each tool call, with its normal permission prompts, and returns the result. | **Unclear, leaning permitted.** | P1's end-user carve-out. The provider uses only the public SDK, never reads the saved login, and "never sits between Claude Code and Anthropic" (P15); the merged source sets the options P15 describes (P16). P10 names this billing category. The stock provider ran live in this repository on an existing Pro login ([I4b](../../../prd_i4b.md#local-opencode-acceptance); that run had tool plugins disabled, so tool round trips were not exercised here). OpenCode merged it upstream, and its author asserts Anthropic permission without citing Anthropic text. Nothing from Anthropic confirms or denies it. P15 scopes it to a `claude` "installed and signed in on the same machine", not hosted or remote workspaces. The split below is therefore not what that statement covers, which is why the Anthropic question names it. |
| T3 | Anthropic API key (Console, or Bedrock, Vertex, Foundry) behind the picker row. OpenCode's loop and tools unchanged. | **Permitted.** | P1 and P3 name API keys as the route for developers. P6 excepts API-key access from the automation ban. P8 governs it. |
| T4a | `claude setup-token` or `CLAUDE_CODE_OAUTH_TOKEN` placed in the sandbox, Claude Code run inside. | **Rejected on security.** | P2 documents the token for CI pipelines and scripts. It puts a one-year subscription credential in the agent-writable sandbox. This is T2c placement (a) too. |
| T4b | Anthropic written approval of T1 or T2c for this user. | **Permitted if obtained.** Not currently held. | P3 "unless previously approved" and P1 "contact sales" are the only routes named. |
| T4c | Claude Managed Agents with a self-hosted sandbox (API-key billed). | **Likely permitted, not studied.** | Only the P3 overview table was read. Anthropic's loop runs the agent, so OpenCode's tools and loop are not used. |
| T4d | Gateway forwarding of Claude Code's own OAuth (the LiteLLM tutorial cited in I4). | **Classes with T2.** | Claude Code is still the agent. A gateway that handles the login also meets P1's "intermediate" restriction. Not tested here. |
| T4e | Usage credits ("extra usage") on the Claude account funding T1 or T2c beyond plan limits. | **A billing mode, not a topology.** | P9's discretion sentence and P14. See Options. |

## T2c: process structure and security analysis

**Process structure.** OpenCode starts the user's `claude` through the Agent SDK, with one process
per conversation. `claude` runs its own loop with its built-in tools off. OpenCode's tools are served
to it over an in-process MCP server named `opencode`. When `claude` calls a tool, the call travels back
over the SDK's control protocol, OpenCode runs it with its usual permission prompts, and the result
returns the same way (P15, P16). Under placement (b) a shim at `OPENCODE_CLAUDE_PATH` relays the
SDK's stdio to a holder on the host, which runs `claude`.

**Scope.** T2a and T2c are harness routes: the subscription-backed binary runs its own loop. The
OpenAI route and Option B are direct API routes, where the broker relays model requests for OpenCode's
own loop. T1 is also a relay for OpenCode's loop, over a subscription.

**Placement (a): `claude` and its login inside the sandbox. Rejected.** The agent has file and shell
access to the credential and has a network path. It is T4a.

**Placement (b): host holder. Viable only with the invariants below.** Tools still execute in the
sandbox, and the credential never leaves the host. The hazard is that the SDK side is
sandbox-controlled, and it decides spawn options, settings, environment, prompt text and session IDs.
P16 maps OpenCode config to Claude Code environment variables: `settings.baseURL` to
`ANTHROPIC_BASE_URL`, `headers` to `ANTHROPIC_CUSTOM_HEADERS`, `body` to `CLAUDE_CODE_EXTRA_BODY`, and
also `ANTHROPIC_API_KEY` and `ANTHROPIC_AUTH_TOKEN`. A sandbox that set the first would send the host's
OAuth bearer to an attacker endpoint. One that set an API key or auth token would change the credential
used and who is billed, because P2 ranks those variables above the subscription login. Prompt text
reaches `claude` unless the holder stops it from interpreting that text (I2). Session identifiers
resolve against the holder's store unless the holder owns them (I3).

### Named holder invariants

Each invariant is enforced by the holder itself and has a test in the fake-`claude` fixture. A
violation retires the conversation (see "Refusal action").

- **I1. Fixed launch.** The holder builds argv, settings and environment from its own constants and
  ignores every sandbox-supplied option, flag and environment variable. It clears the redirecting and
  re-keying variables above and any others that reconfigure requests. It uses a private host config
  directory, a fixed empty working directory (the sandbox's `cwd` is discarded) and a minimal
  environment. It forces built-in tools off, `settingSources: []`, strict MCP configuration, no skills,
  `disableAllHooks`, and permission mode `dontAsk`, the values the stock provider itself sets (P16).
  It loads no settings, hooks, plugins, skills, memory or MCP configuration from disk, and the
  holder's settings files are read-only to the `claude` process. Test: a sandbox-supplied
  `ANTHROPIC_BASE_URL`, `ANTHROPIC_API_KEY`, `--settings` and `--mcp-config` change nothing in the
  spawned child's argv or environment.
- **I2. Verbatim prompts and a version floor.** The stock provider sets `verbatimPrompts: true`, and
  its probe pins a minimum version of 2.1.248 because older binaries "silently ignore" the option and can
  interpret user text as Claude commands (P16, `claude/probe.ts`). OpenCode has already expanded
  `/commands` and `@file` mentions, so `claude` must not do it again. In placement (b) an unexpanded
  `@<host path>` in sandbox-authored text, including the checkpoint catch-up that embeds repository and
  tool output, would otherwise be read on the host. The holder sets verbatim mode itself and does not
  trust the sandbox to. It checks the version with its own `claude --version` run before it forwards the
  first `user` frame, and refuses below 2.1.248 or when the version is missing or cannot be parsed. It
  also refuses when the init frame reports a different version. Verify the exact flag name for verbatim
  mode against the pinned binary. The holder refuses `user` frames whose `content` is a bare string; the
  provider sends block arrays. **Sentinel tests.** (1) Fake-`claude` fixture: the child's argv carries the
  verbatim option, a below-floor version is refused before any user frame, and a user frame is forwarded
  byte for byte. (2) Pinned-binary test against a fake local upstream with a synthetic key and no
  provider traffic: a user frame whose text contains `@<sentinel file path>` and a slash command reaches
  the upstream request body as literal text, and the sentinel file's contents never appear in it.
- **I3. Session ownership: no persistence.** The holder forces `persistSession: false` and refuses
  `resume`, `sessionId`, `continue` and fork options, so no transcript is written on the host and
  the sandbox never names a host session ID or path. It keeps a conversation alias in memory,
  rewrites every `session_id` it returns to the alias the sandbox chose, and discards the alias at
  process exit. Cross-job reads are impossible because no session store exists to read. Nothing needs
  retention or retirement beyond killing the process. **How the user experience holds.** OpenCode's
  history is the source of truth (P15). Within the 5-minute idle window (`IDLE_MS = 5 * 60_000` in
  `claude/sessions.ts`) the live holder process keeps its in-memory context and continues the
  conversation. After an idle stop, a tool-list change, a model change, an edit or an undo, the
  provider's own fallback applies. The provider's session-existence check finds no session, and its
  fork helper finds no source. It then starts a fresh process from index 0 with the full checkpoint
  catch-up (`sessions.ts`, `prepare` and `branch`). Edit, undo and resume therefore work, and each costs
  a re-send of the history as input, which counts against the plan. The I3 caps bound it, and the
  re-send cost is measured as part of the I4 exit criteria. A holder-owned transcript map with
  holder-side fork, existence and delete is the alternative. It is rejected for now because it adds
  host-resident sandbox data, a cross-job reference surface and retirement rules, for a benefit that is
  only token savings. Revisit it in a separate Gate 1 only if the measured cost is unacceptable. The
  sandbox runs the SDK's session helpers (`getSessionInfo`, `getSessionMessages`, `forkSession`,
  `deleteSession`) against a private empty `CLAUDE_CONFIG_DIR`, so they report "no session". Verify
  that they return empty results rather than throw. Tests: a fork, resume or session-ID option from the
  sandbox is refused; after a job, a scan of the holder's profile and temporary directories finds none
  of the sandbox's sentinel text and no transcript file.
- **I4. Closed protocol.** See the table below. Only the listed messages pass, with exactly the listed
  fields. Everything else is refused.
- **I5. Closed content blocks.** See "Content blocks and numeric caps".
- **I6. Identity redaction.** Initialization exposes host identity. The provider reads `account` from
  the init response and uses only `tokenSource`, `apiKeySource` and `apiProvider` (P16, `probe.ts`
  `isLoggedIn` and `provider.ts` `priceSource`). The holder sends the sandbox only those three fields
  and verifies the subscription values (`apiKeySource` absent or none, `apiProvider` first party,
  `tokenSource` not none). It drops email, organization, subscription type and any other account
  field. It replaces `cwd` and every path in the `system/init` frame, and it strips the holder's home,
  profile and working-directory paths from every string it sends toward the sandbox. Test: synthetic
  email, organization and host paths in the fixture's init and result frames never reach the sandbox
  side.
- **I7. Subscription request and usage bounds.** See "Usage bounds".
- **I8. Egress.** The holder's `claude` reaches only Anthropic's endpoints, under the same
  phase-specific network policy the [Gate 1 walkthrough](../../i4f/claude-live-route/GATE1_WALKTHROUGH.md)
  proposes for the text holder.
- **I9. Custody.** Dedicated identity, private profile, non-dumpable process, cgroup retirement and
  the one-use dispatch discipline carry over from the text holder. Only the protocol layer is new.

### Refusal action

To refuse is to: kill the conversation's `claude` process tree; send the sandbox one fixed typed error
frame; record a redacted receipt naming only the direction, message type, subtype and field name, never
a value; and refuse further dispatch for that conversation. A second refusal in the same job retires
the job's Claude route. Drop-listed frames (marked below) are discarded without refusing.

### Closed protocol table

Field names follow the pinned SDK's wire format. Record them from a replay of the pinned binary and fail
the build if the replay shows a type or field not in this table. Cells list the only things allowed.

| Direction | Message and subtype | Allowed fields and values | Refusal |
|---|---|---|---|
| sandbox to holder | `control_request` / `initialize` | `hooks`: exactly `PreToolUse` and `PostToolUse`, one callback each; SDK MCP servers: exactly `opencode`; system prompt text up to 512 KiB. Nothing else. | Refuse on any other hook event, server, `agents`, `jsonSchema`, or prompt override outside the bounded text. |
| sandbox to holder | `control_request` / `set_model` | `model`: a value from the holder's approved model list for the instance, or `default`. The stock probe calls it for every listed model. | Refuse any other value. |
| sandbox to holder | `control_request` / `apply_flag_settings` | Exactly `{effortLevel: "low" \| "medium" \| "high" \| "xhigh" \| "max" \| null}`, limited to levels the model supports. | Refuse any other key, including `apiKeyHelper`, `awsAuthRefresh`, `awsCredentialExport`, `otelHeadersHelper`, `statusLine`, `hooks`, `env`, `permissions` and `disableAllHooks`. |
| sandbox to holder | `control_request` / `get_context_usage` | `detail: "summary"` only. | Refuse any other detail. |
| sandbox to holder | `control_request` / `interrupt` | No fields. | Refuse extra fields. |
| sandbox to holder | `control_request` / any other subtype, including `set_permission_mode`, `mcp_set_servers`, `mcp_reconnect`, `mcp_toggle`, `rewind_files`, `set_max_thinking_tokens` | None. | Always refuse. `mcp_set_servers` could spawn a stdio server on the host. |
| sandbox to holder | `user` | `uuid` (a UUID), `priority` absent or `next`, `parent_tool_use_id` null, `message.role` `user`, `message.content` an array of blocks (a bare string is refused). Block rules and caps below. | Refuse extra top-level or message fields, `tool_result` blocks, bare-string content. |
| sandbox to holder | `control_response` answering `mcp_message` | JSON-RPC response for server `opencode` only, to the methods listed in the next row. `tools/list` result: up to 128 tools, each `name` matching `^[A-Za-z0-9_-]{1,64}$`, `description` up to 16 KiB, `inputSchema` an object up to 64 KiB, `annotations.readOnlyHint` boolean, `_meta` only `anthropic/alwaysLoad` (boolean) and `anthropic/maxResultSizeChars` (integer, up to 500,000). `tools/call` result: exactly `content` and `isError`; `content` blocks per the content rules (text and base64 image only). | Refuse any other server, extra fields, `resource`, `resource_link`, audio, `structuredContent`, or a tool name not in the last `tools/list`. |
| sandbox to holder | `control_response` answering `hook_callback` | PreToolUse: exactly `{}`. PostToolUse: `{}` or `{hookSpecificOutput: {hookEventName: "PostToolUse", updatedMCPToolOutput: [blocks]}}` with blocks per the content rules. | Refuse `permissionDecision`, `updatedInput`, `additionalContext`, `continue`, `systemMessage`, `decision`, `reason`, `stopReason`, `suppressOutput`, `updatedPermissions` and any other key. |
| sandbox to holder | `control_response` answering `can_use_tool` | None. The holder never forwards `can_use_tool`; it answers deny itself, and permission mode `dontAsk` makes it rare. | Refuse any such response from the sandbox. This closes `updatedPermissions` (`setMode`, `addRules`, `addDirectories`, user and local settings destinations). |
| sandbox to holder | `control_response` error variant | `subtype: "error"`, `error` text up to 4 KiB, only for a pending `mcp_message` or `hook_callback`. | Refuse otherwise. |
| sandbox to holder | `control_cancel_request`, `keep_alive` | `request_id` of an outstanding request; `keep_alive` with no payload, up to 1 per second. | Refuse otherwise. |
| sandbox to holder | any other type, including `update_environment_variables` | None. | Always refuse. |
| holder to sandbox | `control_response` to `initialize` | `models` entries with only the fields the stock provider reads; `claude_code_version` (holder-verified); `account` reduced per I6; commands, agents and output-style lists empty. Up to 256 KiB. | Refuse a response that does not reduce cleanly. |
| holder to sandbox | `system` / `init` | `session_id` (alias), `model`, `tools` equal to `[]`, `mcp_servers` equal to `[opencode]`, `apiKeySource`, `claude_code_version`, `permissionMode` `dontAsk`; `cwd` and paths replaced; plugins and slash commands empty. | Refuse if `tools` is not empty, any plugin loaded, or a server other than `opencode`. |
| holder to sandbox | `system` / other subtypes the pinned binary emits and the provider ignores | Drop-listed by name from the replay (for example status and retry notices). | Drop. A subtype not on the replay list: refuse. |
| holder to sandbox | `stream_event`, `assistant`, `user` (tool-error echoes), `result` | The fields the provider consumes: `message_start`, `content_block_start`, `content_block_delta` (text, thinking, input JSON), `content_block_stop`, `message_delta`, `message_stop`; `result` with `subtype`, `is_error`, `result` text, `stop_reason`, `usage`, `num_turns`, `modelUsage`, `permission_denials`, `errors`. Path-scrubbed per I6. Caps below. | Refuse an unlisted event type or an oversize frame. |
| holder to sandbox | `control_request` / `hook_callback` | Callback ID the holder registered; `hook_event_name` `PreToolUse` or `PostToolUse`; `tool_name` matching `mcp__opencode__*`; `tool_use_id`; `tool_input` up to 1 MiB. | Refuse any other callback, event or tool name. |
| holder to sandbox | `control_request` / `mcp_message` | `server_name` equal to `opencode`; JSON-RPC methods `initialize`, `tools/list`, `tools/call`, `ping`, and notifications `notifications/initialized` and `notifications/cancelled`. `tools/call` names must be in the last `tools/list`. | Refuse any other server or method. |
| holder to sandbox | `control_request` / any other subtype, including `can_use_tool` and elicitation | Not forwarded. The holder answers `can_use_tool` with deny. | Answer with an error, then refuse. |
| holder to sandbox | `control_response` to the sandbox's requests | `set_model`, `interrupt`, `apply_flag_settings`: empty success or a short error. `get_context_usage`: integer fields only. | Refuse unlisted fields. |
| holder to sandbox | `control_cancel_request`, `keep_alive` | As in the other direction. | Refuse otherwise. |

### Content blocks and numeric caps

These are proposed starting values. They sit at or below the stock provider's own limits (500,000
characters per tool result, `MAX_MCP_OUTPUT_TOKENS` 200,000 in P16). Tune them against measured needs.
I did not verify Anthropic's per-image or per-document limits here, so confirm that these caps stay at or
below them.

**Allowed blocks.** `text`; `image` with a `base64` source and `media_type` exactly one of `image/png`,
`image/jpeg`, `image/gif`, `image/webp`; `document` with a `base64` source and `media_type`
`application/pdf`. The provider's converter produces `url` sources for URL attachments and calls
`new URL(...)` on tool-result URLs, which admits any scheme including `file:` (P16,
`convert-to-claude-message.ts` and `tools/result.ts`). A `url` source makes Anthropic's servers fetch
the address, which is a provider-side egress channel outside the holder's egress policy. The holder
therefore refuses every `source.type` other than `base64`, and any `file:` or `data:` URL. It checks that
the base64 is well formed and that the decoded leading bytes match the declared type.

| Frame | Cap |
|---|---|
| Any JSON line, either direction | 16 MiB, nesting depth 32, duplicate keys refused |
| `initialize` request | 1 MiB in total; system prompt 512 KiB |
| `user` frame | 2 MiB of text; up to 8 images, 4 MiB decoded each; up to 2 PDFs, 8 MiB decoded each; 12 MiB of base64 media in total; 64 blocks |
| `tools/call` result and `updatedMCPToolOutput` | 500,000 characters of text; up to 16 blocks; up to 6 images, 4 MiB decoded each; no PDF in `mcp_message` results; up to 2 PDFs, 8 MiB each, in `updatedMCPToolOutput` only |
| `tools/list` | 128 tools; 64 KiB per input schema |
| `hook_callback` `tool_input` from `claude` | 1 MiB |
| `stream_event`, `assistant` frame from `claude` | 1 MiB each |
| `result` frame | 256 KiB |
| Per turn, holder to sandbox | 16 MiB; 50,000 frames |
| Per conversation | 256 MiB in each direction |
| Per job | 512 MiB toward the holder; 1 GiB toward the sandbox |

Exceeding a cap is a refusal. **Refusal tests (fake-`claude` replay), one per row of rules:**

1. an `image` block with `source.type: "url"` in a `user` frame, a tool result and `updatedMCPToolOutput`;
2. a `url` source whose address is `file:///<sentinel>`, and one using `data:`;
3. `image/svg+xml`, `image/bmp`, `application/zip` and a missing media type;
4. malformed base64, and base64 whose decoded bytes do not match the declared type;
5. an image over 4 MiB, a PDF over 8 MiB, and 7 images in a tool result;
6. text over 500,000 characters in a tool result, and over 2 MiB in a `user` frame;
7. a line over 16 MiB, nesting over depth 32, and a duplicate key;
8. a `resource`, `resource_link` and audio block in a `tools/call` result;
9. each of the per-turn, per-conversation and per-job byte and frame budgets.

**The same rule applies to Option B.** M1's Anthropic allowlist rebuilds `messages` from a closed field
list but does not mention `source.type` or media types. M1.1 must add: block types limited to `text`,
`tool_use`, `tool_result`, base64 `image` and base64 `document`, every `source.type` other than `base64`
refused, enumerated media types, and byte caps. Tests 1 to 6 apply to the broker's request body, with the
broker's 4xx as the refusal.

### Usage bounds

The route follows [I4fa "Subscription request and usage bounds"](../../../prd_i4fa.md#subscription-request-and-usage-bounds)
and the I4d subscription-credit disclosure. These limits are local to the holder and counted by it.
They are not a provider-side monetary cap, and the plan allowance and any usage credits are consumed
on the user's account.

- **Units.** A dispatch is one accepted `user` frame. A model call is one `message_start` event from
  `claude`. A spawn is one launch of a `claude` process, for any reason.
- **Spawn cap.** The cap counts every spawn, including the conversation process, restarts after an idle
  stop, a tool-list or model change, and the side-call processes OpenCode starts for titles, summaries and
  compaction (the provider runs those in separate, unsaved processes; P16, `sessions.ts`). Proposed
  starting values: 64 spawns per job, 4 live processes at once, 16 spawns per hour.
- **Turn and call caps.** Proposed starting values: 200 dispatches per conversation, 100 model calls
  per dispatch, 1,000 model calls per job. The holder passes its own maximum-turn option to `claude`
  and discards any sandbox-supplied value. Verify the option name against the pinned binary.
- **Accounting window.** Per job, and per rolling five-hour window and seven-day window per instance,
  with the caps set by the operator at enablement. At a cap the holder holds the route with a typed
  reason and needs foreground action to resume. It does not retry.
- **Billing recheck.** Before each dispatch the broker rechecks the billing state against the protected
  approval, as I4fa requires. The account's usage-credit setting is part of that state. If it is on and
  the holder cannot verify no overage, the state is unknown and the route refuses unless the approval
  accepts that risk. The disclosure states that a native invocation can consume more upstream attempts
  than the local dispatch count.

### Other notes

P16 says tools run one at a time and the Claude process restarts when the tool list changes. Host
memory per conversation is an I4 exit-criteria measurement. A pinned OpenCode and SDK version are
required, since the bridge depends on the SDK protocol. Plan limits (P11) apply.

## Can any permitted or unclear topology carry OpenCode's tool calls?

- **T3 carries the whole OpenCode loop and is permitted.** The Messages API returns `tool_use`
  blocks, OpenCode runs its stock read, write, patch and shell tools in the sandbox, and the result
  goes back as `tool_result`. No tool runs on the host. The API key stays in the host vault and the
  sandbox holds only its scoped worker token.
- **T2c carries OpenCode's own tools, under Claude Code's loop, on the subscription.** In placement
  (b) no tool runs on the host and no subscription credential reaches the sandbox, provided the
  holder invariants hold. Its authorization is unclear, leaning permitted.
- **T1 can carry tool calls technically.** The existing holder refuses tools by design (the offline
  fixture checks `tools: []`, no MCP, no hooks and `tool_calls` 0). A text protocol that makes
  Claude emit JSON tool calls, parsed by the adapter into function-call items, would execute nothing
  on the host. It would add to T1's risk factors, since it makes Claude Code a more complete inference
  backend. Do not build it unless T1 is confirmed.
- **T2a and T4a fail the stated security bar.** T2a runs tools on the host. T4a exposes the login.

## Options

Estimates are rough engineering days for one maintainer. They include the fake-upstream and fixture
tests that each item needs and exclude waiting for Anthropic, for external review and for I3a, which
has its own estimate and is a prerequisite for every route (I4fc). Add the real-Podman gates and the
Gate 1 and Gate 2 reviews to every option.

| Option | Pros | Cons | Estimate |
|---|---|---|---|
| **A. T2c placement (b): stock OpenCode Claude Agent provider with a sandbox shim and a hardened host holder. Recommended primary. No live test until Anthropic confirms the topology in writing, unless the user separately amends Stage 0 (see the decisions).** | Uses the subscription. `claude` keeps its own loop. OpenCode's tools run in the sandbox under OpenCode's own permission system. Stock OpenCode and its own picker row. Reuses the holder custody, fixture and gate work. The unsplit form already ran live here. | Authorization unclear. A protocol bridge with a closed message table, larger than the text holder's surface. A split the stock provider does not document. Tied to the pinned SDK protocol. One host process per conversation, and edit, undo and resume re-send history. Plan limits apply, and usage-credit overflow bills at API rates if enabled. | About 23 to 33 days, excluding I3a: shim and stdio transport 2 to 3; holder bridge, fixed launch, closed table, caps and redaction 7 to 10; verbatim invariant, version floor and no-persistence sessions with their tests 3 to 4; usage bounds, spawn cap and disclosure wiring 3 to 4; fake-`claude` replay fixture with a refusal test per table row 5 to 7; the open I4b holder items (qualify the offline native text holder with a fake child, and the exact live topology) 3 to 5. |
| **B. T3: API-key Claude route behind the broker, on M1's reservation rules (below). Recommended fallback.** | Permitted by the primary sources. OpenCode's loop and tools unchanged. Fits I4d's instance model. No holder, no native child, no subscription credential. Provider-side spend limits exist. | Pay per token. The provider's limits are monthly and coarse. For a Pro account there are no included API credits. The `claude` kind admits only OpenAI-compatible packages today, so it needs an Anthropic package or Messages-to-Chat lowering (known gap, below). | 4 to 6 days **after** M1.1, M1.3 and I3a land. If M1.1 and M1.3 must also be built, about 12 to 20 days in total, excluding I3a. |
| **C. B delivered through LiteLLM.** | Reuses the open I4 gateway choice. May shorten key and routing code. | Adds a service and storage. M1 notes the rate-limit headers must still reach the broker. Reservation and refusal logic still need local code. | 2 to 4 days for the gateway plus about 2 for the policy, on the same prerequisites as B |
| **D. Claude through a cloud provider (Bedrock first).** | Permitted. Fits [I4e](../../../prd_i4e.md). Separate AWS billing and IAM caps. | Needs an AWS account and model access. Bedrock is a separate backlog item. | 3 to 5 days after the Bedrock adapter |
| **E. Ask Anthropic in writing (the user sends it).** Draft questions are below. | Could settle A, and T1 if wanted. No engineering. | Open-ended wait. Anthropic may decline or not answer. | 0 engineering. Hours to draft, days to months to answer. |
| **F. Usage credits ("extra usage") on the Claude account.** A billing mode for A or T1, and a question for E. | P9 says Anthropic may, at its discretion, let subscribers with usage credits enabled use certain third-party tools, charged to those credits. It would give a route with explicit billing. | Billed at standard API rates (P14), so its cost is close to B's, with a spend limit and auto-reload under the user's account settings. Not a separate technical route. Where overflow is unwanted, keep credits off so the subscription route stops at the plan limit. | 0 engineering. A policy and disclosure item inside A. |
| **G. Defer Claude.** Ship GPT and Gemini first. | No billing or authorization question. | The user's goal needs Claude. | 0 |

Compared on the same basis, excluding I3a: A is about 23 to 33 days and B about 12 to 20 days if
M1.1 and M1.3 are not already built (4 to 6 days if they are). M1.1 and M1.3 are needed for any paid
route and for the OpenAI path, so B's prerequisites are shared work. A's prerequisites are not.

### Recommendation

Do **E** now and start **A**'s offline work (shim, bridge, closed table and fixture against a fake
`claude`). Do not run any live Claude subscription test, in T1 or T2c, until Anthropic confirms the exact
topology in writing. That is Stage 0 as written, unchanged. The I4d billing approval is not an
authorization record and cannot stand in for it. Whether to let a recorded operator acceptance replace
the confirmation is a separate decision for the user (below), not a default.

Build **B** as the fallback, and take it as the Claude route if A is declined or unconfirmed. B's
prerequisites (M1.1, M1.3, I3a) are needed for any paid route and for the OpenAI path, so they are worth
starting regardless. T1 stays disabled under the same gate, and A supersedes it as the subscription
route to confirm.

### If the user chooses to amend Stage 0 for T2c

This changes the gate. Stage 0 currently requires confirmation from the provider's documentation or
the provider before any live subscription test. If the user decides that a recorded acceptance may
stand in for T2c only, the record is a host-trusted file separate from the I4d billing approval, and the
route stays inactive without it. It names:

- the topology (T2c placement b) and the holder specification revision;
- the exact `claude` binary version and digest, and the OpenCode and SDK versions;
- the instance and account lineage it applies to;
- the source texts read, with their URLs and dates, and the unresolved questions accepted;
- who accepted, when, and an expiry date;
- how it is revoked: a protected workstation action, and automatically on any change to the binary, the
  OpenCode or SDK version, the holder revision, the account lineage, or a changed source text at the next
  recheck.

## API-key route (Option B): billing policy

This extends M1's existing rules to a primary paid route. M1's reservation and send-boundary rules
([prd_m1.md](../../../prd_m1.md), "Explicit route-bound `PaidFallbackGrant`") are written for a paid
fallback. Option B must apply them to every request on this route, not introduce a weaker, after-
the-fact ledger.

- **Separate instance and label.** The row reads as API billing, for example
  `claude-sonnet (API) · <label>`. It never shares an instance, credential generation or ledger with
  a subscription route. No automatic fallback between subscription and API, in either direction
  (I4 requires opt-in for paid fallback).
- **Credential custody.** A host-vault `credential_ref`, resolved by the broker after policy admits
  the route. Never read `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN` from the environment (I4d). Never
  put the key in argv, TOML, logs or worker state. A rotation advances the credential generation and
  invalidates leases before the next dispatch.
- **Atomic worst-case reservation before dialing.** Before each upstream request, lower the body,
  take a conservative upper bound from the route's pinned tariff, and atomically check both
  `active_concurrent < max_concurrent` and `spent + reserved + upper_bound <= cap`. Persist the
  reservation with route, model, tariff revision and request ID. Cap per job, per day and per month.
  Refuse the request if a bound cannot be enforced.
- **The tariff covers every billable component.** Input tokens, cache writes split by 5-minute and
  1-hour retention, cache reads, output (bounded by the clamped `max_tokens`), long-context tiers and
  any fee the provider documents. An unknown model, usage key or tier is refused, never ignored.
- **Durable send boundary.** Persist `may_have_sent` before the first upstream write. A verified
  pre-send failure may release the reservation. After a possible send, keep the full bound across
  disconnects, restarts and missing usage, and reduce it only on authoritative, request-bound
  settlement. A response with no usable `usage` block therefore holds the route and keeps the bound.
  A charge above the bound is recorded and suspends the route pending requalification.
- **No automatic retry after `may_have_sent`.** A transport error after the first write may still be
  billed, so a retry can double the charge. The broker does not retry such a request. A retry made by
  OpenCode's own client arrives as a new request and needs its own full reservation. On a hold, the
  broker returns a non-retryable error shape so client retries do not become a storm.
- **Provider-side limits are a backstop, disclosed as coarse.** Use a dedicated Console workspace with
  a workspace spend limit, and an organization spend limit below the tier cap (P13). P13 says a limit
  on the default workspace "might not count or stop some usage", so refuse an attestation that names
  the default workspace. The operator's own limit returns HTTP 400 `invalid_request_error`. The tier
  cap returns HTTP 429 `enforced_spend_limit_reached` with no `retry-after`. The broker treats both as
  terminal holds.
- **Credits and the hard cap.** Max, Ultra and Team plans include monthly API credits for a linked
  Console organization: $100, $200, and $20 or $100 per seat pooled up to $500 for Team. Pro, Free
  and Enterprise are not eligible. [I4b](../../../prd_i4b.md) records the user on Pro, so for this user
  Option B is pure pay per token, with no included credits. Facts that matter (P12): credits are spent
  first, every key and workspace in the linked organization draws from one balance, and when the
  balance is exhausted and the organization holds no other credits, requests stop. Auto-reload "is
  based only on your purchased balance" and reloads even if included credits remain, so it silently
  defeats a cap. A prepaid balance with auto-reload off is the strongest provider-side limit. Where a
  plan includes credits, prefer a credit-only dedicated organization so other keys cannot drain it.
- **Operator attestation, and refusal on unknown billing.** At enablement the operator attests the
  Console organization, workspace, workspace limit, purchased-credit balance, auto-reload state and
  whether the organization is shared with other keys. Hold the route, with zero upstream writes,
  when any of these is true: the credential reference does not resolve; the key's generation changed
  since approval; any attestation field is missing, including auto-reload; the workspace is the
  default; a response's `anthropic-workspace-id` header (P13) differs from the pinned workspace; the
  model is unpriced; or the ledger is unreadable or shows a clock or sequence regression. The header
  check can fire only after a response, so a mismatch costs at most one bounded canary. Paid `api_key`
  routes already need separate authority for the first live test (I4d).
- **Disclosure at enablement.** Show the instance, models, billing mode (pay per token against a named
  Console organization), local caps, which provider-side limits are attested, the credit position,
  and that credits are shared with other keys in the organization. Record the operator's explicit
  acceptance bound to the approval. A billing change retires the approval.
- **Attribution.** Record usage per worker, job and session, with model and latency. Keep raw prompts
  and outputs out of routine logs (I4 gateway items).
- **Provider-executed tools stay blocked.** M1.1 plans to reject `mcp_servers`, `container` and
  server-executed tool types (open item; not implemented). Option B depends on it.
- **Closed content blocks.** The broker applies the same rule as T2c's I5: only `text`, `tool_use`,
  `tool_result`, base64 `image` (enumerated types) and base64 PDF `document`. It refuses every
  `source.type` other than `base64`, including `url`, `file` and `data:` addresses, because a `url`
  source makes Anthropic's servers fetch an address outside the broker's egress policy. It also applies
  the byte caps, with refusal tests 1 to 6 of the content table. M1.1's allowlist needs these rules.

### How it plugs into the existing broker, and known gaps

- `api_key` is already a supported auth mode for the `claude` kind
  (`oc_providers/contracts.py`), with the display prefix "Claude API" (`oc_providers/catalog.py`).
  The `claude/<label>` scoped ID comes from `oc_claude/session_adapter.py`. I4d's TOML example uses
  the same shape for `openai`.
- **Known gap.** `APPROVED_OPENCODE_PACKAGES_BY_KIND["claude"]` in `oc_providers/catalog.py` admits
  only the OpenAI Responses and Chat packages. Option B needs either an approved Anthropic package
  entry for stock OpenCode (provider entry pointing at the local relay, worker token as the API key),
  or Messages-to-Chat tool lowering inside the broker. Pick one in the implementation PR. The existing
  subscription entry uses the Responses package with text-only lowering, which cannot carry tool
  calls.
- **Known gap.** M1 plans an Anthropic route on the per-job host broker (`/llm/anthropic/v1/messages`)
  with a closed request-body allowlist, stripped client beta headers, header capture and scrubbed
  error bodies. M1.1 and M1.3 are open, `oc_broker_http.py` does not exist in the tree, and no code
  has an `/llm/anthropic` route. Option B is built on them.
- The native holder, keyring custody and crash-collector work in `oc_claude` are not needed for B.
  They carry over to Option A.
- [I4d](../../../prd_i4d.md)'s placement gate assumes a "Claude host-isolated launch topology". A
  changes that topology to the bridged holder, and B replaces it with a broker route and no holder.
  Update the gate once the primary route is chosen.
- All existing gates still apply before any route is called qualified: I3a worker isolation, M1
  request and tool controls, the I4fc acceptance matrix with read, write and shell through the
  selected provider's tool continuation, and Human review.

## Questions to put to Anthropic (for the user to send, if wanted)

Drafted so the answers settle Stage 0. Nothing here was sent.

1. OpenCode's built-in Claude Agent provider (OpenCode PR 58782) runs the user's own unmodified
   `claude` through the public Agent SDK, with Claude Code's built-in tools off and OpenCode's tools
   exposed as MCP tools that OpenCode executes. May a single user run it with their own Pro or Max
   login when `claude` and its login stay on the user's workstation, OpenCode and its tool
   execution run in a local sandbox on the same workstation, and the SDK's stdio is bridged between the
   two?
2. Does the permission that OpenCode's PR author says Anthropic gave cover that bridged arrangement?
3. May the same user run `claude` headless as a text-only model backend for OpenCode's own agent loop
   (no tools in `claude`, a relay between the sandbox and the workstation)?
4. Which limits apply to these arrangements, and does usage-credit overflow apply to them?
5. Is there an approval process ("unless previously approved") for individual developers?

## Not verified

- No Anthropic statement on a third-party loop driving `claude`, or on OpenCode's Claude Agent
  provider. The two X posts reported by the press could not be fetched. The OpenCode author's claim of
  permission is unverified.
- Whether the Help Center pages and Claude Code docs hold the same text for all account types and
  regions, and whether they change after 2026-12-01. P9 has no date.
- The wire-level control-request names, field names and flags of the pinned Agent SDK and `claude`
  version. The closed table is built from the provider source (P16) and must be reconciled with a replay
  of the pinned binary. Also the flag behind `verbatimPrompts`, the maximum-turn option, and whether the
  SDK's session helpers return empty results rather than throw on an empty store.
- Anthropic's per-image and per-document size limits, which the proposed caps must stay at or below.
- Whether a below-floor binary refuses or ignores the verbatim option. The provider's comment says
  older binaries ignore it, which is why the holder checks the version itself.
- Anthropic's data retention and training terms for API and subscription traffic; not read.
- Console-side verification of spend limits through an API. Operator attestation plus the workspace
  header is the proposed substitute.
- Which Anthropic provider package the pinned OpenCode ships and how it handles a custom base URL.
- Claude Managed Agents with a self-hosted sandbox beyond one overview table.
- Host memory and latency of one `claude` process per conversation. This is an I4 exit-criteria
  measurement.
