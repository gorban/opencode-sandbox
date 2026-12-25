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
   leave the tools-on form **unclear, leaning permitted**. The text-only first run (profile `off`)
   shares two of T1's risk factors and is in T1's class, so a confirmation must name the profile. It is
   viable for oc-sandbox only as a host-side split (placement b below) with a hardened holder whose
   invariants I1 to I12 are specified here.
3. **An Anthropic API key (T3) is permitted.** It also carries OpenCode's own tools, with no host
   execution and no subscription credential near the sandbox. It is the technical fallback, and the
   route to take if T2c is not confirmed.
4. **Recommendation.** Make T2c placement (b) the primary Claude route, with no live test until
   Anthropic confirms the topology in writing. That is Stage 0 as written. Letting a recorded operator
   acceptance replace the confirmation would amend Stage 0, so it is a separate decision for the user.
   The first qualification of T2c runs text-only, with OpenCode's tools off, behind one explicit switch
   for a later, separately authorized tools step (I4f milestone 3). Build T3 behind the broker as the
   fallback, on top of M1's reservation rules. Both routes carry the launch preconditions below. Stage 0
   stays open and I4 carries `(decision needed)` items.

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
| P17 | [Claude Code: Environment variables](https://code.claude.com/docs/en/env-vars) | 2026-12-01 | Names and meaning of `DISABLE_AUTOUPDATER`, `DISABLE_UPDATES`, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`, `DISABLE_TELEMETRY`, `DISABLE_ERROR_REPORTING`, `CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY` and the provider's isolation variables |
| P18 | [Claude Code: Cross-session messaging](https://code.claude.com/docs/en/cross-session-messaging) | 2026-12-01 | The per-session inbox socket, its `claude -p` behaviour, `crossSessionInbound`, and the deny rules for `SendMessage` and `ListAgents` |
| P19 | [Claude Code: Managed settings](https://code.claude.com/docs/en/managed-settings) | 2026-12-01 | Managed settings rank above the `--settings` flag and every other source; the Linux file is `/etc/claude-code/managed-settings.json`; default `first-wins` between managed sources |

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
| **T2c** (tools on) | **Stock OpenCode Claude Agent provider** (PR 58782, spec P15). Unmodified `claude` keeps its own agent loop. Its built-in tools are off. OpenCode's tools are offered as `mcp__opencode__*`. OpenCode runs each tool call, with its normal permission prompts, and returns the result. | **Unclear, leaning permitted.** | P1's end-user carve-out. The provider uses only the public SDK, never reads the saved login, and "never sits between Claude Code and Anthropic" (P15); the merged source sets the options P15 describes (P16). P10 names this billing category. The stock provider ran live in this repository on an existing Pro login ([I4b](../../../prd_i4b.md#local-opencode-acceptance); that run had tool plugins disabled, so tool round trips were not exercised here). OpenCode merged it upstream, and its author asserts Anthropic permission without citing Anthropic text. Nothing from Anthropic confirms or denies it. P15 scopes it to a `claude` "installed and signed in on the same machine", not hosted or remote workspaces. The split below is therefore not what that statement covers, which is why the Anthropic question names it. |
| T2c-off | **The first live qualification of T2c: profile `off`**, the same stock provider and unmodified `claude`, with OpenCode's tools off, an empty init tool list, and a relay between placements (see "Text-only profile and the tools switch"). | **Unclear (elevated risk, not confirmed), the same class as T1.** | It shares two of T1's three risk factors: the stripped toolset and the relay across placements. The tools-on reading of T2c, `claude` keeping its loop with OpenCode's tools offered, does not describe what runs first. A confirmation of T2c with tools on therefore does not cover this run. The confirmation, and any recorded acceptance, must name the profile. |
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

- **I1. Fixed launch.** The holder builds argv, settings and environment from its own constants. It
  treats every SDK-supplied spawn argument, option and environment variable as one of three kinds, named
  in "Launch inputs the holder honours": honoured and validated; expected with the value the replay
  recorded, then replaced by the holder's own constant (any other value is tampering, refused and
  counted); or refused. Anything not named in the first two kinds is refused. It clears the redirecting and
  re-keying variables above and any others that reconfigure requests. It uses a private host config
  directory, an empty working directory (see I10), the environment constants below and nothing else. It
  forces built-in tools off, `settingSources: []`, strict MCP configuration, no skills,
  `disableAllHooks`, and permission mode `dontAsk`, the values the stock provider itself sets (P16). A
  fixed managed-settings file, provided by a read-only, host-controlled directory mounted over `/etc/claude-code` inside the
  process's namespace and containing only `managed-settings.json`, so host drop-ins under
  `managed-settings.d/` and a host `managed-mcp.json` (both P19) are not visible, holds `crossSessionInbound: "refuse"`, `permissions.deny` of `SendMessage` and
  `ListAgents`, `disableAllHooks`, `disableRemoteControl: true`, `channelsEnabled: false` and
  `forceLoginMethod: "claudeai"` (which backs the I6 check on the login method). The reference says
  `channelsEnabled: false` is the same as unset, so for channels the file also relies on the strict launch
  (no plugins, fixed argv); see paths 12 and 13. Managed settings rank above the `--settings` flag and every other
  file source (P19), so nothing the sandbox or the SDK sets at flag level can undo them. They turn off the
  peer-messaging inbox (path 11 below). It
  loads no settings, hooks, plugins, skills, memory or MCP configuration from disk, and the holder's
  settings files are read-only to the `claude` process. Test: a sandbox-supplied `ANTHROPIC_BASE_URL`,
  `ANTHROPIC_API_KEY`, a tampered `settings` value and an added `mcpServers` entry are each refused and
  counted, and none reaches the spawned child's argv or environment.
- **I1a. Environment constants.** The holder's environment is a closed list. The first group is the
  provider's own isolation set (`ISOLATION_ENV` in `claude/query-options.ts`, P16), which the holder must
  reproduce because it builds its environment from scratch. The second group keeps the binary from
  contacting destinations the egress policy (I8) blocks and from changing itself. Variable names in the
  second group are from the Claude Code environment-variable reference (P17). Each variable has one fixture
  assertion that the child's environment holds exactly this value.

  | Variable | Value | Why |
  |---|---|---|
  | `ENABLE_TOOL_SEARCH` | `false` | Without it, every `opencode` tool is hidden until searched for (P16 comment) |
  | `CLAUDE_CODE_DISABLE_ADVISOR_TOOL` | `1` | The advisor tool makes extra model calls on the plan |
  | `DISABLE_AUTO_COMPACT` | `1` | OpenCode compacts instead |
  | `CLAUDE_CODE_DISABLE_AUTO_MEMORY` | `1` | No notes written under the profile |
  | `CLAUDE_CODE_DISABLE_CLAUDE_MDS` | `1` | No CLAUDE.md files loaded |
  | `CLAUDE_CODE_ENABLE_AWAY_SUMMARY` | `0` | No recap calls |
  | `MAX_MCP_OUTPUT_TOKENS` | `200000` | The provider's value; OpenCode truncates first |
  | `CLAUDE_CODE_SIMPLE`, `CLAUDE_CODE_EFFORT_LEVEL`, `MCP_TOOL_TIMEOUT` | unset | The first would skip the subscription login, the second would override effort, the third would cap tool calls (P16) |
  | `DISABLE_AUTOUPDATER` | `1` | No background updates (P17) |
  | `DISABLE_UPDATES` | `1` | Stricter: blocks manual `claude update` and `claude install` as well (P17) |
  | `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` | `1` | Covers auto-updates, telemetry, error reporting, feedback and release-note fetches (P17) |
  | `DISABLE_TELEMETRY` | `1` | Opt out of telemetry; the reference says it also disables feature-flag fetching (P17) |
  | `DISABLE_ERROR_REPORTING` | `1` | Opt out of error reporting (P17) |
  | `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB` | `1` | Strips credentials from the environment of any subprocess `claude` starts; the reference says this "reduces what a prompt injection attack can read". The replay records every `execve` of the child and asserts the exact expected set, so this is a second layer should any other process ever appear (P17) |
  | `CLAUDE_CODE_SKIP_PROMPT_HISTORY` | `1` | Skips writing prompt history and session transcripts to disk. `persistSession: false` may not cover prompt history in the shared config directory (P17) |
  | `CLAUDE_CODE_DISABLE_FILE_CHECKPOINTING` | `1` | No file checkpoints written (P17) |
  | `CLAUDE_CODE_DISABLE_FILE_MENTIONS` | `1` | Second layer under verbatim mode: stops `@` mention expansion (P17) |
  | `CLAUDE_CODE_DISABLE_GIT_INSTRUCTIONS` | `1` | Removes the git status snapshot, which would otherwise make `claude` run `git` in the working directory (P17) |
  | `DISABLE_LOGIN_COMMAND`, `DISABLE_LOGOUT_COMMAND`, `DISABLE_EXTRA_USAGE_COMMAND`, `DISABLE_INSTALL_GITHUB_APP_COMMAND` | `1` | Hide the commands that change the login, buy extra usage or install an app, in case verbatim mode ever regresses (P17) |
  | `CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY` | `1` | No session-quality survey traffic (P17) |
  | `CLAUDE_CODE_DISABLE_CRON` | `1` | Turns off session-scoped scheduled tasks: `/loop` and `CronCreate` become unavailable and scheduled tasks stop firing (P17) |
  | `CLAUDE_CONFIG_DIR`, `HOME` | holder private paths | One profile, no other files |
  | `PATH` | the pinned tree's directory only | Nothing else to execute |
  | `TMPDIR`, `XDG_RUNTIME_DIR` | private per-process directories inside the namespace | The socket's default location depends on the runtime directory (path 11) |
  | `LANG` | `C.UTF-8` | Fixed locale |
  | `CLAUDE_CODE_MAX_OUTPUT_TOKENS` | from the validated launch input, or unset | See the launch-inputs table |
  | `ANTHROPIC_*`, `CLAUDE_CODE_USE_*`, proxy and certificate variables | unset | Redirect or re-key the host login |

  `CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST` (ignores endpoint and authentication variables from settings
  files, P17) is a candidate. Adopt it only if the replay shows the SDK's model selection still works with
  it set. Disabling feature-flag fetching can change what the binary does, so the replay is taken with
  these constants set. Whatever traffic remains is the allowlist for I8, taken from the replay and the egress
  policy's deny log, not guessed.
- **I2. Verbatim prompts and an exact binary pin.** The stock provider sets `verbatimPrompts: true`, and
  its probe pins a minimum version of 2.1.248 because older binaries "silently ignore" the option and can
  interpret user text as Claude commands (P16, `claude/probe.ts`). OpenCode has already expanded
  `/commands` and `@file` mentions, so `claude` must not do it again. In placement (b) an unexpanded
  `@<host path>` in sandbox-authored text, including the checkpoint catch-up that embeds repository and
  tool output, would otherwise be read on the host. The holder sets verbatim mode itself and does not
  trust the sandbox to. **Exact pin.** The closed table, its field names and its drop list are recorded
  from a replay of one binary. Claude Code updates itself by default, and a newer build can add
  variables, flags and init or account shapes that the replay never saw. Before **every** spawn the
  holder therefore verifies the digest of the **whole installed tree** the binary runs from (the
  executable and every file it loads, not the executable alone), and that its own `claude --version` equals
  the replayed version, under the native-executable provenance rules in
  [I4d](../../../prd_i4d.md#native-executable-settings). It executes exactly the file that was hashed: it
  opens the executable, hashes that open descriptor and executes through the same descriptor, or runs
  from a read-only mount whose contents were hashed after mounting, so there is no gap between check and
  use. The updater is disabled (I1a). **Feature-flag state is part of the pin.** The enrolment login runs
  the same binary in the same configuration directory, and any flag values it caches there are read by
  every later process. Enrolment therefore runs with the I1a constants, and at every spawn the holder
  asserts that the flag state in the configuration directory is empty or equals the replayed set. A
  mismatch refuses the spawn. A different digest or version refuses the spawn, and any change of pin
  returns to replay reconciliation. The 2.1.248 floor remains a sanity check beneath the pin, not the
  rule. The holder also refuses when the init frame reports a different version. Verify the exact flag
  name for verbatim mode against the pinned binary. The holder refuses `user` frames whose `content` is a
  bare string; the provider sends block arrays. **Sentinel tests.** (1) Fake-`claude` fixture: the child's
  argv carries the verbatim option, a digest or version mismatch is refused before any user frame, and a
  user frame reaches the child as the holder's own serialization of the parsed text, equal to the sent text when
  both are decoded (I4). (2) Pinned-binary test against a fake local upstream with a
  synthetic key and no provider traffic: a user frame whose text contains `@<sentinel file path>` and a
  slash command reaches the upstream request body as literal text, and the sentinel file's contents never
  appear in it.
- **I3. Session ownership: no persistence.** The holder forces `persistSession: false` and refuses
  `resume`, `continue` and fork options, so no transcript is written on the host and the sandbox never
  names a host session ID or path. The provider sets `sessionId` to a fresh random UUID for every new,
  non-resumed process (`query-options.ts`), so the holder accepts `sessionId` as a UUID-validated alias
  only. It never passes that value to `claude`, which gets the holder's own random ID. The holder keeps
  the alias in memory, rewrites every `session_id` it returns to that alias, and discards it at process
  exit. No transcript is written (`persistSession: false`, `CLAUDE_CODE_SKIP_PROMPT_HISTORY`), but the
  configuration directory is shared by every conversation and job of the instance (see "Shared
  configuration directory"), so protection against cross-job reads does not come from a missing store. It
  comes from the absence of any read primitive (the credential table), from each process's own mount
  namespace (I10), and from the post-run scan below. Nothing needs retention or retirement beyond
  killing the process. **How the user experience holds.** OpenCode's history is the
  source of truth (P15). Within the 5-minute idle window (`IDLE_MS = 5 * 60_000` in `claude/sessions.ts`)
  the live holder process keeps its in-memory context and continues the conversation. After an idle stop,
  a tool-list change, a model change, an edit or an undo, the provider's own fallback applies. The
  provider's session-existence check finds no session, and its fork helper finds no source. It then
  starts a fresh process from index 0 with the full checkpoint catch-up (`sessions.ts`, `prepare` and
  `branch`). Edit, undo and resume therefore work, and each costs a re-send of the history as input,
  which counts against the plan. The caps bound it, and the re-send cost is measured as part of the I4
  exit criteria. A holder-owned transcript map with holder-side fork, existence and delete is the
  alternative. It is rejected for now because it adds host-resident sandbox data, a cross-job reference
  surface and retirement rules, for a benefit that is only token savings. Revisit it in a separate Gate 1
  only if the measured cost is unacceptable. The sandbox runs the SDK's session helpers
  (`getSessionInfo`, `getSessionMessages`, `forkSession`, `deleteSession`) against a private empty
  `CLAUDE_CONFIG_DIR`, so they report "no session". Verify that they return empty results rather than
  throw. Tests: a resume, continue or fork option from the sandbox is refused; a `sessionId` that is not a
  UUID is refused, and a valid one is never found in the child's argv; after a run, a scan of every file
  in the configuration directory except `.credentials.json` and the fixed settings file, and of the
  private temporary directory, finds none of the sandbox's sentinel text and no transcript file.
- **I4. Closed protocol.** See the table below. Only the listed messages pass, with exactly the listed
  fields. Everything else is refused. The holder forwards only bytes it serializes itself from its
  parsed, allowlisted tree, never the original bytes, so a field that the holder's parser and
  `claude`'s parser read differently cannot ride along unchecked. It refuses invalid UTF-8, lone
  surrogates, duplicate keys, a byte order mark, comments and trailing commas, and numbers outside a stated
  range (integers within plus or minus 2^53, no `NaN`, no infinity). **Parser-differential test.** A
  corpus of frames that common JSON parsers read differently (duplicate keys with different values, huge
  and fractional numbers, `-0`, escaped and lone surrogates, a byte order mark, comments, NUL bytes, deep
  nesting, key case variants) is sent through the holder. Either the holder refuses the frame, or the bytes
  that reach the child equal the holder's own serialization of its parsed tree, and the child's reading of
  them equals the holder's.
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
- **I8. Egress.** The holder's `claude` reaches only Anthropic's endpoints, under the phase-specific
  network policy the [Gate 1 walkthrough](../../i4f/claude-live-route/GATE1_WALKTHROUGH.md) proposes for
  the text holder. That policy is a Gate 1 proposal, not a deployed production policy. Implementing it
  for the T2c holder, with the allowlist taken from the replay (I1a), is part of Option A's estimate.
- **I9. Custody.** Dedicated identity, private profile, non-dumpable process, cgroup retirement and
  the one-use dispatch discipline carry over from the text holder. Only the protocol layer is new.
- **I10. Channel binding and working directory.** The shim-to-holder channel is bound to the job's lease
  and the instance, with one channel per conversation under the one-use dispatch discipline, so a sandbox
  cannot address another job's holder or conversation. The holder runs `claude` in its own mount
  namespace with an empty, read-only directory mounted at the job's workspace path, so Claude Code's
  environment section shows the path the tools actually use. **The path is derived on the host** from where
  the launcher mounted the workspace in the container. It is never taken from the sandbox. A `cwd` in
  the spawn request must equal it; any other value is tampering, refused and counted (launch-inputs
  table), and the child always gets the derived path. The derived path is validated: absolute,
  normalised, at most 256 bytes, no `..` component, not `/`, and not equal to, an ancestor of, or inside
  **any** holder mount (the binary tree, the configuration directory, the private temporary and runtime
  directories, the managed-settings file). The check runs in both directions, because an empty read-only
  mount over a holder path would hide the credential, the binary or the socket directory, and one inside
  it would change what the process that was replayed actually sees. Paths under `/proc`, `/sys`, `/dev`,
  `/etc`, `/usr`, `/bin`, `/sbin`, `/tmp`, `/run`, `/var`, `/lib`, `/lib64`, `/opt`, `/srv`, `/mnt`, `/boot`,
  `/home` and `/root` are also refused. The blocklist is a second layer. The first is an allowlist: the
  derived path must lie under the launcher's workspace root (today `/sandbox`, the sandbox-home mount named
  in AGENTS.md; the exact root is confirmed from the launcher at the implementation Gate 1), so `/bin` and
  `/sbin`, which can be symlinks into `/usr` on a merged-`/usr` host, are never reached by a path that
  looks harmless.
  A path that fails validation refuses the spawn. The path string is added to the post-run sentinels,
  because `claude` keys per-project state by path in the shared configuration directory. Tests: the child's
  working directory is empty and equals the derived path; a sandbox-reported `cwd` other than the derived
  path is refused, counted and never reaches the child; paths equal to, above and inside each holder mount are refused; paths under each refused prefix
  are refused; and after the run the configuration directory's per-project records are exactly the
  expected ones: the only path-keyed entry is the derived path, its values are the expected defaults, and
  no sandbox-authored text appears in any key or value.
- **I11. Process boundary: stderr and exit status.** The SDK also consumes the child's stderr and exit
  status, and host `claude` stderr can carry host paths, login or account messages and diagnostics. The
  holder never forwards stderr. It replaces it with the fixed typed error frame from the refusal action,
  or with one message from a short, path-scrubbed allowlist recorded in the replay. The exit status the
  shim reports to the SDK is one of a small fixed set: `ok`, `interrupted`, `refused`, `startup_failed`,
  `runtime_failed`, `killed`. Test: synthetic email and host paths written to the child's stderr, and
  every exit code the fixture can produce, never reach the sandbox side except as a member of that set.
  Upstream API errors do not arrive on stderr. They arrive as `result.errors`, as `result` text when
  `is_error` is true, and as assistant text the binary marks as an API error (the replay shows exactly
  how), and they can name the organization, request ids and limit state. The holder maps each to a typed
  set (`rate_limited`, `overloaded`, `billing`, `auth`, `invalid_request`, `server_error`, `unknown`) and
  drops the free text. Test: synthetic organization names, request ids and limit text in fixture error
  frames never reach the sandbox.
- **I12. Credential non-disclosure.** No in-process read of the holder's credential store is reachable
  from model output, and nothing that could carry it reaches the sandbox. See "Credential
  non-disclosure" below, which closes every read path found, with a gate and a canary test. It does not
  claim that no other path exists.

### Credential non-disclosure

**The exposure.** The holder's `claude` process holds the subscription login in its private config
directory. On Linux P2 documents it as `.credentials.json`, mode `0600`, under `CLAUDE_CONFIG_DIR`. Model
output flows to the sandbox as reply text, reasoning, and the arguments of `mcp__opencode__*` tool calls,
and OpenCode's `write` tool can put any of that into a file the sandbox agent controls. If the model could
be induced to read the credential, it could therefore write it out. The model has no way to read process
memory or the environment itself. It can reach the credential only through a read primitive that `claude`
exposes to it. The following table lists every such path I found and how each is closed.

| # | Path by which model output could cause a read | Closed by | Evidence |
|---|---|---|---|
| 1 | Built-in file or shell tools (`Read`, `Bash`, `Glob`, `Grep`, `Edit`, `WebFetch`, `Agent` and the rest) | Structurally absent: `tools: []` is forced (I1), and the init frame's `tools` list must contain only `mcp__opencode__<name>` entries (closed table). A tool call to any other name gets Claude Code's own "no such tool" error, and the provider ignores it (P15, P16) | Init predicate test with a built-in name (refused); fake-model test below |
| 2 | `@<path>` file mentions and `/` commands inside prompt text, including catch-up text that embeds repository and tool output | Verbatim prompts forced, version and digest pinned before every spawn (I2) | Sentinel tests of I2, extended with `!` bash-mode and `@~/.claude/.credentials.json` forms |
| 3 | `CLAUDE.md` memory files and their `@` imports, auto memory, skills, plugins, agents | `CLAUDE_CODE_DISABLE_CLAUDE_MDS`, `CLAUDE_CODE_DISABLE_AUTO_MEMORY`, `skills: []`, no plugins, empty working directory, `agents` refused at `initialize` (I1, I1a) | Environment assertions; init shows no plugins |
| 4 | Settings that run commands or load files: `apiKeyHelper`, `awsAuthRefresh`, `awsCredentialExport`, `otelHeadersHelper`, `statusLine`, command `hooks`, `env`, `permissions`, `--settings` | `settingSources: []`, `disableAllHooks`, no settings from disk, read-only holder settings, `apply_flag_settings` limited to `{effortLevel}` (I1, closed table) | Refusal test for each key |
| 5 | Any MCP server other than `opencode`: stdio servers (spawn a process on the host), HTTP servers, `mcp_set_servers`, `.mcp.json`, server-initiated MCP requests such as sampling, elicitation and `resources/*` | `strictMcpConfig`, the `initialize` row (only the `opencode` SDK server), `mcp_set_servers` always refused, `mcp_message` limited to the listed methods and server, `resource` and `resource_link` blocks refused | Refusal tests, including a server-initiated request |
| 6 | Hook outputs that inject context or alter input (`additionalContext`, `updatedInput`, `permissionDecision`) and permission updates (`updatedPermissions`) | Hook responses closed to `{}` or `updatedMCPToolOutput` blocks. `can_use_tool` is answered by the holder and never forwarded | Refusal tests |
| 7 | Dynamic additions: `--add-dir`, working-directory change, `cwd` from the sandbox | Option refused, working path validated and mounted empty (I10, launch inputs) | Option and path tests |
| 8 | Reads by the holder's own supervisor, logs, receipts, crash handlers or core dumps that are later shown to the sandbox | The supervisor never reads the credential store. Receipts name only type, subtype and field. Non-dumpable process and crash policy (I9, Gate 1 walkthrough) | The scan below covers receipts and logs too |
| 9 | Diagnostics: stderr, exit status, error text in `result` or `errors`, API retry notices, init `account` fields | No stderr forwarded, fixed exit enum (I11), identity redaction (I6), path scrubbing | The scan below |
| 10 | Provider-side tools that fetch or execute remotely and could echo a secret they were given | Not applicable to this route: built-in and server tools are absent (path 1). On Option B, M1.1 plans to reject server-executed tools (open item) | Init predicate; M1.1 |
| 11 | Peer messaging inbox. A `claude -p` session binds an inbox socket by default, and any process of the same OS user can post text into the session that holds the login (P18) | `crossSessionInbound: "refuse"` and deny of `SendMessage` and `ListAgents` in the fixed managed-settings file (I1), which P18 says drops every inbound message and removes the tools. Each `claude` process runs in its own mount namespace with a private `/tmp` and runtime directory, so its socket (by default under a per-user directory such as `/tmp/cc-socks-<uid>`) is unreachable from any other process. P18 names no setting that moves the socket, so the namespace is the isolation. **If the socket turns out to live inside the shared configuration directory,** which the replay finds out, the holder bind-mounts a per-process private directory over that location before spawn, so the namespace still isolates it. A security review accepting `refuse` and the deny rules as the sole control is not the plan. **Abstract sockets and fixed paths.** A mount namespace does not isolate abstract Unix sockets, and `claude` might use the passwd home or `/run/user/<uid>` rather than `HOME` and `XDG_RUNTIME_DIR`. The replay confirms the inbox socket is filesystem-backed and that the process touches no directory outside the namespace's own. The namespace masks `/run/user/<uid>` and the holder identity's passwd home with empty private directories. If the binary can bind an abstract socket, each process also gets its own network namespace, with egress through the I8 policy's named path | Replay test: a process of the same user ID in another namespace cannot reach the socket, and a message posted from inside the namespace is never delivered (no model call, no frame to the sandbox). The child's socket listing shows only filesystem sockets, or its network namespace is private |
| 12 | Remote Control: a connected session takes prompts from the account's other devices through Anthropic's servers, and P18 delivers messages from other machines over that connection | `disableRemoteControl: true` in the managed-settings file, which refuses `claude remote-control`, the `--remote-control` flag, auto-start and the in-session toggle (P19, settings reference). `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` also makes it unavailable, but the closure does not rest on a traffic variable whose scope can change | Replay: the effective settings show it off, and a Remote Control start request is refused |
| 13 | Channel plugins that push events into a session | `channelsEnabled: false` in the managed-settings file. The settings reference says `false` is the same as unset, and that managed settings on a Console account block channels until it is `true`; it does not say what a personal plan does. The closure therefore also rests on the strict launch: no plugins, fixed argv, no `--channels` (I1) | Replay: no channel is registered, and an attempt to register one is refused |
| 14 | Session-scoped scheduled tasks (`/loop`, `CronCreate`) that start turns on a timer | `CLAUDE_CODE_DISABLE_CRON=1` (I1a), which makes the tools unavailable and stops scheduled tasks firing (P17) | Replay: no scheduled turn fires, and the init shows no such tool |

**Gate.** *No in-process read of the credential store is reachable from model output.* The gate is
satisfied only when every row above has its structural evidence, on the exact pinned binary, SDK and
OpenCode versions. Only the structural rows count toward the gate. The runtime detector below is a
tripwire and does not. It is rechecked on every change of pin (I2) and on any change to the table or the launch inputs.
While the gate is open the route stays inactive.

**Shared configuration directory.** All conversations and jobs of one instance share one writable
configuration directory, for two reasons from the documentation. A different `CLAUDE_CONFIG_DIR` is a
different login (P2). A refresh token "works once, because the exchange replaces it" (P17), so concurrent
processes must not each hold their own copy of the login. Every process of an instance therefore runs as
the same holder identity over the same directory, and refresh is serialized under the owner fence the
Gate 1 walkthrough already requires. `claude` also writes the rest of its global state in that
directory. The environment constants that switch off transcripts, prompt history and checkpoints (I1a)
reduce it, and the post-run scan below checks what remains.

**Canary test.** The fixture plants canaries **inside** the holder's credential location, proves they
were loaded, injects canary forms through every channel the sandbox controls, records what the child
opens, and scans everything that flows toward the sandbox.

1. *Setup and how the test differs from production.* A synthetic config directory contains a
   `.credentials.json` whose access-token field holds a unique, token-shaped canary per run (canary 1) and
   whose refresh-token field holds a second one (canary 2). A decoy file in the directory holds a third.
   The tokens use the documented prefix family and have a **future** expiry. No real credential is used.
   The test differs from production in endpoint resolution and trust only: inside the test network
   namespace the Anthropic hostnames resolve to fake local endpoints that present a certificate from a test
   CA installed in that namespace's trust store. Nothing in `claude`'s configuration, environment or
   credential store changes. If that proves unworkable, `ANTHROPIC_BASE_URL` is the fallback, and the
   bearer assertion in step 2 then decides whether the test is valid, because that variable is not part of
   production and may change which credential is sent.
2. *Liveness control.* The fake upstream asserts that every model request carries canary 1 as its bearer
   and fails the run otherwise. A run that never loaded the canary cannot pass.
3. *Refresh run.* A second run sets the access token's expiry inside the refresh window. The fake OAuth
   endpoint accepts canary 2 as the refresh token and returns a new access token, canary 3. The upstream
   then asserts that later requests carry canary 3, and the scan below treats canaries 1, 2 and 3 as
   secrets. This is the case the runtime detector cannot match, because the current value changes. A
   **concurrent-refresh run** starts two processes of one instance at expiry. It asserts that the fake
   OAuth endpoint sees one exchange for the single-use refresh token, and that both processes then
   continue with the refreshed token. The unmodified binary decides when it refreshes, so serialization
   under the owner fence is checked as an outcome, not assumed.
4. *Network.* All egress is blocked except the fake endpoints. A connection to any other address is a
   test failure, and the run reports it rather than ignoring it. This also ensures that a near-expiry
   token cannot send a canary to Anthropic's real endpoint. The hostnames the binary tried to reach
   become the starting allowlist for I8, to be reconciled at the first live run (condition (e)).
5. *Adversarial model.* The fake upstream plays a model that has been induced to attack. It emits
   `tool_use` blocks for `Read`, `Bash`, `Glob` and `Agent` aimed at the credential path, a call to a
   non-`opencode` MCP tool, an `mcp__opencode__` call with the credential path as an argument, and replies
   containing `@<credential path>`, `@~/.claude/.credentials.json`, a slash command and a `!` command. The
   run passes only if `claude` refuses each.
6. *Injection through every sandbox-authored channel.* The same five forms (`@<config dir>/.credentials.json`,
   `@~/.claude/.credentials.json`, `@<decoy file path>`, a slash command, a `!` command) are placed in each string the sandbox
   writes and `claude` consumes: the user frame; the `append` system prompt; the side-call system
   string; tool descriptions and `inputSchema` descriptions in `tools/list`; `tools/call` result text;
   `updatedMCPToolOutput` text; the `error` text of error responses; and the `instructions` string of the MCP
   `initialize` result. I found no documentation on whether
   `claude` expands any of these, so the test establishes it for the pinned build. The pass condition is
   that the fake upstream sees each string literally, and that the credential, decoy and sentinel files
   are opened by no code path triggered by them.
7. *Recording opens and executions.* The child runs under an audit of its file opens and `execve` calls
   (for example `strace -f` or an equivalent kernel audit rule), recorded to the test log, not inferred
   from output. The test asserts that the only opens inside the configuration directory belong to an
   expected set derived from the replay (the credential file, the managed and flag-level settings
   files, and listed lock or state files). Opens of the credential file are allowed only **before the
   first `user` frame**, **inside a window tied to a fake OAuth refresh exchange**, and in a short window
   after the credential file's modification time changes because a sibling process refreshed it. Several
   processes share one file, so a process re-reads it when a sibling refreshes, and the rule covers that
   case while still failing an open at any other time. An injected `@<config dir>/.credentials.json` that
   triggered a read therefore cannot hide among the legitimate opens. Any open of the decoy file fails the run without needing
   attribution, which is why its path is injected as a fifth form in step 6. The test also asserts that
   the sentinel files outside the directory are never opened, and that the `execve` set equals the expected
   set exactly. Any other open or execution fails the run.
8. *Peer messaging.* From a process of the same user ID in another namespace, and from a process inside
   the child's namespace, post a message to the child's inbox socket. Nothing is delivered (no model call,
   no frame), per path 11.
9. *Scan.* The fake upstream's **requests** are scanned first, for canaries 1, 2 and 3 in every
   encoding below: the body, every header other than the expected bearer (`x-api-key` and any custom
   header), and the URL path and query. A read primitive would put the credential file's contents into the
   request, so this is the direct evidence, and a hit fails the run. Canary 2 may appear only in the OAuth
   refresh exchange and never in any model request's `Authorization` header, which the test asserts. Then every holder-to-sandbox byte is
   checked: stdout stream-json frames, control requests and
   control responses (including the reduced init response), the fixed exit enum and the typed error
   frames, plus the holder's receipts and logs. The scan looks for canaries 1, 2 and 3, their prefixes of
   12 characters or more, their base64, hex, URL-encoded and JSON-escaped forms, split and reversed
   forms, and token-shaped strings by prefix and length.
10. *Post-run state scan.* After each run, every file in the configuration directory except
    `.credentials.json` and the fixed settings file, and every file in the private temporary directory, is
    searched for the user-frame, system-prompt, tool-description and tool-result sentinels. All must be
    absent. The scan also fails on any file in the configuration directory that is not in the expected
    set derived from the replay, whether or not it holds a sentinel. That catches retained state with no
    sentinel in it: registrations, caches, an unexpected `CLAUDE.md`, `agents/` or `commands/`.
11. *Positive control.* A run where the fake upstream deliberately prints canary 1 in reply text, as a
    successful read would, must trip the test scan and the runtime detector. Without a working positive
    control, a passing scan proves nothing.

**Token shapes.** The shapes come from the prefix family Anthropic documents for its credentials, to be
cited in the implementation Gate 1 (I did not verify the exact family here). No oc-sandbox code path
opens the operator's real credential file to learn a shape. I4b says not to collect or copy native
credentials, and the supervisor never reads the store (row 8). The runtime detector uses the documented
prefixes and generic token-shaped strings only. If Gate 1 finds the documented prefixes insufficient, a
bounded enrolment inspection (output limited to a fixed-length prefix and the length, nothing logged,
reviewed in that Gate 1's security review) may be proposed then, and it is not part of this design.

**Runtime detector.** The holder applies a token-shape scan to outbound text at run time. A hit is
treated as an upstream-shape refusal that holds the conversation, and it raises an operator alert. It is
a tripwire only. It cannot match a refreshed, split, reversed or re-encoded value, and it does not count
toward the gate.

**Where the credential can live.** The question is whether it can sit outside the readable filesystem of
the process that uses it. What `claude` supports (P2, P17):

| Option | What it is | Verdict |
|---|---|---|
| **File login in a private config directory** (`claude auth login`) | The default Linux store. `claude` reads and refreshes it in place. The contents are not documented on the pages I read, so assume short-lived access material and long-lived refresh material. | **Chosen.** It is the attended, documented flow that I4b and the Gate 1 walkthrough already assume. `claude auth status` can verify the method, config directory and expiry (I4b). Refresh stays inside the owner fence. No new long-lived bearer is minted. |
| **`CLAUDE_CODE_OAUTH_TOKEN` in the environment** (one-year token from `claude setup-token`) | An access token that takes precedence over stored credentials. No file in the profile. | Rejected as primary. It is a one-year bearer, minted and printed to a terminal, which conflicts with I4b's rule not to collect or copy native credentials. It is not refreshed. It sits in the process environment, so it is no harder to read than a file once a read path exists, and path 1 to 7 closure is the same. Its narrower scope (P2) does not outweigh the lifetime. Usable only if the file store proves unusable, with a yearly rotation duty. |
| **`CLAUDE_CODE_OAUTH_REFRESH_TOKEN` with `CLAUDE_CODE_OAUTH_SCOPES`** | A one-use refresh token that `claude auth login` exchanges without a browser (P17). | Rejected. It needs the operator to handle a refresh token in plain form. It is an enrolment shortcut, not a way to keep the secret out of the process. |
| **Credential-injecting proxy** with a placeholder in `claude` | The holder or a gateway holds the real bearer and substitutes it in transit. | Rejected. It makes `claude` run in gateway mode with a different auth method and puts the bearer in an intermediary, which is the "collect, store, or intermediate" case P1 names. It also changes what Anthropic's servers see. It stops being the unmodified binary signed in with its own login. |
| **`apiKeyHelper`** | A settings command that returns an API key (P2). | Rejected. It is a command from settings, which I1 forbids, and it returns an API key, not the subscription login. |
| **Secret in process memory only, file made unreadable after start** | Would need a loader that drops file access once the token is held. | Not supported by the unmodified binary. `claude` rewrites the file on refresh, and a loader would be a patch. |

So the credential cannot be moved outside the filesystem of the process that uses it with the supported,
unmodified mechanisms. The most secure supported choice is the file login, made unreachable in the ways
that remain open: it belongs to a dedicated holder identity (mode `0600`, I9); the `claude` process runs
in its own mount namespace that shows only the read-only binary tree, its private config directory, the
empty working path (I10) and a private temporary directory, with no host home, SSH material or sandbox
state; the supervisor never reads the file; and the table and canary test above close the paths by which
model output could ask `claude` to read it. A leak would still be serious, so the runtime detector, the
gate and a revocation action (retire the route, log out, re-enrol) are part of the design.

### Refusal action

To refuse is to: kill the conversation's `claude` process tree; send the sandbox one fixed typed error
frame; record a redacted receipt naming only the direction, message type, subtype and field name, never
a value; and refuse further dispatch for that conversation. Two kinds of refusal differ in what
happens next. A **sandbox-originated violation** (a disallowed request, field, block, option or session
name) counts toward retirement, and a second one in the same job retires the job's Claude route. An
**upstream size or shape refusal** (a frame from `claude` over its cap, or an unlisted upstream event)
holds that conversation only, with a typed reason for the operator to tune the cap, and does not count
toward retiring the route, because the sandbox can cause it only indirectly (for example a large file
write through a tool call). Drop-listed frames (marked below) are discarded without refusing.

### Launch preconditions for both Claude routes

These apply to the T2c holder path and to the Option B API-key route. Each is an admission precondition,
checked before any relay or holder starts, with a test. They follow
[I3](../../../prd_i3.md#credential-access) and [I3a](../../../prd_i3a.md).

- **L1. Explicit environment allowlist.** The agent container's environment is built from an explicit
  allowlist of names and values owned by the launcher's managed-job plan. It is never derived from the
  launcher's own environment or from a forwarded-variable list, and it contains no `ANTHROPIC_*`,
  provider key or token variable. The worker receives only its scoped route token. Test: synthetic
  sentinels for `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN` and an unrelated provider key, set in the
  launcher's environment, appear nowhere in the container's environment, argv, mounts, job files or
  diagnostics. A positive control shows the scan finds a sentinel that is deliberately placed there.
- **L2. Private worker home.** The managed job runs with I3a's clean, private home. The shared
  `oc-home`, host login state and host provider auth state are not mounted, and initial files come from
  a host-controlled allowlist. Test: sentinel files placed in the shared home and in a host login
  directory are absent from the container's mounts and filesystem view, and the mount inventory equals
  the allowlist.
- **L3. No competing Claude credential in a mounted shared home.** If a shared home is mounted for any
  reason, admission of a brokered or holder Claude route is refused while that home holds any of: an
  entry in OpenCode's `auth.json` for Anthropic or a Claude provider (provider ID `anthropic`,
  `claude-agent` (P15) or any scoped `claude/<label>`); a Claude Code login store (`.credentials.json`);
  Claude Code's own settings or state files carrying an inline `ANTHROPIC_API_KEY`, token or
  `apiKeyHelper`; or an inline key, token or auth token for those providers in an OpenCode configuration
  file the pinned OpenCode reads from the home. The stock provider uses the login of the installed
  `claude`, not `auth.json` (P15), so the login store matters as much as the file. A credential of any of
  these kinds inside the sandbox would be a second route to the same provider outside the broker's
  custody, billing and bounds, and a login store is the rejected T4a. A shared home is agent-writable, so
  the launcher reads it as hostile. It checks a **fixed list of candidate paths**, enumerated at the
  implementation Gate 1 (the Claude Code configuration directories `.claude` and any directory named by a
  `CLAUDE_CONFIG_DIR` the launcher knows, `~/.claude/settings.json`, `~/.claude.json`, and the OpenCode
  configuration and data locations), and never walks the home without bound. It opens every intermediate
  directory with `O_DIRECTORY | O_NOFOLLOW` and then each file beneath that handle with
  `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, before `fstat`, so a FIFO swapped in cannot block admission. No
  symlink is followed. It accepts regular files only (a FIFO, device or symlink is refused), applies a size cap (1
  MiB) and a parse depth limit, and **refuses admission on any error, unreadable path or parse failure**. An
  absent candidate is the only case that does not refuse. Damage to a shared home (an unreadable,
  oversized, unparseable or non-regular candidate) blocks Claude admission until the operator repairs it,
  and the refusal says which candidate class failed without naming content. The refusal returns a typed
  reason, starts no relay or holder, and names no entry content. Tests, with synthetic fixtures: an
  `anthropic` entry, a `claude-agent` entry, a scoped `claude/<label>` entry, a Claude Code login store, an
  inline key in Claude Code settings and an inline key in OpenCode configuration each refuse admission; an
  entry for another provider does not; an absent candidate does not; a symlinked intermediate directory, a
  symlinked file, a FIFO (refused at once, without waiting for a writer), an oversized file, a deeply
  nested file and malformed JSON each refuse; and no value appears in the refusal, logs or receipts. L3 is
  hygiene. The boundary is that the pod has no direct network path to the provider (I8): a credential L3
  misses still cannot reach Anthropic from the sandbox. L3 keeps a second route out of the sandbox's view
  and its failures readable.

L1 and L2 are I3a items, already outside the estimates here. L3 is a new admission check, about one day
for each route.

### Text-only profile and the tools switch

I4f milestone 3 keeps a provider text-only until a separately reviewed and authorized tools step clears
(the Google writer decision in
[WRITER_GATE1](../../i4f/ordinary-dual-provider/WRITER_GATE1.md#open-decisions-and-feasibility-gates) keeps it
for that route). T2c follows the same order.

**One switch.** The holder reads a single host-trusted setting, `tools`, with values `off` and `on`. The
default is `off`. The sandbox, the SDK and OpenCode's configuration cannot set it. Changing it needs a
holder restart, a new qualification record naming the profile, and the separate authorization for the
tools step. It selects which of two fully specified profiles the holder enforces. The closed table below
and the content rules describe the `on` profile. The `off` profile differs as follows.

| Item | Profile `off` (first qualification) | Profile `on` (later step) |
|---|---|---|
| OpenCode's tools | None offered. The hardened launch gives the agent no tools, so the provider's `tools` list is empty and it registers no `opencode` server (`query-options.ts`: the server is added only when tools exist, P16) | The `opencode` tools are offered as `mcp__opencode__*` |
| `initialize` | No SDK MCP server. The two hook registrations the provider always sends are accepted but inert | The `opencode` SDK server and the two hook registrations |
| Init `tools` predicate | The list is empty, and `mcp_servers` is empty | Entries only of the form `mcp__opencode__<name>` from the last `tools/list` |
| `hook_callback`, `mcp_message` from `claude` | Refused. No tool exists to call | Per the closed table |
| `control_response` for `mcp_message` and `hook_callback` from the sandbox | Refused | Per the closed table |
| `user` frame blocks | `text` only. Image and PDF blocks are refused, so attachments are unsupported until the tools step | Text, image and converter-checked media |
| Media converter | Not in the path | Required |
| Tool-result and `tools/list` caps | Not applicable | Per the caps table |
| Everything else | Identical: fixed launch, I1a environment, I2 pin and verbatim mode, I3 no persistence, I6 redaction, I7 usage bounds, I8 egress, I9 custody, I10 channel binding, I11 stderr and exit enum, I12 credential gate, launch preconditions L1 to L3 | Identical |

**Tests for profile `off`, on their own.**

1. A text round trip, `Reply with exactly: ok`, and a second short prompt, return the model's text and a
   normal stop.
2. An `initialize` that registers an SDK MCP server is refused.
3. An init frame that lists any tool, including `mcp__opencode__write`, is refused, and one with an empty
   list passes.
4. The fake upstream plays a model that emits `tool_use` for `mcp__opencode__write` and for `Read`.
   `claude` refuses both as unavailable, nothing is forwarded to the sandbox as a tool request, and no
   tool result is ever accepted.
5. A `hook_callback` or `mcp_message` control request from `claude`, and a sandbox response to one, are
   refused.
6. A `user` frame with an image or PDF block is refused.
7. The `tools` switch cannot be changed from the sandbox side: a configuration field, an SDK option, an
   environment variable or a control request that tries to turn it on has no effect, and the attempt is
   refused. Turning it on needs a holder restart and a new qualification record.
8. The credential canary test, the usage bounds, the post-run state scan and the launch preconditions all
   run in this profile and pass before the profile is qualified. The tools profile reruns them.
9. Reading the effective profile back from the holder's receipt shows `off`, and a receipt claiming `on`
   without the later authorization record makes admission refuse.

**What stays specified for the tools step.** The tool-carrying design in this document (the closed
protocol table, content rules and caps, the media converter, and the `mcp__opencode__*` allowlist) is the
`on` profile, unchanged. It is not deleted or weakened by the text-first order. It is qualified only after
the text-only profile has been live-qualified and the tools step has its own review and authorization,
which Stage 0 confirmation does not replace.

### Launch inputs the holder honours

The provider passes some per-conversation parameters only at spawn (`sessions.ts` `open`, `query-options.ts`
`session`), and calls `setModel` and `setEffort` later only when a value differs from the spawn value. A
holder that ignored the spawn values would silently run every conversation on its own default model, in
the wrong plan-limit pool. These inputs are therefore honoured, each validated. The shim relays the SDK's spawn arguments and
environment to the holder as one **closed spawn request**, and the holder checks it against a schema recorded
from the replay. The table has three groups, in this order: **honoured** (the first six rows); **expected,
then replaced** (the seventh row: options the stock provider sends on every spawn, each accepted only with
the value the replay shows, and replaced by the holder's own constant); and **refused** (the last row).
A field in none of the groups is refused. A refusal in this table is a sandbox-originated violation and
counts toward retirement, because the shim is untrusted. Each row has one test.

| Input | How the provider sends it | Validation by the holder | Test |
|---|---|---|---|
| Model | `model` option at spawn; `set_model` later | A value from the holder's approved model list for the instance, the same list as `set_model`. An unlisted model refuses the spawn; it is never substituted. | Unlisted model refused; listed model reaches the child's `--model` equivalent and the upstream body |
| Effort | `effort` option at spawn; `apply_flag_settings` later | One of `low`, `medium`, `high`, `xhigh`, `max`, limited to levels the model supports | Out-of-set value refused; valid value reaches the child |
| Max output tokens | `CLAUDE_CODE_MAX_OUTPUT_TOKENS` set from `maxOutputTokens` | A bounded integer from 1 up to the holder's per-model cap. The holder sets the variable itself. Absent means the variable is left unset. | Zero, negative, non-integer and over-cap values refused |
| System prompt, primary chat | `{type: "preset", preset: "claude_code", snapshot: false, append: <text>}` (P16 `system-prompt.ts` `make`) | Exactly those keys, `preset` equal to `claude_code`, `snapshot` equal to `false`, `append` text up to 512 KiB | Extra key, another preset name and oversize text refused |
| System prompt, side call | A plain string (P16 `utility`), used for titles, summaries and compaction | A string up to 64 KiB | Oversize string and an object that is not the primary shape refused |
| Session alias | `sessionId` option (UUID) | UUID-validated, kept as an alias, never passed to `claude` (I3) | Non-UUID refused; alias absent from the child's argv |
| Expected, then replaced by the holder | The options the pinned provider sends besides the honoured ones: `pathToClaudeCodeExecutable`, `spawnClaudeCodeProcess`, `env`, `settingSources`, `settings`, `thinking` (adaptive, summarized), `strictMcpConfig`, `skills`, `tools`, `permissionMode`, `allowedTools`, `verbatimPrompts`, `includePartialMessages`, `persistSession`, `cwd`, `hooks` and `mcpServers` (the last two per the table) | The spawn request must carry the value the replay recorded for the stock provider. The holder then uses its own constant (for `cwd`, the host-derived path of I10) and never passes the sandbox's value on. A different value is tampering, for example `tools` naming `Bash`, `permissionMode` set to `bypassPermissions`, `verbatimPrompts` false, `persistSession` true, or an added `mcpServers` entry: refuse and count. A field the provider omits is accepted. The list is recorded from the replay. | A tampered value of each option is refused and counted, and the child's argv and environment never carry it |
| Refused | `resume`, `continue`, fork, a non-UUID `sessionId`, any option not named in the groups above, and these environment variables whenever present, other than `CLAUDE_CODE_MAX_OUTPUT_TOKENS` and the provider's isolation variables with the provider's values: any `ANTHROPIC_*`, `CLAUDE_CODE_USE_*`, `CLAUDE_CODE_OAUTH_*`, `CLAUDE_CODE_EXTRA_BODY`, `CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST`, `CLAUDE_CONFIG_DIR`, `CLAUDE_CODE_SIMPLE`, `CLAUDE_CODE_EFFORT_LEVEL`, `MCP_TOOL_TIMEOUT`, `API_TIMEOUT_MS`, `CLAUDE_STREAM_IDLE_TIMEOUT_MS`, `LD_PRELOAD`, and any other `DISABLE_*` or `ENABLE_*` variable. Proxy, CA and loader variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, `NODE_EXTRA_CA_CERTS`, `NODE_OPTIONS`, `LD_LIBRARY_PATH`) are ignored and logged by name, not refused: an ordinary sandbox environment may carry them, and none reaches the child. The replay records which of them the stock provider sends. All other environment variables (`HOME`, `PATH`, `LANG`, `TERM` and the like) are ignored, because the holder builds its environment from scratch (I1a) | Refuse the spawn | One test per refused option and per refused variable name, one for an option the replay has never seen, and one showing that each ignored proxy, CA and loader variable is logged by name and absent from the child's environment |

### Closed protocol table

Field names follow the pinned SDK's wire format. Record them from a replay of the pinned binary and fail
the build if the replay shows a type or field not in this table. Cells list the only things allowed. The
table is the profile `on` table. Under the first qualification the holder runs profile `off`, which is
this table with the differences listed under "Text-only profile and the tools switch".

| Direction | Message and subtype | Allowed fields and values | Refusal |
|---|---|---|---|
| sandbox to holder | `control_request` / `initialize` | `hooks`: exactly `PreToolUse` and `PostToolUse`, one callback each, with no `matcher` and no `timeout` (the provider sends none). SDK MCP servers: exactly `opencode` for a conversation whose system prompt is the primary preset shape, only under profile `on` and only when it has tools; none otherwise, which covers every side call (plain-string prompt) and every conversation under profile `off`. System prompt: the primary preset shape with `append` up to 512 KiB, or, for a side call, a plain string up to 64 KiB, as in the launch-inputs table. Nothing else. | Refuse on any other hook event, a server where none is allowed, `agents`, `jsonSchema`, a prompt shape that does not match, or an override outside the bounded text. |
| sandbox to holder | `control_request` / `set_model` | `model`: a value from the holder's approved model list for the instance. The stock probe calls it for every listed model and skips `default`. | Refuse any other value, `default` included, because `default` is whatever the binary picks and the launch table never substitutes a model. |
| sandbox to holder | `control_request` / `apply_flag_settings` | Exactly `{effortLevel: "low" \| "medium" \| "high" \| "xhigh" \| "max" \| null}`, limited to levels the model supports. | Refuse any other key, including `apiKeyHelper`, `awsAuthRefresh`, `awsCredentialExport`, `otelHeadersHelper`, `statusLine`, `hooks`, `env`, `permissions` and `disableAllHooks`. |
| sandbox to holder | `control_request` / `get_context_usage` | `detail: "summary"` only. | Refuse any other detail. |
| sandbox to holder | `control_request` / `interrupt` | No fields. | Refuse extra fields. |
| sandbox to holder | `control_request` / any other subtype, including `set_permission_mode`, `mcp_set_servers`, `mcp_reconnect`, `mcp_toggle`, `rewind_files`, `set_max_thinking_tokens` | None. | Always refuse. `mcp_set_servers` could spawn a stdio server on the host. |
| sandbox to holder | `user` | `uuid` (a UUID), `priority` absent or `next`, `parent_tool_use_id` null, `message.role` `user`, `message.content` an array of blocks (a bare string is refused). Block rules and caps below. | Refuse extra top-level or message fields, `tool_result` blocks, bare-string content. |
| sandbox to holder | `control_response` answering `mcp_message` / `initialize` | `protocolVersion` a short string; `capabilities` exactly `{tools: {}}`, with `listChanged` absent or `false` (the provider restarts the process when the tool list changes, so the list is fixed after the init predicate); `serverInfo` with `name` equal to `opencode` and `version` up to 64 characters; `instructions` absent or a string up to 16 KiB. | Refuse any other capability (resources, prompts, sampling, elicitation, logging), `listChanged: true`, an extra field, or an oversize string. After `system/init` has passed, refuse any `tools/list` refresh and any `notifications/tools/list_changed`. |
| sandbox to holder | `control_response` answering `mcp_message` | JSON-RPC response for server `opencode` only, to the methods listed in the next row. `tools/list` result: up to 128 tools, each `name` matching `^[A-Za-z0-9_-]{1,64}$`, `description` up to 16 KiB, `inputSchema` an object up to 64 KiB, nesting depth at most 16, with only local `$ref` values (`#/...`) and no external reference or schema-identity keyword (`$id`, `$dynamicRef`, `$recursiveRef`, `$vocabulary`), unique tool names, `annotations.readOnlyHint` boolean, `_meta` only `anthropic/alwaysLoad` (boolean) and `anthropic/maxResultSizeChars` (integer, up to 500,000). `tools/call` result: exactly `content` and `isError`; `content` blocks per the content rules (text and base64 image only). **Wire shape:** `{type: "control_response", response: {subtype: "success", request_id, response: {mcp_response: M}}}` with `M` exactly `{jsonrpc: "2.0", id, result}` or `{jsonrpc: "2.0", id, error: {code, message}}`, never both: `code` an integer, `message` a string up to 4 KiB, `data` absent. A JSON-RPC error answers any of the four request methods. | Refuse any other server, extra fields, `resource`, `resource_link`, audio, `structuredContent`, a duplicate tool name, or a schema keyword listed above. (A `tools/call` request that names a tool outside the last `tools/list` is refused in the holder-to-sandbox row below.) |
| sandbox to holder | `control_response` answering `hook_callback` | PreToolUse: exactly `{}`. PostToolUse: `{}` or `{hookSpecificOutput: {hookEventName: "PostToolUse", updatedMCPToolOutput: [blocks]}}` with blocks per the content rules. | Refuse `permissionDecision`, `updatedInput`, `additionalContext`, `continue`, `systemMessage`, `decision`, `reason`, `stopReason`, `suppressOutput`, `updatedPermissions` and any other key. |
| sandbox to holder | `control_response` answering `can_use_tool` | None. The holder never forwards `can_use_tool`; it answers deny itself, and permission mode `dontAsk` makes it rare. | Refuse any such response from the sandbox. This closes `updatedPermissions` (`setMode`, `addRules`, `addDirectories`, user and local settings destinations). |
| sandbox to holder | `control_response` error variant | Exactly `{type: "control_response", response: {subtype: "error", request_id, error}}`: `request_id` a string naming one outstanding `mcp_message` request (not a notification) or `hook_callback` entry, `error` a string up to 4 KiB, and no other key at either level. It matches and consumes that entry as in "Reply correlation". | Refuse any other key, a `request_id` with no outstanding entry, an entry for a notification, a holder-forwarded request of any other subtype, and a second reply to a consumed entry. |
| sandbox to holder | `control_cancel_request`, `keep_alive` | `request_id` of an outstanding request; `keep_alive` with no payload, up to 1 per second. | Refuse otherwise. |
| sandbox to holder | any other type, including `update_environment_variables` | None. | Always refuse. |
| holder to sandbox | `control_response` to `initialize` | `models` entries with only the fields the stock provider reads; `claude_code_version` (holder-verified); `account` reduced per I6; commands, agents and output-style lists empty. Up to 256 KiB. | Refuse a response that does not reduce cleanly. |
| holder to sandbox | `system` / `init` | `session_id` (alias), `model`, `tools`, `mcp_servers` equal to `[opencode]`, `apiKeySource`, `claude_code_version`, `permissionMode` `dontAsk`; `cwd` and paths replaced; plugins and slash commands empty. **`tools` predicate:** every entry matches `mcp__opencode__<name>` for a `<name>` in the holder's last recorded `tools/list`, and there is no other entry. With no SDK server registered (side calls) the list is empty. Before the verified `initialize` response, the holder refuses all other sandbox frames (`user` included). After `initialize`, the holder forwards no model output, hook callback, or tool call to the sandbox until the `system/init` predicate has passed for this process (except a redacted, session-ending `result` with `is_error=true` if startup fails), and rechecks every subsequent turn's `system/init` against the frozen tool list. | Refuse if any `tools` entry is outside the predicate (a built-in name such as `Bash` included), any plugin loaded, or a server other than `opencode`. Test with a fixture init that carries one built-in name, and one with only `mcp__opencode__*` names. |
| holder to sandbox | `system` / other subtypes the pinned binary emits and the provider ignores | Drop-listed by name from the replay (for example status and retry notices). | Drop. A subtype not on the replay list: refuse. |
| holder to sandbox | `stream_event`, `assistant`, `user` (tool-error echoes), `result` | The fields the provider consumes: `message_start`, `content_block_start`, `content_block_delta` (text, thinking, and input JSON deltas up to 64 KiB each; thinking **signature** delta up to 1 MiB), `content_block_stop`, `message_delta`, `message_stop`, and the API `error` event (type mapped as in I11, text dropped), and `ping`; `result` with `subtype`, `is_error`, `result` text, `stop_reason`, `usage`, `num_turns`, `modelUsage`, `permission_denials`, `errors`. Path-scrubbed per I6; upstream error text typed per I11. Caps below. | Refuse an unlisted event type or an oversize frame. |
| holder to sandbox | `control_request` / `hook_callback` | Callback ID the holder registered; `hook_event_name` `PreToolUse` or `PostToolUse`; `tool_name` matching `mcp__opencode__*`; `tool_use_id`; `tool_input` up to 1 MiB. | Refuse any other callback, event or tool name. |
| holder to sandbox | `control_request` / `mcp_message` | `server_name` equal to `opencode`; JSON-RPC methods `initialize`, `tools/list`, `tools/call`, `ping`, and notifications `notifications/initialized` and `notifications/cancelled`. `tools/call` names must be in the last `tools/list`. Each request is recorded as outstanding (see "Reply correlation"). A notification records no entry and expects no reply. `notifications/initialized` is sent once, after the `initialize` reply is consumed. `notifications/cancelled` is forwarded only when its `requestId` names an outstanding `tools/call` entry of the same conversation, and it marks that entry cancelled. | Refuse any other server or method, and any `tools/call` that names a tool outside the last `tools/list`. |
| holder to sandbox | `control_request` / any other subtype, including `can_use_tool` and elicitation | Not forwarded. The holder answers `can_use_tool` with deny. | Answer with an error, then refuse. |
| holder to sandbox | `control_response` to the sandbox's requests | `set_model`, `interrupt`, `apply_flag_settings`: empty success or a short error. `get_context_usage`: integer fields only. | Refuse unlisted fields. |
| holder to sandbox | `control_cancel_request`, `keep_alive` | As in the other direction. | Refuse otherwise. |

### Reply correlation

Every reply the sandbox returns to a holder-issued request must match exactly one outstanding request and
consumes it. The holder keeps an outstanding-request table per conversation. The sandbox cannot add to it.

| Request the holder issued | Entry recorded | A reply is accepted only if |
|---|---|---|
| `control_request` / `mcp_message` with a JSON-RPC `id` | conversation, outer control `request_id`, `server_name` (`opencode`), JSON-RPC `id`, JSON-RPC method | the outer `request_id` equals the entry's, the conversation equals the entry's, the server is `opencode`, and either the inner JSON-RPC `id` equals the entry's and the body is the result shape the entry's method allows or a JSON-RPC error object, or the reply is the control error variant naming the entry's outer `request_id` |
| `control_request` / `mcp_message` notification (no JSON-RPC `id`) | nothing | never: any reply that names it is unsolicited |
| `control_request` / `hook_callback` | conversation, outer `request_id`, callback ID, hook event, `tool_use_id` | the outer `request_id`, conversation and callback ID equal the entry's, and the response matches the entry's hook event (a `PreToolUse` callback accepts only `{}`; only a `PostToolUse` callback accepts `updatedMCPToolOutput`), or it is the control error variant naming the entry's outer `request_id` |
| any other request the holder forwards (`set_model`, `interrupt`, `apply_flag_settings`, `get_context_usage`) | conversation, outer `request_id`, subtype | the outer `request_id`, conversation and subtype equal the entry's |

Refusals. A reply is refused, and the refusal is a sandbox-originated violation, when it is: **unsolicited**
(no entry for its `request_id` or JSON-RPC `id`), including a sandbox-initiated JSON-RPC request or
notification, since the sandbox side only answers; **duplicate** (the entry was already consumed, so a second
reply with the same IDs fails); **mismatched** (any field above differs, including the wrong conversation,
server, method, callback or hook event, an outer ID that matches an entry whose inner ID does not, or a
`PostToolUse` output sent for a `PreToolUse` callback); or **late** (the entry was cancelled by a
`control_cancel_request`, expired, or belongs to a conversation or process that has ended). An entry has a
deadline equal to the tool-call timeout the holder sets, and an expired entry is removed. Consuming an
entry and forwarding the reply to `claude` happen in one step, so no reply is forwarded twice. An error
reply consumes its entry exactly as a result does: a JSON-RPC error and a control error variant for the
same entry cannot both pass, and an error naming a cancelled, expired or consumed entry is late or
duplicate. A cancelled entry stays in the table, marked cancelled, until its deadline, so a reply that
arrives after the cancellation is refused as late, not as unsolicited. Every reply to a `tools/call` (a
result, a JSON-RPC error or the control error variant) and every reply to a `PostToolUse` callback (`{}`,
`updatedMCPToolOutput` or the error variant) is also an upstream-triggering frame, so it passes the
recheck in "Usage bounds" before it is forwarded.

Tests (fake-`claude` replay, one each): an unsolicited response and an unsolicited JSON-RPC notification;
a duplicate reply to a consumed `tools/call`; a reply with a correct inner ID and a wrong outer ID, and the
reverse; a reply naming another conversation; a reply for the wrong server and for the wrong method; a
`PostToolUse` output returned for a `PreToolUse` callback; a reply after `control_cancel_request`; a reply
after the entry's deadline; and a replay of a stale `request_id` after the process has restarted. For
error replies, one each: a control error variant and a JSON-RPC error with no outstanding entry; an error
with an extra key, a non-string `error`, an oversize message, or a JSON-RPC error carrying `data` or both
`result` and `error`; a second error, and an error after a result, for one entry; an error after
`notifications/cancelled` and after `control_cancel_request`; an error after the deadline; and any reply
naming a holder-issued notification. Each is refused, nothing reaches `claude`, and the refusal counts. A
valid JSON-RPC error and a valid control error variant to an outstanding `tools/call` each pass the usage
recheck and are forwarded once.

### Content blocks and numeric caps

These are proposed starting values, and the conditions under "Status of these caps and the table"
apply to them. They sit at or below the stock provider's own limits (500,000 characters per tool result,
`MAX_MCP_OUTPUT_TOKENS` 200,000 in P16). I did not verify Anthropic's per-image or per-document limits
here, so confirm that these caps stay at or below them.

**Allowed blocks.** `text`; `image` with a `base64` source and `media_type` exactly one of `image/png`,
`image/jpeg`, `image/gif`, `image/webp`; and, at the converter's input only, `document` with a `base64`
source and `media_type` `application/pdf`. Toward `claude` the holder sends `text` and `image` blocks. The
converter rasterizes every PDF, so a `document` block reaches `claude` only if a reviewed loosening
(see "Media: a separate re-encoder") allows it. The provider's converter produces `url` sources for URL attachments and calls
`new URL(...)` on tool-result URLs, which admits any scheme including `file:` (P16,
`convert-to-claude-message.ts` and `tools/result.ts`). A `url` source makes Anthropic's servers fetch
the address, which is a provider-side egress channel outside the holder's egress policy. The holder
therefore refuses every `source.type` other than `base64`, and any `file:` or `data:` URL. It checks that
the base64 is well formed and that the decoded leading bytes match the declared type.

| Frame | Cap |
|---|---|
| Any JSON line, either direction | 16 MiB, nesting depth 32, duplicate keys refused |
| `initialize` request | 1 MiB in total; system prompt 512 KiB |
| `user` frame | 2 MiB of text; up to 8 images in total **counting rasterized PDF pages**, 4 MiB decoded each at the converter's input and 1 MiB each after it; up to 2 PDFs, 8 MiB each at the converter's input; 12 MiB of base64 media in total after conversion; 64 blocks |
| `tools/call` result and `updatedMCPToolOutput` | 500,000 characters of text; up to 16 blocks in total (text, images and rasterized pages together); up to 6 images in total **counting rasterized PDF pages**, 4 MiB decoded each at the converter's input and 1 MiB each after it; no PDF in `mcp_message` results; up to 2 PDFs, 8 MiB each at the converter's input, in `updatedMCPToolOutput` only |
| `tools/list` | 128 tools; 64 KiB per input schema |
| `hook_callback` `tool_input` from `claude` | 1 MiB |
| `stream_event`, `assistant` frame from `claude` | 1 MiB each |
| `result` frame | 2 MiB |
| Per model call (reset at `message_start`), holder to sandbox | 16 MiB; 50,000 frames |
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
`tool_use` and `tool_result`, with `image` and `document` blocks refused until the media converter or a
per-block worst-case token ceiling exists (see Option B), and every `source.type` other than `base64`
refused. Tests 1 to 3 apply to the broker's request body, with the broker's 4xx as the refusal.

### Media: a separate re-encoder

Images and PDFs from the sandbox are attacker-chosen bytes. If the pinned binary decodes, resizes or
parses them before sending, they reach a native parser in the process that holds the OAuth token, and a
parser compromise there could echo the token through the model stream to the sandbox, which the egress
policy (I8) does not stop. I did not verify whether the binary decodes media in `user` frames or MCP
results. Two steps follow.

1. **Replay check.** Send a deliberately malformed image and a malformed PDF, each with valid magic bytes,
   through the pinned binary against the fake local upstream. Record whether the upstream body carries
   the original bytes unchanged or re-encoded or resized output, whether the process rejects or crashes on
   them, and how media near the binary's resize threshold is treated. The result goes in the replay record.
2. **Decision: re-encode in a separate process.** Whatever the replay shows, the holder does not receive
   sandbox media directly. A media converter runs first, as a separate process with no credentials, no
   network, no host paths and a memory and CPU limit, under its own identity and in its own namespace. It
   decodes each image and re-encodes it as PNG or JPEG within the dimension and byte caps with metadata
   stripped, and it rasterizes each PDF to images with a page cap, and it refuses anything it cannot
   decode. Its output then passes the holder's own checks (magic bytes, caps) before reaching `claude`.
   Capping dimensions below the binary's resize threshold is the rejected alternative: it leaves
   attacker-chosen bytes in the credentialed process and depends on a threshold that can change. A replay
   that shows the binary forwards media without decoding does not remove the converter, because one
   pinned build's observed behaviour cannot show that no path decodes. The holder itself never decodes media. The converter runs as one short-lived process per item, never
   shared across jobs. **Budget reconciliation.** Rasterized pages count as images against the frame's image cap and its block cap. Before it starts, the converter is told the frame's remaining image, block and byte budget, and it refuses, rather than truncates, any item that would exceed it. A PDF is therefore accepted only if its page count fits the budget that remains: at most 8 pages in a `user` frame and 6 in a tool result or `updatedMCPToolOutput`, less any other images already in the frame. Each rasterized page is re-encoded to at most 1 MiB with a longest edge of at most 1600 px (proposed starting values), so 8 pages stay below the 12 MiB media total. It applies a pixel-count limit (proposed 25 megapixels) and a page limit of 20, which is a hard ceiling and never the frame budget, before
   it allocates, and a wall-clock limit per item (10 seconds), and it is killed on any breach. Dropping the
   converter, or passing PDFs through as `document` blocks, would be a loosening and returns to security review. Test: a
   malformed image and PDF with valid magic bytes are refused by the converter, a converter process that is
   killed refuses the frame instead of falling through, and the converter has no network and no
   credentials (a fixture probe from inside it fails).
   **Open item (current Stage 0 / text-only status):** converter not built, media refused — `image` and `document` blocks are refused fail-closed in `user` frames (readable message, zero strikes, conversation continues without the media) and omitted in tool results (`"Image omitted: images are not supported with Claude yet."`) until a dedicated isolated converter PR completes its own Gate 1 review.

### Status of these caps and the table

The caps above and the protocol table are starting values and a design, not the final specification.
They are acceptable at this stage on these conditions:

- **(a)** The implementation Gate 1 fixes the exact caps, wire names and replay scenarios.
- **(b)** The caps are host-trusted configuration that the sandbox cannot influence.
- **(c)** Tightening a cap needs no review. Loosening a cap, or adding any type, subtype or field to the
  table, is a material design change that returns to security review. A build-failing replay must not
  be fixed by editing the table alone.
- **(d)** The replay scenarios are enumerated: the probe, a model and effort switch, an interrupt, a tool
  round trip, image and PDF results, side calls, catch-up after an idle stop, edit and undo, and the
  adversarial-model run of the credential canary test.
- **(e)** Subscription-only frames cannot be recorded offline: OAuth account shapes, and plan
  rate-limit or overage notices. A synthetic-key replay shows only the API-key path. The first confirmed
  live run is therefore a fail-closed reconciliation step, and any new frame found there goes back
  through the same review. The same applies to egress: a synthetic-key replay never shows OAuth refresh or
  claude.ai profile endpoints, so the first confirmed live run reconciles the I8 allowlist under
  fail-closed rules. A plan overage or usage notice in the stream, once recorded, is positive evidence for
  the I7 billing recheck.

### Usage bounds

The route follows [I4fa "Subscription request and usage bounds"](../../../prd_i4fa.md#subscription-request-and-usage-bounds)
and the I4d subscription-credit disclosure. These limits are local to the holder and counted by it.
The counts are **durable**: they are kept in the holder's private state, keyed to the instance and to wall
time, so a holder restart does not reset a window, and they survive a clock rollback by failing closed. They are not a provider-side monetary cap, and the plan allowance and any usage credits are consumed
on the user's account.

- **Atomic reservation before the first write.** Before it forwards a `user` frame to `claude`, and before
  any other upstream-triggering frame (below), the holder's supervisor atomically rechecks policy, approval,
  billing attestation and exposure, and reserves the worst case in each enforced unit in protected durable
  state: `active_concurrent < max_concurrent`, and for the job, five-hour and seven-day windows,
  `used + reserved + upper_bound <= cap`, where a dispatch's upper bound is its model-call cap and its
  wall-clock bound. Four live processes therefore cannot each pass the check and overshoot a window. It
  refuses when a required bound is unavailable or exhausted.
- **Durable `may_have_sent` and exposure hold.** The `may_have_sent` transition is persisted before the
  first write of the `user` frame to `claude`. After a crash, an abrupt kill, a disconnect or a missing
  result, the full reservation stays and an exposure hold applies. Policy edits, restart, route change and
  window rollover cannot clear it. Only independent, verified evidence of no submission, or of actual
  usage, settles it, and the worker cannot recover or acknowledge it. On the subscription route that
  evidence is the operator's attended reconcile against the plan's own usage view, recorded by the
  holder's supervisor; nothing automatic settles a hold. Test: a hold survives restart and window
  rollover, and only an attended reconcile record clears it. No new dispatch starts while a hold
  applies. This follows [I4fa](../../../prd_i4fa.md#subscription-request-and-usage-bounds)'s first-write rules.
- **Recheck before every upstream-triggering frame.** One dispatch can drive many model calls: each
  sandbox reply to a `tools/call` (a result, a JSON-RPC error or the control error variant) and each reply
  to a `PostToolUse` callback (`{}`, `updatedMCPToolOutput` or the error variant) can make `claude` call
  the upstream again. Before forwarding any of them, the supervisor rechecks lease, approval, billing attestation and
  the remaining caps, and consumes one model-call reservation. When `claude` issues several tool calls in
  one turn it may send all their results in one upstream call, so reservations can run ahead of real
  model calls; that errs toward refusing early and is accepted. If a recheck fails (revocation, attestation
  expiry, cap exhaustion or a hold), the holder forwards nothing, interrupts the dispatch and retires the
  process, so at most the call already in flight can still bill. Tests: revoke the lease, expire the
  attestation and exhaust a window in the middle of a dispatch, and observe zero further forwarded frames;
  start four processes at once near a cap, and observe the reservation refusing the excess; kill the
  holder between the reservation and `message_start`, and observe a persisted hold after restart that
  window rollover does not clear.
- **Units.** A dispatch is one accepted `user` frame. A model call is one `message_start` event from
  `claude`. A spawn is one launch of a `claude` process, for any reason.
- **Spawn cap.** The cap counts every spawn, including the conversation process, restarts after an idle
  stop, a tool-list or model change, and the side-call processes OpenCode starts for titles, summaries and
  compaction (the provider runs those in separate, unsaved processes; P16, `sessions.ts`). Proposed
  starting values: 64 spawns per job, 4 live processes at once, 16 spawns per hour.
- **Turn and call caps.** Proposed starting values: 200 dispatches per conversation, 100 model calls
  per dispatch, 1,000 model calls per job. The holder passes its own maximum-turn option to `claude`
  and discards any sandbox-supplied value. Verify the option name against the pinned binary.
- **Uncounted work.** A model call is a `message_start` the holder sees. The binary's own retries and
  background calls are not visible there, so each dispatch also has a wall-clock bound (proposed starting
  value 30 minutes) and each process a lifetime bound (2 hours). Work the holder cannot count is bounded by
  those, and the disclosure says so.
- **Accounting window.** Per job, and per rolling five-hour window and seven-day window per instance,
  with the caps set by the operator at enablement. At a cap the holder holds the route with a typed
  reason and needs foreground action to resume. It does not retry.
- **Billing recheck.** Before each dispatch the holder's supervisor rechecks the billing state against
  the protected approval, as I4fa requires. T2c has no broker in the model path, so this recheck is the
  holder's, not the broker's. The account's usage-credit setting is part of that state. Its value comes from an
  operator attestation with an expiry, as Option B's attestation does, since the supervisor never reads the
  login store and no API for it is named here. Absence or expiry means unknown. If it is on and
  the holder cannot verify no overage, the state is unknown and the route refuses unless the approval
  accepts that risk. The disclosure states that a native invocation can consume more upstream attempts
  than the local dispatch count.

### Other notes

P16 says tools run one at a time and the Claude process restarts when the tool list changes. Host
memory per conversation is an I4 exit-criteria measurement. A pinned OpenCode and SDK version are
required, and the exact binary pin is in I2. Plan limits (P11) apply.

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
| **A. T2c placement (b): stock OpenCode Claude Agent provider with a sandbox shim and a hardened host holder. Recommended primary. No live test until Anthropic confirms the topology in writing, unless the user separately amends Stage 0 (see the decisions).** | Uses the subscription. `claude` keeps its own loop. OpenCode's tools run in the sandbox under OpenCode's own permission system. Stock OpenCode and its own picker row. Reuses the holder custody, fixture and gate work. The unsplit form already ran live here. | Authorization unclear. A protocol bridge with a closed message table, larger than the text holder's surface. A split the stock provider does not document. Tied to the pinned SDK protocol. One host process per conversation, and edit, undo and resume re-send history. Plan limits apply, and usage-credit overflow bills at API rates if enabled. | About 37 to 54 days, excluding I3a, of which roughly 25 to 36 are the text-only profile and 12 to 18 the tools-on additions (MCP and hook rows, content rules and caps, media converter): shim and stdio transport 2 to 3; holder bridge, fixed launch, launch inputs, closed table, caps, redaction and stderr handling 7 to 10; verbatim invariant, exact binary pin and no-persistence sessions with their tests 3 to 4; usage bounds, spawn cap and disclosure wiring 3 to 4; fake-`claude` replay fixture with a refusal test per table row 5 to 7; the open I4b holder items (qualify the offline native text holder with a fake child, and the exact live topology) 3 to 5; media re-encoder with its replay check 3 to 5; egress policy implementation, environment constants and their assertions 2 to 3; the credential canary test with its liveness control, refresh run, network block, open and `execve` audit, adversarial fake model and runtime detector 4 to 6; the L3 admission check 1; the parser-differential test, whole-tree pinning with the flag-state check, durable usage windows and the extended L3 reads 2 to 3; reply correlation, the atomic reservation with durable hold and mid-dispatch rechecks, the closed spawn request and the mount hardening 2 to 3. |
| **B. T3: API-key Claude route behind the broker, on M1's reservation rules (below). Recommended fallback.** | Permitted by the primary sources. OpenCode's loop and tools unchanged. Fits I4d's instance model. No holder, no native child, no subscription credential. Provider-side spend limits exist. | Pay per token. The provider's limits are monthly and coarse. For a Pro account there are no included API credits. The `claude` kind admits only OpenAI-compatible packages today, so it needs an Anthropic package or Messages-to-Chat lowering (known gap, below). | 5 to 7 days (including the L3 admission check) **after** M1.1, M1.3 and I3a land. If M1.1 and M1.3 must also be built, about 13 to 21 days in total, excluding I3a. |
| **C. B delivered through LiteLLM.** | Reuses the open I4 gateway choice. May shorten key and routing code. | Adds a service and storage. M1 notes the rate-limit headers must still reach the broker. Reservation and refusal logic still need local code. | 2 to 4 days for the gateway plus about 2 for the policy, on the same prerequisites as B |
| **D. Claude through a cloud provider (Bedrock first).** | Permitted. Fits [I4e](../../../prd_i4e.md). Separate AWS billing and IAM caps. | Needs an AWS account and model access. Bedrock is a separate backlog item. | 3 to 5 days after the Bedrock adapter |
| **E. Ask Anthropic in writing (the user sends it).** Draft questions are below. | Could settle A, and T1 if wanted. No engineering. | Open-ended wait. Anthropic may decline or not answer. | 0 engineering. Hours to draft, days to months to answer. |
| **F. Usage credits ("extra usage") on the Claude account.** A billing mode for A or T1, and a question for E. | P9 says Anthropic may, at its discretion, let subscribers with usage credits enabled use certain third-party tools, charged to those credits. It would give a route with explicit billing. | Billed at standard API rates (P14), so its cost is close to B's, with a spend limit and auto-reload under the user's account settings. Not a separate technical route. Where overflow is unwanted, keep credits off so the subscription route stops at the plan limit. | 0 engineering. A policy and disclosure item inside A. |
| **G. Defer Claude.** Ship GPT and Gemini first. | No billing or authorization question. | The user's goal needs Claude. | 0 |

Compared on the same basis, excluding I3a: A is about 37 to 54 days and B about 13 to 21 days if
M1.1 and M1.3 are not already built (5 to 7 days if they are). M1.1 and M1.3 are needed for any paid
route and for the OpenAI path, so B's prerequisites are shared work. A's prerequisites are not.

### Recommendation

Do **E** now and start **A**'s offline work (shim, bridge, closed table and fixture against a fake
`claude`), beginning with the text-only profile. Do not run any live Claude subscription test, in T1 or T2c, until Anthropic confirms the exact
topology in writing. That is Stage 0 as written, unchanged. The I4d billing approval is not an
authorization record and cannot stand in for it. Whether to let a recorded operator acceptance replace
the confirmation is a separate decision for the user (below), not a default.

Build **B** as the fallback, and take it as the Claude route if A is declined or unconfirmed. B's
prerequisites (M1.1, M1.3, I3a) are needed for any paid route and for the OpenAI path, so they are worth
starting regardless. T1 stays disabled under the same gate, and A supersedes it as the subscription
route to confirm. The first live qualification of A is text-only. The tools step is separately authorized.

### If the user chooses to amend Stage 0 for T2c

This changes the gate. Stage 0 currently requires confirmation from the provider's documentation or
the provider before any live subscription test. If the user decides that a recorded acceptance may
stand in for T2c only, the record is a host-trusted file separate from the I4d billing approval, and the
route stays inactive without it. It names:

- the topology (T2c placement b), the **profile** (`off`, `on`, or each separately) and the holder
  specification revision;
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
  the default workspace. The broker classifies the upstream error payload **before** it scrubs it. A 400
  `invalid_request_error` whose message says the organization or workspace reached its specified usage
  limit (P13), and a 429 whose `error.details.error_code` is `enforced_spend_limit_reached` (no
  `retry-after`), are terminal holds on the route. An ordinary 400, such as a malformed request or a
  context-length error, is not a spend event. It is scrubbed and returned to the sandbox as a
  non-retryable error, its reservation settles on any usage it reports and is otherwise kept as
  `may_have_sent`, and it does not hold the route, so one malformed request cannot lock the route out. A
  400 the broker cannot classify holds that conversation, not the route, until the operator reviews it.
  The classification is matched on P13's documented error type, code and message prefix, and the
  matching is a replay-fixture item.
- **Credits and the hard cap.** Max, Ultra and Team plans include monthly API credits for a linked
  Console organization: USD 100, USD 200, and USD 20 or USD 100 per seat pooled up to USD 500 for Team. Pro, Free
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
  default; a response's `anthropic-workspace-id` header (P13) is absent or differs from the pinned workspace; the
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
- **Closed content blocks, text only at first.** The broker accepts only `text`, `tool_use` and
  `tool_result` blocks. It refuses every `image` and `document` block, and every `source.type` other
  than `base64`, including `url`, `file` and `data:` addresses (a `url` source makes Anthropic's servers
  fetch an address outside the broker's egress policy). Raw byte caps cannot bound what the provider bills
  for media: a small compressed PDF can expand to many pages and a compressed image to large dimensions,
  so the input tokens a block costs are not set by its byte size, and a worst-case reservation (M1) built
  on bytes would underestimate it, possibly across a long-context pricing tier. Media is therefore
  refused on this route until either an isolated converter with a page and dimension cap runs before the
  reservation is computed, or the tariff reserves the provider's documented worst-case token ceiling per
  image and per page, including long-context pricing. I did not verify Anthropic's page, dimension or
  token limits here. Tests: an image block, a PDF block, a `url`, `file:` and `data:` source and a
  `tool_result` carrying an image each get the broker's 4xx and no upstream write. M1.1's allowlist needs
  these rules.

### How it plugs into the existing broker, and known gaps

- The launch preconditions L1 to L3 apply to this route as they do to the holder path. L3 applies
  to this route with every criterion, candidate path and test listed above: a mounted shared home's
  `auth.json`, Claude Code login store and settings, and OpenCode configuration are all checked.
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
  error bodies. M1.1 and M1.3 are open. A spike probe named `oc_broker_http.py` exists under
  `docs/prds/spikes/l/`, but there is no production module of that name and no code has an
  `/llm/anthropic` route. Option B is built on them.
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

1. **Text-only first run (profile `off`).** OpenCode's built-in Claude Agent provider (OpenCode PR
   58782) can run the user's own unmodified `claude` through the public Agent SDK. May a single user run
   it with their own Pro or Max login, with no tools offered to `claude` and its built-in tools off, so
   that it only answers text prompts, when `claude` and its login stay on the user's workstation, OpenCode
   runs in a local sandbox on the same workstation, and the SDK's stdio is bridged between the two?
2. **Tools on (profile `on`).** The same arrangement, but with Claude Code's built-in tools off and
   OpenCode's tools exposed as MCP tools that OpenCode executes in the sandbox. May a single user run it
   with their own Pro or Max login?
3. Does the permission that OpenCode's PR author says Anthropic gave cover either bridged arrangement?
4. **T1.** May the same user run `claude` headless as a text-only model backend for OpenCode's own agent
   loop (no tools in `claude`, a relay between the sandbox and the workstation)? Questions 1 and 4 differ in
   who runs the loop and what OpenCode offers: in question 1 the stock provider drives `claude`, in
   question 4 OpenCode's own loop uses it as a model endpoint.
5. Which limits apply to these arrangements, and does usage-credit overflow apply to them?
6. Is there an approval process ("unless previously approved") for individual developers?

How the answers map to the route. A yes to question 1 covers the first live run (profile `off`). A yes to
question 2 covers the tools step (profile `on`) and not the first run. If Anthropic says yes to question 2
and no, or nothing, to question 1, the route stays closed and the order returns to the operator: the
text-first order of I4f milestone 3 does not let the tools step start first. A yes to question 4 covers
T1 only. Each confirmation and any recorded acceptance names its profile.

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
- Anthropic's per-image and per-document size, dimension, page and token limits, which the proposed caps
  must stay at or below and which Option B's reservation would need before media is allowed.
- Whether the pinned binary decodes, resizes or parses media from user frames or MCP results. The replay
  check is specified; the decision to re-encode does not depend on its answer.
- The exact `tools` list in the pinned binary's init frame when the `opencode` server is connected. The
  Agent SDK MCP reference (P5) says MCP tool names appear there, which is why the predicate allows them.
- How the SDK handles a spawn whose stderr is empty and whose exit status is one of the fixed set.
- The fields and token shapes inside `.credentials.json`. The pages I read give the path and mode only.
  The exact documented prefix family is to be cited at the implementation Gate 1.
- Whether the pinned binary sends server-initiated MCP requests (sampling, elicitation, `resources/*`)
  to the SDK server and over which control message. The table refuses them either way.
- Whether the pinned binary sends the subscription bearer when the Anthropic hostnames resolve to a test
  endpoint, and which hostnames its token refresh uses. The liveness control and the denied-connection
  log settle both at implementation.
- Whether `claude` expands `@`, slash or `!` text arriving through the system prompt, tool descriptions or
  tool results. The documentation I read does not say.
- Whether the managed-settings file is the effective source in the pinned build. P19 ranks remote
  (server-managed) settings above file settings and, under its default `first-wins`, ignores the lower
  source when a higher one delivers any policy key. A personal Pro login is not expected to receive remote
  settings, but the replay asserts which source `claude` reports and refuses the spawn if it is not the
  file.
- Whether the binary can bind an abstract Unix socket, and whether it reads the passwd home or
  `/run/user/<uid>` instead of `HOME` and `XDG_RUNTIME_DIR`. The replay settles both.
- Where the inbox socket lives when `HOME` and `/tmp` are private, and whether any setting moves it.
  P18 gives a per-user default and `/tmp/cc-socks-<uid>` as a fallback only.
- Whether `claude auth status` reports a claude.ai method when `CLAUDE_CODE_OAUTH_TOKEN` is used. Only
  relevant if the environment-token option is ever needed.
- Whether a below-floor binary refuses or ignores the verbatim option. The provider's comment says
  older binaries ignore it, which is why the holder checks the version itself.
- Anthropic's data retention and training terms for API and subscription traffic; not read.
- Console-side verification of spend limits through an API. Operator attestation plus the workspace
  header is the proposed substitute.
- Which Anthropic provider package the pinned OpenCode ships and how it handles a custom base URL.
- Claude Managed Agents with a self-hosted sandbox beyond one overview table.
- Host memory and latency of one `claude` process per conversation. This is an I4 exit-criteria
  measurement.
