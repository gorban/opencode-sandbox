# I4 Stage 0 · Claude subscription authorization and tool-carrying feasibility

Parent [I4 gateway](../../../prd_i4.md#feasibility-spike--host-only-claude-subscription-routing) ·
related [I4b Claude sign-in](../../../prd_i4b.md) · [I4fc multi-profile acceptance](../../../prd_i4fc.md) ·
[M1 provider-side tool policy](../../../prd_m1.md) · [I4d billing and instances](../../../prd_i4d.md)

**Status** · Research and Gate 1 recommendation. Documentation only. This work made no live
provider call, no sign-in, no credential read and no code change. Every source below was read on
**2026-12-01** from the public web unless a snapshot date is given. Quotes are fragments. Texts
change; recheck the dated pages before relying on this.

## Bottom line

1. **Nothing in the published sources confirms or denies any subscription topology.** The
   current design (T1: a native Claude Code holder used as a tool-less text backend behind an
   OpenCode picker row, with OpenCode's own agent loop in charge) is **unclear, at elevated risk,
   and not confirmed**. Keep it disabled, and run no live T1 test, until Anthropic confirms the
   exact topology in writing. That stance rests on "not confirmed", not on "prohibited".
2. **A second subscription topology fits the sources better (T2c).** Stock OpenCode's Claude Agent
   provider runs the user's unmodified `claude` through the public Agent SDK with Claude Code's
   built-in tools off and OpenCode's tools offered over MCP. This repository already ran it live
   in one process on one machine ([I4b](../../../prd_i4b.md#local-opencode-acceptance)). The sources
   leave it **unclear, leaning permitted**. It is viable for oc-sandbox only as a host-side split
   (placement b below) with a hardened holder.
3. **An Anthropic API key (T3) is permitted.** It also carries OpenCode's own tools, with no host
   execution and no subscription credential near the sandbox. It is the technical fallback, and the
   route to take if T2c is not confirmed.
4. **Recommendation.** Make T2c placement (b) the primary Claude route, gated on written
   confirmation or on the operator's recorded acceptance of the unresolved status. Build T3 behind
   the broker as the fallback, on top of M1's reservation rules. A billing choice remains for the
   user, so Stage 0 stays open and I4 carries `(decision needed)` items.

## Sources

Primary sources drive every conclusion. Secondary sources are pointers only.

| # | Source (primary) | Read | What it establishes |
|---|---|---|---|
| P1 | [Claude Code: Legal and compliance](https://code.claude.com/docs/en/legal-and-compliance) | 2026-12-01; snapshots 2026-03-01 and 2026-05-01 via the Internet Archive | Subscription OAuth, third-party developers, hosting rules; how the text changed |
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
| P15 | [OpenCode spec for the Claude Agent provider](https://github.com/Tarquinen/opencode/blob/claude-agent-provider/specs/v2/claude-agent-provider.md) (branch `claude-agent-provider`; it is the design OpenCode merged, not an Anthropic document) | 2026-12-01 | What the stock provider does: SDK use, tools, settings, login, limits |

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
- **How P1 changed.** Snapshot 2026-03-01 said OAuth was "exclusively for Claude Code and
  Claude.ai" and that using the tokens "in any other product, tool, or service", including the
  Agent SDK, was "not permitted". Snapshot 2026-05-01 had already dropped that sentence and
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
  attempt to "route third-party traffic against subscription limits". Read alone, the last phrase is a
  prohibition. Read with the discretion sentence, it describes a billing default with an allowed
  exception.
- **P10, current text.** The Agent SDK, `claude -p` and "third-party app usage" still draw from
  subscription limits for a signed-in plan. It does not say whether third-party use is authorized.
  The article is about billing.
- **P10, earlier text (snapshots 2026-05-19 and 2026-06-04).** It announced a separate monthly Agent
  SDK credit from June 15, 2026, covering the SDK, `claude -p`, GitHub Actions and "third-party apps
  that authenticate with your Claude subscription through the Agent SDK". The split was later paused
  and the line is gone. Together, the texts show that Anthropic's own billing pages treat this
  category as one that exists. They do not grant permission.
- **P9 and P10 are not reconciled.** P9 says third-party tools do not draw from subscription limits
  by default. P10 says third-party app usage still does. I record both and decide nothing from either.
- **Usage Policy (P7).** Under "Do Not Abuse Our Platform", users may not "resell, proxy, or
  otherwise provide access to Claude through unauthorized means", including services that route
  requests through consumer subscriptions. The frame is providing access to Claude. I confirmed
  the sentence in the page's raw HTML. It does not obviously reach a single person's tool on their own
  workstation, and no source says it does.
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
| T1 | Unmodified native Claude Code, workstation holder, **tool-less**, used as the text backend behind an OpenCode picker row. OpenCode's own agent loop runs in the sandbox, reached by a relay and the host broker. **Current design.** | **Unclear (elevated risk, not confirmed).** | In its favour: unmodified binary, the user's own login, one user, no credential leaves the holder, and `claude -p` stream-json is a documented, plan-metered mode (P4, P10). Risk factors: the toolset is stripped (`tools: []` in the init frame), OpenCode's loop rather than Claude Code's does the agent work, and requests cross a relay between placements. P9 frames third-party traffic against subscription limits as the default exclusion and P1 bars developers routing "on behalf of their users". Neither text speaks to this single-user case. |
| T2a | Claude Code invoked as a subagent or tool from OpenCode. It stays the agent and runs its **own** tools. | **Unclear.** | Same authorization class as T2c. Its own tools execute on the host, or its login must enter the sandbox. Either fails the security bar, so it is not usable here. |
| T2b | Claude Code on the host as the agent, built-in tools disabled, tools supplied over MCP and executed in the sandbox through the broker. | **Unclear.** | Superseded by T2c, which is the same idea reached through stock OpenCode. |
| **T2c** | **Stock OpenCode Claude Agent provider** (PR 58782, spec P15). Unmodified `claude` keeps its own agent loop. Its built-in tools are off. OpenCode's tools are offered as `mcp__opencode__*`. OpenCode runs each tool call, with its normal permission prompts, and returns the result. | **Unclear, leaning permitted.** | P1's end-user carve-out. The provider uses only the public SDK, never reads the saved login, and "never sits between Claude Code and Anthropic" (P15). P10 names this billing category. The stock provider ran live in this repository on an existing Pro login ([I4b](../../../prd_i4b.md#local-opencode-acceptance); that run had tool plugins disabled, so tool round trips were not exercised here). OpenCode merged it upstream, and its author asserts Anthropic permission without citing Anthropic text. Nothing from Anthropic confirms or denies it. P15 scopes it to a `claude` "installed and signed in on the same machine", not hosted or remote workspaces. The split below is therefore not what that statement covers. |
| T3 | Anthropic API key (Console, or Bedrock, Vertex, Foundry) behind the picker row. OpenCode's loop and tools unchanged. | **Permitted.** | P1 and P3 name API keys as the route for developers. P6 excepts API-key access from the automation ban. P8 governs it. |
| T4a | `claude setup-token` or `CLAUDE_CODE_OAUTH_TOKEN` placed in the sandbox, Claude Code run inside. | **Rejected on security.** | P2 documents the token for CI pipelines and scripts. It puts a one-year subscription credential in the agent-writable sandbox. This is T2c placement (a) too. |
| T4b | Anthropic written approval of T1 or T2c for this user. | **Permitted if obtained.** Not currently held. | P3 "unless previously approved" and P1 "contact sales" are the only routes named. |
| T4c | Claude Managed Agents with a self-hosted sandbox (API-key billed). | **Likely permitted, not studied.** | Only the P3 overview table was read. Anthropic's loop runs the agent, so OpenCode's tools and loop are not used. |
| T4d | Gateway forwarding of Claude Code's own OAuth (the LiteLLM tutorial cited in I4). | **Classes with T2.** | Claude Code is still the agent. A gateway that handles the login also meets P1's "intermediate" restriction. Not tested here. |
| T4e | Usage credits ("extra usage") on the Claude account funding T1 or T2c beyond plan limits. | **A billing mode, not a topology.** | P9's discretion sentence and P14. See Options. |

## T2c: security analysis

Pattern, in technical terms. oc-sandbox is an interface for unmodified harnesses that keep their own
agent loop. It is neither an agent loop driving them nor an inference backend for another loop.
T2c fits that pattern: `claude` runs its own loop, and OpenCode supplies tools and a UI.

**Placement (a): `claude` and its login inside the sandbox. Rejected.** The agent has file and shell
access to the credential and has a network path. It is T4a.

**Placement (b): host holder. Viable only with the hardening below.** OpenCode stays in the sandbox.
`OPENCODE_CLAUDE_PATH` points at a sandbox shim. The shim forwards the SDK's stdio (stream-json and
the control protocol) to a holder on the host, which runs the unmodified `claude` with the login.
Tools still execute in the sandbox. The credential never leaves the host.

The hazard is that the SDK side is sandbox-controlled, and it decides spawn flags, settings and
environment. P15 maps OpenCode config to Claude Code environment variables: `settings.baseURL` to
`ANTHROPIC_BASE_URL`, `headers` to `ANTHROPIC_CUSTOM_HEADERS`, `body` to `CLAUDE_CODE_EXTRA_BODY`,
and also `ANTHROPIC_API_KEY` and `ANTHROPIC_AUTH_TOKEN`. A sandbox that set the first would send the
host's OAuth bearer to an attacker endpoint. One that set an API key or auth token would change which
credential is used and who is billed, because P2 ranks those variables above the subscription login.
The holder must therefore:

- **Fix argv, settings and environment itself.** Ignore every sandbox-supplied flag and environment
  variable. Clear the variables above and any others that redirect, re-key or reconfigure requests.
  Use a private host config directory, a fixed empty working directory and a minimal environment.
- **Force built-in tools off.** Load no settings files, hooks, plugins, skills, memory or MCP
  configuration from disk. Verify the `system/init` frame reports no built-in tools, no disk-loaded
  plugins and only the expected MCP server, and refuse the turn otherwise, as the existing text holder
  does.
- **Allow only `mcp__opencode__*` tool names through the control channel.** Refuse any control request
  that adds or changes MCP servers (especially a stdio `command`, which would spawn on the host),
  hooks, permission mode, settings sources, working directories or model outside a holder allowlist.
  Only in-process SDK-style MCP servers served over the bridge are acceptable. Verify the exact
  control-request names against the pinned SDK version before implementation.
- **Restrict egress** to Anthropic's endpoints for the holder, under the same phase-specific policy
  the [Gate 1 walkthrough](../../i4f/claude-live-route/GATE1_WALKTHROUGH.md) proposes for the text
  holder.
- **Bound frames and sessions.** Cap line length, frame count, bytes per turn and tool-result size.
  Cap concurrent conversations, since P15 starts one process per conversation. Bound model, effort and
  max output tokens to an allowlist. Treat tool results returned from the sandbox as untrusted data
  entering the model, as for any route.
- **Keep the existing holder custody work.** Dedicated identity, private profile, non-dumpable
  process, cgroup retirement and the one-use dispatch discipline carry over from the text holder.
  Only the protocol layer is new.

Further notes. P15 says tools run one at a time and the Claude process restarts when the tool list
changes. Host memory per conversation is an I4 exit-criteria measurement. A pinned OpenCode and SDK
version are required, since the bridge depends on the SDK protocol. Plan limits (P11) apply, and
the account's usage-credit setting decides whether overflow past those limits is billed (see Options).

## Can any permitted or unclear topology carry OpenCode's tool calls?

- **T3 carries the whole OpenCode loop and is permitted.** The Messages API returns `tool_use`
  blocks, OpenCode runs its stock read, write, patch and shell tools in the sandbox, and the result
  goes back as `tool_result`. No tool runs on the host. The API key stays in the host vault and the
  sandbox holds only its scoped worker token.
- **T2c carries OpenCode's own tools, under Claude Code's loop, on the subscription.** In placement
  (b) no tool runs on the host and no subscription credential reaches the sandbox. Its authorization
  is unclear, leaning permitted.
- **T1 can carry tool calls technically.** The existing holder refuses tools by design (the offline
  fixture checks `tools: []`, no MCP, no hooks and `tool_calls` 0). A text protocol that makes
  Claude emit JSON tool calls, parsed by the adapter into function-call items, would execute nothing
  on the host. It would add to T1's risk factors, since it makes Claude Code a more complete inference
  backend. Do not build it unless T1 is confirmed.
- **T2a and T4a fail the stated security bar.** T2a runs tools on the host. T4a exposes the login.

## Options

Estimates are rough engineering days for one maintainer, excluding waits for provider confirmation
and for review. Add the Gate 1 and Gate 2 reviews and the real-Podman gates to every option.

| Option | Pros | Cons | Estimate |
|---|---|---|---|
| **A. T2c placement (b): stock OpenCode Claude Agent provider with a sandbox shim and a hardened host holder. Recommended primary, gated on written confirmation or the operator's recorded acceptance.** | Uses the subscription. Keeps the harness's own loop. OpenCode's tools run in the sandbox under OpenCode's own permission system. Stock OpenCode and its own picker row. Reuses the holder custody, fixture and gate work. The unsplit form already ran live here. | Authorization unclear. New protocol bridge (stream-json plus control protocol), a larger attack surface than the text holder. A split the stock provider does not document. Tied to the pinned SDK protocol. One host process per conversation. Plan limits apply, and usage-credit overflow bills at API rates if enabled. | 12–18 days for the shim, bridge, allowlist, a fake-`claude` replay fixture and integration. Offline work needs no live provider call. Live tests wait for the gate. |
| **B. T3: API-key Claude route behind the broker, on M1's reservation rules (below). Recommended fallback.** | Permitted by the primary sources. OpenCode's loop and tools unchanged. Fits I4d's instance model. No holder, no native child, no subscription credential. Provider-side spend limits exist. | Pay per token. The provider's limits are monthly and coarse. For a Pro account there are no included API credits. The `claude` kind admits only OpenAI-compatible packages today, so it needs an Anthropic package or Messages-to-Chat lowering (known gap, below). | 4–6 days **after** M1.1, M1.3 and I3a land. If M1.1 and M1.3 must also be built, about 12–20 days in total, excluding I3a. |
| **C. B delivered through LiteLLM.** | Reuses the open I4 gateway choice. May shorten key and routing code. | Adds a service and storage. M1 notes the rate-limit headers must still reach the broker. Reservation and refusal logic still need local code. | 2–4 days for the gateway plus about 2 for the policy, on the same prerequisites as B |
| **D. Claude through a cloud provider (Bedrock first).** | Permitted. Fits [I4e](../../../prd_i4e.md). Separate AWS billing and IAM caps. | Needs an AWS account and model access. Bedrock is a separate backlog item. | 3–5 days after the Bedrock adapter |
| **E. Ask Anthropic in writing (the user sends it).** Draft questions are below. | Could settle A, and T1 if wanted. No engineering. | Open-ended wait. Anthropic may decline or not answer. | 0 engineering. Hours to draft, days to months to answer. |
| **F. Usage credits ("extra usage") on the Claude account.** A billing mode for A or T1, and a question for E. | P9 says Anthropic may, at its discretion, let subscribers with usage credits enabled use certain third-party tools, charged to those credits. It would give a route with explicit billing. | Billed at standard API rates (P14), so its cost is close to B's, with a spend limit and auto-reload under the user's account settings. Not a separate technical route. Where overflow is unwanted, keep credits off so the subscription route stops at the plan limit. | 0 engineering. A policy and disclosure item inside A. |
| **G. Defer Claude.** Ship GPT and Gemini first. | No billing or authorization question. | The user's goal needs Claude. | 0 |

### Recommendation

Do **E** now and start **A**'s offline work (shim, bridge and allowlist against a fake `claude`). Do
not run any live Claude subscription test, in T1 or T2c, until Anthropic confirms the exact topology
in writing or the operator records acceptance of the unresolved status through the protected
standing-approval flow (I4d). Build **B** as the fallback, and take it as the Claude route if A is
declined. B's prerequisites (M1.1, M1.3, I3a) are needed for any paid route and for the OpenAI path,
so they are worth starting regardless. T1 stays disabled under the same gate, and A supersedes it as
the subscription route to confirm.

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
- The control-request names and flags of the pinned Agent SDK and `claude` version, which the T2c
  holder allowlist depends on.
- Anthropic's data retention and training terms for API and subscription traffic; not read.
- Console-side verification of spend limits through an API. Operator attestation plus the workspace
  header is the proposed substitute.
- Which Anthropic provider package the pinned OpenCode ships and how it handles a custom base URL.
- Claude Managed Agents with a self-hosted sandbox beyond one overview table.
- Host memory and latency of one `claude` process per conversation. This is an I4 exit-criteria
  measurement.
