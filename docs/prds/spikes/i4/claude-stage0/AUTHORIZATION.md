# I4 Stage 0 · Claude subscription authorization and tool-carrying feasibility

Parent [I4 gateway](../../../prd_i4.md#feasibility-spike--host-only-claude-subscription-routing) ·
related [I4b Claude sign-in](../../../prd_i4b.md) · [I4fc multi-profile acceptance](../../../prd_i4fc.md) ·
[M1 provider-side tool policy](../../../prd_m1.md) · [I4d billing and instances](../../../prd_i4d.md)

**Status** · Research and Gate 1 recommendation. Documentation only. This work made no live
provider call, no sign-in, no credential read and no code change. Every source below was read on
**2026-12-01** from the public web. Quotes are fragments. Texts change; recheck the dated
pages before relying on this.

## Bottom line

1. **Published Anthropic terms do not authorize the current design (T1)**: a native Claude Code
   holder used as a tool-less text backend behind an OpenCode picker row, with OpenCode's own agent
   loop in charge. On the best reading of the primary sources it is the third-party-harness case
   Anthropic says it does not permit. No source grants a single-user exemption. Keep it blocked and
   disabled.
2. **Claude Code as the agent (T2) is unclear.** Nothing found addresses a third-party program
   running `claude -p`. Nothing found grants permission either.
3. **An Anthropic API key (T3) is permitted** and is the only route found that carries OpenCode's
   own tool calls with OpenCode's loop, without host tool execution and without subscription
   credentials anywhere near the sandbox.
4. **Recommendation:** build an API-key Claude route behind the existing broker with its own billing
   policy. Do not enable T1 or T2 until Anthropic confirms the exact topology in writing. A billing
   choice is the user's, so Stage 0 stays open with a `(decision needed)` item in I4.

## Sources

Primary sources drive every conclusion. Secondary sources are pointers only.

| # | Source (primary) | Read | What it establishes |
|---|---|---|---|
| P1 | [Claude Code: Legal and compliance](https://code.claude.com/docs/en/legal-and-compliance) | 2026-12-01 | Subscription OAuth, third-party developers, hosting rules, usage-limit assumption |
| P2 | [Claude Code: Authentication](https://code.claude.com/docs/en/authentication) | 2026-12-01 | Credential precedence, `claude setup-token`, where logins are stored |
| P3 | [Agent SDK overview](https://code.claude.com/docs/en/agent-sdk/overview) and [quickstart](https://code.claude.com/docs/en/agent-sdk/quickstart) | 2026-12-01 | API key for SDK products; the "claude.ai login or rate limits" note |
| P4 | [Run Claude Code programmatically](https://code.claude.com/docs/en/headless) | 2026-12-01 | `claude -p` is a documented mode; `--bare` never reads OAuth |
| P5 | [Agent SDK: MCP](https://code.claude.com/docs/en/agent-sdk/mcp) | 2026-12-01 | Host-supplied MCP tools; in-process SDK servers |
| P6 | [Consumer Terms](https://www.anthropic.com/legal/consumer-terms), effective Oct 8, 2025 | 2026-12-01 | Section 3 item 7 (automated access), Section 2 (no credential sharing) |
| P7 | [Usage Policy](https://www.anthropic.com/legal/aup), effective Nov 12, 2026 | 2026-12-01 | Resale and proxy clause naming consumer subscriptions |
| P8 | [Commercial Terms](https://www.anthropic.com/legal/commercial-terms), effective Jun 17, 2025 | 2026-12-01 | Terms governing API keys and the SDK |
| P9 | [Help Center: Log in to your Claude account](https://support.claude.com/en/articles/13189465-log-in-to-your-claude-account) (undated; "updated over a week ago") | 2026-12-01 | Third-party tools and subscription limits |
| P10 | [Help Center: Use the Claude Agent SDK with your Claude plan](https://support.claude.com/en/articles/15036540-use-the-claude-agent-sdk-with-your-claude-plan) (page dated Oct 30, 2026) | 2026-12-01 | SDK and `claude -p` billing, paused June 15 split, Oct 7 note |
| P11 | [Help Center: Using Claude Code with your Pro or Max plan](https://support.claude.com/en/articles/11145838-using-claude-code-with-your-pro-or-max-plan) (page dated Oct 30, 2026) | 2026-12-01 | Scope: individual interactive use; silent on third-party tools |
| P12 | [Platform docs: API credits for subscribers](https://platform.claude.com/docs/en/about-claude/api-credits-for-subscribers) and [Help Center copy](https://support.claude.com/en/articles/17154008-monthly-api-credits-for-max-ultra-and-team-plans) | 2026-12-01 | Max and Ultra monthly API credits; Pro not eligible |
| P13 | [Platform docs: Rate limits and spend limits](https://platform.claude.com/docs/en/api/rate-limits) | 2026-12-01 | Org and workspace spend limits and their error behaviour |

Secondary pointers (not relied on for any conclusion): The Register,
[2026-02-20](https://www.theregister.com/2026/02/20/anthropic_clarifies_ban_third_party_claude_access/)
and [2026-04-06](https://www.theregister.com/2026/04/06/anthropic_closes_door_on_subscription/),
which report Anthropic staff statements on X (a January 2026 thread and an April 3 post) and an
unnamed spokesperson statement. I could not fetch the X posts (HTTP 402), so those statements are
unverified. [OpenCode PR 58782](https://github.com/anomalyco/opencode/pull/58782): its author
asserts permission from Anthropic ("we got permission") and offers no Anthropic text. I treat that
as unverified, and I4's existing wording ("its maintainer reports permission") is consistent with
that. [claude-code issue 82266](https://github.com/anthropics/claude-code/issues/82266): a feature
request to allow subscription auth in third-party apps, still open, no Anthropic reply on the page.

### What the primary sources say

- **OAuth is for Anthropic's own products (P1).** Subscription OAuth is "intended exclusively" for
  plan purchasers and designed for ordinary use of Claude Code and "native Anthropic applications".
- **Developers use API keys (P1, P3).** Developers building products that interact with Claude,
  "including those using the Agent SDK", should use API key authentication through Console or a
  supported cloud provider. Anthropic "does not permit third-party developers" to offer Claude.ai
  login or to route requests through Free, Pro, Max or Ultra plan credentials "on behalf of their
  users". Developers also may not collect, store or "intermediate" Claude.ai credentials or session
  tokens (P1). The SDK pages repeat this and add "unless previously approved" (P3), which names a
  written-approval path.
- **The one carve-out (P1).** The restriction does not stop an end user from signing in to the
  unmodified Claude Code binary with their own subscription, including where a platform hosts
  Claude Code. The same page's hosting rules require an unmodified binary and require each end
  user to authenticate with their own credentials.
- **Usage assumptions (P1).** Advertised Pro, Max and Ultra limits assume "ordinary, individual
  usage" of Claude Code and the Agent SDK. Anthropic reserves enforcement "without prior notice".
- **Third-party tools and subscription limits (P9).** The preferred route for third-party software
  is API key authentication or linked billing. Subscription use is for Anthropic's native apps and
  Claude Code. The page prohibits attempts to "route third-party traffic against subscription
  limits" and says anyone building a tool for others should use API keys.
- **Usage Policy (P7).** Under "Do Not Abuse Our Platform", users may not resell, proxy or provide
  access to Claude through unauthorized means, "including services that route requests through
  consumer subscriptions". I confirmed this sentence in the page's raw HTML.
- **Consumer Terms (P6).** Section 3 item 7 forbids "automated or non-human means" of access
  (bot, script), except via an "Anthropic API Key" or where Anthropic "explicitly" permits it.
  Section 2 forbids sharing account credentials.
- **Programmatic Claude Code is documented, and metered against the plan (P4, P10).** `claude -p`
  is a supported mode. P10 says that, signed in with a plan, the Agent SDK and `claude -p` "still
  draw from your subscription limits", and says third-party app usage does too. P10 does not say
  third-party apps are authorized. It also does not describe developer conditions. Monthly API
  credits cover SDK and `claude -p` only through a Console API key (P12).
- **Official statement on a wrapper around `claude -p`:** none found. The primary pages never
  address a third-party agent loop that drives the Claude Code binary as a model backend.
  Secondary reports say the same gap exists in Anthropic's public statements.

## Topologies

| ID | Topology | Verdict | Key reason |
|---|---|---|---|
| T1 | Unmodified native Claude Code, workstation holder, **tool-less**, used as the text backend behind an OpenCode picker row. OpenCode's agent loop runs in the sandbox. **Current design.** | **Prohibited on best reading.** Residual ambiguity: single-user carve-out unconfirmed. | P7 names services that "route requests through consumer subscriptions". P9 prohibits routing "third-party traffic against subscription limits". P1 does not permit routing plan credentials on behalf of users. The P1 carve-out covers an end user running Claude Code, not a harness borrowing it as a model. |
| T2a | Claude Code invoked as a subagent or tool from OpenCode. Claude Code stays the agent and runs its **own** tools. | **Unclear.** Leans permitted on credential handling, unresolved on harness use. | Unmodified binary, user's own login, Claude Code as the agent matches P1's carve-out. Automated invocation from a third-party loop is not addressed (P4, P10 are silent), and Section 3 item 7 (P6) bars scripted access unless explicitly permitted. Its own tools execute on the host, or the login must enter the sandbox. Either fails the security bar, so it is not a usable answer here. |
| T2b | Claude Code on the host as the agent, built-in tools disabled, tools supplied over MCP and executed in the sandbox through the broker. | **Unclear**, the same authorization class as T2a. | P5 documents host-supplied MCP tools and in-process SDK servers, and P3 documents limiting built-in tools. It removes the host-execution objection. OpenCode's loop is no longer the agent, so it is not a picker row of the stock kind. |
| T3 | Anthropic API key (Console, or Bedrock, Vertex, Foundry) behind the picker row. OpenCode's loop and tools unchanged. | **Permitted.** | P1 and P3 name API keys as the route for developers. P6 excepts API-key access from the automation ban. P8 governs it. |
| T4a | `claude setup-token` or `CLAUDE_CODE_OAUTH_TOKEN` placed in the sandbox, Claude Code run inside. | **Authorization unclear. Rejected on security.** | P2 documents the token for the user's own CI and scripts. It puts a one-year subscription credential in the agent-writable sandbox. |
| T4b | Anthropic written approval of T1 or T2 for this user. | **Permitted if obtained.** Not currently held. | P3 "unless previously approved" and P1 "contact sales" are the only routes named. |
| T4c | Claude Managed Agents with a self-hosted sandbox (API-key billed). | **Likely permitted, not studied.** | Only the P3 overview table was read. Anthropic's loop runs the agent, so OpenCode's tools and loop are not used. Not a fit for the goal; listed for completeness. |
| T4d | Gateway forwarding of Claude Code's own OAuth (the LiteLLM tutorial cited in I4). | **Classes with T2.** | Claude Code is still the agent. A gateway that handles the login also meets P1's "intermediate" restriction. Not tested here. |

### Why T1 is classed prohibited, and what would change that

- T1 is the Antigravity pattern. The lane brief cites clause 6 of Antigravity's terms as forbidding a
  harness used as a raw model proxy for an external agent loop. I did not re-read those terms here.
  Anthropic's wording is different but lands in the same place: OpenCode's loop, not Claude Code, is
  the agent, and Claude Code is reduced to a model endpoint reached through plan credentials.
- Mitigations are real but unconfirmed: unmodified binary, the user's own login, one user, nothing
  resold, and the credential never leaves the holder. P1's carve-out is written for an end user
  running Claude Code. P1's prohibition is written for "third-party developers" routing requests
  "on behalf of their users". A single-user personal setup is both. No source says which sentence wins.
- Practical stance: Stage 0 asks for confirmation that the exact topology is permitted. It is not
  confirmed. Account enforcement can happen "without prior notice". The cost of being wrong falls
  on the user's subscription. Fail closed.

## Can any permitted topology carry OpenCode's tool calls?

**Yes, one: T3.**

- **T3** carries the whole OpenCode loop. The Messages API returns `tool_use` blocks, OpenCode runs
  its stock read, write, patch and shell tools in the sandbox, and the result goes back as
  `tool_result`. No tool runs on the host. The API key stays in the host vault and the sandbox holds
  only its scoped worker token.
- **T1 can carry tool calls technically, not by permission.** The existing holder refuses tools by
  design (the offline fixture checks `tools: []`, no MCP, no hooks, and `tool_calls` 0). A text
  protocol that makes Claude emit JSON tool calls, parsed by the adapter into function-call items, would
  work and would execute nothing on the host. It is the same raw-proxy use as T1, so it inherits
  T1's verdict. Do not build it.
- **T2b can carry tool calls under Claude Code's loop.** Tools would be re-implemented as MCP tools
  and executed in the sandbox through the broker. It would not be OpenCode's built-in tools, would
  not be OpenCode's loop, and remains in the unclear class. Treat it as a later option after
  written confirmation.
- **T2a and T4a fail the stated security bar.** T2a runs tools on the host. T4a exposes the login.

## Options

Estimates are engineering days for one maintainer, excluding waits for provider confirmation and for
review. They assume the M1 per-provider body allowlist and the I3a managed-worker isolation land as
planned. Add their cost if they do not.

| Option | Pros | Cons | Estimate |
|---|---|---|---|
| **A. API-key Claude route behind the broker (recommended).** New `claude` instance with `auth_mode = "api_key"`, host-vault key, M1's Anthropic route, own billing policy (below). | Permitted by the primary sources. OpenCode's stock tools and loop work. Fits I4d's instance model. No holder, no native child, no subscription credential. Provider-side spend limits exist. | Pay-per-token, not the subscription. Provider spend limits are monthly and coarse, so the local ledger must be primary. Pro has no included API credits. | 4–6 days for the route and ledger, plus fake-upstream tests and the real-Podman gates. First live paid test needs separate authority per I4d. |
| **B. A, delivered through LiteLLM.** | Reuses the open I4 gateway choice. May shorten key and routing code. | Adds a service and storage. M1 notes the rate-limit headers must still reach the broker. Billing policy and refusal logic still need local code. | 2–4 days for gateway plus about 2 for the policy, 4–6 total |
| **C. Claude through a cloud provider (Bedrock first).** | Permitted. Fits [I4e](../../../prd_i4e.md). Separate AWS billing and IAM caps. | Needs an AWS account and model access. Bedrock is already a separate backlog item. | 3–5 days after the Bedrock adapter, if that lands first |
| **D. Seek written confirmation for T1 or T2 and wait.** The user, not an agent, writes to Anthropic. A draft question is below. | Could unlock subscription use. Costs no engineering. | Open-ended wait. No engineering until it arrives. Anthropic may decline. Nothing in the docs suggests a personal exemption. | 0 engineering. Hours to draft, days to months to answer |
| **E. T2b spike: Claude Code on the host as agent with tools bridged to the sandbox.** | Removes the host-execution objection. Subscription credential stays on the holder. | Not OpenCode's tools or loop. Still unclear authorization. Large new surface to defend (Claude Code's many built-in features must stay off). | 8–12 days, only after D succeeds |
| **F. Defer Claude.** Ship GPT and Gemini first. | No billing or legal risk. | The user's goal needs Claude. | 0 |

### Recommendation

Do **A** now and run **D** in parallel if the user wants a subscription route. Keep T1 and T2
disabled and unqualified until D returns a written yes for the exact topology. Do not run any live
subscription test. A uses the same plugin points I4d, M1 and I4e already define, so it adds no new
custody class. It leaves OpenCode's own tools doing the work inside the sandbox.

## API-key route: billing policy

This is the proposed contract for Option A. It extends the existing I4d rules ("never fall back to
ambient API-key environment variables", per-instance isolation, no automatic paid fallback).

- **Separate instance, separate label.** The row reads as API billing, for example
  `claude-sonnet (API) · <label>`. It never shares an instance, credential generation or ledger with
  a subscription route. No automatic fallback between subscription and API, in either direction.
  I4 already requires opt-in for paid fallback.
- **Credential custody.** A host-vault `credential_ref`, resolved by the broker after policy admits
  the route. Never read `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN` from the environment. Never put
  the key in argv, TOML, logs or worker state. A rotation advances the credential generation and
  invalidates leases before the next dispatch.
- **Disclosure at enablement.** Show instance, models, billing mode (pay per token against a named
  Console organization), the local caps, whether a provider-side limit has been attested, and the
  expected plan credit. Max and Ultra include monthly API credits, $100 and $200, only when the
  Console organization is linked. Pro and Free are not eligible (P12). Do not assume credits exist.
  Record the operator's explicit acceptance, bound to the approval. A billing change retires the
  approval.
- **Local spend caps (primary control).** A durable per-instance USD ledger on the host, with
  per-job, per-day and per-month caps set by the operator, derived from the usage fields in each
  response times a pinned, reviewed price table. A model missing from the price table is refused.
  Clamp `max_tokens` to the lease cap (M1). Bound input size per request, retries per request and
  concurrent requests per job. Retries do not multiply spend. Only one bounded retry after a
  transport error, none after any response that carried usage. Stop at the cap with a typed hold
  that needs foreground operator action. Never auto-resume.
- **Provider-side caps (backstop, disclosed as coarse).** Use a dedicated Console workspace for this
  route with a workspace spend limit, and an organization spend limit below the tier cap (P13). P13
  says a spend limit on the default workspace "might not count or stop some usage", so refuse an
  operator attestation that names the default workspace. Provider behaviour at the cap differs by
  case: the operator's own limit returns HTTP 400 `invalid_request_error`, and the tier cap returns
  HTTP 429 `enforced_spend_limit_reached` with no `retry-after` (P13). The broker treats both as a
  terminal hold, not as retryable.
- **Refuse on unknown billing.** Hold the route, with zero upstream writes, when any of these is true:
  the credential reference does not resolve; the key's generation changed since approval; the
  operator has not attested the workspace and its limit; a response's `anthropic-workspace-id`
  header (P13) differs from the pinned workspace; a response carries no usable `usage` block; the
  model is unpriced; the local ledger is unreadable or reports a clock or sequence regression. The
  workspace-header check can only fire after a response, so a mismatch costs at most one bounded
  canary. Paid `api_key` routes already need separate authority for the first live test (I4d).
- **Attribution.** Record usage per worker, job and session, with model and latency, and keep raw
  prompts and outputs out of routine logs (I4 gateway items). The ledger is part of the audit trail.
- **Provider-executed tools stay blocked.** M1 already rejects `mcp_servers`, `container` and
  server-executed tool types, so the model provider cannot be used as an exfiltration path.

### How it plugs into the existing broker

- The `claude` provider kind and scoped ID `claude/<label>` already exist in `oc_claude` and
  `oc_providers`. The route adds an `api_key` auth mode beside the inert text adapter, as I4d's TOML
  example does for `openai`.
- M1 already plans an Anthropic route on the per-job host broker (`/llm/anthropic/v1/messages`) with
  the same per-job lease and revocation, a closed request-body allowlist, stripped client beta
  headers, rate-limit header capture, and scrubbed error bodies.
- OpenCode in the sandbox needs a provider entry pointing at the local relay with the worker token as
  its API key. Whether the pinned OpenCode's stock Anthropic provider package takes that entry as
  is, or whether the entry must use another compatible package, is **not verified here**. Check it in
  the implementation PR against the pinned version. The existing subscription entry uses an
  OpenAI-compatible Responses package and text-only lowering, which cannot carry tool calls.
- The native holder, keyring custody and crash-collector work in `oc_claude` are not needed for
  this route. They stay dormant for a subscription route that may never be authorized.
- All existing gates still apply before the route is called qualified: I3a worker isolation, M1
  request and tool controls, the I4fc acceptance matrix with read, write and shell through the
  selected provider's tool continuation, and Human review.

## Questions to put to Anthropic (for the user to send, if wanted)

Drafted so the answer settles Stage 0. Nothing here was sent.

1. May a single user, signed in to the unmodified Claude Code binary with their own Pro or Max plan on
   their own workstation, run it headless (`claude -p` or the Agent SDK) as the model backend for a
   separate open-source agent (OpenCode), with Claude Code's built-in tools disabled, one user and no
   resale?
2. If not, may that user run Claude Code as the agent, with its tools supplied by an MCP server that
   executes them in an isolated sandbox, driven from a third-party interface?
3. Does either arrangement change which usage limits apply, or the enforcement risk to the account?
4. Is there an approval process ("unless previously approved") for individual developers?

## Not verified

- No Anthropic statement on a third-party loop driving `claude -p`; the two X posts reported by the
  press could not be fetched.
- Whether the Help Center pages and Claude Code docs hold the same text for all account types and
  regions, and whether they change after 2026-12-01. Several pages show recent edit dates.
- Anthropic's data retention and training terms for API traffic; not read.
- Console-side verification of spend limits through an API. Operator attestation plus the workspace
  header is the proposed substitute.
- The pinned OpenCode's Anthropic provider package and how it handles a custom base URL.
- Antigravity clause 6, taken from the lane brief and not re-read.
- Claude Managed Agents with a self-hosted sandbox beyond one overview table.
