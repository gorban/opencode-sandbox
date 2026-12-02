# prd_i4: Host model gateway and subscription routes

Parent: [prd_i](prd_i.md) · related: [worker fleet](prd_i2.md), [credential broker](prd_i3.md)

First local acceptance: [I4a OpenAI workstation connection and worker proof](prd_i4a.md).
Initial workstation sign-in qualification: [Claude Code](prd_i4b.md),
[Google Antigravity](prd_i4c.md). See [provider configuration and first-use sign-in](prd_i4d.md)
for the common CLI and orchestrator behavior. See [live rollout and ownership](prd_i4f.md) for
the order of implementation and tests. Later adapter: [Amazon Bedrock](prd_i4e.md).

## Gateway

- [ ] Keep the agent runtime, worktree and tools on the worker when the provider supports that
      split. Route model traffic to the trusted host over authenticated transport. Keep
      upstream API credentials and any host-owned subscription login on the trusted side.
- [ ] Provide API-key routes with broker identities scoped to a worker and job, model allowlists,
      request/token limits and revocation. Verify the managed-job credential boundary in
      [I3](prd_i3.md) before enabling a live route. Attribute model usage by worker and session.
      Make API billing and subscription usage visible and require opt-in for paid fallback.
- [ ] Preserve streaming, tool calls, cancellation and session separation. Record model,
      latency, usage and failure metadata for the dashboard and health monitor. Keep raw
      model inputs, outputs and provider credentials out of routine gateway logs.
- [ ] Validate eligible OpenAI subscription use against the provider's current authorization
      rules and documented inference path. Verify that the exact worker client, host
      authentication flow and entitlement work together. LiteLLM documents both gateway-owned
      ChatGPT credentials and client-owned forwarding. Its gateway-owned route defaults to
      the ChatGPT backend. OpenAI's open-source Sign in with ChatGPT inference guide specifies
      the public Responses API. Treat these as separate routes and record any gap.
      See [OpenAI inference](https://developers.openai.com/siwc/token-sharing-open-source/models-and-inference),
      [LiteLLM ChatGPT provider](https://docs.litellm.ai/docs/providers/chatgpt), and
      [LiteLLM Codex forwarding](https://docs.litellm.ai/docs/tutorials/openai_codex_byok).

## Feasibility spike — host-only Claude subscription routing

- [ ] **Question** — can remote OpenCode keep its own tools and conversation state on a worker
      while a trusted host runs supported Claude authentication and model calls? Keep the
      provider session on the host and follow the authorization scope of the integration.
- [ ] **Stage 0: authorization** — confirm with provider documentation or the provider that the
      exact topology, client, account entitlement, authentication and billing are permitted before
      any live subscription test. Treat the existing OpenCode integration as evidence for its own
      design only. Use mocks or the API-key baseline while authorization is unclear. If the proposed
      subscription route is unsupported, record it as blocked and keep it disabled. See
      [Anthropic authentication guidance](https://code.claude.com/docs/en/legal-and-compliance).
      Finding (read 2026-12-01, [authorization analysis](spikes/i4/claude-stage0/AUTHORIZATION.md)):
      no source read confirms or denies any topology analysed there. The current design, a native
      Claude Code holder as a tool-less backend under OpenCode's own loop, is unclear, at elevated
      risk and not confirmed, so keep it disabled and run no live test of it until Anthropic confirms
      the exact topology in writing. Stock OpenCode's Claude Agent provider, where unmodified `claude`
      keeps its own loop with its tools off and OpenCode's tools offered over MCP, is unclear and
      leans permitted. It ran live once in this repository ([I4b](prd_i4b.md#local-opencode-acceptance)).
      Placed on the host behind a sandbox shim, with the holder invariants and closed protocol table in
      the analysis, it carries OpenCode's tools with no host execution and no credential in the
      sandbox. It is the recommended primary route, with no live test until the written confirmation
      arrives. An API key is permitted and carries OpenCode's own loop and tools. It is the technical
      fallback and needs M1's pre-dispatch reservation rules. Stage 0 stays open and is unchanged.
- [ ] (decision needed) **Primary Claude route** — host-held stock Claude Agent provider with a
      sandbox shim and hardened holder (recommended, about 35–51 days excluding I3a: it also needs the
      closed protocol, media re-encoder, usage bounds, credential non-disclosure gate and the open I4b
      holder items; uses the subscription; no live test
      before written confirmation; the first qualification is text-only with OpenCode's tools off, behind
      one switch for a later, separately authorized tools step per I4f milestone 3), or the API-key route only (5–7 days after M1.1, M1.3 and I3a
      land, about 13–21 days if M1.1 and M1.3 must also be built, excluding I3a; pay per token), or
      defer Claude.
- [ ] (decision needed) **Ask Anthropic in writing** — the user sends the draft questions in the
      analysis, which name the text-only and tools-on profiles separately (no engineering, open-ended wait), or does not send them, in which case the
      subscription route stays disabled unless the next item is chosen.
- [ ] (decision needed) **Amend Stage 0 for T2c** — allow a recorded operator acceptance to stand in for
      written confirmation, for the stock-provider topology only. The analysis specifies the record
      (topology, binary and SDK versions, account lineage, sources read, expiry, revocation). Not
      the I4d billing approval, which does not authorize a provider topology. Without this change,
      Stage 0 stands as written.
- [ ] (decision needed) **API-fallback monthly cap and billing mode** — set once the primary route
      is chosen, before any live paid test.
- [ ] **Baseline** — OpenCode's built-in Claude Agent provider invokes the user's installed
      Claude Code through the Agent SDK. Its maintainer reports permission for that
      integration, whose specification requires both components on the same machine and
      describes a Claude process per conversation. LiteLLM's Claude subscription setup
      forwards client OAuth, with login and refresh at Claude Code. Neither establishes
      host-only auth for the proposed split. See the [OpenCode PR](https://github.com/anomalyco/opencode/pull/58782),
      [provider spec](https://github.com/Tarquinen/opencode/blob/claude-agent-provider/specs/v2/claude-agent-provider.md),
      [Anthropic guidance](https://code.claude.com/docs/en/agent-sdk/overview) and
      [LiteLLM Claude setup](https://docs.litellm.ai/docs/tutorials/claude_code_max_subscription).
- [ ] **Compare** — OpenCode and Claude Code on the trusted host with remote tool execution
      (closest to the documented integration, retains controller RAM use), or a thin
      host-side native Claude/SDK bridge with remote OpenCode (closer to the target, needs
      technical proof and provider confirmation for the new integration). Include the
      API-key gateway as a baseline and fallback.
- [ ] **Host execution boundary** — run either host client in an OS sandbox that exposes only
      its own provider session, the required provider connection and the authenticated remote-tool
      adapter. Deny model access to local files and shell, unrelated host credentials, inherited
      sockets and arbitrary network destinations. Disable built-in local tools and untrusted config,
      hooks and plugins. Allow only registered remote tools scoped to the correct job. Verify with
      mocks that local actions and cross-job requests fail before enabling any live route.
- [ ] **Exit criteria** — verify no provider login or token reaches the worker and no model action
      can invoke local host tools. Demonstrate streaming, tool-call round trips, per-session
      isolation, cancellation, refresh and provider-limit behavior on authorized paths. Measure
      host memory per active and idle session and proxy latency. Record supported and blocked
      paths and recommend proceed, revise or defer. Estimate 3–5 engineering days for the spike,
      excluding any wait for provider confirmation.

## Open choice

- [ ] (decision needed) **Gateway software** — LiteLLM for API-key routes (recommended first,
      routing and worker credentials included, adds a service and storage, 2–4 days) or a
      small provider adapter behind Caddy (smaller single-route deployment, more maintenance
      as providers grow, 3–5 days for one route). Evaluate subscription support separately.

[LiteLLM core](https://github.com/BerriAI/litellm/blob/main/LICENSE) uses MIT with separate
enterprise terms. [Caddy](https://github.com/caddyserver/caddy/blob/master/LICENSE) uses
Apache-2.0 and can provide HTTPS transport for a separately authenticated model adapter.
