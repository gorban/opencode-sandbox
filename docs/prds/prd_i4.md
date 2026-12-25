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

## Host-only Claude subscription routing

The planned Claude route runs the unmodified `claude` binary on the user's host, signed in with
the user's subscription. OpenCode's tools are offered over MCP (`mcp__opencode__*`) and execute
only inside the sandbox; no Claude credentials enter the sandbox or a remote computer. See the
[host-holder design](spikes/i4/claude-host-holder/DESIGN.md) for the T2c placement (b) process
structure, holder invariants `I1`–`I12`, closed protocol table, content caps, media re-encoder,
usage bounds, and launch preconditions `L1`–`L3`.

- [ ] **Native sign-in and readiness** — complete the attended host sign-in and fresh-process
      readiness check in [I4b](prd_i4b.md) using the unmodified `claude` binary and a dedicated
      host profile, with zero credentials inside the sandbox or on any remote computer.
- [ ] **Open host-holder protections** — implement, wire, and verify the remaining holder
      protections in [the host-holder design](spikes/i4/claude-host-holder/DESIGN.md): fixed
      launch and environment constants (`I1`, `I1a`), verbatim prompts and exact whole-tree binary
      pin (`I2`), no-persistence session ownership (`I3`), closed protocol and reply correlation
      (`I4`), closed content blocks and numeric caps (`I5`), identity redaction (`I6`), durable
      usage bounds and concurrency limits (`I7`), egress isolation (`I8`), custody (`I9`), channel
      binding and derived working directory (`I10`), stderr/exit/error boundary (`I11`),
      credential non-disclosure gate and canary test (`I12`), and launch preconditions (`L1`–`L3`).
- [ ] **Host execution boundary** — run the host holder in an OS sandbox that exposes only its own
      provider session, the required provider connection, and the authenticated sandbox-tool relay.
      Deny model access to local files and shell, unrelated host credentials, inherited sockets,
      and arbitrary network destinations. Disable built-in local tools and untrusted config, hooks,
      and plugins. Verify with mocks that local actions and cross-job requests fail before opening
      the live route.
- [ ] **First live qualification (text-only)** — once sign-in and the open protections clear
      review, run the first live subscription qualification in text-only profile (`tools=off`,
      OpenCode's tools off) and reconcile any subscription-only frames and egress allowlist entries
      fail-closed per [the host-holder design](spikes/i4/claude-host-holder/DESIGN.md#text-only-profile-and-the-tools-switch).
- [ ] **Tools step and exit criteria** — after text-only qualification clears, enable the `tools=on`
      profile with OpenCode MCP tools executing only inside the sandbox and the isolated media
      re-encoder. Verify no provider login or token reaches the worker and no model action can
      invoke local host tools. Demonstrate streaming, tool-call round trips, per-session
      isolation, cancellation, refresh, and provider-limit behavior; measure host memory per active
      and idle session, catch-up re-send cost, and proxy latency.

Reference baseline: [OpenCode PR 58782](https://github.com/anomalyco/opencode/pull/58782) and
[Claude Agent provider spec](https://github.com/Tarquinen/opencode/blob/claude-agent-provider/specs/v2/claude-agent-provider.md).

## Open choice

- [ ] (decision needed) **Gateway software** — LiteLLM for API-key routes (recommended first,
      routing and worker credentials included, adds a service and storage, 2–4 days) or a
      small provider adapter behind Caddy (smaller single-route deployment, more maintenance
      as providers grow, 3–5 days for one route). Evaluate subscription support separately.

[LiteLLM core](https://github.com/BerriAI/litellm/blob/main/LICENSE) uses MIT with separate
enterprise terms. [Caddy](https://github.com/caddyserver/caddy/blob/master/LICENSE) uses
Apache-2.0 and can provide HTTPS transport for a separately authenticated model adapter.
