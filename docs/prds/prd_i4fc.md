# I4fc: Multi-profile inference and sandbox tool acceptance

Parent: [I4f live rollout](prd_i4f.md) · related:
[I4d provider configuration](prd_i4d.md),
[I4fa ordinary launch](prd_i4fa.md),
[I4fb physical proxy evidence](prd_i4fb.md),
[I3a worker credential isolation](prd_i3a.md), and
[M1 provider-side tool policy](prd_m1.md).

The user-facing target is one ordinary `oc-sandbox` launch with every enabled,
qualified subscription instance available in stock OpenCode. The picker shows
the model first and the configured instance name second. GPT, Claude, and
Gemini can each answer an arbitrary short text prompt in a fresh conversation;
then OpenCode's built-in file and shell tools work inside the managed sandbox.
Initial connection may be interactive on the trusted workstation. A healthy
configured instance does not need a second approval prompt on each launch.
This is the primary user outcome; [I4fb](prd_i4fb.md) tracks evidence that
blocks unsafe promotion of the relevant routes.

## Incremental acceptance

- [ ] Exercise two named instances of one provider kind and overlapping model
  names across provider kinds. Selecting a row must bind the exact instance,
  model, placement, credential generation, and billing policy; labels alone
  never carry routing authority. A disabled or unqualified instance starts no
  relay. A held instance does not block an unrelated eligible instance.
- [ ] Verify the same configured set in ordinary Full and `--mini` launches.
  Test a fresh session and a new conversation after a model switch. Each
  qualified GPT, Claude, and Gemini route must return the selected model's
  response to `Reply with exactly: ok` and another short prompt, with zero
  unintended tools or requests to the other instances. Enforce each provider's
  reviewed request and attempt bound on the selected route too: title,
  summary, retry, restore, compaction, and other background calls need their
  own authority. Record actual provider entitlement and usage separately from
  local route evidence.
- [ ] Before any route is called qualified, complete the applicable
  [I3a managed-worker isolation](prd_i3a.md),
  [M1 request, tool, and fallback controls](prd_m1.md),
  [I4 route authorization](prd_i4.md), and provider-specific gates.
  Claude subscription use also requires its
  [Stage 0 authorization](prd_i4.md#feasibility-spike--host-only-claude-subscription-routing).
  A synthetic result in I4fb is evidence, not runtime dispatch authority.
- [ ] For each provider, prove the native holder cannot execute host-local
  tools, start provider-managed compute or network tools, or expose its login
  to the worker. The worker receives only a scoped route. A sandbox with file
  and shell access must not read workstation credentials, SSH material, other
  jobs' state, or unrelated broker profiles. Use synthetic sentinels to test
  the denied paths; keep real secrets out of fixtures.
  Spike: a read-only [boundary probe](spikes/i4f/i4fc/sandbox-boundary/probe.py), its
  [expected verdicts under today's launcher flags](spikes/i4f/i4fc/sandbox-boundary/BASELINE.md)
  and the [Gate 1 design](spikes/i4f/i4fc/sandbox-boundary/GATE1_WALKTHROUGH.md#1-what-within-reason-means).
  The first ordinary-launch run is recorded as author-reported evidence;
  independent qualification, the remaining runs and Human review stay open.
- [ ] Enable one stock OpenCode file read, file write, and shell command in
  the sandbox's allowed workspace. Verify the exact bytes and command result
  through the selected provider's tool continuation, then repeat for GPT,
  Claude, and Gemini. Block writes to host-trusted state, unsafe shared-kernel
  interfaces, and other jobs while leaving normal app development useful.
  Design: [Gate 1 walkthrough](spikes/i4f/i4fc/sandbox-boundary/GATE1_WALKTHROUGH.md#3-design)
  (what "within reason" means, enforcement points, refusals and recovery); positive
  controls in the [probe](spikes/i4f/i4fc/sandbox-boundary/probe.py).
- [ ] Inventory every built-in tool in the pinned stock OpenCode version and
  test each allowed tool's request, effect, result, and continuation through
  every qualified provider. Keep tools with unqualified effects disabled and
  explain that limitation in the picker or launch output. Recheck the inventory
  when the stock version changes.
  Proposed enablement order and reasons for OpenCode 2.3.0:
  [tool inventory](spikes/i4f/i4fc/sandbox-boundary/GATE1_WALKTHROUGH.md#2-tool-inventory-pinned-stock-opencode-230-per-model-family).
- [ ] Test cancellation, owner loss, stale route, selection change, retry,
  provider disconnect, and partial tool result for every adapter. Verify no
  further provider write or tool execution after revoke, and clean retirement
  of owned worker, relay, holder, and scratch resources. Keep unsettled usage
  or custody as an explicit hold rather than silently retrying.
- [ ] Run an opt-in live end-to-end check with the public `oc-sandbox` command
  for each qualified subscription, plus a synthetic fake-upstream matrix in
  CI. Report the exact commit, frontend mode, model row, prompt, result,
  permitted tool effects, denied host access, and cleanup before asking for
  Human review. Keep the parent Human review gate open until the maintainer
  approves it.

The worker may send data it is allowed to read to the chosen model. The
[security model](../security.md) and [I3a](prd_i3a.md) define the
separate credential and host boundary; this checklist tests that boundary
under full sandbox file and shell access.
