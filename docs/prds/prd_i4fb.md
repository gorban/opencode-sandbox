# I4fb: Physical evidence for provider delivery boundaries

Parent: [I4f live rollout](prd_i4f.md) · related:
[I3a worker credential isolation](prd_i3a.md),
[I4fa ordinary launch](prd_i4fa.md), and
[I4fc multi-profile tool acceptance](prd_i4fc.md).

This child tracks physical evidence for the shared GPT/Gemini proxy path and
the separate Claude native-holder path. Synthetic results can qualify an
implementation but grant no dispatch or live-provider authority. Runtime
admission still requires current standing approval, route binding, lease,
exposure policy, and the provider's own authorization gate.
Use fake upstreams and synthetic credentials for every physical probe. Keep
subscriptions, the operator's home, and agent-writable workspaces out of the
probe guest.

## Evidence gates

- [x] Implement the [offline Google relay image acquisition fixture](spikes/i4f/google-peer-image-acquisition/README.md)
  on `codex/google-peer-image-acquisition`. Synthetic tests cover the bounded
  guest flow, firewall ownership, role retirement, and OCI receipt validation.
- [ ] Pin the exact source tree, stock OpenCode binary, images, observer,
  controller, and test inputs. Verify the package again inside a disposable,
  no-host-mount guest before execution. Record independent guest stop and cleanup.
- [ ] Observe the original stock worker socket and the proxy's accepted socket
  with bounded, independent process and descriptor custody. Establish complete
  attempted-destination coverage before claiming that no other connection was
  attempted. Treat lost observation, changed process identity, or an incomplete
  interval as inconclusive.
- [ ] Calibrate the network witness with a packet-positive control, a deliberate
  no-forward interval, and a restored packet-positive control. Keep monitor
  identity and intended route state explicit across the bracket. Do not infer
  physical coverage from an in-memory DTO or a zero counter alone.
- [ ] Capture the exact stock Full first text request and response with a fake
  GPT/Gemini pair. Independently reconcile foreground submission, selected
  provider, original request and reply bytes, receipt order, cancellation,
  and teardown. Repeat for Mini where its stock route differs.
- [ ] Qualify the distinct Claude native-holder topology with its own fake
  upstream, host-tool denial, process custody, and stock route evidence.
  Complete [Claude Stage 0 authorization](prd_i4.md#feasibility-spike--host-only-claude-subscription-routing)
  before a live subscription test; a GPT/Gemini proxy result does not qualify
  the Claude route.
- [ ] Challenge the physical boundary on owner loss, monitor loss, stale
  generation, cross-provider selection, unexpected retry, and partial write.
  Require zero later dispatch after revoke and preserve uncertain custody as a
  hold. Record the specific source revision and guest evidence for each case.
- [ ] Review the final composed source and physical evidence with the security
  and general reviewers before using it to qualify the public launcher.
  A source-only review or earlier guest run does not clear a changed launcher.

The [held musl records](spikes/i4f/stock-text-envelope/held_musl_records.py),
[LOSS evidence walkthrough](spikes/i4f/stock-text-envelope/LOSS_EVIDENCE.md),
[ordinary fake-pair plan](spikes/i4f/ordinary-dual-provider/FAKE_PAIR_MEASUREMENT_GATE1.md),
and [public text gate](spikes/i4f/public-text-admission/IMPLEMENTATION_GATE1.md)
contain the detailed contracts. This PRD keeps the remaining qualifications
visible without moving their ownership or declaring them complete.
The source-only offline LOSS check in [PR #208](https://github.com/gorban/opencode-sandbox/pull/208)
distinguishes invalid evidence, uncertain coverage, and a closed loss refusal;
its completed checkbox remains in [I4f](prd_i4f.md#synthetic-stock-text-envelope-measurement).
