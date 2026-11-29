# I4fb · Bounded standing-approval launch

Parent: [I4f](prd_i4f.md) · related: [I4d provider settings and picker](prd_i4d.md),
[I4fa rollout](prd_i4fa.md)

This is an intermediate milestone toward the full multi-provider session in I4d and I4fa.
The operator authorizes an exact route and policy on the trusted workstation once. A later
bare `oc-sandbox` launch may use that standing approval without a routine `[y/N]` prompt
only while its source, config, credential lineage, placement and exposure authority still
match. One active provider/model tuple can send one bounded text request. Other verified
models may appear as metadata-only rows; they carry no endpoint or dispatch grant. A
different route needs a fresh trusted selection and launch. Mini, same-session switching,
additional turns and tools are later milestones.

The [complete Gate 1 R5 walkthrough](spikes/i4/standing-launch-gate1-r5.md) is the
implementation contract (SHA-256
`a223c6f9a71d44275d0f80d3767138c4823581721d4a794fcf36e8b260119f81`).
The external security and general reviewer cleared this design for implementation.
That verdict does not qualify the current source for live send-capable use.

## Acceptance gates

- [x] Review the bounded ordinary-launch design for security and general PR quality.
  Gate 1 R5 cleared by `oc-sandbox reviewer` on 2026-11-29 with no P1/P2/P3 design findings.
- [ ] Implement a trusted workstation-only writer for config, selection, approval and
  credential-lineage revisions. A crash or unmediated edit must invalidate approval;
  identical final bytes must not revive it.
- [ ] Implement active, metadata-only and excluded rows. Integrity failure in any row
  aborts before worker effects. Only preapproved benign readiness reasons may use the
  exact fallback tuple. If stock OpenCode cannot safely show a metadata-only row, show
  trusted host-side discovery instead.
- [ ] Implement one bounded eligible worker request with exact source, instance, model,
  foreground owner and credential checks at the physical upstream write. Persist a
  possibly-sent claim before writing; uncertain sends spend the grant.
- [ ] Authenticate the terminal result and settle the same claim durably before delivery.
  Bind the projected reply digest and length through readback, an authenticated one-use
  broker-to-relay frame and the relay's final byte check. Revocation and original-owner
  loss must prevent a later write; ambiguous partial delivery is terminal.
- [ ] Prove the synthetic old-red/new-green cases in the walkthrough, run the full portable
  checks, real Podman security and isolated parallel acceptance, and obtain a separate
  exact-source security and general review before live use.
- [ ] Qualify each real provider's holder, egress, first-write transport, native tool
  restrictions and account lineage independently. Keep Google disabled until its
  subscription placement and release decision are resolved.
- [ ] Demonstrate the normal bare `oc-sandbox` command with a selected configured model,
  one real tool-free reply, no routine launch confirmation, and verified cleanup.

The parent I4f Human review remains open. This child does not authorize a live route.
