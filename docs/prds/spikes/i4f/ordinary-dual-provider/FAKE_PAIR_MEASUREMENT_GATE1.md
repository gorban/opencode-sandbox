# I4fa Gate 1 · Synthetic GPT and Gemini stock picker measurement

Parent: [I4fa first inference and model switches](../../../prd_i4fa.md#first-inference-and-model-switches) ·
[ordinary dual-provider design](WALKTHROUGH.md). Owner: **Codex · fake-pair stock measurement**.
This is a feasibility probe, not authority to enable an ordinary provider route.

## Question and boundary

Measure what the pinned stock Full and Mini OpenCode builds actually display and send when
configured with fake GPT and Gemini routes. The result must distinguish an inert discovery row,
an operator's selected row, an independently attested submission, and the first body sent to an
isolated fake peer. No subscription, sign-in profile, API key, real network endpoint, user
workspace or installed launcher is part of this probe. The [public Full text predecessor](../public-text-admission/WALKTHROUGH.md)
and its sealed stock envelope remain separate prerequisites to public runtime wiring.

The existing `tests/google_picker_guest.py` and `tests/google_picker_fixture.py` are reference
fixtures, not qualifying evidence for this question. They project a fixed prompt and route,
pre-open slots for the catalog, and do not prove that selection or startup is inert. Their
`TurnBinding.packet()` synthesizes a request instead of preserving the original stock worker
body. The new probe may reuse pinned image, root-owned projection, fake-peer and export helpers
only after independently verifying their bytes and behavior. It must use separate private
source and state, and must not mutate the existing fixtures or production launcher. Both fake
peers can speak an OpenAI-compatible protocol; their replies do not qualify Google native
lowering or its authenticated egress.

## Frozen probe design

1. Freeze source tree, stock Full and Mini build IDs, generated config, image IDs, fake-peer
   binaries, terminal dimensions and exact guest entrypoint. Run each build in a fresh no-mount
   SELinux-enforcing guest with an empty private HOME/XDG and workspace, rootless Podman and
   no provider egress. Keep worker and relay in the verified private loopback namespace,
   with no published port or route to a fake peer. Keep fake peers in a controller-owned
   namespace; only a trusted host writer may connect to them after receiving the original
   worker connection. Before release verify each role's mounts, environment, open descriptors,
   interfaces and routes, and refuse an unaccounted path. The fake peers are generation-owned
   listeners only. Check
   before/after inventories and remove every owned pod, container, image and scratch path.
2. Arm independent attempted-destination tracing and verify readiness before starting or
   unblocking **any** actor with destination capability, including the stock process and
   descendants, relay, trusted workstation writer and every helper able to address a fake
   peer. Observe failed as well as successful IPv4/IPv6 connects, other destination-bearing
   calls, physical relay and fake-peer byte streams, and phase boundaries through export and
   verified exit and teardown of every in-scope role. Correlate actor, destination, first attempt
   and any bytes without relying on a
   listener, protected-gate record or broker count. Require the independent trace to show zero
   fake-peer attempts and bytes for refusals before an approved send, even if a writer
   connect failed before bytes. For post-dispatch refusal, use the no-additional-traffic
   invariant in step 6.
   Use a failed unserved-loopback connection by each capable role as a detectability control.
   Review the tracer and its loss/coverage refusal before running the guest.
3. For the **discovery** generation, publish role-specific creation intent and verified
   resource identities, transfer durable cleanup custody to the pinned owner before
   `CREATED`, verify both creation guard release acknowledgments, then revalidate custody
   and identities before stock starts. Keep the relay absent for
   the entire discovery generation. Project an inert catalog containing one GPT route and two
   Gemini routes with overlapping model names and distinct configured instance names. Include
   a duplicate display label, an unavailable default and a stale saved selection as separate
   controls. Observe list/search order, displayed billing terms, exact scoped IDs and proposal
   events on both builds. No row gets an executable slot, bearer, listener or grant. Independently
   verify zero attempted destinations and zero upstream bytes during startup, discovery, title,
   restore, selection and cancel, with the exception of the separately identified detectability
   control.
   A picker event is a proposal only; the trusted owner neither retires nor dispatches from it.
4. For each GPT and Gemini route on each build, run a fresh **complete discovery-to-first-body**
   transition under one foreground fixture owner. Obtain the observed scoped stock picker
   proposal, then separately attest the exact displayed route and one of two distinct
   non-sensitive UTF-8 texts chosen after fixture configuration is frozen, through a controlled
   synthetic input boundary. Close the discovery epoch, verify its worker teardown, continued
   listener absence and durable custody release, then create the
   new generation. Publish its own role-specific intent and identities, transfer durable
   custody before `CREATED`, verify both creation guard release acknowledgments, then
   revalidate custody and identities before stock frontend startup, slot opening, grant
   construction, readiness or arming its sole prepared route. Keep fake-peer connection and all physical
   writes closed until the original request passes the exact one-send gate below. Refuse a missing release,
   unverifiable predecessor or old proposal. It must not treat worker keystrokes or `tools:
   false` as authority. If the actual stock proposal or submit interface cannot be observed,
   record a failed feasibility result; do not infer it from the fixture's chosen route. Same-target
   new-conversation replacement remains an open parent criterion until measured separately.
5. First characterize complete bounded original connected worker requests without forwarding
   to a fake peer. Review and freeze the full per-route envelope: HTTP framing, every permitted
   field and value, and a narrowly bounded rule for any measured dynamic metadata. If no exact
   reviewed allowlist exists, leave fake-peer sends closed and report measurement only. In the
   active run, capture the complete pre-parser request before any fake-peer connect or write.
   Under the same protected authority, validate its exact generation, scoped route, attested
   text, empty conversation and entire reviewed envelope; refuse any unreviewed instruction,
   context, provider option, reasoning, previous message, summary, response reference,
   continuation, tool declaration, retry or fallback, even if the route/text and JSON shape
   still match. Atomically consume a one-send gate only after that complete validation, then
   recheck owner and route at the physical boundary and permit one bounded
   fake-peer attempt. A parse or claim failure sends zero bytes. A second worker request cannot
   reach the peer after the first approved attempt. Independently capture the relay's physical
   output and fake-peer transcript with exact attribution. Distinguish stock ingress from
   fake-provider lowering; this does not establish Google's native final wire. Confirm one
   matched physical attempt, the visible stock reply and honest session export without
   treating export as the sole network witness.
6. Run refusal controls for forged or stale proposal, wrong instance/model, ambiguous label,
   queued Enter before route display, canceled text, altered or overlong UTF-8, changed body,
   a second send, a same-shape change to instructions/context/provider options, and owner loss.
   A readable synthetic job-data marker is positive control;
   a separate known-present synthetic credential sentinel must remain unreadable. In distinct
   isolated **monitor-control** runs, intentionally attempt an inactive destination, a direct
   worker/relay connection to a fake peer, and a startup/title request. Require the independent
   trace to observe those expected failed attempts and zero peer bytes, proving detectability.
   In actual refusal runs before an approved send, require the independent trace, as well
   as the protected gate record, to show zero fake-peer attempts and zero peer bytes,
   including pre-submit automatic traffic and owner loss before dispatch. Test a second
   send separately: first witness the one complete approved provider request, then witness
   the second stock worker-to-relay ingress and its denial. Require zero **additional**
   provider-bound connect or request attempts and outbound provider-bound request bytes
   across every role through teardown, including retries, reused connections and traffic
   without an attributable input. The trusted controller
   separately reads and hashes the synthetic credential sentinel to prove it exists; worker
   and relay reads must fail. If the measured
   setup cannot establish this separation, label its result stock-envelope-only and keep
   broker composition and original-socket custody unqualified.

## Evidence and review order

Before coding, have security and general reviewers inspect this exact walkthrough, the
planned fixture changes, stock/build pins and the isolation/delegation diagram. Keep the probe
under `docs/prds/spikes/` and leave production files and production tests unchanged. Before
running the guest, review its exact source archive, container spec, fake peer, monitor and
teardown script. The result records exact source/image/config hashes, both build identities,
redacted picker observations, complete original and fake-peer first-body shapes and digests,
independently attributed attempted destinations and request counts, no-tool counts, refusal
controls and cleanup. Do not publish text or
secrets from a real user profile. Request exact-head security and general review of the probe
and evidence before checking the reservation complete or using it to implement the public
composer, catalog or provider route. Human review stays open.
