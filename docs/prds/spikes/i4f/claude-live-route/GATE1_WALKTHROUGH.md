# I4f Claude subscription text route · Gate 1

Parent [I4f rollout](../../../prd_i4f.md) · [shared launch contract](../../../prd_i4fa.md) ·
[Claude sign-in](../../../prd_i4b.md) · [worker credential isolation](../../../prd_i3a.md)

**Status** · Proposed for design review. This document authorizes no sign-in, native launch,
provider request, data exposure, or code change.

## Evidence and delivery order

[PR #135](https://github.com/gorban/opencode-sandbox/pull/135) at
`0d1044041f74af8e843801c110ccda277e89c171` is externally reviewed and had 10 passing
hosted checks when this was drafted. It was pending merge. The
[offline implementation note](https://github.com/gorban/opencode-sandbox/blob/0d1044041f74af8e843801c110ccda277e89c171/docs/prds/spikes/i4f/claude-native-text/IMPLEMENTATION.md)
describes the synthetic one-use dispatch, stop and retirement behavior, and private keyring
checks. Its child remains dumpable for custody inspection. The prior
[workstation stock OpenCode result](../../../prd_i4b.md#local-opencode-acceptance) used a
different topology with an existing registration. Live qualification of this holder, account
and billing attribution, crash containment, and the public launcher remain open.

1. Obtain Gate 1 review of the exact proposed split between the unmodified native CLI, its
   workstation holder, the broker, and remote OpenCode. Qualify whether the pinned CLI
   supports this invocation with first-party OAuth, the intended subscription and model,
   and the enforceable tool, egress, and usage limits below. The route is not
   released while any of those technical prerequisites is unproven.
2. After #135 is merged, start the offline qualification slice from reviewed current main.
   Run custody, crash, protocol, stop and public-projection checks with synthetic material
   first. Record the exact reviewed source, native executable and dependency digests, OS,
   kernel, policy, and redacted outcomes. Material changes to the topology or dispatch authority
   return to Gate 1.
3. After the offline qualification clears Gate 2, seek separate attended approval for native
   workstation enrollment and fresh-process readiness without inference. Then seek separate
   approval for one exact live zero-tool orchestrator canary under the reviewed allowance.
4. After individual qualification, review managed bare `oc-sandbox` and `oc-sandbox --mini`
   as their own placement. Exercise the normal public selector with synthetic routes, then
   qualify real Claude and OpenAI with separate canary approvals. Ordinary operation needs a
   reviewed text-session allowance and lifecycle beyond the one-turn proof. Worker tools,
   continuations, and live same-launch model switches stay outside this gate.

## Proposed workstation custody

- A trusted workstation connection owner guides attended native login from a dedicated
  holder identity and private native profile, outside the checkout. Login and status are
  separate phases from dispatch. Preserve the normal workstation profile. Use the unmodified
  native binary pinned by provenance, version and digest, a verified read-only source and
  executable closure, a fixed empty cwd, an explicit environment allowlist, private state
  paths, and only reviewed inherited descriptors. Verify effective managed settings and
  profile resolution. Scope browser enrollment to the reviewed native flow and close its
  callback and enrollment authority before the profile becomes ready.
- The holder is the only runtime identity that can access this registration. Qualify a
  persistent private profile and credential store that reopen under that identity with a
  fresh native process. Keep runtime mounts, keyring or private D-Bus where needed, and
  narrow provider egress inside that custody boundary. Install the phase-specific network
  policy before the first credential-bearing process can start. Enrollment, readiness,
  refresh and shutdown may use only proven non-inference operations. If authentication
  and inference share a destination, verify operation-level enforcement or deny that
  destination in those phases. Disable external egress from OpenCode for this route.
  Keep native state, host homes and device access out of the worker and relay. Never
  export provider tokens to implement routing, identity checks, or audit.
- Qualify non-dumpable credential-bearing processes before secret access and across every
  executable transition that can reach the profile. Prefer an independent supervisor outside
  the native identity with kernel-enforced custody evidence, pinned process identity and a
  verified cgroup retirement boundary. Prove custody without depending on dumpable-only
  `/proc` inspection. Check the effective deployment crash policy, including pipe handlers,
  privileged collectors, ptrace, journal, retained files and upload services. A hard zero
  core limit alone cannot establish this. Use a known-present synthetic marker with a working
  positive control for each collector path, then force equivalent crashes before and after
  exec, profile access and I/O. Verify no marker escapes or persists and that policy drift
  prevents admission. If the unmodified binary and host cannot guarantee the invariant,
  do not release the route, and review a different custody topology before enrollment.
  [Linux core dump behavior](https://man7.org/linux/man-pages/man5/core.5.html)
- Pin a release whose fresh `claude auth status` JSON can verify `authMethod` is
  `claude.ai`, `configDirectory` matches the private profile, and `loginExpiresAt`
  satisfies the reviewed validity policy. Refuse incomplete, unknown, expired or
  malformed evidence. For this native route these fields supersede the SDK-shaped
  `account.tokenSource` and `apiProvider` checks in I4fa. Verify the stable account,
  relevant organization, plan and billing independently of status. Have the operator
  confirm that identity and bind its private enrollment lineage and monotonic
  credential generation. Include observed refresh and replacement under the same
  owner fence. Prove that a profile or auth change
  between status and use cannot authorize a dispatch under the old binding. Reopen,
  logout, drift or refresh whose exact identity and generation cannot be maintained closes
  admission until the owner requalifies. Reject API keys and helpers, setup-token/OAuth
  overrides, Console, external gateways, cloud providers and paid extra usage or fallback.
  A sanitized environment and a plausible status result cannot alone prove subscription
  billing for a request.
  Require provider-supported route and usage evidence for the admitted account and exact
  model. Keep identifiers and raw status in private custody and publish a redacted verdict.
  [Claude CLI status and enrollment reference](https://code.claude.com/docs/en/cli-reference)
- Use distinct native identities, private profiles and credential stores for two configured
  Claude instances. Before each custody check, place distinct known-present markers for
  both holders and the ordinary workstation profile. Check positive reads by each owner
  and deny cross-reads in both directions, including ordinary profile to each holder and
  holder to ordinary profile. Repeat through enrollment, readiness, dispatch, crash and
  retirement, including keyrings, sockets, handles, process views and persisted artifacts.

## Proposed one-turn dispatch

```text
preflight exact reviewed source, native executable closure and effective holder policy
resolve enabled instance and exact model from trusted config and inference-free catalog
require private profile readiness, verified account/generation and subscription-only route
host creates a private pending request for the exact prompt, route and launch binding
owner confirms and activates that pending request on trusted workstation tty
under owner/dispatch fence recheck pending request, holder identity, stop, expiry and policy
reserve worst-case exposure and durably claim the pending request while inference is blocked
enable only the claimed, budgeted inference operation and release the fixed prompt
keep bounded native frames private; reject tool and unexpected events
quiesce inference; verify terminal state, exact usage attribution and complete retirement
durably record terminal evidence; recheck stop, expiry and original owner under the fence
consume volatile one-use publication authority; synthesize literal ok for the bound request
on stop, drift, error, lease loss or timeout: fence egress, retire and return a fixed refusal
```

- Worker input can propose a row or create a pending UI operation. The local grant only
  authorizes access to that scoped broker surface. The trusted workstation owner creates
  and approves the exact private pending request, binding its unique identity, prompt,
  instance, model, placement, launch/job incarnation, selection epoch, account, generation,
  destination, limits and expiry. Only that host action can activate the claim. Keep its
  activation authority off the worker and relay. A matching worker RPC cannot trigger,
  consume, replace, or inherit approval or redirect the result, even with byte-identical
  input and the same valid local grant before or during approval. Prove zero sends from
  those RPCs, and one send from the exact attended action under concurrent delivery.
- The approved model input is `Reply with exactly: ok` plus any separately reviewed
  native-generated context. Record the actual input scope and allowed authentication and
  protocol traffic in the allowance. Start a fresh ephemeral native conversation. Keep
  cwd, repository, environment, prior conversations and arbitrary worker inputs out of the
  provider context. Reject tool definitions, tool choice, results and continuations before
  claiming a send. Qualify a pinned native mode that retains first-party OAuth and
  disables all builtins, MCP, server-managed tools and connectors, hooks, plugins,
  background tasks, untrusted config and persistence, including during startup and shutdown.
  Exclude `--bare` from qualification because it skips subscription OAuth/keychain and
  leaves built-in shell and file tools available. Evaluate `--tools ""` for builtins and
  independent MCP and server-side denials. Prove effective restrictions before dispatch
  with policy and boundary evidence. Deny host tool execution and unrelated file access
  at the OS boundary. A missing tool event alone is insufficient.
  [Claude CLI flags](https://code.claude.com/docs/en/cli-reference) ·
  [Claude headless and bare modes](https://code.claude.com/docs/en/headless)
- Bind one exact model, one local invocation, zero tools, fixed input and bounded output
  bytes, wall clock, provider usage and billing exposure. Define numerical limits and the
  evidence source in the separately reviewed live allowance. Default-deny inference from
  process startup until the claim is durable, then enforce the approved upstream request,
  input and output bounds before spend and close inference egress at retirement. Cap the
  canary at one upstream inference request. Verify the account, generation, exact model,
  subscription-only billing and remaining bound before allowing that request, then
  reconcile actual attribution and usage before returning success. An endpoint allowlist
  or one native stdin write alone cannot bound upstream calls. Demonstrate
  that startup traffic, hidden retries, lost acknowledgments, exhaustion, and shutdown
  cannot exceed the reservation or substitute a model or account. Require a provider-enforced
  zero-dollar cap on paid credits, extra usage, and fallback. Require request-correlated
  evidence for each admitted upstream call tying it to the account, local credential
  generation, applied model, billing and actual usage. An unverifiable limit or attribution
  blocks live dispatch. Reject title, restore, compaction, retry and second sends. A failed,
  partial or uncertain write retains the spent claim and worst-case reservation until
  attended reconciliation.
- Keep raw native text, frames, stderr, status, diagnostics, errors and terminal results
  inside holder custody. The broker emits only the synthesized literal `ok` in the minimal
  frontend response after exact private output validation, verified usage and clean
  retirement. All other outcomes use a fixed sanitized refusal. Never expose or stream raw
  fields to the worker, relay, UI, logs, receipts or public evidence. Inject distinct
  synthetic auth markers into every raw output and diagnostic path, in successful,
  malformed, interrupted and failed cases. Assert no marker or provider-controlled text
  reaches any outward surface.
- Owner stop, revoke, expiry or owner loss closes new admission and writes, terminates the
  stream and retires the exact launch and credential-bearing scope. Exercise stop before
  start, before the final write and during stream or settlement, plus owner death and
  restart. Kill the owner and custodian separately at durable claim, after the write
  and after durable receipt publication before the final postcheck. Preserve terminal and
  usage evidence for reconciliation when stop, expiry or crash wins. A settled record
  grants no authority to publish success. Only the original live owner may consume the
  volatile publication authority under the final fence for the bound pending request.
  Recovery may settle accounting, with no resend, republication, or reconstruction of
  that authority. A failed or uncertain public reply remains spent. Block reuse on
  ambiguous cleanup. Native logout and provider-side revocation are separately attended.
  A local stop cannot undo data already accepted upstream.

## Placement and picker verification

| Gate | Required controls and evidence |
| --- | --- |
| Offline holder and broker | Use known-present login, keyring and crash markers, plus separate readable job markers. Verify positive reads by the intended identities and deny protected reads from OpenCode, worker and relay through their filesystem, devices, IPC, inherited handles and process views. With a synthetic peer, try inference in every closed phase and on a shared auth destination, then provoke retries, lost acknowledgments, quota exhaustion, paid fallbacks and fabricated attribution. Check provider-boundary request counts and settlement outcomes. Check profile reopen, replacement, wrong account/model/incarnation, stale generation and stop races. Verify unsolicited same-grant requests, forbidden tools, duplicates and replayed settlement produce zero new dispatches or success publications. |
| Attended enrollment and orchestrator | Verify readiness from a fresh process with zero inference. The direct opt-in canary uses I4f/I4fa source trust and receipt checks, an attended exact-route confirmation and a disposable scope. Require visible exact `ok`, terminal success, zero local/native/provider tools, subscription attribution, reviewed usage limits, and verified cleanup. Record redacted evidence tied to the exact source, manifest, executable and policy. |
| Offline managed Full and Mini | From the same trusted config, offer both synthetic enabled subscriptions in the actual pinned UIs. Use the shared model-first contract with configured labels and billing disclosures. Verify search by model and label, same-name models across kinds and within Claude, repeated labels with `kind/label`, versions, stale saved selections and excluded instances. Trace each display row to the opaque exact instance and model binding. The worker picker proposes or confirms the authorized row, while trusted workstation authorization controls dispatch and changes. Wrong rows, another instance's valid local grant and automatic requests produce zero sends. |
| Live managed Full and Mini | After each provider qualifies in the placement, test from the same trusted config with a fresh normal launch and explicit approval for each provider/frontend pair. Require exact `ok`, zero tools, no requests to the other provider, no cross-instance state or credentials, and verified retirement. Test local cancellation and run the host isolation and cleanup checks on the exact head. |

Start with stock config for the visible labels. If stock ordering, search or label display
fails the shared contract, retain the measured result and bring the smallest frontend change
through its own review. No shared launcher, registry, broker or test-option ownership changes
without review under I4fa.

## Review gates

- [ ] Sol Medium prepares the exact walkthrough. A dedicated Sol High adversarial reviewer
  checks the design evidence and fail-closed conditions. Obtain the named Security-Focused PR
  Reviewer Setup and oc-sandbox reviewer verdicts on the same revision, resolve findings,
  and record the approved design digest before implementation.
- [ ] Gate 2 covers the exact implementation head and synthetic evidence, required real-Podman
  and affected parallel checks, regression controls, both external reviews, and green CI and
  SonarCloud. Each attended step requires its own owner authorization and recorded evidence.
- [ ] Record which public placements passed, with final human review held for the maintainer.
