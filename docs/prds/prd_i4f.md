# I4f: Live provider rollout and staged acceptance

Parent: [I4](prd_i4.md) · related: [I3a worker credential isolation](prd_i3a.md),
[I4d provider settings](prd_i4d.md), [M1 provider-side tools and fallback](prd_m1.md)

Acceptance children: [I4fc multi-profile inference and tools](prd_i4fc.md)
is the primary user outcome, with [I4fa ordinary launch](prd_i4fa.md) and
[I4fb physical proxy evidence](prd_i4fb.md) as its qualification lanes.

The first outcome is a maintainer selecting a model from a connected subscription and getting a
real text response, first in the orchestrator and then in a managed OpenCode sandbox. Keep the
provider login on the workstation. Apply the same boundary when OpenCode has full file and shell
tools inside its sandbox.

## Ownership and order

- [*] **AGY** — OpenAI/ChatGPT connection, model selection and first live text through both
  placements. Plan [Bedrock](prd_i4e.md) when ChatGPT review leaves capacity. Qualify live
  Bedrock after ChatGPT text in both placements.
- [ ] **Codex** — [Antigravity](prd_i4c.md) rootless sign-in and first text. Qualify native
  Claude Code sign-in and pursue the exact [Claude subscription authorization](prd_i4.md#feasibility-spike--host-only-claude-subscription-routing)
  in parallel. A Claude API-key route has separate policy and billing.
  See the [Claude live-route Gate 1 walkthrough](spikes/i4f/claude-live-route/GATE1_WALKTHROUGH.md)
  for the proposed workstation holder, staged acceptance, and launch gates.
- [ ] **Codex with AGY** — model discovery, selection and broker handoff on one shared integration
  branch when both lanes need the same change. Keep AGY's initial ChatGPT PR independent. Start
  follow-ups from the reviewed merged base or stack them explicitly on their prerequisites.

## Common interface

See the [parallel lane walkthrough](prd_i4fa.md) for the common interface and review gates.
The [Google subscription text walkthrough](spikes/i4f/google-live-route/WALKTHROUGH.md)
tracks Gate 1 for the native holder and first prepared text turn.

Reuse I4d's provider instance and connection state across CLI, orchestrator and sandbox launch.
Host-only discovery associates each model with the exact enabled instance, qualified placement,
auth mode and billing policy. At selection, check the instance, model, placement and policy. Before
each broker-controlled send, retry or continuation, recheck that binding, credential generation,
selection epoch, applicable exposure authority and the job incarnation once it exists. Show the
operator a fixed recovery action if the preferred route is unavailable. Workers get only the
admitted model alias and a scoped local broker route. Keep native provider processes, keyrings,
provider tokens and connection actions on the workstation.

Review shared isolation and lifecycle code before extracting it. Keep provider-specific protocol,
tool and safety rules in their adapters. A change that affects credential reachability, renewal,
routing, exposure or revocation goes through both reviews before use by another provider.

## Testable PR milestones

1. **Connect and list.** On the normal CLI or workstation flow, connect the selected instance and
   verify readiness from a fresh process. Discover configured models without inference.
   The [model-first picker](prd_i4d.md#model-first-picker) shows the model name, the configured
   instance label and billing mode. Discovery leaves account identity and invocation entitlement
   open until independently verified. Before any ordinary `oc-sandbox orchestrate` or
   `oc-sandbox` launch, qualify its exact live placement and publish the
   [protected standing approval](prd_i4fa.md#standing-approval-for-named-subscription-profiles).
   Qualification uses the separately authorized fixed proof below.
2. **Live text.** Qualify and separately authorize a bounded `Reply with exactly: ok` canary on
   the actual orchestrator launch path first, then the same canary on the managed sandbox launch
   path. They may be separate PRs. For each request, review the exact instance, model, placement
   and exposure scope. A native prompt may cause an unknown number of upstream requests. Verify
   local, native and provider-side tool restrictions, terminal success, streaming where supported,
   selected instance attribution, denial of paid fallback and worker credential isolation. Each
   placement passes when the visible response is exactly `ok` and the tool invocation count is zero.
   Live qualification requires real evidence and its own authorization.
3. **Tools and continuation.** In a separately reviewed and authorized follow-up, use one permitted tool to write exact
   synthetic bytes inside the sandbox and send one continuation through the same binding. Test
   revocation, wrong incarnation and provider failure. Prove the model cannot use host tools or
   read the workstation login. Keep that provider text-only until this gate clears.
   The Google writer decision in
   [WRITER_GATE1](spikes/i4f/ordinary-dual-provider/WRITER_GATE1.md#open-decisions-and-feasibility-gates)
   keeps this gate for the Google route unless the operator records otherwise.

### Stock Mini model palette

- [x] Complete security and general review of the
  [Mini Ctrl-P Gate 1 design](spikes/i4f/mini-model-palette/WALKTHROUGH.md) at
  `82c3add87c75400499ab02a3ea6622e81bb3d938`.
- [ ] Complete the remaining attended cases from the
  [Mini Gate 1 walkthrough](spikes/i4f/mini-model-palette/WALKTHROUGH.md): a trusted Mini
  config default, stock Full parity, a separately cancelled Mini, and the previous-source
  PTY control. The verified explicit Mini case below does not close those cases.
  - [x] Implement supervised Mini attach with Podman's detach sequence disabled.
    Verify offline both Mini entry points, exact Full argv, and cleanup without retry after
    rejection or cancellation. See `codex/mini-model-palette-attach`.
  - [x] In a disposable SELinux-enforcing guest, the public `--mini` launcher reached stock
    OpenCode v2.3.0; lone Ctrl-P opened Commands, and Switch model showed the scoped synthetic
    Google row. The attach used empty `--detach-keys` and exited 0. All three synthetic provider
    peers recorded zero writes. The worker, relays, attach and supervisor retired; only the
    verified disposable pod infra and three managed volumes remained. The guest stopped with its
    egress filter active. Evidence SHA-256 `f04fe7105b46107b0d0fb7e0cf6ced19d637dc377f60d2c2ee0b0a0240c1cc8d`
    (`codex/mini-model-palette-attach`). This proves the explicit Mini picker and observed normal exit, not the remaining attended cases or inference.

## Synthetic stock text envelope measurement

- [x] Prepare the zero-tool stock Full first-turn capture design and offline harness in
  [the synthetic envelope spike](spikes/i4f/stock-text-envelope/WALKTHROUGH.md)
  (`codex/stock-text-envelope-capture`). Nineteen synthetic checks passed, including regressions
  that failed on earlier harness revisions. The dedicated adversarial review found no P1–P3
  in the final offline bundle. This records a measurement method, not a measured stock envelope.
- [x] Verify the [frozen musl inputs offline](spikes/i4f/stock-text-envelope/WALKTHROUGH.md#offline-archive-intake)
  (`codex/musl-full-archive-intake`). Verify the image and image-build source bytes, all 14
  OCI layers, and the stock ELF and library closure. Guest custody, actual disk capacity,
  image import, and stock execution remain open.
- [x] Replay the synthetic [prompt submit witness](spikes/i4f/stock-text-envelope/submit_witness.py)
  in memory. The checks bind the write and both flow intervals to one generation, reject uncertain
  order or delayed delivery, and retain a failed state after malformed evidence. The guest
  controller still has to establish the clock and shutdown evidence used by the witness.
- [ ] Measure the pinned stock binary in a sealed guest with independently reconciled TCP bytes,
  process attribution and phase timestamps; review the exact observed envelope before using it
  to implement public text admission. Review the exact [split guest controller](spikes/i4f/stock-text-envelope/SEALED_CONTROLLER_GATE1.md)
  before guest execution, then review both captures and the
  [public text implementation walkthrough](spikes/i4f/public-text-admission/IMPLEMENTATION_GATE1.md)
  before coding. No real provider or subscription is part of this capture.

- [x] Verify bounded custody receipt framing in the [offline release fixture](spikes/i4f/public-text-admission/RELEASE_TRANSPORT_GATE1.md) (`codex/launcher-receipt-transport`).
  The tests cover exact frames, EOF, deadlines and a live or exited child through a pinned
  pidfd. The stock capture and public launcher integration remain open.
- [x] Exercise [receipt-bound release](spikes/i4f/public-text-admission/release_custody.py) with two
  pinned Linux helpers, three real scratch lock holders and [offline controls](spikes/i4f/public-text-admission/test_release_custody.py).
  An exact premature frame passes the framing-only control. The release fixture requires
  ordered helper exit, free scratch locks and unchanged, synced synthetic custody before fake
  activation. Scratch can be tmpfs. Stock envelope measurement, public launcher linkage and
  Human review remain open.
- [x] Check the [sealed phase packet and replay contract](spikes/i4f/stock-text-envelope/SEALED_PHASE_CONTROL_WALKTHROUGH.md)
  against synthetic evidence using the offline packet codec and replay suite
  (`codex/stock-phase-control-offline`). Controller integration and sealed stock measurement remain open.
- [x] Bind normalized phase and socket observations to the completed replay's own
  [accept and pending-flow record](spikes/i4f/stock-text-envelope/reconcile_phase.py)
  (`codex/stock-phase-replay-binding`). The offline tests reject substituted accept
  times and cover proof observed before submit receipt. Independent post-bind and wire
  attribution, visible stock reply ordering, and sealed stock capture remain open.
- [x] Reconcile the [offline first-reply evidence](spikes/i4f/stock-text-envelope/FIRST_REPLY_REVIEW.md)
  (`codex/stock-first-reply-evidence`). Synthetic tests bind the original request and reply
  bytes, connection identity, and close order to the completed phase replay. Physical record
  custody, provisional framing and bounds, and sealed stock capture remain open.
- [x] Check the [offline split stock inputs and receipts](spikes/i4f/stock-text-envelope/OFFLINE_SPLIT_PROOFS.md)
  (`codex/stock-split-offline-proofs`). Synthetic tests cover exact role frames and launch inputs,
  observer finalization, and session list and export evidence. Physical role custody and sealed
  stock capture remain open.
- [x] Verify [offline musl package closure](spikes/i4f/stock-text-envelope/split_package.py)
  (`codex/stock-musl-package-closure`). The builder binds exact Git blobs and roles to a fixed
  archive inventory. The reader verifies independently supplied pins, measures the data archives
  through held descriptors, and checks the declared disk budget. Synthetic round trips verify
  the package controls. Review of the executable package, guest readback, physical monitor
  qualification, and sealed stock capture remain open.
- [x] Validate [held musl control records](spikes/i4f/stock-text-envelope/held_musl_records.py)
  against independent synthetic pins (`codex/held-musl-record-validation`). The checks cover the
  role and mount census, complete supplied observation accounting, per-probe timing, and a
  separate otherwise-valid loss case. Physical collector coverage, exact package approval,
  guest readback, independently verified guest stop, and sealed stock capture remain open.
- [x] Reconcile the [offline LOSS evidence](spikes/i4f/stock-text-envelope/LOSS_EVIDENCE.md)
  (`codex/held-loss-evidence`). The source-only spike validates bounded packet, clock, actor,
  refusal-counter, and retirement evidence against synthetic fixtures without capture or process
  actions. Physical record provenance, executable custody, guest execution, sealed stock capture,
  and product qualification remain open.
- [x] Exercise the [offline held-child `/proc` evidence parser](spikes/i4f/stock-text-envelope/PROC_EVIDENCE.md)
  (`codex/held-proc-evidence`). Strict literal C tests parse independently supplied pidfd-info,
  stat, status and label byte spans into bounded identity and stopped-child snapshots without
  performing file, process, socket or guest operations. Physical guest acquisition, procfs and
  pidfd provenance, exact-kernel formatting, SELinux enforcement evidence, and sealed stock
  qualification remain open.

## Offline Google delivery core

- [x] Qualify a provider-private synthetic local text delivery path with the exact original
  worker TCP socket, durable receipt readback, bounded physical writes, and sticky stop/revoke
  checks (`codex/gemini-local-delivery`). The old broker-to-relay path could record delivery while
  the worker received zero bytes. The strict path now tests a failed first physical worker write;
  a separate legacy-frame check confirms the strict broker rejects that frame before inference. The
  focused tests, real-Podman security suite, and isolated enforcing guest passed. This core is
  not registered for production admission. The shared prepared route, live holder, account,
  egress, and native tool gates above remain open.

## Offline Claude holder boundary

- [x] Qualify the synthetic native text holder without a provider login or public adapter
  (`codex/claude-native-holder`, reviewed core tree `bbf01c30`). The
  [implementation evidence](spikes/i4f/claude-native-text/IMPLEMENTATION.md) records one-use
  dispatch, keyring and descendant denial, cancellation, nonzero-exit refusal, eight enforcing
  guest cases, and 460 passing real-Podman security checks. Live Claude authorization,
  crash-collector containment, public routing, worker tool calls, and final human review remain
  open.

- [x] Verify the frozen named-Claude picker source archive offline
  (`codex/claude-picker-source-archive`). The [source verification fixture](spikes/i4f/claude-picker/source-archive/README.md)
  matched all 722 members against the independently pinned Git manifest. Image and outer
  receipt checks and the three sealed picker runs remain open.
- [x] Implement and test the [offline archive byte checker](spikes/i4f/claude-picker/source-archive/README.md)
  (`codex/claude-picker-artifact-bytes`). Synthetic fixtures check independent pins for sizes
  and digests, with declared image IDs reported separately. Checking the real archives,
  archive format, image import, and sealed execution remains open.
- [x] Stage the [verified source in unprivileged quarantine](spikes/i4f/claude-picker/source-archive/README.md#unprivileged-source-materialization)
  (`codex/claude-source-materialization`). The frozen picker archive replay matched 630 files
  and 92 directories. Read-only promotion, the image cache producer, and the three sealed
  picker runs remain open.

## Offline stock tool proof

- [x] Define and adversarially review the [stock Full tool admission walkthrough](spikes/i4f/stock-tool-admission/WALKTHROUGH.md)
  (`codex/stock-tool-dispatch-gate1`). It requires durable settlement before the first worker
  write and holds a common revocation fence across physical submissions.
- [ ] Obtain external security and general review of the exact walkthrough. Its separately
  reviewed synthetic public-launch text predecessor must be merged before tool implementation.
- [x] Exercise a [synthetic marker collector](../../tests/e2e/marker_effect_preflight.py)
  (`codex/stock-marker-effect-preflight`). In a local process fixture, verify the held subject's
  directory and file descriptors before authorizing the write and read back the exact marker
  through the controller's directory handle. A mismatched directory produces no file. The
  enforcing guest placement, independent stock effects and tool qualification remain open.
- [ ] Implement and qualify one synthetic patch and continuation through the ordinary launcher
  before admitting stock tools on any live subscription route.
- [ ] Review and implement the [stock tool coverage receipt checker](spikes/i4f/stock-tool-coverage/WALKTHROUGH.md).
  The offline checker verifies synthetic evidence consistency for one native tool and
  continuation. Measure each built-in and route separately before enabling it.

- [x] Record the synthetic stock OpenCode result through bare `oc-sandbox` from the
  earlier fixture on [PR #99](https://github.com/gorban/opencode-sandbox/pull/99). In a sealed SELinux-enforcing
  Podman guest, OpenCode completed a patch, a file read, and a shell command with three
  continuations. The fixture checked the exact file bytes, worker credential isolation,
  refused tool responses, held-stream closure, and owned worker and relay retirement.
  See the [sealed guest runbook](../../tests/e2e/stock_worker_tools_guest.md).
- [x] Exercise the cumulative tool history and bounded turn loop with pinned stock OpenCode
  through the synthetic loopback fixture (`codex/stock-tool-loop-r3-fixture`). Three linked
  continuations settled, the title stayed local, and changes to already accepted history
  produced no additional claims or sends.
- [x] Check the consistency of pretrusted synthetic two-hop tool receipts
  (`codex/stock-tool-receipt-checker`). The [fixture checker](spikes/i4f/stock-tool-coverage/check_receipts.py)
  joins the observed prefix, call, durable handoff, continuation, and request counts.
- [x] Check the initial patch pilot's full per-hop worker declaration inventories
  (`codex/stock-tool-pilot-ingress`). The versioned offline checker binds each
  synthetic observation to a pinned manifest and keeps the model-facing projection
  to one patch followed by a tool-free continuation. Stock capture and effect
  observation remain open.
- [x] Check pretrusted synthetic workspace and visibility receipts for one in-process Add File call
  with the [workspace receipt checker](spikes/i4f/stock-tool-coverage/check_workspace_receipts.py).
  The 58 focused tests cover both transfer windows, exact workspace readback, and matched role and
  owner controls.
- [ ] Qualify independent filesystem and shell effects and role-matched credential visibility on
  the measured stock path. Human review remains open.
- [x] Record the cumulative synthetic sealed run on #107 at
  `1a7e42955204181a2b630d1ba44effec55f484be` (tree `e993cf51`). The
  sealed public launcher completed patch, read, and shell with three continuations using
  an entirely synthetic TLS peer. Independent cleanup checks found only the baseline
  devbox and confirmed removal of the test pods, volumes, and secrets.
  The private guest evidence includes a redacted summary with SHA-256
  `6b2e5a94bb6f4891b53bbb9956b70bf0b4f683a02259af1c2340be9dd6abce4e`.
- [x] Record the private synthetic Full-tools sealed run at tree
  `f62fb4106cba61de6e22d194083c7a552df500a1` (source archive SHA-256
  `9e804189666d0a22590eb86d6313efdbff3ae070d7d32f310ac26b60c43cdb9c`).
  Stock OpenCode completed patch, read, and shell with three continuations. The independent
  guest summary corroborated both five-request synthetic cases, their expected job bytes,
  paired peer retirement, and zero secrets. Cleanup was independently verified before the guest
  stopped. The first read to observe end-of-stream or a terminal transport error on the original
  fake-upstream TLS socket began after terminal grant readback. Actual closure time and causal
  attribution remain open. The retained redacted proof result has SHA-256
  `055646826beb32ca7a1e769674032c72c36e000f61ab89aeb03a9f0ec7aa54d6`.
- [x] Recheck the synthetic Full-tools sealed fixture after managed launch stopped touching
  the legacy home volume. On PR #121 at `4e61add3b1526d3dcaa0ba2eceda7636f8870476`
  (tree `eb07216855f7ef00b1f471b8614685132ad8df38`), the fixture created its own
  labeled legacy volume after managed support setup. Stock OpenCode completed patch,
  read, and shell with three continuations; the separate guest summary corroborated the
  peer and job results. Every stage exited 0, cleanup was verified, and the isolated guest
  stopped. The redacted result has SHA-256
  `4179c02f47c881a4864059d0fbbb67d4d5a4a5f3110a20756fb32afb2c91c8bc`.
  This qualifies that frozen synthetic source; the final-source repeat below remains open.
- [ ] Repeat the sealed proof on the final source after
  [failed-launch cleanup (#125)](https://github.com/gorban/opencode-sandbox/pull/125),
  [prepared provider admission (#133)](https://github.com/gorban/opencode-sandbox/pull/133), and the
  separately reviewed synthetic public-launch text implementation from the
  [text admission walkthrough (#145)](https://github.com/gorban/opencode-sandbox/pull/145) have
  merged. Requalify the [durable handoff fixture (#121)](https://github.com/gorban/opencode-sandbox/pull/121)
  on that exact source.
- [ ] Verify the [offline durable handoff fixture](spikes/i4f/tool-continuation/WALKTHROUGH.md)
  on the exact reviewed head. It records a pending batch before stock OpenCode receives tool
  frames and requires full submission to the original socket before enabling continuation.
  Stock OpenCode writes through `patch`, reads through `read`, and executes through `shell`.
- [ ] Land the [synthetic public Full text predecessor](spikes/i4f/public-text-admission/WALKTHROUGH.md)
  before stock tool admission. Verify one approved zero-tool turn on the original worker
  descriptor, durable settlement before response delivery, and owned-resource retirement in a
  sealed enforcing guest. The trusted fixture harness supplies the attended test authorization
  outside the public CLI. Record the merged revision and acceptance evidence for the tool gate.
- [ ] Review and implement the configured production path under
  [I4d's standing subscription policy](prd_i4d.md#default-multi-provider-launch-and---mini-ui-mode)
  and [I4fa's broker and switch checks](prd_i4fa.md#first-inference-and-model-switches).
  Acceptance requires one-time workstation connection and protected publication of an approval
  that binds exact route and billing terms, including any accepted credit or overage risk.
  Verify broker reservations and independent recovery of unresolved usage holds.
  Initial, default and replacement launches and successive authorized turns proceed without
  recurring confirmation. Phase 1 replacement requires owner-attested empty history and
  independent verification of the first projected body within the original placement and
  provider narrowing. Fixed live proofs keep their explicit authorization and one-use latch.
  Paid API-key routes require separate explicit authorization.
- [ ] Qualify live provider grants and certificate validation. The sealed projection replaces
  the provider TLS connection and covers only the connection to the fixture peer.

## Offline Google picker acceptance

- [x] Exercise bare `oc-sandbox` and `oc-sandbox --mini` with a sealed synthetic OpenAI and Google
  catalog and `google/personal` preselected. Both isolated real-Podman runs verified six picker rows,
  exact search and current-model attribution, one synthetic peer reply, and disposable-engine
  cleanup. The runs used prerequisite #120 at `7fcf4f03d095dad939da418867c99c82777181d4`.
  See the [guest evidence](spikes/i4f/google-picker/WALKTHROUGH.md#isolated-guest-results)
  for the exact tested archives and receipts.
- [x] Requalify the sealed Full and Mini `google/personal` cases and run the real Podman security
  suite on `codex/gemini-picker-qualification-main`, starting from merged main at
  `edc6be84390c475ee8ed5b40c80d494f4e153068`. Both guest cases passed and both disposable engines
  were emptied after evidence capture. The security suite passed 460 checks with zero failures.
  See the [merged-main archive and guest receipts](spikes/i4f/google-picker/WALKTHROUGH.md#merged-main-picker-qualification).
- [x] Repeat the two sealed `google/personal` cases with the broker terminal-delivery receipt and
  successful stock session export checks (`codex/gemini-picker-qualification-main`). Full and
  Mini passed on fresh SELinux Enforcing, rootless Podman accounts. Both completed a single
  synthetic text turn. The guest retained matching peer and broker receipts and verified empty
  disposable stores. The unadapted source passed all 460 real security checks.
  See the [terminal-delivery evidence](spikes/i4f/google-picker/WALKTHROUGH.md#sealed-terminal-delivery-qualification).
- [ ] Qualify the remaining isolated real-Podman runs with `google/work` and `openai/personal`
  preselected in each frontend. Picker-driven authorization, named subscription inference and
  worker tools retain separate gates.
- [x] Resolve the stock Mini Ctrl-P shortcut in the explicit `--mini` launch. The attended
  proof above observed the Commands palette on lone Ctrl-P with the empty Podman detach sequence.
  The remaining Gate 1 frontend and lifecycle cases stay open above.

## Ordinary GPT and Gemini launch

- [ ] Review the [shared Google relay startup contract](spikes/i4f/google-local-relay/STARTUP_GATE1.md)
  before implementing held start, identity binding, strict readiness, and one-turn activation.
  This design covers synthetic prepared turns only; physical custody, public launch and live
  subscription inference remain open.
- [ ] Review the inert Google provider-local relay construction staged by
  PR #210 under its
  [R7A plan](spikes/i4f/google-local-relay/CONSTRUCTION_GATE1.md) and
  [R8D amendment](spikes/i4f/google-local-relay/CONSTRUCTION_AMENDMENT_GATE1.md).
  This slice pins and closes the three-file source manifest,
  writes host-only one-shot state, and projects only an unprepared inert argv. It remains unwired
  from the adapter and does not qualify runtime execution, credentials, text, or public launch.
- [ ] Obtain Gate 1 security and general review of the
  [ordinary dual-provider walkthrough](spikes/i4f/ordinary-dual-provider/WALKTHROUGH.md).
  One bare `oc-sandbox` invocation shows eligible configured GPT and Gemini in the stock picker.
  The workstation composer accepts arbitrary short text and authorizes one fresh conversation
  on the displayed route. Each reply appears in stock OpenCode without a trial prompt or
  recurring confirmation. Keep the workstation owner and workspace across generation replacement,
  including a new conversation on the same route. A picker proposal has zero lifecycle effects.
- [x] Check the [scripted Full no-forward composition](spikes/i4f/ordinary-dual-provider/FULL_NO_FORWARD_DRIVER_GATE1.md)
  (`codex/full-no-forward-scripted`). Two synthetic target cases join the selected route,
  original socket evidence, and phase timing without forwarding. Stock execution, independent
  measurement, and same-launch rediscovery remain open.
- [x] Sequence the [inert Full fake-pair controller](spikes/i4f/ordinary-dual-provider/fake_pair_controller.py)
  ([PR #204](https://github.com/gorban/opencode-sandbox/pull/204), main `3d20a58`, Gate 1 R3
  `d9558ad2`). Synthetic GPT and Gemini
  cases verify the picker proposal, consume one owner submission and require joined no-forward
  and retirement evidence before emitting a receipt. Refused input and ambiguous evidence
  quarantine the case. The physical adapter, independent monitor and stock execution remain open.
- [x] Check [offline Full fake-pair attempt and write closure](spikes/i4f/ordinary-dual-provider/attempt_closure.py)
  (`codex/full-fake-pair-attempt-closure`, Gate 1 R7 `9f724c74`). The synthetic ledger
  joins independently pinned attempt, clock, socket inventory, socket-write, packet and peer
  evidence. It binds the ordered stock TCP request bytes and the three local control records on a
  preconnected owner/relay pair to the same transferred descriptor. Physical producer qualification,
  relay accepted-FD census or reap, stock execution, and Human review remain open.
- [x] Reconcile the fixture's dynamic local control connection in the versioned offline
  attempt closure (`codex/full-dynamic-control-closure`). Its synthetic receipt retains both
  stock TCP attempts and the one relay UNIX connect, validates the original descriptor transfer,
  and leaves only the two TCP flows in the stock ledger. The independent physical observer
  and stock-free calibration remain open.
- [x] Test the [offline capture reader and held snapshot checker](spikes/i4f/ordinary-dual-provider/CAPTURE_ONLY_WIRE_GATE1.md)
  (`codex/capture-only-held-preflight`). The reader checks bounded synthetic input, and the
  snapshot checker verifies scratch bytes and modeled role, barrier, and custody records.
  Guest admission and independent physical monitor evidence remain open.
- [x] Validate [two-turn lifecycle receipts](spikes/i4f/ordinary-dual-provider/two_turn_lifecycle.py)
  for one foreground launch (`codex/ordinary-two-turn-evidence`). Synthetic cases cover GPT to
  Gemini and a fresh GPT conversation, with independent discovery, cancellation, retirement
  and visible reply records. Producer authenticity, stock execution and live routes remain open.
- [ ] Measure the fake-pair picker, exact submit envelopes and displayed conversations in pinned Full
  and Mini separately from the OpenAI-only static capture. Verify duplicate labels, unavailable
  default, and zero automatic probes or fallback. Require an initial discovery-only frontend with
  no grant, bearer or listener. Verify its retirement before the first executable generation.
  The host service's bounded TTL model lookup in the
  [writer decisions](spikes/i4f/ordinary-dual-provider/WRITER_GATE1.md#open-decisions-and-feasibility-gates)
  is a host operation, not a frontend probe, and gives the frontend no grant, bearer or listener.
- [ ] Obtain separate Gate 1 security and general review of the
  [production writer walkthrough](spikes/i4f/ordinary-dual-provider/WRITER_GATE1.md) and resolve
  its [deployment and feasibility gates](spikes/i4f/ordinary-dual-provider/WRITER_GATE1.md#open-decisions-and-feasibility-gates)
  before wiring live config, policy, lease, credential and shared exposure paths. Require the
  deployed credential and egress audit and independent Google wire and usage evidence before
  live admission.
- [ ] Qualify the exact synthetic Full path in an enforcing Podman guest, then separately authorized
  live canaries and ordinary text. Repeat the stock picker and fresh-turn acceptance in Mini and
  record each placement, source revision, route attribution, isolation and verified cleanup.

### Google relay peer identity calibration

- [x] Review the
  [credential-free peer identity fixture](spikes/i4f/google-local-relay/README.md) offline.
  Both external reviewers cleared the initial source at `b33a630`. The offline checks cover the
  positive control, Podman startup order, receipt validation and cleanup. The repository security
  suite passed 528 checks with real Podman. [PR #212](https://github.com/gorban/opencode-sandbox/pull/212)
  tracks the follow-up and CI results.
- [ ] Pin and review the image acquisition and guest packages. Run two positive controls in an
  isolated guest and record receiver-local peer identity observations and verified cleanup.
- [ ] Run the negative matrix before judging whether either endpoint needs separate custody.
  Held start and the live provider route retain their own qualification gates.

## Named Claude picker qualification

- [ ] Review the [Full picker walkthrough for two named Claude instances](spikes/i4f/claude-picker/NAMED_GATE1.md)
  before implementing its isolated fixture. Require exact scoped row counts, independent refusal
  cases and preserved worker credential isolation. Keep named-set admission and live provider
  qualification open.

## Same-worker provider switching

- [ ] Review the [stock Full and Mini switching spike](spikes/i4f/stock-switch/README.md).
  Both frontends refreshed an already-open picker after atomic replacement in a read-only
  directory projection. The single-file control stayed on the old config. Stock restart
  preserved the exact scratch conversation and workspace marker. Both paths forwarded earlier
  synthetic text to the next provider.
- [ ] Keep Phase 1 route changes on trusted text submission, generation retirement and a fresh
  generation under current standing approval. A stock picker proposal alone leaves the current
  generation running. Fixed live proofs retain separate attended authorization.
  A later same-worker provider change requires a fresh conversation and the
  [reviewed projection and first-send contract](spikes/i4f/stock-switch/WALKTHROUGH.md).
  Require per-launch mount custody under the shared MCS level, durable prior-turn settlement,
  independently authenticated worker and incarnation, workstation-owned empty history and a
  canonical first wire payload bound to the target and epoch before upstream send. Qualify this
  under the managed Full and Mini launch with zero-send controls on copied locators. Keep
  same-conversation A → B → A closed until a separate target-specific history exposure
  policy and broker enforcement clear review.

## Opt-in live e2e pytest milestones

Keep temporary canary and smoke harnesses out of the public `oc-sandbox` CLI. Automate each
provider's live `"Reply with exactly: ok"` check as an opt-in pytest under `tests/e2e/live/`
(skipped by default in CI unless its explicit opt-in flag is passed directly in pytest's CLI
invocation arguments — never via `PYTEST_ADDOPTS` or ambient environment variables). Every live e2e
harness runs in an isolated verified interpreter and disposable sandbox pod/workspace, leaves
historical exposure receipts in `~/.config/oc-sandbox/` byte-for-byte untouched without bypassing
corrupt-receipt/untrusted-store fail-closed checks or broker credential isolation, enforces
source-trust and graceful `SIGINT` teardown, and asserts exact `ok` delivery, `0` unintended tool
calls, and verified container/scratch cleanup.

- [ ] **OpenAI zero-tool canary e2e** (`tests/e2e/live/test_openai_canary_e2e.py`,
  `--run-openai-canary-live`) — opt-in zero-tool OpenCode 2.3.0 turn against the active OpenAI
  subscription (`Reply with exactly: ok`). Candidate verified live on PR #71; pending Gate 2
  re-review, serialized merge after PR #69, and final human review.
- [ ] **OpenAI interactive shell e2e** (`tests/e2e/live/test_openai_shell_e2e.py`,
  `--run-openai-shell-live`, bootstrapped via `tests/e2e/live/run_openai_shell_live.py`) — opt-in
  broker-and-pinned-TUI integration milestone exercising `run_interactive_session` (real
  `OpenAISessionAdapter`, `SessionBroker`, two-phase discovery-to-turn `session_relay.py` cutover,
  pinned `oc-agent` Full and Mini TUIs, and read-only session export corroboration) inside a
  disposable owner-managed pod with mandatory role-bound reviewed image IDs, single verified
  foreground owner retaining attended `/dev/tty` approval and foreground/drift rechecks through the
  first-write fence, `file + dir fsync` durability, and `SIGKILL`-surviving lifecycle-locked cleanup
  with pod-membership verification. Separate offline configuration-first public CLI (`oc-sandbox` /
  `oc-sandbox --mini`) spec-value parity and ambient-FD immunity checks run in CI. The I4fa
  public-launch live milestone and live qualification/human review remain open.
- [ ] **Claude live e2e** (`tests/e2e/live/test_claude_shell_e2e.py`, `--run-claude-shell-live`) —
  opt-in automated test replacing ad-hoc `/var/tmp/...` probe commands once the exact host-isolated
  Claude launch topology clears qualification and security review (remains open while PR #72's
  project launcher is synthetic), verifying exact `ok` delivery, `0` unintended tool calls, intact
  fail-closed checks, and clean teardown.
  - [x] Exercise the bounded Claude text protocol and synthetic subprocess in CI. The
    fixture pins the workspace, passes one request to the inert child, verifies exact
    retirement, and protects uncertain workspace bindings for the controller lifetime.
    See `codex/claude-bounded-text-fixture`.
  - [x] Exercise the provider-private Claude text adapter with the inert child on
    `codex/claude-text-adapter`. Two fresh fixture turns verify one bounded input write,
    same-claim settlement, and a one-use host delivery that can be cancelled. The named
    reviewer cleared Gate 1 security and general review on the
    [walkthrough](spikes/i4f/claude-text-adapter/WALKTHROUGH.md) at SHA-256
    `3ec9eed64ab789f6cc97c41132d665d0f6b558f21b0ef3b90b3005218134d78a`.
    Gate 2 findings added checks that a parsed request stays on its original grant,
    the issuance-time deadline governs dispatch and delivery, issuer cancellation is
    visible to the forked holder before it writes, and uncertain settlement stays spent.
    Gate 2 re-review remains open.
  - [x] Record the [offline fake-upstream admission walkthrough](spikes/i4f/claude-live-route/OFFLINE_UPSTREAM_WALKTHROUGH.md)
    with one-use request, fenced peer acceptance and private settlement controls
    (`codex/claude-offline-route-fixture`).
  - [x] Exercise the offline admission fixture with a real holder pipe and durable journal,
    one-use fake peer inference, and fault checks for stop, expiry, route drift and private
    evidence redaction (`codex/claude-offline-upstream-fixture`).
  - [ ] Verify credential and process custody through the stock public launcher, then
    qualify the real subscription route and its usage evidence.
- [ ] **Combined multi-provider default + `--mini` e2e** — once OpenAI and Claude qualify in the
  sandbox, test both `oc-sandbox` and `oc-sandbox --mini` using the same trusted provider
  configuration. Use the fixed live proof's attended authorization for each route, select its
  model through the stock picker, and send
  `Reply with exactly: ok` in a fresh conversation. Require exact `ok`, zero tool calls,
  zero upstream requests through the other instances, zero cross-instance credential, token or
  vault visibility, and verified teardown. Start a new launch for each fixed proof route. Ordinary multi-route
  launches use independently authorized fresh generations once the applicable route gate qualifies. Add Antigravity to the same matrix as its sandbox route
  qualifies. Exercise overlap in an inference-free fixture with the same model across provider
  kinds and across two instances of one kind. Include live overlap cases when the connected
  subscriptions actually offer a common model.

- [ ] For each candidate, publish the exact branch/commit, provider and placement, the scope
  proven, and an attended test step using the normal public launch command and model picker.
  Use configuration to choose which instances are available for review. Keep model use opt-in
  and human review open until the maintainer explicitly records it.
- [ ] Cross-review the walkthroughs and diffs with **oc-sandbox reviewer** and
  **Security-Focused PR Reviewer Setup**. Require green CI and a passing SonarCloud quality gate
  on the exact PR head. Re-review and recheck a changed head. Serialize merges and require a fresh
  passing SonarCloud quality gate for the resulting `main` SHA before the next merge. Share the
  verified `main` SHA over the coordination channel for the next branches.
