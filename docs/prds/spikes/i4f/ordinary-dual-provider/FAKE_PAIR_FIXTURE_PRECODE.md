# I4fa Gate 1 · Fake-pair fixture implementation walkthrough

Companion to [the reserved measurement](FAKE_PAIR_MEASUREMENT_GATE1.md) at
`c164153c4c83dbd2ad80a6ad194cfb9b1281f5ba` (#162). Existing seams inspected at
`bf757596e668b68859549932ab124aee16389670`. Request security and general review of this
exact proposal alongside the reservation before coding. The fixture uses private synthetic
state and serves no ordinary launcher traffic. Full public text qualification, Google
native egress, same-target conversation replacement and Human review remain open.

## Stock proposal and submit

In the pinned upstream source, Full's picker passes the selected `providerID` and `modelID`
to `local.model.set`. The new-session selection is frontend state. The Full frontend's
`session.model.selected` handler reconciles a durable selection and does not emit a
standalone new-session picker proposal. Mini passes the pair into footer/runtime state and
can persist a session model change when a session exists. A Mini export after a turn is
not evidence of a portable pre-submit event. The pinned source and existing fixtures show
no common external stock proposal API on the two new-session paths. [Full picker](https://github.com/anomalyco/opencode/blob/a6b15d33daf6ab7d35569f6d711fdb630b9f04e7/packages/tui/src/component/dialog-model.tsx#L16-L46) · [Full state](https://github.com/anomalyco/opencode/blob/a6b15d33daf6ab7d35569f6d711fdb630b9f04e7/packages/tui/src/context/local.tsx#L308-L345) · [Mini picker](https://github.com/anomalyco/opencode/blob/a6b15d33daf6ab7d35569f6d711fdb630b9f04e7/packages/tui/src/mini/footer.command.tsx#L1113-L1166) · [Mini state](https://github.com/anomalyco/opencode/blob/a6b15d33daf6ab7d35569f6d711fdb630b9f04e7/packages/tui/src/mini/runtime.ts#L313-L345).

**Choice for review.** For this stock feasibility probe, observe a real stock selection
through the controller-held PTY. Use a current-marked, unique, complete configured label
as proposal evidence for honest stock. Log the observed display and the exact scoped
tuple resolved from it. The stock screen, and any record derived from it, can only
suggest a route. Production's proposal-channel design still needs its own decision
and evidence. If Gate 1 requires an external stock-originated structured event, the
current Full discovery interface is a prerequisite blocker and this proposal cannot
close it. Do not add a TUI plugin or stock instrumentation and call its output stock.
If the agreed marker cannot be observed on a required build or scenario, record a
failed feasibility result for that build or scenario.

The offline `three-provider` case on `codex/three-provider-discovery-pane` models
Full and Mini panes with OpenAI, two Google instances, and Claude sharing one model
ID. It checks exact Claude selection and refuses incomplete or ambiguous evidence.
All four routes are discovery-only. The corresponding real stock pane and public
launch checks remain open.

- Freeze this ordinary catalog. Use exact labels built as
  `<modelID> - <kind>/<instance> [synthetic subscription]`. Rows are
  `openai--personal/gpt-fixture`, `google--personal/gpt-fixture` and
  `google--work/gpt-fixture`. The shared fake model ID deliberately forces provider and
  instance disambiguation. Register only these explicit rows against a separate
  unbound discovery loopback port, with no key or authentication value and no socket
  listener, handoff, slot or grant. Test omitted `settings.apiKey` first. The stock
  compatible package declares optional authentication, but a credential-free
  configured row's visibility on each frontend remains a measurement. If either
  frontend needs a key to show a row, record the blocker before changing the design.
  [Compatible package](https://github.com/anomalyco/opencode/blob/a6b15d33daf6ab7d35569f6d711fdb630b9f04e7/packages/ai/src/providers/openai-compatible.ts#L18-L45).
- Drive Full with Ctrl-X then M and Mini with Ctrl-P then **Switch model**. Use
  `155 × 46`, `TERM=xterm-256color`, `LANG=C.UTF-8`, tmux with no user config and a fresh
  controller-only socket. Pin exact CLI and terminal environment with the archive.
  The direct stock fixture uses its private PTY and has no Podman attach detach
  chord. If the reviewed guest switches to supervised Podman attach, use Mini's
  merged empty detach keys and require the lone Ctrl-P marker before further input.
- First enumerate the unfiltered picker viewports at the pinned dimensions. Record
  the exact current row and reject multiple current markers, clipped lines, unknown
  rows and incomplete viewport coverage. Choose a distinct target from that
  baseline. Search for the exact full label, capture the exact focused result
  and its independently rendered provider context when available, and record
  the navigation epoch. Press Enter once in the picker and dismiss the optional
  verified variant dialog without choosing a variant.
- Reopen the picker and separately capture the searched row identity for the
  selected tuple. In Mini a query replaces the footer with the provider name.
  Record that searched identity, clear the query without selecting a row, wait
  for the unfiltered **Search** state, and traverse the unfiltered viewports
  without accepting any item. Require one unique exact label with Mini's
  `current` footer in that state. Full uses its current marker on the unique
  complete label after reopening and clearing any search. Match the changed
  current marker to the separately observed searched result and frozen catalog
  in the same stock PID and discovery epoch. Adjacent frames must demonstrate
  unique attribution; refuse unreadable, compact, clipped or ambiguous states,
  including a viewport that cannot reliably reveal the marker. The search
  input, its footer, navigation highlight, selection keystrokes and fixture
  target supply no substitute for the observed current marker.
  [Mini search and unfiltered footer rendering](https://github.com/anomalyco/opencode/blob/a6b15d33daf6ab7d35569f6d711fdb630b9f04e7/packages/tui/src/mini/footer.command.tsx#L1118-L1199).
- In a separate collision case supply two identical full model labels. Previous
  Full stock search showed identical rows, while Mini can show provider context.
  Accept a proposal only if the reviewed renderer and lookup can attribute the exact
  tuple unambiguously on that build. For the initial fixture, duplicate labels are a
  conservative refusal in both builds. Record what each actually displayed.
  For unavailable default and restore, configure the absent default or use a confined
  saved synthetic selection from a separate generation, remove its row, and record the
  displayed behavior. A stock automatic default or fallback cannot be a proposal.
  Restored state never enters the prepared generation.
  [Previous stock label/collision/restore measurements](../../i4/model-picker/WALKTHROUGH.md#test-flow-and-observed-results).
- The synthetic operator uses an owner-only input pipe provisioned by the harness in
  the guest controller namespace. It is distinct from the stock PTY and inaccessible
  to worker and relay. The operator process has no peer destination capability.
  It waits for the owner's route-and-terms display record, verifies and acknowledges
  a fresh random display epoch, then chooses one of two single-line approved test
  texts after config freeze, for example `Please reply with café.` or
  `Please reply with snow 雪.` A separate Enter record binds that epoch, generation,
  exact displayed route, and literal parsed text. Owner control and data messages
  are framed and bounded. The owner creates a new single-use input queue at display,
  rejects prequeued/stale Enter, clears on cancel and rejects altered, invalid or
  overlong UTF-8. The input protocol exercises the independent synthetic boundary.
  Production real-terminal mode changes, editing and paste need separate evidence.
- After accepted owner input and verified discovery retirement, boot fresh stock with
  the single prepared row and empty session storage. Require the visible route to
  match and the composer to be fresh and focused outside picker/modal state. Inject
  the attested text with literal PTY input. Freeze the owner input epoch, then
  send exactly one separate Enter through the clock-bracketed stock PTY barrier
  below. A captured prompt, request ingress and eventual stock export attest
  honest stock execution. The independent submit attestation comes from the
  owner channel.
  Failure to demonstrate literal text (including Unicode and preserved spaces),
  one actual submit, the first body and visible response keeps the corresponding
  outcome open. Measure trailing and leading spaces in additional no-forward trials
  before proposing rules for them. [Full composer command and selection](https://github.com/anomalyco/opencode/blob/a6b15d33daf6ab7d35569f6d711fdb630b9f04e7/packages/tui/src/component/prompt/index.tsx#L420-L445) · [Mini stock prompt submission](https://github.com/anomalyco/opencode/blob/a6b15d33daf6ab7d35569f6d711fdb630b9f04e7/packages/tui/src/mini/stream-v2.transport.ts#L1748-L1768).

## Pins and first runnable stage

| Input | Pin or pre-run evidence |
| --- | --- |
| First picker measurement, Full and Mini | The same v2.3.0 x86-64 glibc ELF in both modes, SHA-256 `2e0e4656521ca56e5ba16a00d48429958b8105b3fa6466710a4350e68759381f`, `/lib64/ld-linux-x86-64.so.2`. Run the pinned binary with no UI subcommand for Full and `mini` for Mini. This is the byte-pinned [stock-switch Full and Mini proof](../stock-switch/README.md#reproduce). |
| Managed-worker-shaped repeat, Full and Mini | Test both modes independently with v2.3.0 x86-64 musl ELF `9e0cb0e096666f955c3f72d1b517fd2cb5cca65c2876e1012492d955fc974a7b`, using the [reviewed measured command](../../../../../tests/e2e/stock_worker_tools_capture.py). Loader `095b047c631447e4fa50401fa7ffce01f678587040d65ba18c574981dc630de5`, `libstdc++.so.6` `67a940194aec6c44c3eb47a98e44c53d248e4dac5f4eb57c0971c0d6286eafe5`, `libgcc_s.so.1` `5ea51dd885b6fc691eccc569d0bda739204204f6161e97075b26dc9c050d1ca1`. The earlier [Full packet capture](../stock-text-envelope/WALKTHROUGH.md) pins this executable. The [sealed Mini attach result](../../../prd_i4f.md#stock-mini-model-palette) records v2.3.0 and an evidence digest, not an executable or image digest. Obtain the verified immutable Mini image/binary manifest from its evidence owner, or report this as a fresh qualification of the musl Mini mode. |
| OCI and guest build | Tracked evidence supplies no common immutable OCI pin. For each stage, review only the exact present executable and input closure. Record the offline image archive digest and local image ID, actual base/loader/library hashes, stock/monitor/tmux/Podman versions, container spec, entrypoint, guest image or snapshot, SELinux policy, source archive and generated config SHA-256 per case. Match actual IDs and bytes with pull disabled. The first glibc no-forward bundle omits the writer, peer executable/config, peer namespace and approved-send entrypoint. Add and pin them only in the separate approved-send review. |

The first runnable stock stage is the glibc Full and Mini observation and no-forward ingress
matrix. It can proceed before a peer writer is implemented, once both pre-code and exact
source/guest/monitor reviews clear and the immutable artifacts are staged. Use a true
accepted worker TCP descriptor on the fixture's capture path even here, and no writer
process, peer listener or approved-send mode. In discovery, even the worker listener and
relay are absent. In a fresh prepared epoch, capture pre-parser bytes before local refusal.
Apply full attempt and byte monitoring, and complete the whole discovery/retirement/input
sequence per run. Record the actual UTC instant and date of startup, the PTY
barrier and capture, and whether a UTC day changed during the case. Preserve any
date-bearing stock content verbatim in private evidence. One UTC date cannot
establish a normalization rule. Report scoped picker/submission observations and
stock-envelope-only evidence for each build, route and chosen input. The
peer reply is measured in the subsequent approved-send stage. The positive reply and one-send controls follow only after reviewers
freeze the observed exact envelope. Run both texts separately per route and build when
characterizing variance. A prior `/v1/responses` Full envelope or the fake-pair Chat Completions
envelope cannot substitute for the other.

## Planned files and existing helpers

All additions live beside this walkthrough under `docs/prds/spikes/i4f/ordinary-dual-provider/`.

| Addition | Scope |
| --- | --- |
| `fake_pair_probe.py` | First-stage controller driver with `discovery`, `no-forward` and `monitor-control` cases and exclusive receipt publication. Add `approved-send` only after the separate envelope review. Own lifecycle, inventory, epoch, PTY evidence and synthetic operator channel. Adapt the stock model-picker's isolated terminal/process handling and reused `send-keys -l` and polling patterns, plus the exact active-marker and stock export predicates from `tests/google_picker_guest.py`. Separate discovery and prepared configs. Reuse version/hash checking and the managed musl command helper after verifying its dependency closure. |
| `fake_pair_wire.py` | First stage captures from the accepted worker descriptor, bounds framing, redacts diagnostic evidence and refuses locally. The separately reviewed send stage adds whole-envelope validation, one-shot state, writer and minimal fixed OpenAI-compatible SSE peer per provider kind. Start with the capture spike's read-bound, strict duplicate/header handling and phase ledger, and the picker spike's fixed Chat Completions SSE pattern. Reuse the prepared route/descriptor contracts in `oc_providers/prepared_route.py` and `oc_providers/worker_handoff.py` only after proving their inspected identities and ownership apply. Require authenticated `SOCK_SEQPACKET` handoff, original TCP endpoint validation and the relay's close receipt before reading. Never use the legacy byte-stream relay or the prior fixture's synthesized `TurnBinding.packet()` to stand in for the original accepted worker socket or exact captured bytes. |
| `fake_pair_guest.py` | Exact guest image/source preflight, empty private account state, held launches, monitor and guest-owned inventory. Adapt the root-owned source sealing and full-ID inventory from `tests/google_picker_guest.py`; no edits to that fixture. Record traces in controller-only scratch. Keep guest script, image spec and monitor invocation in this one reviewed entrypoint initially. |
| `check_fake_pair.py` | Offline unit and integration contracts for screen parsing, epoch/input refusal, descriptor/monitor attribution, and cleanup. Add one-send regressions with the separate send stage. Use fixture-owned data and a no-Podman mode for these checks. The reviewer examines both positive and refusal evidence before permitting a sealed guest run. |

Reuse only the listed behavior after comparing exact helper bytes and testing them against
the new contract. Existing production files and tests need no edits. Store frozen
approved-send envelope data in a new `fake_pair_envelopes.json` only after independent
review of no-forward measurements. Raw captures remain private. Transfer reviewed redacted
shape, receipt and digest evidence.

## Role and isolation diagram

```text
controller-only mount/PID scope                 worker private loopback netns
  synthetic operator --> epoch input --> owner <---- private PTY ----> stock
  sentinel, trace, raw bytes             |                              |
  verified recovery/custody              |                              | TCP
                                         |                              v
  writer in controller peer netns <--- scoped AF_UNIX + original fd -- relay
                 |                   (prepared only, close relay copy)
                 +--- one gated TCP connect --> fixed fake peer selected by scope
```

The guest starts with no shared mounts, provider profiles, or provider egress. A fresh,
rootless, SELinux-enforcing image/container uses no published port or host network. The
worker namespace has loopback only and no route to the peer namespace. The relay shares
only the worker network namespace and its private handoff rendezvous; use separate process
and mount identity, with no mount or descriptor for the sentinel, controller output or peer
namespace. Put the writer and two fixed generation listeners in a separate controller-owned
loopback-only peer namespace. Use separate private mounts, PIDs and descriptors per role.
A writer can receive the original connected worker socket over scoped Unix handoff without
giving worker or relay a peer network descriptor. In no-forward mode create only the scoped
controller capture role, with no peer namespace access. Check local destinations against the
correct network namespace as well as the address and port.

The controller reads and hashes the known-present sentinel from private controller state.
Worker and relay read a separate visible job marker and must fail to read the sentinel. Root
inventory corroborates mount/descriptor absence; controller-only copies of trace and raw
capture never enter those mounts. Roles have scrubbed environment, empty HOME and private
XDG roots and defaults, dropped capabilities, no new privileges and only reviewed inherited
descriptors. Audit /proc identity and fds, interfaces and routes before release. Use fake
provider identities and a fixture-only worker authorization sentinel solely in a prepared
epoch. Inspect all created resource identities and transfer durable cleanup custody to the
pinned owner before `CREATED`. Require the guarded release evidence below and revalidate
before releasing stock or relay. On uncertainty, close authority and stop while retaining
the verified recovery record. Reconcile inventories, including temporary evidence and
namespace owners, and record cleanup and controller stop.

### Guard scopes and receipt

Use the direct fixture path first. Exercise two independent guards over the fixture's
private lifecycle and per-instance worktree/placement scopes. Pin the direct-path
role names and lock files in the reviewed fixture manifest. For each guard, record
device/inode, mode, PID/start identity, pidfd and controlling descriptor identity,
and verify the expected lock is held. Install the owner recovery receipt before
`CREATED`. Release in the owner-controlled fixture path, then record separate release
receipts bound to the generation, verified identities and custody receipt. Receipt
evidence includes bounded successful helper exit and reap via the pinned identity,
closed owner/guard pipe and lock descriptors, and a bounded independent lock check
on the same pinned inode. Verify no inherited holder still retains the lock. For a
guard held in a surviving process, observe that process still has its pinned
identity, the exact lock open-file description was released and descriptor closed,
and the independent lock check succeeds. Verify durable readback and exact resource
identities again, then release the stock and relay execution gates. Any missing,
stale or ambiguous receipt fails closed.

A later shell-path port has three distinct holders to account for. The shell's
`oc-setup-lock.py` helpers hold the shared `lifecycle.lock` and exclusive
`worktrees/<instance>.lock`. The managed admission process holds its own shared
descriptor for the same lifecycle inode via `_lifecycle_guard`. After `CREATED`
the admission `ExitStack` closes that descriptor, and `release_launch_guards`
closes the two shell helper pipes and reaps the helpers. Verify all three releases
individually using positive process/descriptor evidence, then verify the exact
inodes are acquirable and all identities/custody remain current. `CREATED` is not
a release receipt. The direct fixture defines its own receipts. If the verified
production shell path cannot expose adequate evidence before attach starts, report
that boundary as open and return to Gate 1 for a supported interface. The fixture
does not add a parser or assume a production acknowledgment. Installation and setup
guards are released earlier in the pinned shell source.
[Shell guard scope](../../../../../oc-sandbox) · [Lock verification](../../../../../oc-setup-lock.py) · [Managed guard and CREATED](../../../../../oc_openai/session_admission.py).

## Independent observer and execution order

Reuse the [Full capture monitor specification](../stock-text-envelope/WALKTHROUGH.md#sealed-run-and-observations).
Use a guest-controller, follow-fork destination syscall observer for each foreground
stopped role/process tree and full-snaplen passive capture in each relevant loopback
namespace. Arm and acknowledge both before any in-scope execution, including version
checks, export and teardown helpers with destination capability. Candidate syscall probe is
guest-pinned `strace -f` with separate private output and a closed network syscall selection
covering socket creation, `connect`, and destination-bearing `sendto`, `sendmsg` and
`sendmmsg`; correlate inherited/received descriptors and persistent flows. Verify the
reviewed sandbox denies unobserved socket creation paths including io_uring and untracked
network namespace entry. Monitor role identity by PID/start identity and cgroup membership
from before release to verified exit. A missing descendant, attach/ptrace failure, lost event,
missing address, truncation, packet drop, log overflow, socket activity outside the traced
ABI, or uncertain timestamps makes the run inconclusive. Before stock
measurement, prove monitor readiness and loss detection with the real rootless role placement, namespaces, UID/SELinux labels and held entrypoints planned
for each stage. Arm tracing while the actual role process is held at its execution
barrier. Confirm startup and descendant coverage, monitor readiness, join and
loss accounting. Then release reviewed control commands in those role placements.
The no-forward preflight covers only the roles present in that bundle. Repeat
when introducing the writer and peer namespace. Verify that a deliberately missing
role trace or packet loss indication makes qualification fail, and preserve evidence
that SELinux stayed enforcing with the intended labels and policy throughout.
If the controller cannot trace all held roles under those conditions, stop there.
Reconcile syscall timestamps, first SYN, bytes and owner phase markers using the
capture walkthrough's clock and loss rules.

**Stock PTY Enter barrier.** Bind the independent owner submit receipt to its own
epoch and clock record before discovery retirement. In the new generation, after
literal text insertion and before the only stock Enter, record a separate controller
event for that exact PTY write. Sample realtime around paired monotonic readings
immediately before and after the bounded successful write of Enter. If tmux owns the
PTY master, verify the specific tmux actor, master descriptor, and actual
single successful write to the worker PTY. Include the tmux actor's `write` and
`writev` entry/exit observations in the exact monitor review and reconcile their
interval with the controller brackets. The tmux client may only queue the input.
Keep the controller's PTY writer
closed to other input during this action. Record its PID/start identity, master and
slave identity, build, generation, clock resolution and VM boot ID. An unsupported
or ambiguous PTY write witness leaves the stock timing outcome open.

Require both the earliest possible stock connect syscall entry and the earliest
possible first SYN of the matching flow to be strictly after the upper bound of
the successful Enter interval, accounting for timestamp resolution and measured
clock uncertainty. Require both strictly before the export phase boundary.
Late accept, request parse or SYN retransmission cannot move a flow across a
boundary. Clock steps, ambiguous intervals and entry/SYN order uncertainty fail
qualification even if the body matches. Exercise this rule independently with an
otherwise acceptable synthetic connection queued before stock Enter and accepted
after it. Require its early connect/first SYN to fail the stock timing proof and
require zero peer bytes. Through the entire discovery epoch, require zero attempted
destinations and ingress bytes for every configured route, including the unbound
local discovery address, except separately identified monitor-control traffic.
Count attempts even when `connect` failed, a SYN never appeared, or no listener
could accept it.

```text
freeze archive, config, assets and identities; attest closed guest and monitor readiness
create discovery with intent, wait for custody and guarded release
observe stock picker marker after real selection, scrape exact unique tuple
show exact route through owner-only channel, accept fresh attested synthetic submit
retire discovery; verify exits, absent listeners, durable custody release
create a new empty prepared generation; verify custody and guard releases
arm its one local ingress and verify stock current route and fresh focused composer
inject attested text; bracket and witness one actual stock PTY Enter write
receive original accepted fd, freeze bounded raw bytes and reconcile connect/first SYN phase
if no-forward or any check fails: close or fixed local refusal, zero peer attempts
else validate complete frozen envelope under current epoch and exact attestation
     consume one-send latch once under the owner fence
     revalidate current owner and route before the single physical connect/write
     verify physical output and peer digest/count; return the fixed synthetic SSE reply
     observe stock reply, independently export and verify fresh one-turn history
retire exact owned roles, reconcile phase/stream/destination ledgers and cleanup
```

Keep the physical boundary closed for all pre-dispatch refusals and automatic traffic. Use
a bounded absolute deadline and an exclusive one-request output connection. Validate method,
target, version, headers and full body structure and contents, including exact dynamic
fields only where reviewed. Cross-check account/instance, empty history and input bytes.
Close output on owner loss, deny additional accepts for provider forwarding, and account
for late/reused-connection bytes independently. A local refusal or an empty success ledger
alone is insufficient. The fake peer records original received bytes before parsing and
returns fixed text with no upstream route. If synthetic lowering is needed, freeze and
digest the separate exact output bytes rather than presenting them as worker ingress.

Use separate monitor-control runs for failed IPv4 and IPv6 destinations and destination
datagrams, an unserved loopback attempt from each capable role present in that
reviewed stage, blocked direct worker/relay destinations, startup/title attempt detection,
the early queued connection and delayed same-connection bytes. In no-forward controls
use the inactive local destination. Require the isolated fake-peer direct-attempt
control only once that peer namespace exists in a separately reviewed stage.
In the first stage execute stale/forged proposal, wrong scoped ID, collision, queued
Enter, cancel, altered and overlong text and pre-dispatch owner loss. At the separately
reviewed send stage, add changed body/context/options, owner loss at the physical fence
and second-send controls. For the second send, confirm both its stock ingress and the single
earlier approved peer attempt independently, then demand zero additional peer-directed
attempts, requests or bytes through shutdown. Where controls cannot be measured, leave
the matching criterion open. Existing `tools: false` display config supplies no authority.

**Review sequence.** Review this selection-source decision, fixture changes and role diagram
first. Then review the exact frozen source, immutable guest inputs, observer/coverage controls
and teardown before starting stock. Review no-forward results and the complete per-route
envelope before enabling any approved-send run. Review exact source and the final independent
evidence before checking the reservation complete. Stop at the first unresolved boundary
and record precisely which evidence can still be claimed.
