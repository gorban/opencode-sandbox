# I4fa Gate 1 · Full stock no-forward driver

Review the first executable composition of the existing fake-pair fixture.
Base `f55b758ebec77af24b1c2e5aec6d3a939abb32cb`, tree
`4011490224e23ca4dcbbfee242d7f8f58104da64`. This is a private design.
The first increment has no public launcher caller or provider writer.

## Exact source inputs

Paths in this table are relative to the pinned tree.

| Source | Git blob | Reuse |
| --- | --- | --- |
| `docs/prds/spikes/i4f/ordinary-dual-provider/FAKE_PAIR_FIXTURE_PRECODE.md` | `43240aeaeb9143116c43aadf45563a925e65517d` | #168 direct-fixture guard, picker and observer contract |
| `docs/prds/spikes/i4f/ordinary-dual-provider/FAKE_PAIR_MEASUREMENT_GATE1.md` | `2815f5e5b0d056970d93b03c97369da07bbf5ba4` | Stage order and no-forward acceptance |
| `docs/prds/spikes/i4f/ordinary-dual-provider/fake_pair_probe.py` | `c97594eec0d636dfcf4a2c60dad5a36e49491317` | Lines 41–89 fixtures, 308–328 pane attribution |
| `docs/prds/spikes/i4f/ordinary-dual-provider/check_fake_pair.py` | `f5a5c6349a3648a56b917a33eb11283fbca39b46` | Existing view, collision and epoch controls |
| `docs/prds/spikes/i4f/stock-text-envelope/submit_witness.py` | `7fdc0d9fd34b56112ab046004d0f353f078e0f02` | #171 ARM/write/flow phase checker |
| `docs/prds/spikes/i4f/stock-text-envelope/check_submit_witness.py` | `496c7c87f4b18a57e0ecae1c1d436f37feeda291` | Existing independent timing controls |
| `oc_providers/catalog.py` | `560d1547c1a834eb2c7da62a280b3626f0ad111f` | Lines 1280–1304 synthetic inert projection |
| `oc_providers/worker_handoff.py` | `fa41a451b47a836356fe8417382f7f4ada7cdf3f` | Lines 24–39, 121–155 scoped binding and original descriptor |
| `tests/google_picker_guest.py` | `ab3d406e972883be2e020076e76999a258162069` | Lines 577–620 stock Full PTY navigation patterns |

Use the #168 first-stage Full glibc v2.3.0 x86-64 stock binary (SHA-256
`2e0e4656521ca56e5ba16a00d48429958b8105b3fa6466710a4350e68759381f`),
no UI subcommand, 155×46, `TERM=xterm-256color`, `LANG=C.UTF-8`, fresh
tmux server and no user config. Managed musl Full and Mini are later
measured placements. Before any sealed run, freeze executable source,
image archive/ID, loader, toolchain, namespaces, generated config per case,
and monitor closure under the existing #168 exact-source/guest review.
No common immutable guest/image pin is assumed.

## Roles and descriptors

```text
controller-only state and mount/PID scope
  operator <---------- private DISPLAY ------------------ owner
  operator ---------- private DISPLAY_ACK / INPUT / ENTER --> owner
  owner ------------- private PTY master / verified writer -> stock Full slave
  owner ---------- guard-control pipes and pidfds --------> two fixture guards
  observer ------- own trace and packet writers ---------> observer evidence
  owner <--------- scoped Unix handoff, one original fd --- capture relay
  owner ---------- own ingress and receipts --------------> owner evidence
  reconciler ----- read-only, after closing evidence writers

discovery worker namespace  stock + private PTY, keyless unbound loopback
prepared worker namespace   fresh stock + loopback capture relay only
                             stock TCP --> accepted original worker fd
                             relay relinquishes fd --> owner captures/refuses
```

Discovery has no relay. Prepared capture has no peer namespace, peer
socket, provider writer, lease or dispatch grant. Pin each role's
process/start identity and FD inventory before release. Operator owns
only the DISPLAY reader and input writer. Owner holds the opposite
ends and guard/custody controls. The owner or independently pinned tmux
actor holds the sole PTY master/writer. Stock holds the slave and can
open its own worker-loopback connection. The relay owns only the
worker-facing listener, its handoff endpoint and the accepted FD until
the transfer. Owner receives one original FD on the paired scoped Unix
endpoint and verifies the relay close receipt. No worker, relay or
helper inherits an owner input endpoint or observer evidence writer.
Verify mounts, private loopback, environment and absence of peer egress.

The observer owns separate trace/packet producers and writable output.
Pin actual writer PID/start identity, capabilities, output inode and FD
ownership before enabling roles. Owner writes only its own receipts
and ingress evidence. Verify the other roles have no writer, writable
mount or replacement path to observer output. An owner receipt alone
supplies no trace evidence. Reconcile distinct artifacts read-only
after bounded producer exit, close and loss accounting. Attribute the
stock Enter to the actual PTY writer, and the connect/SYN and stream to
the observed stock process tree. The old `TurnBinding.packet()` supplies
no original ingress evidence.

## Controller flow

```text
freeze eligible ordinary evidence and exact fixture config for this case
assert #176 scoped row set equals the frozen #168 synthetic pane catalog
arm independent observers before any destination-capable role executes
create guarded discovery; verify transfer, both guard releases, identities
start keyless Full stock; enumerate all picker rows and one current marker
observe deliberate changed row in search and reopened unfiltered pane
publish trusted DISPLAY of exact route and synthetic billing with fresh epoch
receive literal owner INPUT and separately framed ENTER; pin text and route
close proposal/input epoch; retire discovery and verify durable custody release
create fresh singleton capture; verify its pinned config digest, custody and releases
observe exact singleton current label and fresh focused composer; insert literal text
arm submit witness; perform one witnessed stock Enter
verify scoped handoff and independently reconcile original flow token; capture without forwarding
prove stock exit; bounded local export if available; close and verify cleanup
```

Use #168's direct fixture path with two independently observed guard
scopes per generation. Bind expected lock inodes, holders, clean exits
and an independent acquirability check to the exact custody receipt.
An acknowledgment alone supplies no guard-release or teardown evidence.
The direct driver does not port the public shell's three-holder protocol.
Refuse successor creation unless disposal and durable retirement of
discovery are known. Retain ambiguous ownership evidence.

### Input and stock attribution

Reuse the frozen #168 config shapes, including its intentionally unbound
discovery port and its capture-only singleton port. #176 supplies a
scoped identity comparison; keep the existing formatter and avoid the
managed config builder's bearer requirement. A searched highlight alone
never selects the tuple. Require complete unfiltered before/after views,
unique full labels, an exact searched row and a changed current marker
within one verified PID/epoch. Saved/default and stock fallback render as
status only. Picker, cancel and queued keys cause no generation effects.

Only the synthetic operator channel can authorize text. Use a 30-second
absolute display/input window and private epoch. Bind exact route,
generation and literal text and reject pre-display or stale frames.
Cap input at 512 UTF-8 bytes and every frame at 1 KiB before decode.
Accept one complete line and retain valid bytes exactly. Reject C0/C1, line/paragraph separators, all bidi
controls and malformed/partial input. Keep display acknowledgment, text
and Enter distinct; paste or visible worker output cannot supply Enter.
Close the accepted epoch against replay.

### Scope and original flow binding

The frozen GPT and Gemini rows share `gpt-fixture` and prepared port
8401. Therefore bind provider and instance independently of the body:

1. Freeze the selected `(kind, instance, model)` after trusted submit.
   Derive the scoped ID from that exact tuple. Verify readback of the
   exact prepared singleton config digest on the prepared stock mount
   under the same fresh generation. Require its sole current observed
   stock label to match the frozen tuple. Require empty private
   HOME/XDG/session state and a focused composer before literal insertion.
2. Have the owner construct the expected `WorkerHandoffBinding` from
   the pinned scoped provider/instance ID, exact worker and relay
   incarnations and verified worker-facing port. `receive_original_worker`
   must authenticate that expected binding and the pinned relay peer,
   accept exactly one original TCP FD and verify relay close. Validate
   current namespace and socket ownership. Do not accept identities
   supplied by received body, peer labels or relay report strings.
3. Independently reconcile the observer's stock flow token against the
   original accepted descriptor's exact endpoints and namespace and
   the stock process-tree connect, first SYN and full stream. Bind
   that token, prepared generation, singleton config digest and the
   attested tuple in one receipt. Uncertain attribution refuses even
   when the bytes and address agree.

#171 receives only independently measured PTY, actor/start identity,
actual one-byte Enter, clock brackets and reconciled connect/SYN
records. Tmux queue acceptance supplies no write witness. Retain #171's
one-second delivery and clock bounds. Connect and first SYN must fall
strictly after the upper bound of the write and before trusted export.
A later accept or retransmission cannot move the boundary. The current
checker requires two flows. Report a different real count without
relaxing or inventing flows. Keep failed attempts without SYN in the
independent ledger, especially startup and discovery.

Reuse capture ceilings of 16 KiB header, 64 KiB body and 4 KiB
read slices, under one four-second absolute per-request read deadline.
Verify framing before parsing. Retain raw ingress privately. The
first-user body verifies exact literal text, the measured model and
shape, including absence of prior context or tools. It supplies no
provider/instance attribution. Record title and unknown requests
separately. Export only exact identities, digests and redacted shape.
No success response or peer traffic. Record an exact verified
export boundary only after the owned foreground tree stops; if the
no-forward error prevents a truthful prompt export, keep the export
criterion open. Never synthesize a completed stock conversation.

## Acceptance and decision boundaries

- Two separate pinned Full cases first. Begin each with the same
  three-row #168 discovery fixture, use one actual selected GPT target
  and one actual selected Gemini target, and choose distinct synthetic
  short texts after freeze. For Gemini, start from the pinned GPT default.
  For GPT, first select Gemini inertly and verify its current marker as
  baseline. Supply no owner submit in that preparatory selection. Then
  require the deliberate changed marker to the scoped target in each case.
  Bind literal first-body text to boot/epoch, process, terminal, custody
  and stream. Run both texts separately per target before claiming input
  variance. This is characterization without replies.
- Positive control for each exact target requires its chosen tuple,
  mounted singleton digest, observed current label, authenticated
  handoff and independently matched flow token to agree. In paired
  negative controls hold the request bytes, model and port identical,
  then present the other target's scoped binding, singleton identity
  or flow token one at a time. Include a same-kind alternate instance
  where the frozen catalog permits it. Require refusal before any
  attributed capture result, with zero forwarding.
- Discovery has zero listeners/relays, grant or bearer and zero
  destination attempts, including failed local connects. Prepared cases
  have only their attributable local capture attempts and zero peer
  connects, bytes or forwarding path. Uncertain observer coverage,
  sample order, output attribution or inventory means inconclusive.
- Exercise clipped/duplicate rows, unavailable default, stale saved
  row, stale epoch, cancel and queued Enter. Require no prepared
  generation from any untrusted proposal or rejected owner submission.
  Withhold a release receipt or teardown proof and require zero
  replacement. Isolate monitor controls for failed destinations,
  attempt before Enter with delayed acceptance, late same-stream bytes
  and monitor loss. Retain evidence for every refusal and verify
  exact owned process/FD and resource cleanup.
- After this Gate 1 clears, the small offline implementation is
  composition in the existing `fake_pair_probe.py` driver and its
  `check_fake_pair.py` controls using scripted records. Cover epoch,
  literal input, guard evidence, #171 event ordering and no-forward
  outcome with no Podman calls. The planned `fake_pair_wire.py` and
  `fake_pair_guest.py` remain the monitored original-FD and sealed guest
  prerequisites from #168. Reuse their existing harness contract.
  Actual stock execution waits for the already specified exact
  executable, monitor, custody and guest review.
- If real Full stock cannot expose a unique current marker, a bounded
  trustworthy Enter witness or usable first-body timing under the
  pinned setup, report the exact blocker. Do not change the picker,
  substitute a synthetic request or weaken an observer predicate.
- Separate two-run characterization gives no same-command rediscovery,
  same-target selection or post-turn switching claim. The executable
  singleton cannot propose a different row and the parser requires a
  changed marker. Same-command coverage depends on the existing #158
  input/replacement decisions and a fresh inert rediscovery surface
  that leaves current authority intact on suggestion or cancel.
- Approved-send stays behind the existing per-route envelope/writer
  review. #145/#161 still requires its own exact sealed Full GPT
  predecessor and date-bound witness before public runtime coding.
  This glibc no-forward capture satisfies neither. Human review stays open.
