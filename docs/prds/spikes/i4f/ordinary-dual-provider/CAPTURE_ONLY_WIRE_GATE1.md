# I4fa · Capture-only wire reader and held preflight

Base `b97f5c641d8070bc9d2d2895bacc0ab5a51105e4`, tree
`b0496b714bb81535ed2b0215219dbd2a0d89cf0e`, plus exact #188
`a4498c54fb42dc3ec8d39248b486d3dac1372661`, tree
`dec7c1211ed7340ee428621635668cc65dadd0f2`. The fixture confers no release,
custody or forwarding authority.

## Existing source and proposed files

Pair and Stock refer to `docs/prds/spikes/i4f/ordinary-dual-provider/` and `docs/prds/spikes/i4f/stock-text-envelope/`.

| Existing input | Blob | Reuse |
| --- | --- | --- |
| Pair `FAKE_PAIR_FIXTURE_PRECODE.md` | `43240aeaeb9143116c43aadf45563a925e65517d` | #168 lines 104–144, 146–200, 217–321. Planned files, two guards, layout and independent monitoring. |
| Pair `FAKE_PAIR_MEASUREMENT_GATE1.md` | `2815f5e5b0d056970d93b03c97369da07bbf5ba4` | Existing stage and exact source/guest/monitor review. |
| Pair `fake_pair_probe.py` and `check_fake_pair.py` | `3057e343561428bfb7bd4498c758020cf2b83350`, `37555c4f871410ab5437442ccebf9a619434e6a6` | #188 generation/ingress/ledger at 504–637 and join at 833. Keep existing #176/#188 projections and checks. |
| Stock `capture.py` | `227ce50039d206b1d86d28f7054d573bf827425c` | 28–32, 72–116 HTTP framing, limits, raw head/body. Preserve file and its measured driver. |
| `oc_providers/worker_handoff.py` | `fa41a451b47a836356fe8417382f7f4ada7cdf3f` | #133 binding at 24–39, original descriptor send at 99–118 and receive at 121–155. |
| Stock `SEALED_CONTROLLER_GATE1.md` and `SEALED_PHASE_CONTROL_WALKTHROUGH.md` | `01b71c88b6d971e97d0204163502110b9769f218`, `c4eb9916706c45f269e054df830c05867a73a19a` | #174 held staging, distinct owner and observer producers, exact input closure, teardown. Its musl artifact/command belongs to a separate proof. |
| Stock `split_preflight.py`, `phase_control.py`, `phase_replay.py`, `submit_witness.py` | `4d2a0f8294b6f22e4a3be27b289d10407b0942e8`, `b232b5ac21b77c1627373291cc7b9490df97aa73`, `9c6dcca2cec1dbab463e3e3605df685cfe50f292`, `7fdc0d9fd34b56112ab046004d0f353f078e0f02` | Match exact manifest/digest/identity checks at 178–207. Existing phase codec, replay and #171 paired timing remain unchanged. The split manifest's role list is musl-specific. |

Add Pair `fake_pair_wire.py`, a held-only inspection function in the planned
Pair `fake_pair_guest.py`, and focused checks in Pair `check_fake_pair.py`.
Fixture only, with no CLI, release callback or worker/relay/monitor entrypoint.

## Capture one bounded frame and refuse locally

1. The future prepared caller owns the AF_UNIX control and uses #133's `receive_original_worker` unchanged with the reviewed expected
   peer credentials, fresh challenge, scoped binding and bounded deadline.
   Require the exact close receipt and sole original nonblocking accepted
   worker TCP endpoint. The capture reader consumes it on every path,
   including parser failure, cancellation and deadline. Handoff control
   messages belong to the caller. The reader only waits, receives, peeks
   and closes. No listener, TCP connect, response write, or peer endpoint.
2. Reuse `capture.read_request` through a private receive-only facade for
   the three methods it already calls. Timeout mode and final nonblocking
   mode are facade state. They do not change flags on the original FD.
   Bound every wait by the earlier of the parser's remaining time and one
   absolute read budget (at most four seconds from reader entry). Use a
   monotonic clock and cap receive at the requested length. Retry EINTR
   and re-wait after ordinary EAGAIN within the same deadline. Recheck
   cancellation and deadline before each operation, after wake/read and
   before return. Cancellation wins over ready bytes. The final nonblocking
   peek retries EINTR but treats timely EAGAIN as empty. Expiry or cancellation
   during the peek refuses. Short EOF refuses. Every outcome closes once.
3. Keep the existing HTTP/1 framing, bounded ASCII request line and fields,
   case-insensitive duplicate rejection and forbidden framing headers.
   Require parsed `content-length` explicitly present and positive
   (64 KiB max). Missing or zero refuses despite the framer's zero default.
   Head with delimiter is capped at 16 KiB and reads at 4096 bytes.
   Reject buffered or queued surplus.
   A complete exact-length frame may succeed while the peer is open. A
   nonblocking empty peek proves only an instant. Reconcile late or
   unobserved bytes with packet coverage through close and stock exit.
4. Preserve the exact pre-parser head/body and body byte range from the
   accepted stream in private controller evidence. Outside that scope
   return fixed failure reasons or bounded lengths/digests. Never reflect raw headers, prompt or auth sentinel.
   Recheck the expected scoped provider/instance, singleton config digest,
   observed current picker label, worker/relay incarnations and independent
   flow token through the existing #188 join. Both target runs share the
   fixture model and port. HTTP attests only framing and text/model/shape.
   Leave #153's Responses classifier, canned reply and fixed prompt out.
   The Chat Completions shape still requires measurement.

## Held inspection and observer closure

Compare separately supplied expected pins with bounded scratch observations.
Check types/lengths, fresh case/epoch, distinct roles/endpoints, glibc
closure, source/image archive and ID, phase config digest, empty stock
state and observer/inventory. Reject missing, duplicate, substituted and
stale records.
Where reading staged bytes, derive identity and hash from the same
opened file and compare its current identity before use. Return a held test snapshot. Guest objects and path immutability remain unproved.

#168 discovery has no relay or listener. Reconcile exact resources on
retirement and use a fresh prepared generation. Before physical release,
independently verify each generation's
custody digest/resource IDs and both held guard identities, durable
transfer before CREATED, then bounded holder exit/reap or witnessed
descriptor close, independent lock availability on the same inode, and
post-release custody/resource reread. The later public path also checks shell holders. Receipt bytes alone
cannot prove these observations. Retain recovery evidence on uncertainty.

In the guest, the operator holds only the DISPLAY reader and the
DISPLAY_ACK/INPUT/ENTER writer. Owner holds the opposite ends and guard
controls. Owner or independently pinned tmux holds the sole PTY writer.
Stock holds the slave. Relay owns listener/handoff and surrenders its
accepted copy. Capture owns one original FD and private scratch. Trace and
packet collectors alone hold their respective output writers. Independently
check PID/start/namespace and destination authority before release. Cover the complete destination-attempt interval from
before release until teardown, including same-destination failed connects
without SYN. Lost events, incomplete coverage or truncation are
inconclusive. Keep #171 clock/range matching and #188's actual Enter,
connect before first SYN, current ingress, independent stream attributes,
stock exit after last stock event, and export/guard/retirement order.
Close and reconcile each producer and exact resource before publishing
a redacted no-forward receipt. Zero peer attempts and bytes require the
independent ledger and absence of the peer role/path in inventory.

## Next executable increment and stopping point

Use offline fake wait/read/clock and scratch records. Recover a fragmented exact-cap keepalive frame after timely
EINTR and ordinary EAGAIN. Recover final-peek EINTR then accept timely
EAGAIN as empty. Check digest/range, one close, zero writes. Refuse
duplicate/missing/zero length, unsupported framing, short EOF, oversize
and buffered/queued surplus. Refuse on expiry or cancellation in normal
reads and final peek, including cancellation with ready bytes. Held preflight positives cover both fresh stages. Refuse
changed files/identity, wrong loader/config, stale generation or guard,
missing or shared producer/FD and any peer path. Retain #188/#171 same-wire/same-port, wrong-scope and stale controls.

Before any real guest, #168 still needs exact executable source, sterile
no-mount enforcing guest, immutable OCI archive/ID and glibc v2.3.0 Full
binary `2e0e4656521ca56e5ba16a00d48429958b8105b3fa6466710a4350e68759381f`,
loader `/lib64/ld-linux-x86-64.so.2` and dependency, role and monitor
closure reviewed as one package. No common OCI pin is assumed. First run
the existing #168 inert monitor control against an inactive local target
and prove failed connect visibility with no SYN, distinct producers, held
custody readback, bounded closure and cleanup. Stock stays held in that
control. A later Full measurement runs two separately pinned targets
after discovery retirement and preparation, with the peer unreachable.
Physical envelope and public launch qualification remain open.
