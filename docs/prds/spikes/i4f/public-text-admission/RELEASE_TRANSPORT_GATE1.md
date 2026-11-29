# Gate 1 · Sealed launcher custody receipt framing

[Public Full implementation supplement](IMPLEMENTATION_GATE1.md) ·
[Ordinary discovery composition](../ordinary-dual-provider/WALKTHROUGH.md#initial-discovery) ·
[Stock fake-pair fixture](../ordinary-dual-provider/FAKE_PAIR_FIXTURE_PRECODE.md).

Base `a1f481b6f89399554cf4a17f5ad5bcc29a89f577`, tree
`66123395ad080fb65357f6e3aa818ea9805da23f`. Security and general review requested
for the isolated transport unit below. The supplement's measured-envelope gate
continues to govern runtime coding.

## Source boundary

- [The shell sends placement and waits for bare CREATED](../../../../../oc-sandbox#L3078).
  It marks creation successful and clears the #125 recovery receipt before
  releasing the two shell guards. [The release functions](../../../../../oc-sandbox#L907)
  close the worktree helper's control pipe and wait for it, then do the same for
  the lifecycle helper. The shell waits for the owner afterward.
- [The owner channel](../../../../../oc_openai/session_admission.py#L44)
  treats request readability as cancellation after intent and placement.
  [The owner creation callback](../../../../../oc_openai/session_admission.py#L501)
  sends bare CREATED and closes its own lifecycle context. The optional #133
  factory runs under that context. The [broker](../../../../../oc_openai/session_broker.py#L3525)
  projects the prepared route, writes the executable config and opens slots before
  [invoking the creation callback during attach](../../../../../oc_openai/session_broker.py#L3446).
- [The setup helper](../../../../../oc-setup-lock.py#L98) can positively verify
  both shell holders while they are alive. That command closes its inspection
  descriptors and returns no persistent process identity. [The recovery helper](../../../../../oc-launch-recovery.py#L183)
  binds the pre-create receipt to the full pod ID and verifies exact readback.
  This record alone supplies neither transferred custody nor guard exit evidence.
- #133 already supplies [prepared projection](../../../../../oc_providers/prepared_route.py)
  and the [original worker descriptor handoff](../../../../../oc_providers/worker_handoff.py#L121).
  The latter verifies the pinned relay credentials, challenge, exact worker socket
  and relay close receipt. #176 evaluates an offline catalog and has no launcher
  caller. Neither seam needs another implementation here.

## First incremental implementation for review

Add one sealed-fixture module and its offline tests for the bounded receipt
transport in [the supplement](IMPLEMENTATION_GATE1.md#bounded-post-create-release).
Use anonymous pipes and a synthetic receipt in the tests. This unit exercises
only encoding and exact receive framing. It returns validated bytes or one fixed
refusal, and can run before the stock image or provider envelope is available.

| File | Proposed change |
| --- | --- |
| `docs/prds/spikes/i4f/public-text-admission/release_transport.py` | Build and compare the two receipt-bound frames. Read one verified, exclusively held, nonblocking pipe under an absolute monotonic deadline and consume ownership of its read descriptor. |
| `docs/prds/spikes/i4f/public-text-admission/test_release_transport.py` | Drive the codec and receiver with anonymous pipes and synthetic identities. Test terminal EOF, framing, deadlines, ordinary-channel cancellation and descriptor lifetime. |

The stage is a closed enum, either CREATED or RELEASED. The generation is
exactly 32 lowercase hexadecimal ASCII bytes and the digest is exactly 64.
Build the expected frame from that trusted tuple and compare exact bytes.
The frame length is 106 bytes for CREATED and 107 for RELEASED, including
ASCII spaces and final LF. Receiver code has no receipt path or launcher inputs.
Pass it an already verified read descriptor and never change fd status flags.
The fixture owns the opposite endpoint. The intended launcher composition
must establish pipe identity, endpoint access, exclusive ownership and
nonblocking state independently.

```text
expected = build frame from exact stage, generation and custody digest
set total read budget to expected length plus one
until deadline:
    run the caller-owned nonblocking cancellation checkpoint
    wait only until the earlier of deadline or next checkpoint
    read at most the remaining byte budget when ready
    refuse extra bytes or a divergent prefix immediately
    if peer EOF:
        checkpoint again and verify deadline still open
        return valid only if the received frame equals expected
always close the owned read descriptor
```

The owner receiving RELEASED watches the pinned launcher parent and the
ordinary request read endpoint. The shell receiving CREATED has the
ordinary request write endpoint. It needs an independent pinned child
liveness check and does not use the acknowledgment pipe for cancellation.
The receiver runs the supplied nonconsuming checkpoint without taking
ownership of the caller's cancellation resources. The poll interval is
bounded at 100 ms within one five-second window.
Use a test double for deterministic deadline and clock-fault cases. Refuse an
unavailable clock, interrupted operation that cannot continue within the
window, unexpected ordinary-channel activity including EOF, parent loss,
invalid frame, short/extra data or missing EOF. Keep cancellation checks before
potential waits and after receipt so a ready pipe cannot mask a lost owner.
A concurrent owner loss after receipt still requires a later checkpoint under
authority. Emit fixed refusal text without raw bytes, receipt digests or paths.
The synthetic writer uses one bounded write then closes its endpoint.

### Offline acceptance of this unit

1. Accept independently computed exact CREATED and RELEASED frames followed
   by EOF, including bytes already buffered before the first receive and valid
   input split across reads solely to exercise the receiver. An exact
   buffered CREATED and EOF succeeds with an independently observed live
   child and is refused when the independent checkpoint reports its exit.
2. Refuse bare CREATED, wrong phase, generation or digest, uppercase, truncated
   frame, missing LF, CRLF, NUL, oversized data, concatenation and a second
   delayed frame before EOF. Check the read cap with a deterministic test
   double and verify the receive descriptor closes on success and refusal.
3. Under a single fake deadline, exercise missing frame, a complete frame
   without EOF, partial traffic, and completion at or after the deadline.
   Simultaneous readiness on both pipes favors cancellation. Verify clock
   failure and cancellation before readiness or at the final checkpoint.
4. Run the existing bare CREATED/EOF and original admission cancellation
   regressions. Keep the fixture module outside the installed entry points.

### Follow-on gated launcher composition

Before stock starts, the sealed owner must have transferred and read back
durable custody, stopped its creation-stage watcher, and armed WAIT_RELEASED
on a dedicated pipe tied to that receipt and generation. Only that fixture's
shell endpoint accepts the sealed CREATED acknowledgment. It closes/waits for
the helpers in worktree-then-lifecycle order before sending RELEASED. The
owner closes its own lifecycle scope before accepting RELEASED. It independently
verifies exit on the pinned pidfds, closes the release descriptor, verifies
custody readback again and resumes request monitoring. The fixture should
exercise both same-generation receipts and an independently observed release
of each of the three holders. A protocol match alone provides no custody,
helper-exit or process evidence. Uncertainty leaves recovery custody intact. Validate the durable custody
transition before the shell changes cleanup ownership, even when the
acknowledgment is lost. Require successful bounded helper waits and pin
exit evidence without retaining a duplicate of the lock-holding open
file description. A missing RELEASED keeps the recovery record.

Review the concrete descriptor flow and durable receipt handoff before
connecting an activation caller. Pin each shell helper's identity and
holding descriptor while the guard is held and establish no delegation.
Use a scratch lock namespace for independent acquirability controls.
A production shared lifecycle inode can have unrelated approved holders;
review holder-specific verification separately before applying it there.
Show that an exact premature RELEASED while either helper or the owner's
lifecycle descriptor is still held gives zero attach, grant, bearer or listener.
Preserve the regular bare CREATED protocol and existing recovery semantics
on its current callers.

Discovery-only stock, worker projection, route authority, peer I/O, Full/Mini
capture, approved-send measurement, provider writers and local tool activation
remain in their existing gates. #161 requires independently reviewed stock
envelope evidence for the sealed public Full GPT predecessor. The separate
ordinary multi-profile path also requires the #168 fake-pair measurement in
each frontend and the independently reviewed production writer composition.
Bring in the named Claude picker and original-socket fixture qualification
for the Claude row and its dispatch path. The three-provider public source
still needs exact-route attribution and fresh generation acceptance, followed
by the separate stock tools continuation proof. Record each gate on its
qualified source. Human review remains open.
