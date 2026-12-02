# Offline loss-evidence verifier walkthrough R4

This is a planning draft for the separate loss-generation packet witness in
the reviewed held collector controller R3, SHA-256
`13f0f7752565456e71b277c64098b1d03333188f725681cc66ffe10fc51d7783`.
It is a pure, read-only reconciliation of already supplied synthetic fixture
evidence. No capture, network operation, process action, privileged setup,
kernel instrumentation, stock execution, or provider use is in this slice.

## Evidence and ownership

The independent recorder's capture, stats, supported zero loopback drop
snapshots, and same-placement positive filter calibration remain a separate
authority from the owner and the destination collector. Bind the recorder
inputs to the exact boot, fresh LOSS generation, held loopback identity,
attachment, closed window, source/tool digests, and capture/stats hashes in the
trusted package. Borrow the existing four-frame packet reader's
exact grammar and checks where applicable. Keep its public four-frame wrapper
and expected A/C semantics unchanged. For read-only code, pin the existing packet manifest `dd7b03fedaaf851d928eb66ade0c3818b83788c328e94bf9e1c13adb74d32586`
and clock manifest `4e7d545b082de75cf59a69053b24f100df2d5491f7f43733ca63fb5f5a214da2`.
Factor shared private fixed-grammar validation only as needed. A new fixed
loss wrapper calls it with 64 and the A pair checks. A later package may
bind a single documented loss-only filter placement. The physical enablement
must independently prove the fixed actor is the sole possible SYN origin
during each joined window. The capture process cannot transmit and the
closed loopback has no unrelated actors or listeners. No caller-supplied
destination, packet count, or parser bypass.

The owner supplies exactly 32 ordered immutable actor receipts. Each binds
the case, boot and fresh LOSS generation, exact role, PID/start incarnation,
direct-child pidfd custody token, parent ledger token, and five intervals for
pre-release, completed release, exit observation, exact empty-slot readback
and verified sole retirement. Only the pinned actor's exit contract can assert synchronous
refusal. A supplied DTO does not establish custody or exit. The exact
physical package must verify those independently.

The destination collector supplies only R6 MEASURED_LOSS_REFUSAL. The R6
reader already verifies its private 30-record prefix. This verifier neither
imports those records nor claims to recover them. The separate
`held_musl_records.py` zero-attempt MONITOR_LOSS behavior stays unchanged.

## Pseudocode contract

1. Check one immutable expected case, boot, LOSS generation, independent
   role and attachment pins, artifact bounds and full retained digests.
   For the loss wrapper cap classic nanosecond EN10MB pcap at 7,064 bytes
   (24 + 64 × (16 + 14 + 20 + 60)). Require exactly 64 complete records
   and EOF, with no payload or trailing bytes, exact flags, original and
   included lengths equal, strict count and supported explicit zero drops.
   Use the reviewed grammar and link snapshots with the fixed A destination,
   exact 64 saved frames times the independently calibrated one-or-two
   receive multiplier, and never change the four-frame wrapper or its cap.
2. Apply only the separately reviewed time readback for this attachment.
   Require one continuous verified capture with no restart, loss or gap.
   The latest possible capture arming must strictly precede actor 0's
   earliest pre-release observation. Actor 31's latest completed retirement
   must strictly precede the earliest capture stop. Also check that every
   converted packet interval is strictly inside that custody window. No
   comparing packet realtime directly with actor monotonic times.
3. Validate all 32 actor receipts. Adjacent intervals satisfy earlier.high
   < later.low in this order: pre-release, completed release, independently
   witnessed exact exited-unreaped observation, empty-slot readback, then
   sole retirement (exact reap plus post-reap ECHILD) before the next
   pre-release. Require the reviewed owner receipt to attest a fresh exact
   exited-unreaped observation after the empty-slot readback, still before
   the sole reap. Refuse any disagreement with the retained five intervals. Bound every actor's
   lifetime to the continuous recorder window. Require pairwise distinct
   PID/start-incarnation pairs, parent-ledger and held-pidfd custody tokens
   for all 32, disjoint from non-probe roles. A reused numerical PID with a
   genuinely different, independently proven incarnation can qualify.
4. Parse 32 consecutive SYN/RST+ACK pairs in original capture order with
   nondecreasing raw timestamps across all 64 records. Pair ordinal k is
   bound only to actor ordinal k. The SYN and reset each must lie strictly
   between the latest possible release completion and earliest possible
   positive exit observation of that actor. The exit observation interval
   is when the owner observed exit. The reset and SYN are paired by fixed
   address/port reversal and acknowledged sequence. Converted intervals
   within a pair can overlap, provided original SYN-before-reset order and
   nondecreasing raw timestamps are present and the reset's latest time
   does not precede the SYN's earliest time. Reject boundary contact and
   cross-actor matching. Clock alignment alone cannot establish origin:
   exclusive provenance and the fixed synchronous actor contract establish
   causality. Each actor's source tuple can only qualify through its
   completely disjoint witnessed interval.
5. Require the actual R6 outcome bound to the same case, boot, fresh
   generation, LOSS mode and separately pinned destination attachment,
   with closed outcome MEASURED_LOSS_REFUSAL and no exported packet or
   endpoint records. Require all eleven named exact integer counters (a boolean is not a counter):
   eligible=96, submitted=30, reservation_failed=66, and zero for each of
   invalid_phase, map_failure, leaf_rejected, netns_rejected,
   outside_window, over_budget, residual_at_task_exit, admission_changed.
   Match the independent actor and packet totals. Return one bounded
   offline receipt containing only case, boot, generation, 32 and 64
   evidence counts and checked artifact digests. This is evidence of
   expected refusal only. Complete teardown and outer stop remain required.

The pure API returns a qualifying receipt or raises a sanitized closed
refusal with fixed code INVALID_EVIDENCE or INCONCLUSIVE. The second covers
inseparable intervals, boundary contact or missing external coverage.
Both failures yield zero receipt or alternate success and reveal no
timestamps, tuples, ports or paths.

## Acceptance and deferred review

Use in-memory ordinary fixture tests only. Cover positive complete evidence, both valid receive multipliers, false
calibration and incorrect drop deltas, bounded EOF, late-armed and
early-stopped custody even with all frames inside, interrupted capture,
retirement overlap and duplicated incarnation or role identity, ordinal
and raw-time reordering, valid pair interval overlap, actual reverse
order and strict boundary contact, frozen evidence mismatch, incomplete
or extra receipt, changed R6 mode/identity/counter or unexpected records,
and sanitized refusal output. Reuse existing parser/time module tests.
Reuse the existing bounded `pcap_packets` frame grammar and
`clock_readback.reconcile` packet conversion. Verify exact pinned source
bytes and their consumed grammar/API at separate exact package review.
The ordered receipt checks use that interval type; no separate clock
offset algorithm is in scope. This parser is retained as a public source-only spike
after reciprocal and named design review. Exact integration review and an
independently reviewed physical record provenance and clock envelope remain open.
It makes no capability or current product-readiness claim.
