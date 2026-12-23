# Replaying the stock tool fixture across UTC dates

Parent [stock Full tool admission walkthrough](WALKTHROUGH.md#prerequisites-and-ownership).
Dedicated security and named external design review are pending.

The pinned OpenCode 2.3.0 client writes an English calendar date into its chat instructions.
The offline classifier hashes the entire prompt. The original hash matches November 28,
2026. The exact pinned client emitted the same prompt with the November 29 date in a
loopback-only replay of main, #121 and the integrated tree. The classifier refused all three
before a synthetic chat claim. The integrated tree then passed the positive, hosted-tool
refusal and undeclared-tool refusal cases on the original local date.

## Bind and verify the date

Before starting the observer or stock child, bind the fixture controller's current UTC day
to the run. Set `TZ=UTC` in the fixture-owned stock subprocess environment. Format the
expected ASCII line using the stock client's English weekday and month, zero-padded day
and four-digit year. The controller owns the clock, locale-independent format and reference
digest. Clock injection is an in-process test seam only. The fixture command offers no CLI
or environment clock override. A run using an injected clock is test evidence only.
If the controller cannot read the initial day, stop before creating run authority.

For each ordinary chat, require exactly one complete line with the metadata prefix
`Today's date: `. Require its bytes to equal the controller-derived line. Replace only that
line's payload with the November 28 reference in a temporary hashing copy. Verify the
existing strict SHA-256 of the complete copy, including line position, separators and every
other byte. Keep the existing envelope, tool declaration and local title checks.

Use the original request for history, claim and projection. Compare the fake upstream's
received instruction bytes to the original instruction bytes captured at worker ingress.
The existing projection still limits tools and the output budget. The hashing copy is
local to verification.

## Fence each effect

Use one permanent date-retirement latch shared by dispatch and report publication.
During serving, check and set it under the existing `FixtureTurns` authority lock.
At each gate, finish blocking prerequisites, then resample the controller UTC day under
the fence immediately before authorizing the effect. A different day or an unreadable
clock trips the latch and retires turn authority even if a later read returns the bound
day. Normal helper shutdown leaves the date latch available for the final report check.
Invalid prompt bytes use the existing request refusal path.

| Gate | Check and effect under the existing fence |
| --- | --- |
| Claim | In `_claim`, acquire the SQLite write transaction and verify the journal, handoffs and budget. Resample immediately before inserting the exposure row. A refusal leaves zero new claims and sends. A continuation consumes its eligible batch as part of the same dispatch and must pass this claim gate. |
| First fake send | After durable claim publication, published-ledger and scratch verification, and the current authority check, resample immediately before invoking the fake upstream's independently counted start, with the authority lock still held. A refusal leaves the exact committed claim with unsettled usage and zero new sends. |
| Pending handoff | After verified terminal projection and the blocking write-transaction and journal checks, resample immediately before the atomic usage settlement and pending-row mutation. Preserve that transaction's durable outcome and check again at the first worker write. |
| Worker writes | Verify the durable pending row and current authority, including published-ledger checks, before resampling for response headers and for each bounded chunk write, including the terminator. Use the authority lock and the same original socket for each checked write. Each sample authorizes only its own write. |
| Submitted handoff and eligibility | After the terminator, resample in `_submit_handoff` after the write transaction and pending-row verification and immediately before the submitted-row mutation. After durable publication and readback, resample again immediately before `_finish_delivery` can expose eligibility. A pending or submitted row can survive retirement as evidence. Neither restores eligibility after the latch trips. |
| Successful report | After the observer and stock child have stopped, stage, flush and close the report. Reverify the held directory, journal version and staged report in the existing exclusive publication scope. Check the latch and resample immediately before the exclusive final link. A refusal at this gate leaves the final success name absent and retains the journal for recovery. |

The local title stays outside the claim and handoff journal. Its bounded writes still
check the same date latch and sample the clock under the serving fence.

The last successful sample authorizes one immediate effect under that fence, with no
intervening blocking prerequisite. If midnight occurs during the checked effect, its
existing completion and durability rules apply. Keep any committed claim, submitted
socket bytes, or linked report. Resample at the next authorization and refuse all
subsequent effects once rollover or clock failure is observed. A final link made from
its valid last sample commits that checked snapshot. Directory sync and cleanup finish
the existing publication protocol. They authorize no further success publication.
Use the existing journal and failure-receipt path after retirement. Recovery can inspect
owned evidence and cannot open a new claim, send, handoff, or continuation.

## Verification

- Report the bound ISO UTC day and clock mode with the capture. For qualifying evidence use
  the real controller clock, record the exact stock binary, and independently compare the
  captured original instructions at worker ingress and fake-upstream receipt. Read the
  day independently of the fixture's formatter. Check real stock captures on two UTC
  days, including a single-digit day, for both the client's date format and verbatim
  instruction forwarding. Injected-clock runs cannot qualify the stock proof.
- Refuse a stale date, wrong weekday, malformed date, duplicate metadata line, or a change to
  any other prompt byte. Check the independent claim and send counts after each refusal.
- Inject rollover or a clock read failure while claim verification blocks and after
  durable claim publication while first-write verification blocks. Assert zero new
  claims and sends for the former, and one recoverable unsettled claim and zero sends
  for the latter. A later matching clock sample must leave both runs retired.
- Inject rollover during pending publication, before headers, between chunks, during
  submitted publication or readback, and as a continuation races the terminator.
  Verify exact retained rows and bytes, zero unauthorized writes or new sends, and no
  eligible continuation. If a checked effect crossed midnight, preserve only that
  authorized effect and refuse the next one.
- Inject rollover or clock failure during report staging and journal reverification.
  Assert that success never links and that the existing receipt preserves the journal.
  Also inject rollover after the successful final sample during link and sync. Keep
  the single checked report or its uncertain-publication evidence under the existing
  rules, with no second successful publication.

This proposal is scoped to the offline #121 fixture.
