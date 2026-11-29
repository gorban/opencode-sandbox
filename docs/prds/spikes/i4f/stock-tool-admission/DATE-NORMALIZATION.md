# Replaying the stock tool fixture across UTC dates

Parent [stock Full tool admission walkthrough](WALKTHROUGH.md#prerequisites-and-ownership).
Dedicated security and named external design review are pending.

The pinned OpenCode 2.3.0 client writes an English calendar date into its chat instructions.
The offline classifier hashes the entire prompt. The original hash matches November 28,
2026. The exact pinned client emitted the same prompt with the November 29 date in a
loopback-only replay of main, #121 and the integrated tree. The classifier refused all three
before a synthetic chat claim. The integrated tree then passed the positive, hosted-tool
refusal and undeclared-tool refusal cases on the original local date.

## Proposed fixture behavior

1. Before starting the observer or stock child, read the current UTC calendar day from the
   fixture controller's clock and bind it to the run. Set `TZ=UTC` in the fixture-owned stock
   subprocess environment. Derive the one expected ASCII date line from the bound day using
   the client's English weekday, month and zero-padded day format. Request fields, caller
   locale and worker environment cannot supply the date or the expected digest.
2. For each ordinary chat request, verify that the controller's UTC day still equals the
   bound day. Require exactly one complete line with the stock metadata prefix
   `Today's date: `. Its bytes must equal the run-derived line. Replace only that line's
   payload with the measured November 28 reference in a temporary hashing copy. Check
   the existing strict SHA-256 over the complete copy. The digest also fixes the line's
   position, separators and every other byte. The tool declarations, request envelope and
   local title keep their own existing checks.
3. Use the request and instructions as received for existing history, claim and projection
   logic. The synthetic upstream sees the same original instruction bytes it would have
   received without the hash check. The fixture's existing tool and output-budget lowering
   still applies. The hashing copy never enters the journal or the synthetic send.
4. Recheck the bound day before an ordinary chat can reserve or start its fake upstream,
   and before publishing successful capture evidence. A day change retires the fixture
   authority and requires a fresh workspace and run. A date read failure, malformed,
   duplicate or stale date, or hash mismatch refuses the request without a new claim or send.
   Already recorded claims remain available through the existing failure recovery path.

## Verification

- Prove the same stock prompt and unchanged upstream instructions on two different UTC days.
  Use a fixture-controlled clock seam for precise negative cases. A real stock run checks
  the date emitted by the measured binary against an independent controller UTC reading.
- Refuse a stale date, wrong weekday, malformed date, duplicate metadata line, or a change to
  any other prompt byte. Check the independent claim and send counts after each refusal.
- Exercise rollover between startup and receipt, after validation and before dispatch, and
  before report publication. Verify that the fixture refuses further claims and leaves no
  successful report once it observes a changed day.

The proposal applies to the offline #121 fixture. It adds no production tool admission,
provider credential path or exception to the existing complete prompt hash.
