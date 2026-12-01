# Stock worker tool continuation fixture walkthrough

The Wave 1 slice extends the offline stock OpenCode capture from PR #107. The measured
client writes a job file with `patch`, reads it with `read`, and runs a synthetic command
with `shell`. The fake upstream, credential, fixed workspace, and one-run authority
are fixture-owned. The production session broker, relay, launcher, provider catalog, and
credential policy stay outside this slice.

## Normal flow

```text
authenticate and parse the bounded stock request on the accepted worker socket
match the fixture authority and compare the complete accepted history
under the authority lock:
    reserve the next synthetic write in the private journal
    consume the previous batch and bind this request to its accepted socket
    start the fake upstream
project and verify the complete upstream stream and terminal
derive ordered calls and exact downstream chunk bytes from that projection
under the authority lock:
    settle usage and persist a pending row with sequence, batch identity and frame digest
    check the pending row before any response body is submitted
for each chunk:
    check the live request, authority and published journal version
    submit all chunk bytes to the original socket
under the authority lock:
    send the terminating chunk and recheck authority
    durably record submission and verify the published journal version and authority
    enable the next exact continuation once, or close the completed user turn
```

The batch identity includes the ordered verified call identities. The digest covers the
exact chunked byte stream, including the terminator. The fixture uses the existing
descriptor-bound, private SQLite snapshot, which synchronizes the staged file and the
owning directory. Every claim checks the published version, handoff history and prior
exposure claims. A verified evidence report reads both record sets from that same published
version. The capture durably stages its report and checks the journal version before an
exclusive link exposes the report. A pre-link mismatch preserves the journal and reports
corruption. A status-only report or report save failure retains any known owned journal
and records its identity in a recovery receipt. An uncertain link or report-directory
sync also preserves any installed report. Once the report is durable, the capture checks the journal again before
retiring it. A retirement failure leaves the committed report in place and records
the remaining evidence in the recovery receipt. A forensic read can inspect an owned image
after uncertain publication. The title request stays local and has no synthetic reservation.

Report publication assumes the fixture owner, worker and observers are stopped and access
by the capture UID is exclusive while the journal and report names are changed. The final
link commits the checked snapshot. Mutations by another same-UID process after that link
are outside snapshot certification. The retirement check can detect later drift and
preserve the journal. The filesystem does not provide an atomic transaction across these
two names.

Complete handoff means full submission of the exact bounded frames to the original worker
socket plus the durable update that allows the live continuation gate to open. It does
not establish that OpenCode parsed the frames, executed a tool, or produced a result.
Workspace bytes and stock session export independently corroborate execution in the stock
capture. A worker result remains untrusted input.

## Failures and recovery

- A parser, projection, authority, or pending-journal failure prevents tool frame
  submission. A bounded socket write may submit a prefix before failing. Disconnect,
  timeout, revoked authority, and failed or uncertain publication retire the fixture
  authority and leave the proposed batch ineligible. Invalid journal rows and changes
  to the published journal version preserve the private journal and recovery receipt.
- A journal row records `submitted` only after the socket accepts all frames. If a
  publication persists before its caller observes an error, the recovery receipt and
  journal remain evidence. Their presence cannot rearm the retired gate. No captured
  association or job authority survives a fixture restart.
- A racing continuation cannot claim the batch between the terminating chunk and the
  durable update. It is admitted only with the exact ordered issued batch and a current
  trusted authority. Every successful continuation gets an independent send claim.

## Verification

- Real loopback HTTP through the observer, Responses parser and projector, and the
  independently counted fake upstream. Observe the pending journal row before headers
  and the submitted row after the body. Run the regression against the predecessor.
- Socket-pair tests witness the frame digest and original socket at every write. Cover
  partial submission, disconnect, revocation, a continuation racing the socket terminator,
  and an eligibility write failure after the full body. Check that journal version drift
  after a completed text turn also blocks the next turn and verified evidence. Verify that each failed path leaves the fake upstream count unchanged.
- Carry forward the stock capture's exact tool results, native session export, earlier
  history mutations, and per-continuation claims. The sealed guest driver separately
  checks the public launcher, sandbox boundary and teardown with synthetic credentials.
  Neither fixture qualifies live provider TLS, billing, route eligibility, or production
  multi-provider continuation.

For a later provider adapter, the shared contract is the authority, ordering of durable
publication and handoff, revocation, and failure semantics. The actual stream projection,
call identifiers, and result history grammar belong to the provider-specific adapter.
