# I4f Claude route · Offline upstream admission walkthrough

Parent [I4f](../../../prd_i4f.md) · [Claude route design PR #138](https://github.com/gorban/opencode-sandbox/pull/138) · [synthetic holder PR #135](https://github.com/gorban/opencode-sandbox/pull/135)

Proposed for security and general review. The [holder design in #132](https://github.com/gorban/opencode-sandbox/pull/132)
precedes its implementation in #135. This slice depends on both being merged, on the exact route
design in #138 clearing review and merging, and on security and general reviewers clearing this
walkthrough. Refresh `origin/main` after those merges before implementation. This first slice
measures the one-use admission contract with synthetic values. Public Claude routing stays closed.
Test code runs without Claude, OpenCode, operator configuration, real credentials or network access.

## Scope and authority

- Put the fixture and its focused tests under `tests/`. Use a private test-owned temporary
  directory, a fake monotonic clock, and deterministic stage barriers. No shared launcher, relay,
  production APIs, config, pytest options or provider adapter changes. Use the reviewed #135
  `OfflineAuthorization` where the test reuses holder claim and settlement behavior. Keep test
  instrumentation outside that helper and retain its existing namespace and lifecycle tests.
- Model the worker request surface, the workstation owner action and the fake upstream as separate
  fixture interfaces. The only worker operations are submitting a proposal and receiving a fixed
  result for that proposal. A local grant can authenticate that surface. It cannot invoke the
  owner action, call the peer, supply credentials, mutate broker state or pick the reply sink.
  A proposal carries routing data only. Worker-supplied request text is discarded. The owner
  fixture fixes the approved input to `Reply with exactly: ok`. The local grant and any proposal
  identifier are distinct from the private request identifier and the one-use publication authority.
  Use the private request ID itself as the journal component named `grant_id` by #135. Allocate it
  once in a canonical fixed-width format that the holder accepts. Keep the same ID across any
  recovery of that request and reject collisions. A worker grant or a retry cannot select a new
  directory. Creating the directory precedes writing `binding`, so any retained entry at that
  exact name, including a directory missing `binding`, blocks admission and stays for inspection.
- The owner creates a private request and binds it to one reply sink and the synthetic instance,
  exact model, placement, launch incarnation, selection epoch, account, credential generation,
  auth and billing policy, destination, limits and deadline. Proposals receive only a fixed response until that owner
  activates the exact request. Keep owner and peer handles out of the worker interface. This is
  an interface test with fixture-owned handles. Exercise the interfaces directly without a socket,
  network destination or edits to the #135 synthetic native child. Follow #135’s helper unit tests
  for a real scratch journal, Linux pidfds, and a disposable pipe. The test owner permits the fake
  peer call only after `OfflineAuthorization.send` returns and the fixture observes the exact
  frame at the pipe. Reuse `settle` after the counted test holder retires. Use an ordinary helper
  monotonic deadline as the real-time failure bound, and the separate logical clock at fixture
  barriers to exercise expiry deterministically. The fixture holder is a direct test-owned child
  that creates no descendants. The #135 guest tests remain the OS custody proof.
- The peer models one destination with distinct authentication and inference operations. Auth
  preflight can succeed while inference stays closed. Count broker inference attempts at its sole
  outbound call site, before the peer returns any decision. The peer separately counts attempted
  and accepted inference. Test-only direct peer probes are attributed separately from the broker.
  All mutable fake-route authority, the stop and owner-loss transitions, and permit consumption
  use one fixture fence. The peer's final check and acceptance happen in the same critical
  section as the broker’s attempt. Use a single synthetic subscription model, one inference, zero tools, the 22-byte UTF-8 prompt, a
  2-byte response body, bounded synthetic usage of at most 32 input and 2 output units, a zero
  synthetic paid allowance, and a 5-second logical-clock deadline. Those values are fixture inputs,
  with no implication about Claude billing, tokenization, or wire limits.

## Pseudocode

```text
worker.propose(local_grant, route):
    verify the grant for the proposal surface
    return fixed pending or fixed refusal; never dispatch or expose owner/peer handles

owner.activate(private_request_id, fixture_snapshot):
    under the owner fence, check exact private request, readiness, route binding and deadline
    try:
        bind the worst-case exposure in the private request's journal before the holder claims the write
        if publication, readback or pipe delivery is uncertain, retain evidence and refuse
        after the exact claimed write, stage the bound fake operation and reach the pre-inference barrier
        under the shared fence:
            check original owner, stop, current tuple, claim and deadline
            validate the operation, exact prompt, tools and allowance before any broker attempt
            consume broker attempt authority and increment the count immediately before calling the peer
            the peer checks original owner, stop, expiry, route and unused permit
            the peer checks operation, prompt, tools and allowance, consumes the permit and records acceptance
        collect only bounded private result and acknowledgment data outside the shared fence
    finally:
        under the shared fence close inference, then release the fence
        retire and reap the exact holder within bounded deadlines if it was started
    compare the receipt to the fake peer’s private accepted-request record
    require exact request-correlated synthetic account, model, generation, billing and usage
    require exact private output and a normal zero holder exit before writing terminal settlement
    under the same shared fence, recheck original owner, stop, deadline and exact current route binding
    consume volatile publication authority and commit one synthesized literal ok to the original in-memory sink
    otherwise publish fixed refusal and retain any unresolved claim for reconciliation

recover(test_scratch):
    if any entry exists under the same private request ID, refuse activation
    retain a partial pre-binding directory, complete binding, spent claim or settlement
    leave inference closed; do not recreate publication authority or resend
    preserve uncertain evidence, including an accepted send with no acknowledgment
```

The fixture injects events at barriers around claim, final inference entry and settlement, outside
the shared fence. The final logical-clock sample, authority checks and permit consumption form
one transition with no I/O wait or test barrier between them. A stop, owner loss, expiry, or route
change recorded before that transition prevents any broker attempt. An event after acceptance
cannot undo the send and blocks later publication. The after-settlement barrier exercises both
orders of route drift against the fenced publication transition. A lost acknowledgment cannot restore either
permit. A forged receipt can block settlement without rolling back peer acceptance. Exercise
worker proposals before, during and after activation, including from a caller holding the same
valid grant. The only success sink is the original one captured by the owner.

Retire every started child in a `finally` path after closing inference. Close the input pipe and
give the exact child up to one real second to exit, then signal it through its pidfd and give it
up to four real seconds to be reaped with a bounded, nonblocking wait. Use this cleanup budget
even after the dispatch deadline expires. Verify the actual wait status on all paths. A normal
zero exit is required for any successful settlement or `ok`. A signal exit or nonzero exit is a
failure even if the child was reaped. Unverified retirement fails the fixture, retains ambiguous
evidence and blocks reuse. For this slice, broker owner loss and restart are explicit fixture
transitions. Actual process death at the broker barriers and crash collectors remain open.

## Acceptance

| Case | Expected evidence |
| --- | --- |
| Exact owner action with concurrent byte-identical proposals using the same valid grant and another instance’s valid grant | Exactly one broker attempt, one peer acceptance, one settlement and one synthesized `ok` to the original sink. Worker-only control has zero broker attempts, zero peer acceptances and zero success publications. |
| Startup or readiness inference, wrong instance/model/account/generation/incarnation/epoch, tools, prompt variation, expiry, quota exhaustion or paid fallback | Zero broker attempts and zero peer acceptances from each denied broker action. A direct peer negative control records a peer attempt and zero acceptances. Successful auth on the shared fake destination and the approved call serve as positive controls. |
| Duplicate activation, accepted request with lost acknowledgment, retry and fresh-owner restart against the same journal | Exactly one cumulative broker attempt and peer acceptance. No additional broker attempt even if a retry would be denied by the peer. Lost acknowledgment retains the spent claim and reservation and yields zero successes. |
| Existing pre-binding directory, incomplete binding or conflicting ID | Zero broker attempts, zero peer acceptances and no cleanup or recreation of ambiguous journal state. Test reopening the same ID through a fresh owner and with a different worker grant. |
| Missing, forged or mismatched attribution, over-limit usage, wrong output, nonzero or signal exit, or incomplete retirement | No success or second broker attempt. Capture exit evidence for any started child and preserve completed or unresolved private records. A clean result with nonzero exit is a refusal control. |
| Stop, owner loss, expiry or route drift before claim and between the staged check and final peer acceptance | Zero broker attempts, acceptances and successes. After acceptance and after durable settlement, the same events preserve the one attempt and acceptance, prevent success and retain the private evidence. |
| Distinct known-present synthetic auth markers in private result and diagnostic channels, and a readable worker job marker | Verify each applicable private marker at its expected origin or capture point before outward redaction checks in successful, malformed, interrupted and failed cases. Verify worker job data remains readable. Check all fixed replies, logs, settlement evidence and public test output for marker and raw-result absence. Missing marker setup fails the test. |

Register `tests/test_claude_offline_upstream.py` in `tools/ci/run.py` using `discover` and
add every new Python file to `PYTHON_FILES`. Extend the expected suite command in `tests/test_ci.py`.
Run the focused fixture, CI runner tests, existing #135 holder tests and real-Podman
`tests/security.sh` on the frozen candidate. Report the captured baseline and pass/fail counts.
Native non-dumpability, crash collectors, actual provider-side operation controls, real billing
and attribution, native egress, stock OpenCode and Full/Mini placements require separate
qualification under the route plan. Live enrollment and inference require separate authorization.
Human review remains open.
