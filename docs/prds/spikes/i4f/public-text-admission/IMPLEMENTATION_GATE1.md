# I4f public Full synthetic GPT implementation review

Supplement to the [public text admission walkthrough](WALKTHROUGH.md) on main
`bf757596e668b68859549932ab124aee16389670`, tree
`8888e1e8eb2048530896bc7b2b3bf772a0eb97f0`. This supplement and the exact
measured stock envelope need security and general review before runtime work.

Qualify bare `oc-sandbox`, pinned stock OpenCode Full, one authorized
`Reply with exactly: ok` turn, and one overlapping discovery-only sibling. Use
the synthetic TOML and independent fake OpenAI Responses peer from the original
design. Fixture composition exists only in a measured disposable guest source
snapshot. The installed launcher has no fixture switch and the sealed run uses
no real login, credentials, or provider traffic. [Named-set pre-admission](../../../prd_i4fa.md#named-provider-sets)
continues to refuse selected sets. [Production writer qualification](../ordinary-dual-provider/WRITER_GATE1.md)
remains a separate gate.

## Sealed measurement procedure

The [archived #153 inner command](../stock-text-envelope/WALKTHROUGH.md#sealed-run-and-observations)
supplies characterization only. Use the separately reviewed
[split controller entrypoint and manifest](../stock-text-envelope/SEALED_CONTROLLER_GATE1.md#split-capture-artifact)
for qualifying captures, after verifying equivalence of the measured stock
behavior and independent attribution of the wire, input and report evidence.

1. Prepare a separate no-mount Fedora guest with SELinux enforcing, rootless
   Podman, no provider state, and denied provider egress. Supply a frozen
   source archive at `23ba920c5577171ed00c848b3169c9fb19d2893e` and the
   #153 capture bundle whose three checksums match `SHA256SUMS`. Preload
   the exact stock image and stock musl dependencies. Verify the archive,
   binary, loader, generated OpenCode config, actual OCI ID and image archive
   digest using the walkthrough's pins. Use fresh private directories and a
   distinct owner-only output directory for each run.
2. Start one rootless container using the local image ID, pull disabled,
   `--network none`, no published ports, all capabilities dropped and no new
   privileges. Keep the stock task blocked on an explicit execution gate.
   Check full container ID, process start identity, the network namespace and
   mounts. Prepare an empty `/sandbox/construct` and private HOME/XDG state.
   Mount immutable stock inputs and the controller-owned `opencode.json`
   read-only. Keep the writable `/evidence` in the separate observer context
   and the terminal driver outside the stock UID and PID boundary. Enable
   only in-namespace loopback.
   Review the exact controller, mounts, monitor startup and teardown first.
3. Arm two independent observers before releasing the gate. The trusted
   controller passively captures full-snaplen loopback traffic from the pinned
   namespace through verified job exit. For the separate destination trace use
   guest-kernel process and socket tracing on the exact TUI and export process
   trees, with descendant attribution and no syscall payload recording. Check
   that both observers share the capture's boot ID and host realtime domain.
   Require startup acknowledgment, bounded evidence and no trace losses or
   capture drops. Run the split entrypoint and require exclusive observer
   publication of private `first.json`. Verify controlled stock shutdown
   by exact TUI task-tree exit before standalone export starts. Verify
   normal stock exit separately in the public launcher acceptance.
4. In the guest, reconcile both streams from initial SYN through client FIN.
   Match tuple, exact lengths and digests to the harness, deduplicate identical
   retransmissions, and reject any gap, reset or delayed extra byte. Both initial
   SYNs and destination connects must fall strictly after the trusted terminal
   write barrier under clock uncertainty and before export. Adapter queueing
   and acknowledgment times confer no phase authority. Require zero other startup, discovery,
   export or non-listener traffic. Verify one fixed local title outcome and one
   exact visible `ok` with zero tool parts in the stock export.
5. Repeat in a new container and clean state on the same named UTC date.
   Run the unserved-loopback, pre-prompt SYN with delayed acceptance,
   delayed-adapter, fast-SYN and late same-stream byte controls
   against the observers. Exercise the capture's bad-framing, wrong sentinel,
   tool declaration and model-list controls in separate runs. Refuse canonical
   qualification if the monitors cannot independently see the induced traffic.
   Verify removal of the exact owned container and scratch for each run.
6. Keep raw transport evidence in the guest. Produce a reviewed redacted
   canonical template with pinned binary, loader, source, image, config and
   workspace, exact header grammar and value constraints, exact title and
   first-user JSON, measured incidental variation and exact day-bound
   instruction bytes. Report both run digests,
   monitor/phase reconciliation, control results and teardown. Additional
   discovery, unexplained syntax, instructions or tool data requires review.
   Record which measured inputs match the runtime candidate and review any
   proposed equivalence explicitly.

### Date-bound runtime evidence

The initial envelope review informs implementation. Once a runtime
candidate is frozen, refresh two independent captures on its intended
acceptance UTC day and review both results and their exact templates. Use a
separate immutable acceptance manifest to bind the candidate source tree,
stock binary, image, config and workspace to that day, the two capture
receipts and the reviewed exact template digests. After review, the trusted
guest supervisor carries the expected SHA-256 of the exact manifest bytes
in the one-launch foreground authorization over the private inherited
channel. The expected digest comes from the reviewed acceptance record.
Before setup, require that authorization and compare its expected digest
with the SHA-256 computed over the manifest bytes read into the sealed
launcher. Refuse a missing, malformed or mismatched digest. Use those same
verified bytes to check the capture receipts and templates, and retain the
verified inputs for the launch.
Never derive the expected digest from a launch-time file, environment value
or manifest field. Match the complete instruction bytes, including the
literal date line. Require the same measured inputs or an explicitly
reviewed equivalence.

The sealed launcher refuses a stale or unreadable UTC day at preflight
before setup. Recheck it before activation and under authority at the claim,
each physical write and success publication. On observed rollover or clock
failure, latch stop, refuse further writes and leave any committed claim or
settlement as evidence for retirement. Keep the original one-launch
authorization and substitute a same-day manifest with matching replacement
receipts and templates. Require refusal before setup, with zero pod creates,
grants, listener publication or attach. Use the unchanged approved bundle
with its bound authorization as the positive control. Verify a stale
manifest gives no setup, and exercise rollover before claim and between
bounded writes. A later matching sample cannot reopen the run. Refresh and
review evidence for another UTC day or adopt a separately reviewed reusable
rule backed by independent same-build cross-day evidence including a
single-digit date.
The [#148 stock-tool date gate](../stock-tool-admission/DATE-NORMALIZATION.md#verification)
is separate.

## Reconciliation with the merged launcher

| Current main boundary | Sealed implementation proposal |
| --- | --- |
| Bash currently selects managed mode from normal inputs and enters shared setup. Its managed placement assumes Chromium and a provider home. | Measure a guest-only build-time entry and owner composition. The trusted guest supervisor provides one-launch foreground authorization over a private inherited channel. Reject missing, mismatched or late composition before ordinary mode detection, default/store lookup or setup. Branch on the verified topology before shared setup. Exclude sidecars, inherited runtime state, host bridge/dispatch, shared home and retained provider homes. The fresh pod has only infra, worker and relay on verified private loopback with `--network none`. |
| After `CREATED`, the shell clears the fresh-pod receipt and releases the launch guards. The owner closes its response FD, and its watcher treats request FD readability as cancellation. | Extend #125 for the sealed generation. Retain the receipt across attach and teardown. Record generation and role before each create, then full IDs and provenance. Transfer custody durably before `CREATED`. The sealed shell parses the receipt-bearing acknowledgment separately, then the owner verifies `RELEASED` and exit of all three lock scopes as specified below. |
| #133's factory, grant check, projection, slot opening and failure retirement can acquire authority under the creation context. | Leave the current callers intact. Sealed guarded creation consumes a distinct immutable placement containing only generation, topology, approved row and digests. Bootstrap processes stay quarantined until effective identities and mounts verify. There is no grant, slot or usable bearer under lifecycle. After proving all lock scopes have exited, revalidate and activate the selected grant and executable row, then release stock attach. No failure or cancellation path nests lifecycle and authority. |
| `receive_original_worker` checks peer credentials, challenge and exact socket shape. Its caller must supply current host evidence and ensure the relay relinquished the original descriptor. | Reuse the one-FD transfer with pinned live relay, control socket inode, namespace, job incarnation and verified listener identity. Check them before handoff and before physical sends. Require the relay's close receipt and keep the owner's nonblocking original TCP descriptor for the response. Treat the entire job as untrusted and require the separate worker bearer. |
| `PreparedRouteGrant.dispatch_once` covers the durable claim and one nonblocking write. Its spent bit does not authorize subsequent slices or delivery. | Create a private same-claim attempt identity under the same authority mutex as the grant and stop state. The owner authenticates the fixed fake peer before preparing credential-bearing application bytes. Use host-owned TLS memory buffers and explicit nonblocking raw sends of prepared ciphertext. Stop and revalidate before each kernel submission on either socket. No polling, parsing, process wait or hidden transport write under the mutex. |

```text
verify measured guest entry, foreground approval with acceptance manifest digest, TOML and fake peer
under lifecycle create and verify quarantined resources with durable custody
transfer custody, arm the bounded release receive state and send sealed CREATED
shell verifies CREATED and EOF, then releases and waits for worktree and lifecycle helpers in order
owner exits its lifecycle scope and verifies the helper exits and exact RELEASED
resume ordinary lifecycle monitoring
under authority open one grant, publish one executable row, allow stock attach

receive the original descriptor and verify binding, bearer and exact stock framing
answer the permitted title locally under the worker send fence, without a claim
for an exact first turn, authenticate the pinned fake peer
under authority spend the grant and publish/read back the possibly-sent claim
recheck stop and binding before each bounded physical upstream submission
validate complete terminal, exact ok, bounded usage, same connection and EOF
under authority publish/read back same-claim settlement before success headers
submit the buffered response on the original descriptor with per-slice checks
under that fence publish/read back final kernel submission, then close

on failure or stop, latch stop and commit retirement before lifecycle teardown
after owner loss, prove prior host writers and journal helpers quiescent
recover only verified generation-owned resources via #125, never replay
clear the receipt only after verified teardown and durable cleanup readback
```

### Bounded post-create release

The sealed launcher gives the trusted owner a separate inherited release pipe
at measured startup. Only the measured shell holds its write end. Neither
bootstrap, worker nor helper inherits either end. The ordinary callers keep
their existing request and response framing and parser. The sealed owner stops the
creation-stage watcher before `CREATED`, arms `WAIT_RELEASED` with a
five-second monotonic deadline, and sends
`CREATED <generation> <creation-receipt-sha256>\n` on the response FD.
Closing the response FD here cannot close the release pipe. While in
`WAIT_RELEASED`, monitor parent liveness and treat unexpected activity on
the ordinary request FD as cancellation, without consuming release bytes.

Only the sealed shell uses a dedicated byte-exact `CREATED` parser. Read
from the verified response pipe under one monotonic deadline. Require
exactly one ASCII line with a 32-character
lowercase hexadecimal generation and a 64-character lowercase hexadecimal
digest, an LF terminator and immediate EOF within the deadline. Match both
fields to the current generation and the readback of the exact transferred
custody receipt. Bound the read to the fixed frame length plus one byte.
Refuse short, overlong, mismatched or extra bytes, and
a response pipe still open at the deadline, before releasing guards as a
successful transition or sending `RELEASED`. The ordinary
`expect_managed_phase` continues to parse its existing bare `CREATED\n`.

While the guards are held, pin both shell helpers' pidfds, lock inodes and
holding descriptors. Verify the shared lifecycle lock and the exclusive
per-instance worktree lock against the same launcher and custody record,
and establish neither holding FD was delegated. After valid `CREATED` and
EOF, the shell closes its worktree helper pipe and waits for successful
`WORKTREE_LOCK_PID` exit. Only then does it close the lifecycle helper pipe
and wait for successful `LIFECYCLE_LOCK_PID` exit. After both waits it writes
`RELEASED <generation> <creation-receipt-sha256>\n` in one bounded write on
the dedicated pipe and closes its write end. The owner closes its separate
lifecycle scope without any inherited copy before accepting release. It
requires positive exit evidence on both pinned pidfds within the deadline
and matches `RELEASED` to the same receipt and generation. It
requires the single exact line followed by EOF within the deadline. This
accepts a legitimate immediate buffered release and rejects concatenated
or delayed second frames before completion. Timeout, bad frame, incomplete
EOF, duplicate, late input or parent loss keeps authority closed and leaves
recovery custody active. Close the receive FD on every disposition so late
input cannot be interpreted in the next state. A failed lookup, retained
guard, unsuccessful helper wait or unreadable guard identity is uncertainty.
Reopen and verify the same custody receipt, then re-arm ordinary lifecycle
monitoring before activation. Check cancellation and parent liveness again
under authority.

With scratch state and stubbed Podman, test exact immediate `CREATED` with
EOF and refusal of malformed, truncated, duplicated and unclosed
acknowledgments. Test valid-immediate, missing, malformed, duplicate and late
releases and ordinary-channel cancellation. Hold the worktree helper alive
independently of the lifecycle helper, including a premature exact
`RELEASED`. Prove no grant, listener, bearer or attach appears. Trace the
helper exits in order and check the ordinary bare acknowledgment separately.
Only an exact transition and all
three verified exits may activate. Preserve the held receipt on refused cases.

Use the inherited 30-second turn deadline, 4 KiB slice and journal-record bounds,
and one-second journal deadline. Isolate file-only helpers from writer descriptors
and resource-management capability. Require exclusive publication, file and
directory fsync, exact readback and prior-record binding. A failed claim sends
zero upstream bytes. A failed settlement sends zero success bytes. A failed
final submission record can follow a visible response and remains uncertain.
On a stalled helper, deny further writes, keep private evidence and never join
the helper under either lock. Unverified cleanup and ambiguous journal state
retain a hold, including across restart.

## Review and acceptance

- #145 reciprocal clearance covered `59ea96da1804006f7db378e3de163e8036578687`.
  #125 and #133 landed at `19b1775` and `7f64aae`. #153 exact-head clearance
  on `bcf9cba7` covers the offline capture harness.
  Obtain security and general review of the exact split controller and its
  dependencies before sealed execution. Run the visibility and equivalence
  controls before collecting two qualifying captures. Obtain security and
  general review of those raw observations, redacted canonical envelopes and
  this public-launch walkthrough before runtime coding. After implementation,
  refresh the date-bound evidence and obtain both reviews on the exact
  runtime diff and acceptance evidence.
- The [#151 final-source gate](../../../prd_i4f.md#offline-stock-tool-proof)
  still requires repeating the sealed Full tool proof after this public text
  implementation lands and requalifying the #121 handoff on that exact source.
- Keep the [original acceptance matrix](WALKTHROUGH.md#exact-candidate-acceptance).
  Add scratch-home, stubbed-Podman regressions around missing release,
  wrong descriptor, claim and settlement readback failure, would-block then
  revocation, and ambiguous cleanup. Regressions for review findings must fail
  against the previous commit and pass on the change. Qualify real Podman
  security and parallel checks and the exact public Full run in the enforcing
  guest. Require visible exact `ok`, zero tools, zero sibling writes and
  verified teardown. Final Human review remains open.
