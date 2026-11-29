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

Use the measured inner command and exact pins in the
[stock capture walkthrough](../stock-text-envelope/WALKTHROUGH.md#sealed-run-and-observations).
The [sealed controller proposal](../stock-text-envelope/SEALED_CONTROLLER_GATE1.md)
records the verified inputs and remaining dependencies. The merged #153 harness
alone cannot qualify a canonical envelope.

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
   privileges. Keep its capture command blocked on an explicit execution gate.
   Check full container ID, process start identity, the network namespace and
   mounts. Prepare an empty `/sandbox/construct` and private HOME/XDG state.
   Mount immutable capture/source/stock artifacts and the private writable
   `/evidence`. Enable only in-namespace loopback. Review the exact controller
   and its mounts, monitor startup, and owned-ID teardown before execution.
3. Arm two independent observers before releasing the gate. The trusted
   controller passively captures full-snaplen loopback traffic from the pinned
   namespace through verified job exit. For the separate destination trace use
   guest-kernel process and socket tracing on the exact TUI and export process
   trees, with descendant attribution and no syscall payload recording. Check
   that both observers share the capture's boot ID and host realtime domain.
   Require startup acknowledgment, bounded evidence and no trace losses or
   capture drops. Run the pinned inner command and require successful private
   `first.json` and normal stock exit.
4. In the guest, reconcile both streams from initial SYN through client FIN.
   Match tuple, exact lengths and digests to the harness, deduplicate identical
   retransmissions, and reject any gap, reset or delayed extra byte. Both initial
   SYNs and destination connects must fall strictly inside the prompt window
   after clock uncertainty is applied. Require zero other startup, discovery,
   export or non-listener traffic. Verify one fixed local title outcome and one
   exact visible `ok` with zero tool parts in the stock export.
5. Repeat in a new container and clean state. Run the unserved-loopback,
   pre-prompt SYN with delayed acceptance, and late same-stream byte controls
   against the observers. Exercise the capture's bad-framing, wrong sentinel,
   tool declaration and model-list controls in separate runs. Refuse canonical
   qualification if the monitors cannot independently see the induced traffic.
   Verify removal of the exact owned container and scratch for each run.
6. Keep raw transport evidence in the guest. Produce a reviewed redacted
   canonical template with pinned binary, loader, source, image, config and
   workspace, exact header grammar and value constraints, exact title and
   first-user JSON, and measured incidental variation. Report both run digests,
   monitor/phase reconciliation, control results and teardown. Additional
   discovery, unexplained syntax, instructions or tool data requires review.
   Capture and subsequent qualification must use matching measured inputs
   or a documented equivalence approved by both reviewers.

## Reconciliation with the merged launcher

| Current main boundary | Sealed implementation proposal |
| --- | --- |
| Bash currently selects managed mode from normal inputs and enters shared setup. Its managed placement assumes Chromium and a provider home. | Measure a guest-only build-time entry and owner composition. The trusted guest supervisor provides one-launch foreground authorization over a private inherited channel. Reject missing, mismatched or late composition before ordinary mode detection, default/store lookup or setup. Branch on the verified topology before shared setup. Exclude sidecars, inherited runtime state, host bridge/dispatch, shared home and retained provider homes. The fresh pod has only infra, worker and relay on verified private loopback with `--network none`. |
| After `CREATED`, the shell clears the fresh-pod receipt and releases the launch guards. | Extend #125 for the sealed generation. Retain the receipt across attach and teardown. Record generation and role before each create, then full IDs and provenance. Transfer custody durably before `CREATED`. Release both guards. The shell sends a creation-result-bound `RELEASED` over the existing verified channel after release. The owner checks liveness, receipt and both releases before activation. Missing release leaves recovery custody active. |
| #133's factory, grant check, projection, slot opening and failure retirement can acquire authority under the creation context. | Leave the current callers intact. Sealed guarded creation consumes a distinct immutable placement containing only generation, topology, approved row and digests. Bootstrap processes stay quarantined until effective identities and mounts verify. There is no grant, slot or usable bearer under lifecycle. Once both guards are out, revalidate and activate the selected grant and executable row, then release stock attach. No failure or cancellation path nests lifecycle and authority. |
| `receive_original_worker` checks peer credentials, challenge and exact socket shape. Its caller must supply current host evidence and ensure the relay relinquished the original descriptor. | Reuse the one-FD transfer with pinned live relay, control socket inode, namespace, job incarnation and verified listener identity. Check them before handoff and before physical sends. Require the relay's close receipt and keep the owner's nonblocking original TCP descriptor for the response. Treat the entire job as untrusted and require the separate worker bearer. |
| `PreparedRouteGrant.dispatch_once` covers the durable claim and one nonblocking write. Its spent bit does not authorize subsequent slices or delivery. | Create a private same-claim attempt identity under the same authority mutex as the grant and stop state. The owner authenticates the fixed fake peer before preparing credential-bearing application bytes. Use host-owned TLS memory buffers and explicit nonblocking raw sends of prepared ciphertext. Stop and revalidate before each kernel submission on either socket. No polling, parsing, process wait or hidden transport write under the mutex. |

```text
verify measured guest entry, foreground approval, TOML and fake peer
under lifecycle create and verify quarantined resources with durable custody
transfer custody, acknowledge CREATED, release both guards and verify RELEASED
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
  on `bcf9cba7` covers the offline capture harness. Supply the controller
  proposal, two captures and controls, redacted canonical envelopes, and
  this current-main reconciliation to security and general reviewers.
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
