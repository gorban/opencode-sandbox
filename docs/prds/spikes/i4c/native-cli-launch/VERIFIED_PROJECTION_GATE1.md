# Gemini inert runtime projection and launch preflight

Parent [inert launch walkthrough](WALKTHROUGH.md) · [ELF profile](RUNNABLE_ELF_PROFILE.md) · [I4c placement](../../../prd_i4c.md)

## Scope and dependencies

Review the implementation choices for feeding the four approved ELF byte strings into a
small verified image and reading them back inside a closed guest. The qualifying first
guest run is readback-only. It produces a projection receipt after guest retirement and
consumes no entry-release capability. A second design review must settle the effective
kernel, observer and launch-barrier details before a fixture ELF runs. Each run has its
own boot and authenticated receipts. A readback from the first can validate the image
inventory but cannot authorize or substitute for measurement during the second.

| Input | Exact evidence and status |
| --- | --- |
| Current main | `a1f481b6f89399554cf4a17f5ad5bcc29a89f577`, tree `66123395ad080fb65357f6e3aa818ea9805da23f`. |
| Private launch design | #143 exact `899a0b669de4c1c1c654c66126fa93c0b2a8be91`, merged at `0352e0a`, file SHA-256 `93483362f81a55561b3f4029cda1099b18562938ec8ccc6cdb225927837fe756`. The reciprocal review recorded no findings. Both security and general Gate 1 reviews cleared that head after the prior wording finding was closed. [PR #143](https://github.com/gorban/opencode-sandbox/pull/143) |
| Profile and static parser | #164 exact `2501866fbcb182bcb06af60570206dde75f6608c`, merged at `0469234`, profile SHA-256 `db2d3e3c00278c8283b52a2f6c0309b6540144afebb406aa2d566f665503614c`. #169 parser `349bcba8781052f309a21f855407e86f0be064fd` is merged at `3d3530e`. The detached manifest SHA-256 is `4ab1f5c8c3d65367a9a7e25668aedced879e160220b020fbafb7b28f8d4af009`. |
| Static capture | #172 pushed head `5dd34bbee5db6354be6e1c1f8f86949748e2e7e2`, tree `baf4091e29e3d2dac63b0a61b0b0e72d0b79ffd1`, parent `3d3530e`. The named exact-diff reviewer cleared Security and General for the static slice and left guest use open. The exact delta applies to a scratch archive of `a1f481b`. Treat #172 as an independent source prerequisite. Verify the actual reviewed merged composition before using the capture in implementation. [PR #172](https://github.com/gorban/opencode-sandbox/pull/172) |

The earlier Gate 1 approvals cover the launch boundary and static artifact profile.
This proposal specifies the image format, readback receipt and separate launch preflight.
Dedicated security and general review cleared the readback-only design at document
SHA-256 `dcd0895ad5670f9d2edbb4a9b125081102c39332602a26ec8dca7bc45a6a8e46`.
The refinements below record the effective verity policy, disk handoff, publication
fence and phase ordering. Part B remains a separate Gate 1 review.

## Existing handles and missing evidence

| Requirement | Tracked precedent | Missing exact input or measurement |
| --- | --- | --- |
| Closed disposable guest and host retirement | #143 describes the host-owned manager invocation, paused creation, independent guardian, allowlisted devices and private control link. Main's `tests/e2e/stock_worker_tools_host.py` records a guest boot ID, firewall and Podman inventory. | Exact approved QEMU executable/config, boot storage and backing identity, no network device, channel identities, continuously enforced host graph and guardian teardown receipt. A guest firewall receipt cannot establish the outside QEMU graph. |
| Boot, kernel and SELinux | I4c cold-catalog and I4f Google picker used disposable Fedora enforcing guests. The cold-catalog receipt was bound to guest-side observations of another ACP artifact. | Exact guest image and kernel digest/build/config, boot arguments and effective state, enforcing policy digest, actual absence of x86 vDSO/vsyscall for the launched entry and a presence control. No kernel disable mechanism is assumed until measured. |
| Verified image | #164 names the exact artifact members and closure. #172 provides bounded retained byte strings. | Independently pinned builder and filesystem format/layout, complete image, root digest, salt and geometry, and verified mount/superblock and projected inode evidence. |
| Nondelegated nested cgroup | `oc_claude/native_namespace.c` is a precedent for the `clone3` flag and pidfd contract. `oc_google/native_namespace.py` has a different metadata namespace with a scoped manager unit. | A guest-root-owned nondelegated cgroup v2 leaf, witnessed direct creation with `CLONE_INTO_CGROUP`, successful independent relative identity measurements, and verified denied crossing/delegation and monitored retirement for this fixture. |
| Execution policy and observer | #143 names the BPF LSM exec/map/protection hooks, effective permissions and producer-owned sequence seal. Stock HTTP observer evidence and cold-catalog records monitor other events. | Verified built-in kernel/applicable LSM chain, program and policy digests, live attachments, inode binding and hook behavior, coverage of the interpreter and all executable mappings, drop accounting and terminal producer receipt. No approved observer artifact covers this Gemini fixture today. |

## Gate 1 proposal A — verified projection, readback only

### Bind the build

- Independently review the manifest, image builder, image reader, trusted tools,
  kernel/boot/policy and guest plan before a build or boot qualifies. The fixture runner
  receives those pins from protected inputs. It must never release a result using a
  digest derived only from the measured record. The pinned source revision, artifact
  manifest and builder/reader revisions bind every record.
- Propose EROFS with a fixed inventory of the two directories and four files, no hidden
  files, symlinks, hardlinks, xattrs, extra devices or directory entries. Use image UID
  and GID `0:0` and the exact profile modes, so file-mode metadata stays measurable.
  Assign the approved effective SELinux label under the pinned mount policy and measure
  it independently. Choose the exact tool versions, format flags, timestamp and UUID
  at review. Review an independent bounded reader or use an independently trusted
  kernel projection. No parser or construction tool may discover or reopen an asset
  by its former staging path.
- Compose one runtime disk with fixed data and hash regions. Define the exact layout
  in the image manifest, without auto-discovery or fallback. Propose SHA-256 dm-verity
  with 4 KiB data and hash blocks, fixed reviewed salt and root, a bound of 16 MiB for
  data and 1 MiB for hashes. Require an empty effective optional-flag set in the
  loaded table. In particular, reject `check_at_most_once`, `ignore_zero_blocks`,
  FEC and integrity-ignore options. Freeze region lengths, offsets and device
  geometry. An image or verity read error fails closed. The reviewed expected
  record supplies the only accepted root.
- Proposed file builder boundary is a typed in-memory record per member. If the
  format tool needs a filesystem input, materialize each record from the captured
  byte string into an exclusive provisioner-owned scratch tree, with fixed paths,
  full writes and independent byte/mode readback. The source asset paths are
  unavailable to the builder. This scratch staging is image input only. Remove it
  after a successful independent second build and require identical image bytes,
  data/hash lengths and root. Rebuild disagreement leaves the image unpinned.

### Bind the raw disk and guest projection

The host opens the finalized raw disk under exclusive trusted custody and holds
the read-only descriptor. An independent verifier hashes the full raw byte
range, checks the expected size, digest and geometry, and records the object and
mount identity. Keep writes inaccessible throughout the handoff and run. The
guardian hands the actual held file to QEMU through a reviewed descriptor-backed
read-only raw attachment. The guardian independently confirms that QEMU consumed
the same held identity, with its raw driver and read-only setting, and records
that effective attachment before guest start. A path re-open, alternate writable
reference, auto-detected format, unexpected backing chain, missing handoff
receipt or identity drift closes the run.

The raw-disk digest covers the entire exact image, including the verity hash
region and bytes outside the mapped data range. The dm-verity root authenticates
reads of the mapped data blocks under the pinned target geometry and options.
The host attachment receipt establishes raw identity and the guest verity
receipt establishes authenticated mapped-data readback. Require both.

```text
authority freezes source, expected profile and proposed image/guest policy in protected storage
capture exactly the approved files from the trusted stage
derive reviewed layout solely from captured bytes and fixed image metadata
independent builder repeats; independent reader checks image root, complete inventory and bytes
reviewed manifest supplies the expected disk digest, geometry, verity root and boot pins
owner creates a run ID and empty projection-result slot, with no entry-release capability
guardian arms independent deadlines; independently hash and hold the immutable raw-disk descriptor
bind paused QEMU; verify it holds the reviewed read-only raw attachment and attest the closed host setup
guest-root observer binds boot, devices and exact verity target with empty optional flags
observer opens a read-only projection
observer verifies full bounded data read through verity and per-member open/read/reopen inventory
observer seals readback evidence; no holder, runtime decoder, editor, ACP or upstream starts
close projection; retire or hold the exact invocation; host independently reconciles the evidence
after confirmed retirement, atomically check durable stop and claim and publish the empty result slot under the host fence
```

Mount through the guest-root observer with `ro,nodev,nosuid,noexec`. Require the
mount namespace, mount and superblock identities to match live readback, verify
the backing data/hash devices and exact dm-verity table, including the empty
optional-flag set, and ensure no alternate writable alias. A pinned handle for the mounted root is the only source for the
descriptor-relative member measurements. Record mount IDs and device/inode
identities under the boot and mount namespace. Descriptor readback covers size,
mode, ownership, role, digest and ordered inventory. Independent policy readback
covers mount options, SELinux state and scope. A host-observed disk identity and a
guest-observed projected inode are distinct even when their contents match.
Missing or malformed records, duplicate fields, unknown schema, unbounded values,
replays and loss of a required witness fail closed. The final published receipt
contains no authentication key or executable bytes.

After reconciliation and verified guest retirement, the host takes the same
durable fence used to commit sticky stop. In one transaction it reads the
durable stop state, checks that the run's publication slot is empty, and claims
and publishes the one projection result. A stop committed first, an occupied
slot, or any uncertain durable state leaves publication closed. Recovery reads
that transaction's durable state under the same fence. Duplicate receipts or
restarts cannot create a second result.

### Proposed receipt join and controls

Require a versioned, bounded record set with no permissive JSON extensions. Each
record binds a type, source tree, manifest and policy digest, run ID and issuing
role. Guest observations also bind guest boot and a live invocation ID.
Host-plan, guardian, guest mount/verity and independent teardown receipts are
issued separately. The reconciliation compares them to the independently expected
manifest and authenticates each role at the protected handoff. Use separate
receipts for the constructed image, runtime disk handed to QEMU, and projection
actually read by the guest. A bare receipt validator is offline evidence
consistency only and has no publication or launch authority.

| Distinct controls | Required reading |
| --- | --- |
| Positive readback | One matching image and mounted inventory, sealed complete verity data read, no opened entry-release capability, and one result after verified guest destruction. |
| Expected image/root mismatch, altered data or hash-region byte, unexpected verity option, unexpected file/alias, wrong read-only or noexec mount flags | Refuse result with the exact named guest scope retired, or durable hold when retirement is uncertain. Exercise image corruption in disposable inert inputs only. |
| Metadata-equivalent source replacement after capture | Image is unchanged because it consumed original retained bytes. A changing member during acquisition is refused by #172. |
| Wrong raw attachment or writable alias, mismatched runtime device or mount, stale boot/run or donor witness, incomplete verifier read, reordered or duplicate transition | Zero projection results. Confirm retirement or hold, and do not reuse ambiguous evidence. |
| Host stop before guest start, during readback or after guest seal and before result commit | The atomic transaction observes stop and leaves the result slot empty. A duplicate seal or restart leaves it empty. Scope retires or enters its non-reusable hold. |
| Publication wins, then stop or duplicate seal arrives | The single committed receipt remains the only result across stop, duplicate delivery and restart. |

No live or guest qualification is claimed until reviewers agree the actual
implementable choices. Source preflight checks the exact main and #172 trees,
confirms the delta applies to archived main and verifies pinned source-file
digests. Passing this check leaves execution preflight closed.

## Gate 1 proposal B — independent launch plan after projection proof

Freeze a second plan with explicit references to the former projection image and
new runtime receipt. It must name exact boot and enforcing policy pins, guardian
and state paths, reserved cgroup identity, supervisor and observer program hashes,
fixed entry argv/cwd/env from #164, projected inode-role rules and independent
evidence owners. The actor that constructs the image cannot approve its own
projection result. The guest root supervisor may arm and verify cgroup policy,
but the rootless owner requests release and retirement only through its exact
recorded scope. The holder receives no authority to author receipts or to send
through a control endpoint.

Before entry release, independently verify the exact guest handles. Confirm
that the observer is armed for the correct leaf, each reviewed hook passes
capability controls on the exact kernel, and the initial sequence and drop
state bind the run and boot. Verify the read-only projection, pinned inode-role
policy, effective prohibition on writable executable mappings, and the waiting
child's direct creation in the watched nondelegated leaf. A missing capability
closes the barrier. This preflight establishes observer readiness and policy
attachment. The exact entry's interpreter and mappings become measurable only
after release.

After the one entry release and before publication, require the observer's
actual interpreter and executable mapping evidence for the entry and its
attested descendants. Reconcile each mapped inode and role with that run's
projection, corroborate vDSO/vsyscall absence at the #143 observation points,
and verify all sequences through the terminal producer watermark with zero
drops. Verify retirement before the one atomic stop/result transaction. An
unexpected mapping, missing observation or uncertain terminal record leaves
the slot empty. An empty queue or post-launch snapshot alone provides
insufficient evidence.

The first launch releases one inert marker only after these checks. Exercise #143's owner-stop, missing
evidence, incomplete retirement, and independent mapping-origin controls in the
separate reviewed launch plan. The marker is deployment evidence for the fixture
and carries no admission for a vendor executable. A vendor signed-out capsule,
synthetic credential and fake upstream, protected provider account and subscription
verification, and controlled orchestrator then managed Full live canaries are
subsequent I4c/I4f gates. Human review stays open.

## Offline Proposal A verity tree component

`verify_verity_tree.py` verifies the complete bounded, headerless dm-verity v1
tree against caller-supplied geometry, salt and root. The synthetic vectors
exercise minimal, two-level and maximum data extents. Root provenance, EROFS
inventory, combined verifier review, and guest attachment remain separate gates.
