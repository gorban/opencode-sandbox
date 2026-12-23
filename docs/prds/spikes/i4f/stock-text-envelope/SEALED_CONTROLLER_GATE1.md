# Sealed controller for two stock Full envelope captures

Parent [stock capture walkthrough](WALKTHROUGH.md) and
[public launch implementation review](../public-text-admission/IMPLEMENTATION_GATE1.md).
Review the exact controller, wrapper, image and monitor artifacts before a sealed
stock run. The measurement uses one synthetic loopback peer.

## Exact staged inputs

| Input | Identity and status |
| --- | --- |
| Capture source | `23ba920c5577171ed00c848b3169c9fb19d2893e`, tree `2feb4cbcf6a10cd6cd6136029d90c8ad0d4922b9`. Reproduced the exact uncompressed `git archive --format=tar` SHA-256 `0fcff3af0274a579399631c173177e415e1245bab96976e1d5f4dd64a9489d1b`. |
| #153 capture script | `c935c4b06e44399ae8d887c61e7e6f36c0f62ace36ddf0809841b8398d1d38ec`. The merged bundle's three checksums match. The strict generated config SHA-256 is `804ee8dce3aaeedd6c1044dd4995d581021904f75a5c408ad6fff6e418f8d504`. |
| OpenCode and musl | Verified the binary `9e0cb0e096666f955c3f72d1b517fd2cb5cca65c2876e1012492d955fc974a7b`, loader `095b047c631447e4fa50401fa7ffce01f678587040d65ba18c574981dc630de5`, `libstdc++.so.6` `67a940194aec6c44c3eb47a98e44c53d248e4dac5f4eb57c0971c0d6286eafe5` and `libgcc_s.so.1` `5ea51dd885b6fc691eccc569d0bda739204204f6161e97075b26dc9c050d1ca1`. The libc alias resolves to the measured loader. |
| OCI base candidate | Local Linux amd64 image ID `sha256:8e0f3f88e92c1065568673beb7675aa47170579e5b56b3b52ff4b50cda057e91` and manifest `sha256:b64fb652103c214e0307c82f670bd202cfad1c463610a03c38c6e135cd48f6a5` verified by read-only inspection. The reviewed export archive, hash, contents inventory and exact import attestation are pending. |
| Offline reconciler | Private external r3 bundle archive SHA-256 `849b2824cf89977e65ba763081c1d25f369d79cd754244f433432c51dfab1f09`. All four bundle checksums and 23 synthetic cases pass. Include its exact bytes in the controller review bundle before execution. Live evidence collection remains open. |
| Run controller and platform | Pending. Freeze Fedora clone inputs, kernel and BTF, SELinux policy, guest firewall, Podman and OCI runtime, Python, tmux, tcpdump/libpcap, controller, wrapper, observer adapter and tracer. Record digests, effective container spec and control packet formats. |

The [archived #153 inner command](WALKTHROUGH.md#sealed-run-and-observations)
is a characterization run. It creates its observer and report inside the
same job as stock and has controlled terminal shutdown. Use it as an offline
comparison input with separate evidence names. Canonical evidence requires
the split artifact below.

## Split capture artifact

Proposed entry point on the trusted guest side:

```sh
/usr/bin/python3 -IB /fixture/collect_split.py --manifest /fixture/split-manifest.json
```

Before review, freeze one read-only split archive and its SHA-256. It contains
the controller entry point, observer adapter, stock-side terminal driver,
one-shot bootstrap and pinned monitor and reconciler binaries or scripts.
The manifest binds the bytes and actual paths of every invoked entry point,
the fixed terminal and export operations, UID/mount separation, stock/source
artifacts, image and guest toolchain, and the qualifying UTC date. Both
entrypoint and manifest are pending. There is no fallback to the archived
inner command.

Verify all staged bytes and mount identities in the newly imported guest.
Preserve `/sandbox/construct`, the fixed stock and musl paths, and the pinned
stock environment. Verify that the image's effective default timezone is UTC
with that environment. A timezone override or image change requires review.
Use the existing r3 offline reconciler contract. It checks evidence consistency
after the controller proves how the evidence was collected.

## Execution gate and report custody

1. Start a separate no-mount Fedora clone with SELinux Enforcing. Check the
   loaded firewall allows loopback and guest management replies and blocks
   forwarding. Use a sterile rootless Podman account, disk-backed private
   runtime, separate observer UID and fresh per-run UUID. Record the boot ID
   and exact baseline. No provider profile or credential is staged.
2. Create one rootless container from the verified image with isolated PID,
   IPC, mount and network namespaces, network none, no publish, read-only
   root, dropped capabilities and no new privileges. Mount only read-only
   artifacts and generation-owned scratch with empty home, XDG and workspace.
   Generate `opencode.json` in controller-owned storage, verify its digest,
   and mount the verified file read-only at a path stock cannot replace.
   Require a systemd-delegated cgroup v2 subtree and verify the exact stock
   cgroup ID differs from its parent, controller and observer before release.
   A trusted bootstrap reads one generation-bound release message from
   attached controller-only input. EOF, mismatch or deadline refuses. Close
   the gate descriptor before stock exec. Hold an exact container ID, a pidfd
   and the verified network namespace FD. Before release verify live backing
   files, mounts, labels, privileges, environment, descriptors, interfaces
   and routes. All cleanup uses proved identities.
3. Run the split HTTP observer in a separate mount and user context joined
   to the verified worker network namespace only. The observer owns
   `/evidence`. The worker cannot access that mount, the observer's process
   or its control descriptor. Load `capture.py` as a module from the
   SHA-256-verified read-only copy, without calling its `capture()` or
   `drive_stock()`. Use `make_config` in the controller, `Observer.observe`
   for HTTP, classification and response validation, `Observer.summary` for
   accounted outcomes, and `export_proof` and `publish` in the observer.
   The split adapter supplies its own bounded accept and trusted phase logic
   with independently verified scope. The archived module stays byte-identical.
   The adapter may
   request only the fixed terminal start, screen, literal prompt, submit,
   controlled stop and list/export operations. Keep the delegation endpoint,
   screen capture, terminal driver and PTY master outside the stock UID
   and PID boundary. Only the measured task receives the PTY slave; stock
   cannot alter the control events or write as the driver. There is no shell
   or argv passthrough. Before canonical use,
   compare the split artifact with the archived characterization on the
   same stock image, binary, inputs and UTC day. Check argv, environment,
   config bytes, working directory, TTY settings and dimensions, UI steps,
   export, exact decoded prompts, and independently recorded wire envelopes
   outside explicitly reviewed incidental values. Review terminal and phase
   differences.
   Independently attribute the two canonical flows to the pinned stock
   task tree, the terminal event to the trusted writer, and the report to
   the isolated observer. Agreement with #153 alone cannot prove custody.
4. Arm both monitors and the clock watcher before release. Check readiness,
   the pinned identities and clock coverage. A guest watchdog closes the gate
   or stops the exact owned container on controller loss. At exact task exit,
   drain and stop monitors and verify successful exits and zero loss. Seal
   pcap, report, trace and metadata directly under controller custody. Pass
   their UUID-bound manifest digest to the reconciler through a separate
   controller-only channel. Verify exact-ID teardown, monitor exits and
   removal of mounts and scratch. On uncertain ownership, stop and quarantine
   the clone.

## Prompt barrier and shutdown scope

Review the [offline phase-control walkthrough](SEALED_PHASE_CONTROL_WALKTHROUGH.md)
before implementing its bounded codec. The live observer and terminal transport
still need review before guest execution.

The observer starts in startup phase. When the adapter requests submission,
queue the fixed literal prompt and confirm it with Enter still held. The
observer acknowledges a
bounded pending state that can retain the two expected descriptors and
their observed phase evidence without replying. A third descriptor fails
the run. This acknowledgment confers no prompt authority.
The trusted PTY writer then holds the phase transition fence, samples the guest
clock immediately before the one nonblocking write of the fixed submit byte,
and samples immediately afterward. No callback, acknowledgment wait or second
queued terminal command intervenes. Bind both samples, the exact write result,
the terminal identity and generation to the phase event. A failed, partial or
late write invalidates the attempt. Keep the first SYN and connect timestamps
while the event is in transit. Deliver the generation-bound write event over
the private control channel within one second of arming. Classify from the
committed trusted write event.
Require strict uncertainty-aware ordering after its full write interval and
before export. An overlap, buffer overflow or missing event fails qualification.
Delay the adapter before the write and inject a SYN during that gap to prove
it remains startup traffic. Independently delay the event delivery after a
valid write and trigger a fast SYN. Prove the observer retains it until the
trusted event establishes phase, and that a boundary-overlapping SYN fails.

The stock measurement uses controlled terminal shutdown after verified
visible `ok`. Use the pinned task identities and cgroup inventory to prove
the TUI and its terminal process tree have exited. Record the export phase
only after that proof, then invoke standalone list/export and verify its
result. A child killed or torn down
to complete the fixture yields evidence of controlled shutdown only. The
public-launch acceptance separately requires normal foreground stock exit
and verified generation teardown.

## UTC date scope

OpenCode 2.3.0 includes the calendar date in its first-user instructions.
Name one ISO UTC date in the reviewed split manifest before either canonical
capture. Qualify two fresh captures on that same date using the real guest
clock. Verify the date at preflight, at the prompt barrier and before
publishing the report. A day change, time discontinuity or unreadable clock
invalidates the run. Keep the complete decoded instruction bytes and their
digest for the named day, including the literal date line, line position and
separators.

For final public-launch acceptance, freeze the later runtime candidate and
refresh both captures on the intended acceptance day. Review the refreshed
templates and capture evidence, then freeze their digests and the day in
the acceptance manifest bound to that runtime candidate. Record the SHA-256
of the exact reviewed acceptance manifest for the trusted supervisor to
bind into the [one-launch authorization](../public-text-admission/IMPLEMENTATION_GATE1.md#date-bound-runtime-evidence).
Run the candidate on that same UTC day. If capture, review and execution
cannot finish within the date window, refresh on the later intended day
with a new reviewed manifest. Earlier design captures and the #148 tool
fixture do not qualify this runtime candidate. A separately reviewed reusable
date rule is an alternative to this day-specific procedure.

A reusable date slot would require a separate reviewed change and real
same-build captures on different UTC dates including a single-digit day.
Compare the complete original instructions and verify that only the exact
date line varies. Keep [#148's date-replay gate](../stock-tool-admission/DATE-NORMALIZATION.md#verification)
separate, including its independent single-digit UTC capture and
tool-fixture forwarding requirements.

## Independent observers

**Packets.** Use pinned tcpdump/libpcap in the verified network namespace on
`lo` with Linux host software timestamps, nanoseconds, Ethernet link format,
262144-byte snaplen and no filter. Capture to a new controller-only file with
a hard 16 MiB file-size limit. Halt collection and fail the run on reaching
the cap; do not rotate the evidence file. Wait for the global header and
ready acknowledgment. Require
the expected link type, no truncation, clean stop, no overflow and zero packet
drops. Match each flow to the report by tuple, first SYN, complete acknowledged
closure, frame lengths and byte digests. Keep the packet data in the guest.

**Destinations and roles.** Prototype a metadata-only guest-kernel recorder
scoped to the verified container cgroup. For the pinned kernel, review the
fork, thread, exec and exit hooks and destination-bearing syscall/transport
hook inventory. Prove coverage for successful and failed IPv4 and IPv6
connects and explicit datagram destinations, including rejection before
transport. Assign only roles granted through the gated TUI and list/export
invocations. Record actor incarnation, role, namespace, kernel timestamp,
kernel-resolved destination, return outcome and a kernel socket cookie tied
to socket lifetime. The local port can be unassigned at syscall entry.
Bind each connect attempt to a post-ephemeral-bind event carrying the same
cookie and the local address and port, then match its full tuple to the SYN.
Review a post-bind or TCP state hook on the exact kernel and prove it sees
the early SYN even when a nonblocking connect returns later. A missing
cookie, lifetime or post-bind match invalidates attribution. Prove no
inherited, untracked or handed-off network FD. Any
unaccounted async, alternate ABI or raw packet path, unknown task, event
loss, overflow or missing final record invalidates the capture. The hook
inventory, collector implementation and synthetic coverage are pending.

**Clock.** Arm a guest realtime discontinuity watcher before the monitors.
Keep boot and clock namespace identity and bracket monotonic and realtime
throughout the window. Convert kernel monotonic timestamps only using reviewed
per-event conservative bounds to the same guest realtime domain. Require
uncertainty at most 1 ms, continuity and no suspension. Both first SYN and
connect must be strictly inside the prompt interval. Delayed acceptance or a
later retransmission cannot move an early SYN into that interval.
The r3 reconciliation also requires the worst-case connect-to-SYN gap to be
at most 100 ms and acknowledged closure before export.

## Run order and review

- Get both reviews on the controller, exact dependencies and monitor hooks.
  Under the same monitors exercise legal flows, a failed unserved destination,
  a pre-prompt SYN with delayed acceptance and extra same-stream bytes after
  200. Exercise delayed-adapter and fast-SYN cases against the prompt barrier.
  Challenge a worker descendant modifying the report, monitor loss,
  clock step, controller death and teardown. Run the original framing, auth,
  tool and discovery controls. Offline reconciler success alone cannot prove
  visibility.
- After controls pass, run two fresh generations with the reviewed split
  entrypoint on its named UTC day. Verify one local title
  and one first turn, strict prompt-window timing, exact visible/exported
  `ok`, zero tools and zero other attempted destinations. Independently
  verify controlled stock shutdown and exact teardown both times.
- Review both raw observations in the guest. Export redacted canonical
  header/body templates, build/source/config and report digests, clock and
  phase reconciliation, control counts and teardown. Get separate security
  and general verdicts before using these templates for public launch code.
