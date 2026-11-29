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
| Offline reconciler | Existing r3 review bundle archive SHA-256 `849b2824cf89977e65ba763081c1d25f369d79cd754244f433432c51dfab1f09`. All four bundle checksums and 23 synthetic cases pass. Live evidence collection remains open. |
| Run controller and platform | Pending. Freeze Fedora clone inputs, kernel and BTF, SELinux policy, guest firewall, Podman and OCI runtime, Python, tmux, tcpdump/libpcap, controller, wrapper, observer adapter and tracer. Record digests, effective container spec and control packet formats. |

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
   A trusted bootstrap reads one generation-bound release message from
   attached controller-only input. EOF, mismatch or deadline refuses. Close
   the gate descriptor before stock exec. Hold an exact container ID, a pidfd
   and the verified network namespace FD. Before release verify live backing
   files, mounts, labels, privileges, environment, descriptors, interfaces
   and routes. All cleanup uses proved identities.
3. Keep #153's HTTP and report logic in a separate observer mount and user
   context joined to the verified network namespace only. The observer owns
   `/evidence`. The stock worker cannot access that mount, the observer's
   process or its control descriptor. A reviewed observer adapter delegates
   only the existing fixed terminal start, screen, literal prompt, submit,
   stop and list/export operations to the controller in the jail. There is
   no shell or argv passthrough. Verify stock arguments, environment, config
   bytes, working directory, terminal dimensions and phase order against
   #153. Pin and review the adapter separately from the archived harness.
   Compare this split to the unsplit local observer before treating the
   measurement as equivalent. Bind the prompt timestamp to actual submission
   using synchronous acknowledgment from the stock-side controller. Bound
   delegation latency and refuse uncertainty or a UTC day change during a run.
4. Arm both monitors and the clock watcher before release. Check readiness,
   the pinned identities and clock coverage. A guest watchdog closes the gate
   or stops the exact owned container on controller loss. At exact task exit,
   drain and stop monitors and verify successful exits and zero loss. Seal
   pcap, report, trace and metadata directly under controller custody. Pass
   their UUID-bound manifest digest to the reconciler through a separate
   controller-only channel. Verify exact-ID teardown, monitor exits and
   removal of mounts and scratch. On uncertain ownership, stop and quarantine
   the clone.

## Independent observers

**Packets.** Use pinned tcpdump/libpcap in the verified network namespace on
`lo` with Linux host software timestamps, nanoseconds, Ethernet link format,
262144-byte snaplen and no filter. Capture to a new controller-only file with
a 16 MiB bound. Wait for the global header and ready acknowledgment. Require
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
kernel-resolved destination, return outcome and stable socket identity.
Join connects to SYN tuples by socket identity and observed local port, not
nearest time. Prove no inherited, untracked or handed-off network FD. Any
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
  200. Challenge a worker descendant modifying the report, monitor loss,
  clock step, controller death and teardown. Run the original framing, auth,
  tool and discovery controls. Offline reconciler success alone cannot prove
  visibility.
- After controls pass, run two fresh generations with the reviewed fixed
  stock command and private `/evidence/first.json`. Verify one local title
  and one first turn, strict prompt-window timing, exact visible/exported
  `ok`, zero tools and zero other attempted destinations. Independently
  verify exact teardown both times.
- Review both raw observations in the guest. Export redacted canonical
  header/body templates, build/source/config and report digests, clock and
  phase reconciliation, control counts and teardown. Get separate security
  and general verdicts before using these templates for public launch code.
