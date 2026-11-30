# Synthetic stock Full HTTP capture for I4f

This is a scratch measurement precursor to the public text implementation. The capture drives the real stock Full TUI once with the exact synthetic prompt `Reply with exactly: ok`. It measures the bytes OpenCode sends before a production relay or JSON projector can transform them. The local peer only returns fixed synthetic text and usage. The measured capture does not use the public launcher, original-descriptor handoff, TLS, or the authority and custody mechanisms whose implementation this evidence will inform.

## Exact inputs

- Repository snapshot `23ba920c5577171ed00c848b3169c9fb19d2893e`, tree `2feb4cbcf6a10cd6cd6136029d90c8ad0d4922b9`. Transfer the tracked source archive from this commit read-only. Check its inventory against that archive outside the execution namespace. Check the scratch harness against its review SHA-256.
- Stock OpenCode SHA-256 `9e0cb0e096666f955c3f72d1b517fd2cb5cca65c2876e1012492d955fc974a7b`. Reuse the reviewed stock capture's musl loader and library pins. Record the exact local OCI image ID, image archive digest and read-only configuration of the guest wrapper for each capture. The wrapper supplies the measured OCI ID; the argument by itself offers no image attestation.
- Build the worker config with the repository's provider projector and validate it with the existing strict proof-hardened schema. Use one static `openai--harbor/gpt-6.2-sol` model pointing at `127.0.0.1:8401/v1`. The only authorization header uses a fixed public fixture sentinel. Disable tools in model capabilities, deny permissions, disable the tool plugin pattern and snapshots, omit MCP, and retain managed integration denial. Point OpenCode at this single config and disable project config, model fetch, free models, automatic updates and Claude Code as in the repository's managed worker path.
- Expected exact config SHA-256 `804ee8dce3aaeedd6c1044dd4995d581021904f75a5c408ad6fff6e418f8d504`. Fresh HOME and private XDG config, data, state, cache and runtime directories start empty. Replace XDG fallback search paths with empty private directories. Use an empty `/sandbox/construct` at the stock capture's fixed path. Inventory system-wide config, including `/etc/opencode`, before execution and expect no extra configuration. Do not mount any host home, auth stores, proxy configuration, sockets, devices, or services.

## Offline archive intake

Run the [intake checker](musl_intake.py) from the trusted source tree. Supply the pinned
`image.tar` and `capture-source.tar` in a private Linux directory. Pass the package and
evidence allowances, available disk bytes, and remaining quota as separate arguments in bytes.
Use `--help` for the argument names.

The checker validates both archives, OCI blob and uncompressed layer digests, the stock ELF
and library closure, and the two source lineages. Its minimum capacity is a calculation
over the caller's bounds. The guest controller must measure actual storage and import
footprint and reverify the staged bytes before any use.

## Sealed run and observations

Use a new disposable Fedora VM, separate from the shared Mini guest. The VM has no host mounts or provider profile, SELinux enforcing, and guest-owned scratch and fixed test dependencies. Transfer only exact tracked source and reviewed artifacts. Verify the VM provider egress policy before execution. Use its rootless Podman with an exact local image ID, pull disabled, network none, no published ports, capabilities dropped, no new privileges, and no forwarded environment or sockets. Use a private read-only source mount and fresh guest-owned output directory with mode 0700. Enable only the namespace's own loopback. Prepare isolated empty project and runtime scratch. Verify host PID/start identity, image, mounts, network, and exact container ID from the controller before running the measured stock binary. Refuse if the controller cannot verify the preconditions or recover ownership.

The private report records the VM boot ID and startup, prompt-submitted and export-only markers. Each marker brackets a guest monotonic reading with guest `CLOCK_REALTIME` nanoseconds. The observer makes a nonblocking accept and assigns its phase and local accept timestamp under the same lock as the marker transition. A descriptor already accepted in startup cannot inherit the later prompt phase. A startup connection queued in the kernel until after the transition can still look later to the observer. The independent SYN timestamp is authoritative for canonical qualification.

The harness uses only a local TCP listener. It verifies loopback-only interface and routing state before importing the source helpers or opening the observer, then verifies the stock binary and exact loader/library bytes before execution. Its success report accounts for inbound application bytes read by its own accepted sockets, through orderly peer EOF, and marks independent reconciliation required. Use the two independent guest observations below before declaring that there was no model-list or other network traffic. If they are unavailable, keep the harness report private and leave canonical pinning blocked.

1. Trace socket destinations for the exact stock TUI and export process trees, without recording syscall payloads. Mark the allowed listener destination and each process's role. Any attempted Internet-family destination outside the listener, including a failed connect or datagram, fails qualification. Validate visibility with a synthetic connection attempt to an unserved loopback port in a separate negative control.
2. From the trusted guest controller, enter only the verified container network namespace and start a full-snaplen passive capture on its loopback **before** opening the external execution gate. Use a private capture on the controller filesystem that the job cannot reach. Keep it running through verified job exit. Require monitor startup acknowledgment, bounded capture storage, zero packet drops and truncations, and a successful stop. This packet capture is synthetic and private and stays in the guest. Reassemble client-to-listener TCP bytes from SYN through client FIN, by flow identity and sequence, deduplicating identical retransmissions. Reject gaps, conflicting duplicate bytes, resets or incomplete closure. Match both flow identities to the report's peer address and port, and require each stream's header/body lengths and SHA-256 digests to match the report exactly. Every segmented or coalesced trailing byte fails reconciliation even if it arrives after the fake 200. Require exactly the two reported flows and zero flows during startup or export. Configure the trusted trace and packet monitor to use guest-kernel host software realtime timestamps, never an adapter clock, and record clock selection, resolution and VM boot identity. Reconcile both monitors to the report's `CLOCK_REALTIME` domain. Verify the same boot and clock at the beginning and end, validate clock continuity against the paired monotonic samples, and reject uncertain conversion, time steps or unreadable phase markers. For each accepted flow the earliest possible initial client SYN must be strictly later than the prompt marker's `realtime_after_ns` and the latest possible initial SYN strictly earlier than the export marker's `realtime_before_ns`. Use resolution and clock uncertainty bounds rather than rounding at the boundary. The same constraints apply to the corresponding trace connect timestamp. Reject equality, marker overlap, a missing first SYN, or any unclassified or differently timed SYN. Neither delayed accept nor later SYN retransmission can establish phase. Cross-check roles and connection times with the first trace. Validate byte-level observation with a separate synthetic client that sends a delayed second request on the same stream after receiving the first response headers. The expected result is both observer refusal and independent evidence of the extra bytes. Export only reconciliation results, counts and reviewed digest metadata after examining the capture in the guest.

The controller should derive build, source, and config digests locally, pass only the matching immutable artifact and its actual local image ID, and invoke the scratch script inside the prepared container using the following inner command. Its paths refer to reviewed guest inputs. Mount the run's fresh private output directory at `/evidence`. The harness only publishes to `/evidence/first.json`.

```sh
/usr/bin/python3 -IB /fixture/capture.py \
  --repo /reviewed-source \
  --binary /stock/opencode \
  --libraries /stock/lib \
  --evidence /evidence/first.json \
  --source-revision 23ba920c5577171ed00c848b3169c9fb19d2893e \
  --image-id "$MEASURED_IMAGE_ID"
```

```text
start local observer before starting stock
start Full on an isolated foreground tmux server and wait for the normal input surface
observe the quiet startup interval and classify every accepted descriptor
type the fixed prompt, mark submission with a clock sample immediately before pressing Enter
serialize nonblocking accept and its phase identity with each marker transition
for each socket, read exactly one HTTP request with monotonic duration and byte bounds
    capture original method, path, HTTP version, header order, case and exact SP/HTAB around redacted values
    preserve exact header and body byte counts and digests
    refuse malformed syntax, extra bytes, repeat framing fields, incomplete input and wrong routes
    authenticate only the fixed public fixture sentinel and redact its value from evidence
    classify JSON by the exact first user text or the stock title template, preserving UTF-8 body bytes
    refuse tools, prior assistant or tool history, continuation controls, storage and active tool choice
    refuse incorrect model, duplicate JSON keys, malformed entry types and unexpected body classes
    refuse inference accepted during startup and duplicate titles or turns
    answer one title with fixed local title text and one turn with fixed local ok and bounded SSE usage
    half-close the fake response's write side, then read until peer EOF or the first unexpected byte
    mark any lagging byte, read error, reset or timeout as refusal, even after the fake 200
require exact visible ok and observe a second quiet interval
close the private terminal and wait for its owned server process to exit
mark export-only with a clock sample before launching standalone list/export and refuse every connection in that phase
require one user/assistant/idle export in the selected static row and zero tools
join every observer future and account for every accepted socket with a terminal record
require exactly two fully accounted TUI connections through peer EOF and zero accepted during export
exclusively publish owner-only evidence including boot identity and phase markers
reconcile independently observed flows and verify both initial SYNs and connect attempts are strictly in the prompt window
verify exact owned container and resources are removed before accepting controller evidence
```

The synthetic reply never echoes the HTTP request or forwards it. Record full bodies only for the selected synthetic route with an exact known user message and no credential fields, in private evidence. Only listed ordinary protocol and SDK metadata values are logged verbatim. Record header order and casing, exact leading and trailing spaces and tabs, and value lengths for omitted unknown headers. The exact wire-header digest covers the omitted public sentinel, unknown values, and header formatting. Treat the structured evidence as exact for its visible syntax and values, with opaque omitted values pending guest reconciliation. A failure report gives a fixed reason and route class. In a sealed guest only, review the body templates for unexpected contextual or sensitive material before transferring evidence. Preserve the private report hash and reviewed redacted transcript of permitted header patterns, exact instructions, title/startup shape, first-turn shape, and every remaining generated value pattern. An unexplained header, variation, tool, startup inference, or traffic from a stock export command requires review.

Repeat from a fresh container, guest-owned workspace, home and output file. Keep incidental metadata patterns narrow and compare captures. Two samples can expose obvious variance and do not establish a general acceptance pattern. The two successful runs and controls qualify these exact inputs only. If the stock client requires model discovery, sends tools despite the intended config, uses an unreviewed startup route or does not produce clear visible `ok`, preserve the held evidence and return the discrepancy to Gate 1.

The controller is responsible for cleanup even if the harness is killed. Bind the exact disposable controller and container incarnation before execution. Stop/remove only that ID, delete only generation-owned scratch and preserve private evidence on any uncertain exit. On unexpected state retain the VM off and its evidence private until reconciled. No execution has been attempted at this review stage.

## Pre-execution checks and review

`check_capture.py` runs without stock OpenCode and without Podman. It verifies strict framing, early EOF, duplicate header and JSON keys, extra bytes, mismatched bearer, exact redacted header whitespace, sensitive header refusal, fixed synthetic turn/title classification, continuation/tool/storage control refusal, exclusive 0600 evidence publication, and acceptance of the single row by the actual repository config validator. It also runs the actual capture entry, observer TCP path, exit result and private publication with scripted synthetic clients. The against-revision mode uses the preserved first bundle to reproduce successful old captures when a valid turn and title are followed by delayed same-socket discovery, an extra connection with a malformed role array, or a fake export that supplies the title. The revised capture refuses each case and accounts for the extra or failing socket. An injected escaped observer exception also becomes an internal-error terminal record. A separate regression pauses just after the listener accepts an eligible-looking startup request and tries to mark the prompt phase before the accept handler resumes. The previous revised harness succeeds with both fake 200 replies. The new harness refuses the startup socket even though the same request looks valid in the prompt phase, records its accept before the prompt marker, returns failure and still accounts for the correctly timed title socket. For the independent phase check, use a separate synthetic client that queues its startup SYN before the prompt marker and delays delivery or handler acceptance until afterward. Qualification must fail even if the local capture assigned the later phase. Run it against the read-only exact source.

In the sealed VM separately exercise bad framing, wrong peer authorization sentinel, a tool declaration, and model-list against the observer with a synthetic non-stock client. Require fixed refusal and no success class. The independent monitor challenges verify that an unexpected destination and delayed same-stream bytes are each visible even in the same loopback namespace. A legal fixture turn/title from the actual stock binary is the end-to-end positive control. Supply the guest controller design and inventory review before executing the stock process, then obtain dedicated security and named reviewer agreement on the actual raw measurement and proposed canonical envelopes before implementing the public slice.

The offline checks also reject evidence destinations outside the fixed guest path, a symlinked output directory or file, and directories accessible to other users. They verify that a worker interruption propagates and a worker exit request produces a fixed terminal failure record, even when the worker requested exit status zero. A listener interruption records a fixed failure reason before it propagates.
