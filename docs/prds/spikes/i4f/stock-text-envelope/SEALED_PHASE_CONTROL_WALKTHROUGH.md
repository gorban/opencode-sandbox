# Sealed stock capture phase control walkthrough

Proposed Gate 1 amendment to `SEALED_CONTROLLER_GATE1.md`. The first
implementation would cover a packet codec and a deterministic replay using
memory-backed packet delivery. The controller, observer lifecycle, PTY writer,
monitor feed and guest execution each require their own implementation
evidence before the sealed run.

## Reviewed source and unresolved choices

| Input | Exact binding |
| --- | --- |
| Main | `3d3530eb51cb54c7b93cd585ce514a8d4f0bdb28`, tree `ecc61d8982350a04201f9aa50a794d767af8d42d` |
| #161 sealed controller design | `a8481ae5680a74a67380d406b8ffe28f9054dc6da752610cc8c3fb3ce874cd25` |
| #167 offline `split_preflight.py` | `c8c6627f93481eb0767fa6f6e8b0f6be355bdab84d7c92f1d03648fd07fc3398` |
| Archived #153 `capture.py` | `c935c4b06e44399ae8d887c61e7e6f36c0f62ace36ddf0809841b8398d1d38ec` |
| Draft #171 `submit_witness.py` | Head `168cb8196fb50f26aaf38fc656164ad6bef35550`, tree `fea57122742261eebf107894e4fda43647563ab5`, file SHA-256 `109903c23ea1b95c14609610d52864b4dca2a4c55de7fe606e1dbdec2cba5a93` |

#161 specifies the submit fence, private channel and bounded pending state.
It leaves exact packet formats and artifacts pending. #167 checks an
eight-file staging inventory against a pinned version-1 manifest. Guest
mount identity and closure remain open. #171 replays phase evidence given
independently established clock continuity and shutdown proof. Rebind and
rerun this preflight against any replacement #171 revision before using it
as a review baseline.

## Packet contract proposed for review

Each message is one binary frame. The maximum frame is 126 bytes. Integers
are unsigned big-endian. UUIDs use their sixteen canonical bytes, with
nil values refused. All byte counts in the tables are exact.

| Header field | Bytes | Value |
| --- | ---: | --- |
| Magic | 8 | ASCII `OCSPLIT1` |
| Version | 1 | 1 |
| Operation | 1 | Table below |
| Reserved | 2 | All zero |
| Generation | 16 | Independently supplied expected generation |
| Guest boot ID | 16 | Independently supplied expected boot |
| Time-namespace device | 8 | `st_dev` of the verified, pinned nsfs descriptor |
| Time-namespace inode | 8 | `st_ino` of the same descriptor |

The source of the expected tuple is the controller's verified launch
context delivered privately to each endpoint before the first packet.
The receiver rejects a zero namespace inode and matches the tuple before
using a body. Construct the witness's
namespace string from exactly 16 lowercase hexadecimal digits for each
number, separated by one colon. The entrypoint manifest binds
the chosen protocol version, operation table, endpoints and reviewed
artifacts. The packet's claimed identities confer no authority by themselves.

| Op | Direction | Message | Body | Total |
| ---: | --- | --- | --- | ---: |
| 1 | Controller to observer | ARM | Empty | 60 |
| 2 | Observer to controller | ARMED | Arm clock sample | 84 |
| 3 | Controller to observer | SUBMIT | 16-byte terminal ID, one byte `0x0d`, one byte count `1`, before sample, after sample | 126 |
| 4 | Observer to controller | COMMITTED | Observer's receipt clock sample | 84 |
| 5 | Controller to observer | EXPORT | Export sample, 32-byte SHA-256 of the sealed TUI shutdown record | 116 |
| 6 | Observer to controller | EXPORT_ACK | Empty | 60 |

The terminal UUID maps to its standard lowercase hyphenated string for
the witness. A sample has three 8-byte fields, in order: realtime-before,
monotonic, realtime-after, in nanoseconds. Validate the bracket and its
1 ms uncertainty cap as in #171. The terminal ID is a separately provisioned
per-generation UUID associated with the verified PTY master, its sole
writer and the measured task tree. It is compared to the expected value at
decode. Reject any byte other than `0x0d` at decode before constructing
`SubmitWrite`. Compare the exact submitted byte
and TTY behavior to the archived characterization on the pinned stock
inputs before guest qualification. There is no retry or alternate byte.

For live integration, propose two private, pre-created, nonblocking
anonymous pipes, one per direction, with close-on-exec defaults. Launch
endpoints with only the intended reader and writer for their role.
Verify each endpoint's exact descriptor inventory, role and UID before
release. Close duplicate and unused ends and keep both pipes and the PTY
master outside stock's UID, PID and descriptor boundary. Keep the
worker release gate separate. Each pipe's measured atomic-write
bound must be at least 126 bytes. Send each complete frame in one atomic
write. A readiness race may retry only a control write that returned
EAGAIN and wrote nothing, within the existing deadline. Fail on any
partial write or other write error. The single nonblocking PTY write
never retries.

At each receiving turn accumulate only the exact expected frame length
in one fixed buffer of at most 126 bytes. Decode after the final byte.
Refuse early EOF, wrong scope or direction, unexpected operation,
malformed fields and trailing bytes. Read queued bytes before handling
hangup. A zero-byte write cannot create a frame.

The controller dispatches ARM once after confirming the literal prompt
with Enter held. It may dispatch SUBMIT only after receiving and verifying
ARMED and completing the single trusted write. It may dispatch EXPORT
only after accepting COMMITTED, finding exact visible `ok` and proving the
owned TUI tree has exited. The observer dispatches ARMED only after
entering pending and sampling its clock, COMMITTED only after
validating SUBMIT and its frozen pending set, and EXPORT_ACK only
after validating EXPORT, its shutdown proof and clean controller EOF.

The controller closes its outbound writer immediately after sending
EXPORT. Once the observer has read the complete EXPORT, it must perform
a read for one more byte before advancing. One byte fails the attempt.
EAGAIN keeps it waiting within the generation deadline. A zero-byte
read after draining the pipe establishes clean EOF. Hangup notification
alone is insufficient. Only after clean EOF and validation of EXPORT
may the observer finish the barrier and send EXPORT_ACK. It closes its
writer immediately after sending EXPORT_ACK. The controller uses the same
one-byte read after the complete EXPORT_ACK and requires clean EOF before
it invokes list/export. A missing or delayed EOF at either end fails
qualification when the generation deadline expires.

## Phase and evidence walkthrough

```text
controller starts gated, all monitors ready, exact generation proved
observer samples startup under the listener owner before release
    fail on any connection before ARM
controller confirms fixed literal input and sends ARM with Enter held
observer enters pending under the owner that handles accepts
    sample arm strictly after startup and send ARMED
controller receives and verifies ARMED, checks time remains for submit
sole trusted writer verifies current date, scope and terminal fence
    sample before, write fixed byte once, sample after
    require ordered brackets and one byte written, send SUBMIT
observer samples receipt immediately on the complete SUBMIT read
    validate scope, continuity, strict arm < before < after < receipt
    require receipt no later than 1 s after arm
    freeze zero, one or two pending descriptors at receipt
    match each to the attributed outbound socket lifetime and first SYN
    apply pending-flow checks and commit using that original receipt
    send COMMITTED with receipt only while its separate deadline permits
controller samples ACK receipt immediately on complete COMMITTED read
    validate the same four samples, continuity and SUBMIT delivery bound
    require observer receipt strictly before local ACK receipt
    require local ACK receipt no later than 1 s after observer receipt
observer gives only independently qualified descriptors to Observer.observe
    until EXPORT, qualify each newly accepted connection the same way
controller proves visible ok and exact controlled TUI task-tree exit
    seal shutdown proof, sample export strictly after its own COMMITTED receipt
    send EXPORT, close writer
observer receives EXPORT, requires clean controller EOF
    compare the independently held shutdown digest in constant time and apply finish
    use the controller's export sample, send EXPORT_ACK and close writer
controller verifies EXPORT_ACK and requires clean observer EOF
    only then invoke fixed list/export
both drain through exact task exit and require complete reconciliation
    verify teardown and publish only the qualified report
```

Both endpoints require strict order in both clock domains. The latest
possible realtime of each sample must be strictly before the next
sample's earliest realtime, and monotonic samples must increase
strictly. The observer checks arm, before, after and its own receipt
before COMMITTED. The controller independently checks that same order
against its saved ARMED and write samples, then checks the strict
ordering of the included observer receipt and its sampled COMMITTED
receipt. Check independently established continuity in the bound clock
domain through each endpoint's last checked sample. The 1 s
SUBMIT-delivery bound uses monotonic arm-to-observer-receipt elapsed
time. The separate 1 s COMMITTED-delivery bound uses monotonic
observer-receipt-to-controller-ACK-receipt elapsed time. Each permits
equality and is capped by the generation deadline. While joining proofs,
the observer must fail if it can no longer send within the ACK delivery
window. Until COMMITTED arrives the controller uses an outer timeout of
2 s from arm, capped by the generation deadline, and checks both actual
elapsed times once the receipt sample is known. An expired deadline,
invalid order, uncertain clock or channel/lifecycle failure invalidates
the run. Close undispatched connections, stop the exact owned generation
and retain fixed failure metadata. Quarantine on uncertain ownership.

Reserve the accept ordinal and original observer accept timestamp when
the descriptor is accepted. The two-descriptor cap is generation-wide.
For each accepted server-side descriptor, derive the client-to-listener
tuple by reversing its local and peer endpoints. Match it to one
network-namespace and TCP lifetime in the packet evidence, using the
full tuple and the original SYN, and to one attributed outbound socket
lifetime via the kernel-reported post-bind tuple. The socket cookie is
compared across outbound connect, post-bind and lifetime evidence.
The server-side accepted descriptor is a different socket and does
not share the outbound cookie. An ambiguous or reused tuple, missing
unique lifetime or missing proof by the applicable deadline fails.
Accept time, payload arrival and retransmit time do not establish the
flow's phase. A descriptor accepted before SUBMIT receipt follows the
pending witness path even if its proof arrives later. Its connect and
original SYN intervals must be strictly before receipt as well as
strictly after the complete write bracket. A descriptor accepted later
still needs the independent post-write check.

The archive-shaped report contains exactly the startup, prompt-submitted
and export-only events. Use the observer's startup sample captured
before release, the exact trusted `SUBMIT.after` sample, and the exact
controller EXPORT sample taken after the exit proof, respectively. Keep
the SUBMIT before sample, observer receipt and controller COMMITTED
receipt as separate barrier evidence. Neither receipt replaces any
phase marker. Preserve the actual accepted realtime and ordinal in the
archived observer identity, including a qualified accept after the write
and before SUBMIT receipt. Require the archived accept sanity interval
to be strictly after the trusted after sample and strictly before the
export sample. Require independent SYN and connect timing for authority.
Use an adapter-owned bounded jobs ledger through `Observer.summary()`.
Keep the archived `make_config`, `export_proof` and observer-owned
publication. Leave the archive byte-identical. Its old accept loop,
phase advance methods, `capture()` and `drive_stock()` remain
characterization entry points. Controlled TUI shutdown remains separate
from the later normal public launcher exit.

The observer still needs a separately reviewed bounded live feed that
makes authoritative SYN and connect evidence available before HTTP reply.
Review its framing, startup and backlog limits, provenance, deadlines,
descriptor/lifetime match, and failure handling on the exact build before
any guest run. End-of-run tcpdump or r3 reconciliation alone cannot supply
that live evidence. The shutdown record also enters observer custody
through a separately verified path before EXPORT_ACK. Compare the final
evidence with the r3 rules, including connect-to-SYN causality, the
worst-case 100 ms gap, packet closure, extra bytes, monitor completeness
and exact shutdown.

## Review and fixture cases

1. Verify the exact six lengths, byte order, all six operation round trips,
   terminal/submit shape, and one byte-concrete ARM vector.
2. Refuse unknown versions and operations, reserved bits, every wrong
   length, nil or stale identity, wrong direction, changed terminal,
   changed submit byte, non-unit count, invalid clock brackets and
   truncated frames. Make each refusal sticky in replay.
3. Verify ordered exchanges and partial reads. Refuse duplicate or missing
   messages, reordered frames, early EOF and extra bytes. In each final
   direction test a valid frame prefix plus a trailing byte, a writer kept
   open through the deadline, delayed EOF within the deadline and EOF after it.
   Verify EXPORT_ACK and list/export are withheld until their own EOF gate.
   Test a failed PTY write and observer or controller loss.
4. Hold a fast post-write SYN delivered ahead of the control event, release
   it only with the matching submit interval, and reject a pre-write or
   overlapping SYN even with later accept. Also reject a third descriptor,
   a stale clock scope, uncertain conversion, missing post-bind evidence,
   and export before trusted shutdown. Show a valid after-write accept
   recorded before SUBMIT receipt in the archive shape. Test both endpoints'
   strict clock ordering, each 1 s boundary, and a timely SUBMIT followed by
   a late or chronologically invalid COMMITTED receipt.
5. Run archive and witness compatibility tests in the same frozen source.
   Before a guest run, review the actual archive/image/import and manifest
   closure, observer and controller lifecycle, monitor hook and feed,
   r3 evidence mapping, and clock continuity proofs on the pinned guest.
   Then run the sealed controls and two fresh zero-tool captures on the
   named UTC day, with exact teardown and both capture reviews.
