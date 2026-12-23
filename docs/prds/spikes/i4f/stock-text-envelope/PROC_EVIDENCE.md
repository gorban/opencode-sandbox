# Offline observer status readback R2

The approved observer bootstrap R3 (SHA-256
`0c17d7c07cdde9569ea24d740fece4b93a7aec342dc4548f9253ebf17677e452`)
and native parent adapter R2 (manifest `26d23d42e6c5a2c64af4d6dde658cc01b59eda2fa92e5f13e1630c73589b442f`)
require two independent child readback callbacks. This slice only verifies
bounded byte snapshots given to a pure C library. It cannot attest where
they came from, start an observer, signal a process, or act on the result.

## Implementation and reuse

Create `observer_proc_evidence.{c,h}` and `test_observer_proc_evidence.c`
using the frozen `observer_bootstrap.h`. Use a fixed pointer/length span.
No reading files, environment, FDs, process state or ambient configuration.
Reuse established missing/duplicate-field handling and final-comm-delimiter
rules by reference to the existing Python custody/bootstrap and marker
fixtures. Do not reuse the Python helper that rejects early zombies. No
translation unit outside this private slice or production change.

Shared input handling uses only bounded ASCII spans, checked arithmetic and
fixed storage. Reject NULL inputs, zero lengths, NULL output or pin, nonpositive
pinned PID/PPID, or zero ticks. Require nonempty, bounded labels. For fdinfo,
stat and status reject embedded NUL and CR. Every record terminates with LF.
fdinfo and status additionally require each line to have a nonempty
ASCII [A-Za-z0-9_]+ key, a colon, and a bounded value; reject duplicate keys
including unknown fields. Cap the number of unique keys at 48 for fdinfo
and 192 for status. Allow unrelated valid kernel keys without interpreting
their values. Use no heap, locale or NUL-terminated numeric parsing.

1. `ri_parse_child_binding` accepts supplied fdinfo and stat bytes and
   the immutable `ri_child_pin`. Cap fdinfo at 1,024 bytes and stat at 4,096.
   Match both canonical positive `Pid` and single same-view `NSpid` in
   fdinfo, stat PID/PPID and start ticks, and stat thread count 1. Return a
   Boolean identity match for exactly stat states R, S, D, T or Z, with Z
   representing an exact early zombie. Refuse t and every other state.
   This Boolean supplies identity only, and gives neither liveness nor
   reap authority. Use independent exact waitid status to distinguish the
   live/stop/early-exit paths. A numerical pidfd value from a supplied
   snapshot cannot establish custody.
2. Stat requires canonical positive PID and the literal space/opening
   parenthesis prefix, uses the final closing parenthesis, then consumes
   the exact space/state and complete 52-field record through terminal
   LF. Kernel comm bytes can contain embedded parenthesis or LF; reject
   NUL/CR throughout and accept legitimate comm punctuation without
   retaining it. Require canonical bounded decimal fields with no extra
   suffix or fields. Use kernel signed syntax only for positions 4–8,
   16–20, 38–39, 44 and 52, with positive PPID and exact count one as
   above. Other numeric fields are canonical unsigned. Signed syntax
   permits a minus and native 64-bit bound, excluding plus, negative
   zero and leading zeros. The Linux x86-64 no-TTY tpgid can be -1. The
   52-field layout and signed output are pinned from the kernel printer
   and must be rechecked against the exact selected guest kernel.
3. `ri_parse_stopped_child` accepts supplied stat, status and observed
   label bytes, the immutable pin, and exact expected label span. Cap
   status at 16,384 bytes and label at 256. Match stat identity and
   uppercase T. Exactly once in status, require the exact T (stopped)
   state payload, matching Pid, PPid, Tgid and one matching NSpid value,
   TracerPid zero, Threads one, all four UIDs and GIDs, present
   Groups with horizontal whitespace only, all five capability masks,
   Seccomp and NoNewPrivs. Require the full state payload after its
   kernel tab, decimal bounds and exact 16 lowercase ASCII hex digits
   per mask. Seccomp is one digit in 0..2. NoNewPrivs is 0 or 1.
   Compare the nonempty label bytes exactly including the independently
   pinned suffix. Stage a complete `ri_child_state` locally and copy
   only on success, with `enforcing_domain_matches=false`. Existing
   bootstrap code checks the authority values. Later independent
   enforcement evidence is required before setting that flag.

The acquisition wrapper, later and separate, must bind the held exact
pidfd and unshared direct-child, boot/case/generation and unchanged procfs
mount and same PID view, and gather complete bounded files while the child
remains independently stopped under the original deadline. The trusted
package verifies exact SIGSTOP wait evidence, sole waiter, identity and
SELinux policy, grammar and readability. No relaxed DAC, ptrace, procfs
policy or post-drop FD census may be introduced to make readback pass.
Missing or uncertain provenance refuses.

## Offline acceptance

Use literal-byte C stub tests for the expected live binding, exact early
zombie binding, ordinary stopped readback, duplicate/missing required fields
including a required zero value, duplicate unknown keys, oversize or
truncation, missing LF, colon-less keys, embedded NUL/CR, short stat and
trailing garbage. Include normal comms with punctuation or LF, canonical
no-TTY tpgid=-1, signed input in an unsigned identity, nested NSpid, wrong
Tgid, tracing and multiple threads, identity drift, and traced/zombie
refusing stopped readback. Test empty label/zero pins, label encoding, and
unchanged output on failure. Strict compile and UBSan trap tests use only
literal fixtures. Gate 2 rechecks the private frozen header and adapter. There is no native operation in this plan. The
physical path still requires selected kernel/role and exact package review.

The stat grammar follows the [Linux v6.18 proc printer](https://github.com/torvalds/linux/blob/v6.18/fs/proc/array.c) and [Linux stat field documentation](https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html). This is a reference for the parser, with an exact-version preboot check still required.
