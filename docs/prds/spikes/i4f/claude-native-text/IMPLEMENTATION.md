# Offline Claude native holder

See the [Gate 1 walkthrough](https://github.com/gorban/opencode-sandbox/pull/132). The fixture compiles its synthetic
child and Linux namespace launcher in private guest scratch. It runs in a
delegated cgroup v2 scope and uses a private anonymous session keyring to prove
that the synthetic child cannot search, request or add keys. The normal native
policy denies process creation. Only the fixed detached-cleanup case uses the
test policy that allows a fork.

One dispatch owner handles SIGINT and SIGTERM. The owner samples the same stop
latch after process evidence and at the write. It masks both signals for the
final latch and pending-signal samples and one nonblocking syscall no larger
than `PIPE_BUF`. A signal arriving after the pending sample can coincide with
that syscall. The owner restores its signal mask immediately, and the durable
claim remains spent. The holder cannot settle if the native process emits clean
text and reaches EOF but retires with a nonzero wait status.
Settlement checks the same stop latch after the final record is durable and
read back, while still holding the authority fence. If cancellation or expiry
wins during publication, the call refuses success and retains the record as
evidence. The claim stays spent and the same authorization cannot be reopened.

The trusted fixture creates a fresh anonymous shared stop byte before forking
the dispatch owner and custodian. The owner's signal handler can set the byte
and has no reset path. Both processes check it and the deadline before
admission, clone and each release. A stop observed during binding publication
leaves the durable binding in place and prevents the admission marker.
The native exec inherits no mapping or descriptor for this latch.

The fixture hard-limits `RLIMIT_CORE` to zero. It remains dumpable for host
`/proc` custody inspection, and this does not establish containment from host
pipe handlers or other privileged crash collectors. Live qualification requires
a different verified custody mechanism that keeps the native process
non-dumpable before it can read registration material and across executable
transitions. Independently verify the effective host crash-collection policy
with a synthetic marker before exposing real registration. A core resource limit
is insufficient evidence for that gate.
[Linux core dump behavior](https://man7.org/linux/man-pages/man5/core.5.html)
