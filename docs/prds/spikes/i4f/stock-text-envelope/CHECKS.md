# Offline observer status evidence

This source-only slice implements reviewed design R2, SHA-256
`61c00deb991b0798d7dbd0ed8a7a699cd9bf9b56c47b153e5baf37b7d4e0ce05`.
It preserves the exact ABI, types, and field order of the bootstrap header
from native parent R2 manifest
`26d23d42e6c5a2c64af4d6dde658cc01b59eda2fa92e5f13e1630c73589b442f`, with
one declaration per identifier for C static analysis.
The typed APIs consume only supplied byte spans. Their input size limits are
part of the header. Record size caps also bound every key and value span.
The routines use fixed storage, ASCII rules and checked unsigned arithmetic.

Label bytes are matched without normalization against their exact pinned
span. A label consists of nonempty printable ASCII text with an optional
single NUL or LF terminator. Callers still pin the one exact encoding used by
the selected guest, including its terminator if present. The exact guest
kernel's stat field layout, proc formatting and label suffix require preboot
verification.

A successful binding reports identity consistency, including the allowable
early-zombie identity. The stopped readback returns a complete typed snapshot
and leaves enforcement unasserted. The independent deployment verifier must
establish pidfd and procfs provenance, exact waitid SIGSTOP, acquisition
completeness under the original deadline, and case and enforcing-policy
custody. The bootstrap's existing authority comparison applies to the
typed snapshot. Failed parsing leaves the caller's snapshot untouched.

## Literal test build

```sh
flags='-std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Wpedantic -Werror -Wconversion -Wsign-conversion -Wcast-qual'
cc $flags -O2 -fanalyzer -c observer_proc_evidence.c -o observer_proc_evidence.o
cc $flags -O2 observer_proc_evidence.c test_observer_proc_evidence.c -o test_observer_proc_evidence
./test_observer_proc_evidence
cc $flags -O1 -g -fsanitize=undefined -fsanitize-undefined-trap-on-error \
  observer_proc_evidence.c test_observer_proc_evidence.c -o test_observer_proc_evidence_ubsan
./test_observer_proc_evidence_ubsan
nm -u observer_proc_evidence.o
```
