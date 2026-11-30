# Offline first-reply join, R3

Candidate for Gate 2 review of the first-reply seam in the source-bound
stock evidence reconciler Gate 1 R4
(`8217b660d1248a11e6766766d8e81ef052c301ec20d73e5d1cad8b9f48485ee9`).
Based on main `c0c5f9d95d351a3a9057502dcb4f5cfc63f8c9df`. The candidate
adds two Python files beside `reconcile_phase.py`. Existing replay,
archive evidence and protocol formats require no edits.

The adapter would supply a completed #193 replay, its normalized phase
records, and independently attributed original accepts and flows.
`reconcile_first_reply(Expected, PhaseInputs, tuple[FlowEvidence, ...])`
calls #193 to verify phase markers, pending derivation, accept and proof
ordering, deadlines and the replay qualification. It then binds each
proof, first reply, packet lifetime, and peer EOF to the independently
held scope and original accepted and outbound socket cookies. Each
proof and reply record has a distinct pinned event identity. The proof
also carries the exact ordered set of attributed connect, post-bind
and original SYN event identities, bound to both #193 and separate ordered
pins. Generation, boot and clock namespace must match both clock scopes
in the completed replay's proof receipts. The first packet payload must match
the independently attributed first server payload sample at the
sequence origin. Every post-handshake packet used for the witness and
both covering FIN ACKs must strictly precede EXPORT in both clocks.
The reply receipt contains only each accept ordinal and the verified
reply length and digest.

The adapter owns source, schema version, strict manifest/member decode
and byte pins, exact role attribution, audience and generation custody,
the independent Replay Context and its terminal identity, the independent
deadline and clock continuity,
monitor continuity and completeness, namespace/cgroup and task
incarnations, socket-cookie and tuple attribution, connect and
post-bind outcomes, original-SYN handshake and initial sequence
sources, and independent stage/member event provenance and custody. This includes peer EOF
provenance and stage samples. Those inputs must be derived from the
independently bound records before this seam is called. The complete
reconciler also owns listener pinning, the exact two global attempts
and lifetimes without residual events, TUI visibility and shutdown,
fixed export, downstream route, request classification and tool
checks. This slice accepts closed Python records only. The external
decoder must reject legacy r3 and any unsupported schema before
constructing those records.

## Review inputs

- Post-handshake TCP events are already bounded and normalized to one
  independently attributed original lifetime. An offset or ACK is
  relative to the relevant direction's SYN-consumed sequence origin.
  Upstream normalization must handle wrap and retain every data, ACK,
  FIN, RST and any anomalous wire event. It must refuse unsupported
  flags, truncation, or ambiguous incarnation or origin. The join
  permits consistent retransmitted bytes, including repeated FIN at
  the same sequence, and supports out-of-order data within the fixed
  frame. The full pinned ingress must precede FirstReply. For this check,
  each covering FIN ACK, and peer EOF, completion uses the independent
  upper realtime and monotonic maxima from all observations that add
  previously unseen required bytes. Reobserving identical bytes never
  moves that completion threshold. A packet whose time brackets overlap
  its relevant causal dependency cannot prove that dependency.
  The original server FIN must strictly follow FirstReply in both clocks.
  It may appear before later response segments in the packet record.
- The archived synthetic success path in `capture.py` sends HTTP/1.1
  200 OK with `Content-Type: text/event-stream`, canonical decimal
  Content-Length, and `Connection: close`. The
  checker hashes exact head and body bytes. Ingress uses the archived
  HTTP/1.x Content-Length framing policy and exact independently
  supplied raw head/body pins. Both directions use 16 KiB heads and
  64 KiB bodies. A packet lifetime admits at most 512 post-handshake
  events and at most 2 MiB of observed payload, including duplicates.
  These reply caps and framing restrictions require confirmation
  against actual qualified stock evidence before package adoption.
- The synthetic suite recomputes stage lengths, digests, packet ranges
  and cumulative ACKs for semantic wire mutations while retaining the
  independent expected identity and ingress pins. It also tests a
  re-pinned ingress body against the original Content-Length and matching
  phase/stage rewrites against independent replay chronology. R2 adds
  late ingress and overlapping packet bracket controls, keeps a positive
  with late exact duplicates, and refuses consistent relabeling of outer
  replay scope or both flow/stage proof event identities. R3 refuses
  early and ambiguous server FIN relative to FirstReply and retains a
  reordered FIN positive. Manifest
  bytes, strict JSON and manifest re-pin controls belong to the
  integrated reconciler's decoder tests.

Run `python3 -m unittest -q check_reconcile_phase check_reconcile_first_reply`
from the envelope directory. The candidate performs no I/O or fixture
execution. Physical capture, live qualification, and Human review
remain open.
