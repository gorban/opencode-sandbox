# Offline LOSS evidence verifier

Scope derives from the dual-reviewed R4 design, frozen before integration at
SHA-256 `fd5dcf54cdd4863fa9b9096860dd1fc1e4ef38acba12faacc450ebdf9ad7b27b`.
The checked-in LOSS_EVIDENCE.md differs only in its final placement and status
wording, which records this public source-only integration while keeping the
physical evidence obligations open.
Only supplied, synthetic, in-memory evidence is exercised. This source-only spike
performs no capture, socket operation, native build or execution, process
control, VM operation, or provider interaction.

## Reviewed source lineage

- Packet source SHA256SUMS
  `dd7b03fedaaf851d928eb66ade0c3818b83788c328e94bf9e1c13adb74d32586`.
  All entries in the original verified. Original _r8_pcap.py
  `6dae3ca479988c5ef9bbf2ae8ca443e1fc125337281c2d74ef9a824c02500b59`;
  original packet_readback.py
  `15b635a783b9e1e4f0af56be3a3ee8fdab420eef3e7a1745257f4692c7b89cba`.
  The spike changes only private fixed-grammar delegation in these
  modules. pcap_packets and read_packets retain their four-frame limits,
  strict raw timestamp order and A/C pairs. The private link check separates
  snapshot structure from ordering to preserve that wrapper’s behavior
  and allow the LOSS wrapper to classify boundary contact. The packet
  test file was identical in the initial published candidate. The later
  Sonar cleanup changes only test syntax and exception setup, as recorded below.
- Clock source SHA256SUMS
  `4e7d545b082de75cf59a69053b24f100df2d5491f7f43733ca63fb5f5a214da2`.
  All entries in the original verified. clock_readback.py,
  held_musl_records.py and the original test_clock_readback.py were identical.
  The later Sonar cleanup changes only test syntax, as recorded below.
  The loss verifier calls the original reconcile once per timestamp against
  the same pinned witnesses because the multi-event API requires strictly
  disjoint converted intervals. It checks preserved capture order and the
  separate LOSS timing rules. It does not convert time itself.

## Typed boundary

loss_evidence.verify consumes trusted Pins and closed in-memory DTOs from
independently attested owner, packet recorder, clock and R6 reader sources.
Physical authentication, source and executable custody, freshness of the
pinned generation, exclusive SYN origin, loss-free continuous capture and
closed outcome export remain obligations for the later exact physical
package. The outcome DTO carries the R6 refusal and counters and no endpoint
data or private prefix. The separate zero-attempt MONITOR_LOSS path is
unchanged. Expected boot is in packet-reader UUID form and is compared in
dashless form to the existing clock boot token. Process incarnation pairs
and both token types must be unique across the actors and all pinned
non-probe roles. Capture endpoints use the worst-case arm upper and stop
lower bounds for inner custody, with zero-drop snapshots outside the full
arm/stop uncertainty. The calibration attachment is pinned separately and
distinct from both LOSS attachments.

Success returns only scope, two fixed counts and the two checked artifact
hashes. Contradictory or structurally invalid evidence returns
INVALID_EVIDENCE. Missing coverage or temporal intervals that touch or
overlap where strict order is required return INCONCLUSIVE. The public
error has only its fixed code. No physical proof or teardown is inferred
from offline success.

## Validation

From the repository root, run:

```sh
cd docs/prds/spikes/i4f/stock-text-envelope &&
python3 -B -m unittest -q test_packet_readback test_clock_readback test_loss_evidence
```
The frozen candidate passed 45 tests, 14 packet-reader tests,
12 clock-reader tests and 19 LOSS evidence tests.
The new tests assert exact refusal codes and include valid 1x and 2x
calibration, a 7,064-byte pcap, EOF and digest checks, temporal and role
binding, augmented freshness and retirement checks, tolerated pair
uncertainty, all 11 R6 counters and sanitized refusal output.

## R2 review follow-up

R2 follows prior candidate SHA256SUMS
`a2bc2f918411627c5b2f0108199af6d395485d2ee707d9044d096397118a1be1`.
Point arm and stop contact are INCONCLUSIVE after snapshot structure and
zero-drop checks, before the inherited order validation. A malformed
snapshot remains INVALID_EVIDENCE. Missing clock witnesses are INCONCLUSIVE,
wrong supplied witness types are INVALID_EVIDENCE, and validly typed but
uncertain coverage still returns INCONCLUSIVE. The clock reader is unchanged.
The three added regression methods produced six expected failed assertions
against exact R1 source (two point contacts and four clock witness types)
and passed against R2. Preceding manifest and implementation are preserved
in their original scratch package.

## R3 defensive classification addendum

R3 passed 46 synthetic tests: the original 45 plus one table-driven LOSS
regression, for 20 LOSS tests total (originally 19). Against the untouched
predecessor, that regression produced nine expected failures. The reviewed
changed files are loss_evidence.py SHA-256
`ed2e560bee9e83406c96c50b4626021e86dab29fa1aa1c3fa905e25ebd948b20`
and test_loss_evidence.py SHA-256
`289595d9744242295fc9b4bef323a5627796696bda3de7d7c67c23ca0a543695`.
Malformed typed witness members and contradictory outside-to-sample intervals
are INVALID_EVIDENCE. A missing witness, the explicit cancelled-watcher
status, and structurally valid but uncertain outside elapsed coverage remain
INCONCLUSIVE. This reviewed synthetic package is integrated here as a public
source-only spike. Physical record provenance, exact executable custody, guest
execution, and sealed stock qualification remain open and are not implied by
these offline checks.

## Hosted quality follow-up

The initial published PR passed all 46 synthetic tests but SonarCloud reported
50 test-only maintainability issues. A mechanical cleanup replaces redundant
collection constructors with literals, moves fixture construction outside
exception assertions, and uses an assertion context for the sanitized error.
That cleanup changed no verifier code, test cases, or expected results. All
46 then-existing tests passed. The subsequent classification fix adds two
regressions, for 48 passing tests.

The initially published and mechanically cleaned SHA-256 values, respectively, are:

- test_packet_readback.py: `593b9a13452ecc4c2925b705ccbf039cd61cfd857dbef960a7d4da2b2feea50c` → `a55fb940ec275a0ef9561ab76279d427c84e07a4580347dcf3d58931fe5bbffd`.
- test_clock_readback.py: `af5d1529aa31eca511c39379f705402b1103fc8f2f4c0cc1f96ee8779f445b0f` → `786d89768b6307633a2ca67d0c6442724b315534d1f30e7bdad234bce162f2ca`.
- test_loss_evidence.py: `289595d9744242295fc9b4bef323a5627796696bda3de7d7c67c23ca0a543695` → `5080b1db3de392cccce9f33f96eef4136a3fbf315aee27dce28dd691f632ba7d`.

## Security review classification follow-up

The reciprocal review found two cases where malformed supplied evidence could
be classified as uncertainty. The two new regression methods produced five
failed assertions before the fix and pass afterward. Pin validation now rejects
an all-zero boot token and malformed clock pins before missing capture evidence
can mask them. Clock witness validation classifies a physically reversed
monotonic or boottime interval, a reversed watcher interval, and a zero lower
bound on outside elapsed time as INVALID_EVIDENCE. Missing or overlapping
coverage still remains INCONCLUSIVE. This changes no physical qualification
claim. The current loss_evidence.py SHA-256 is
`6a58db77e01800d6f4920951988d89110d04ca1a63155178e875a024b665b916`;
the current test_loss_evidence.py SHA-256 is
`f3762384167ed503588f90a3b9d0403c38926f461b06446e0505cd6ca79d145e`.
