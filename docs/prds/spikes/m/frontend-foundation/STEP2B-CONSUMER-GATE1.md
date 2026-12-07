# Wave 0 Step 2B verified-handover consumer: Gate 1 draft

**Status:** private design draft for implementation Gate 1. No representation, API, runner, freshness
window, or implementation is approved by this document. The companion offline receiver fixture sheet
`STEP2B-OBJECT-CUSTODY-FIXTURES-R3.md` remains external proposed evidence until it is reviewed and
landed; its fixture-local names are not a wire format. The external sheet is SHA-256
`d5a5323b29dea50fd55090f01f7fae1e2733f0b68486406e8ded12029da4d71a` and records its older basis as
protected `dcbb49ff43a3d580e8d93d2490008a70efa22bbd`. This draft does not claim that those proposed
controls have reviewed or implemented coverage.

**Basis:** exact protected `main` `adcc0c13ab18d797898e52fe2d4d7c8784ec76f9`, the merged Step 2B
walkthrough, current `svelte_docs.py` and tests, and the external R3 fixture sheet.

This packet narrows the Wave 0-owned, producer-neutral consumer that accepts a verified Egress
handover for Step 2B. Egress continues to own confined acquisition and the verified producer
handover. Wave 0 owns acceptance, the author refresh consumer, the independent re-derivation
consumer, and the offline exact-head comparison. The cache-record judge is a prerequisite for the
Step 2A seed; it does not own, admit, or attest the Step 2B handover.

## 1. Semantics and ownership

The consumer accepts one immutable acquisition evidence set for one declared purpose. Acceptance
means only that the received evidence is authenticated as a terminal Egress handover, internally
complete, independently bound to the requested identity, safe to copy into consumer-owned private
scratch, and suitable as input to the phased Step 2B pipeline. That pipeline is not wholly offline:
confined Egress acquisition supplies Git, metadata, OSV, live-port and package-archive evidence;
consumer verification, frozen install from a complete verified archive set, docs sync and final
comparison run without network. Acceptance is not an endorsement of upstream content and does not
authorize install, docs sync, snapshot publication, merge, or network fallback.

The data contract must be producer-neutral: acceptance depends on reviewed evidence semantics and
bytes, not an Egress filesystem layout, repository configuration, process identity, or cache
location. The authority is deliberately not producer-neutral. A trusted, authenticated Egress-owned
handover channel must prove the issuer, Wave 0 consumer audience, request nonce, purpose, exact
protected base, run identity, and terminal verified disposition. A terminal receipt, capability, or
equivalent authorization is obtained and checked through that trusted channel; identical fields
self-asserted inside the evidence bundle do not establish authority. Producer-owned repository
metadata is never trusted or reused. The consumer builds any Git store it needs under its own private
scratch only after verifying the supplied inert object evidence.

Open choices requiring security and general review before implementation:

- the handover representation, schema/version negotiation, transport, maximum sizes, and error
  taxonomy;
- whether the authenticated handover uses a capability, receipt plus transfer, stream, or another
  reviewed reference, and its retry/replay lifecycle;
- the acquisition-class freshness windows and trusted clock source;
- the exact mapping between the handover and current `svelte_docs.py` inputs;
- the runner and orchestration entry point, including how author and re-derivation sessions receive
  independently acquired evidence.

## 2. One identity, one evidence set

Before any trusted Git read or downstream callback, authenticate the Egress-owned channel and bind
and compare all of the following:

1. the authenticated issuer and Wave 0 audience, request identity and purpose (`author-refresh` or
   `independent-rederive`), including its consumer-selected request nonce or equivalent anti-replay
   value;
2. the producer run identity and terminal verified-handover disposition, attested outside the bundle
   by the trusted Egress channel;
3. the exact protected base commit used by the request, producer run, evidence-set digest and terminal
   receipt;
4. the exact merged Step 2A seed commit, the Git blob ID and SHA-256 of
   `apps/dashboard/package-lock.json`, and byte equality with the app lock in the judged Step 2B
   head when that head exists;
5. the exact Step 2B head when one exists. A pre-head author request instead binds a declared
   pre-head transition from the exact protected base and seed lock; it cannot become head-bound by
   filling in a commit later. Once output is committed, issue a new exact-head/current-base request
   and terminal receipt before head-bound review, re-derivation, publication, or merge evidence;
6. the selected Svelte site commit, the four package-derived source commits, exact pnpm version and
   tarball SHA-512, review date, and the canonical source-resolution/input digests;
7. the complete evidence-set digest and the authenticated handover authorization selected by the
   reviewed interface.

Every field is part of one identity tuple. A valid field from another request, run, seed lock,
repository slot, acquisition time, or purpose must not repair or complete the tuple. Repeated fields
must be byte-for-byte identical after strict parsing; there is no precedence rule that selects one
copy. Unknown, missing, duplicated, non-canonical, or contradictory identity data fails closed.

## 3. Five-repository Git-object custody

The five fixed upstream repositories are `sveltejs/svelte`, `sveltejs/kit`, `sveltejs/cli`,
`sveltejs/ai-tools`, and `sveltejs/svelte.dev`. For each repository slot, the consumer independently
verifies the repository binding and expected selected commit identity and type. The current
`svelte_docs.py` source path fetches each selected commit at depth one, lists that commit's complete
tree recursively, reads its tracked blobs, materializes those bytes, and compares the result back to
that same listing. It does not traverse source history locally; the separate svelte.dev
ancestor-of-`main` decision comes from authenticated resolution metadata. Therefore the required
local closure is the selected commit object, its selected root tree, every reachable nested tree, and
every referenced tracked blob. The verifier strictly parses and bounds the selected commit's parent
lines and records their IDs, but parent bodies are not part of the current materialization closure.
If a reviewed implementation adds local ancestry traversal, Gate 1 must name a finite depth and
parent-count bound and require the corresponding commit objects before use; it may not discover
parents on demand.

The consumer recomputes each Git object ID from canonical object type, byte length, NUL separator,
and body bytes using the repository's declared object format, currently SHA-1, through a reviewed
collision-detecting implementation such as Git's SHA-1 collision detection. A digest mismatch or
collision alarm refuses the object. Tests use distinct honest objects and mutation controls: a forged
body under a claimed ID is refused, and no fixture relies on finding a practical hash collision. A
parentful selected commit is accepted when its parent lines are canonical and within the reviewed
count bound; absent parent bodies do not make the selected-tree closure incomplete because current
`svelte_docs.py` never traverses them. It rejects missing or extra objects outside the exact selected
closure, unexpected object types, malformed or excessive parents, invalid or unexpected modes,
symlinks or gitlinks where the existing docs reader excludes them, cycles or resource-limit excesses,
and an object supplied under another slot.

Acceptance must not consult a network, producer shallow boundary, alternates, promisor remote,
partial-clone filter, replacement ref, graft, producer object database, or implicit host object
store. Missing evidence is a refusal, not a lookup trigger. A producer `.git/shallow` file or other
repository metadata is neither imported nor used to excuse missing selected closure. If a trusted
Git reader is used after verification, it sees only a clean, consumer-controlled store containing
the verified closure and consumer-controlled metadata. The external R3 inert A/B graph proposes
copied-ID, missing-closure, cross-repository, producer-metadata, external-lookup, and post-box
comparator controls; it neither proves coverage nor chooses the production representation.

## 4. Package-archive closure and other non-Git evidence

The consumer verifies the exact pnpm CLI tarball bytes against the identity tuple before extraction
and applies reviewed archive bounds and path rules. The install also needs every package archive in
the reviewed svelte.dev `pnpm-lock.yaml`; verifying only the pnpm CLI tarball leaves a networked
dependency-fetch gap.

This Gate 1 draft chooses a separate confined Egress-owned archive-acquisition phase; the archive
manifest and transfer representation remain open. The phase
parses the entire reviewed lock, resolves the exact package name/version/integrity entries under the
reviewed registry policy, acquires exactly that archive set, and returns a terminal authenticated
handover bound to the lock bytes/digest, request, run, purpose, protected base, seed lock, exact head
or declared pre-head transition, and archive-set digest. Its graph/archive receipt names the
normalized complete graph digest and exact archive-manifest digest independently checked by the
consumer. The Wave 0 consumer independently derives the expected set from the same reviewed lock and
refuses any missing, extra, duplicate, crossed
name/version, contradictory locator, integrity mismatch, or archive bytes under another package
identity. Package archives cannot be filled from a local pnpm cache, implicit store, network, or a
different evidence set.

Only after complete closure is verified may the consumer make a private, immutable install input.
The frozen scripts-disabled install then runs with network disabled and a fresh store. Extraction
alone authorizes no execution. Installed-tree inventory verification and the inventory-bound confined
signature audit in the walkthrough still precede docs tooling or sync execution.

Evidence is classified before acceptance. Exact windows remain open for Gate 1 review.

| Class | Examples | Minimum binding and reuse rule |
|---|---|---|
| Immutable bytes | Git objects, seed-lock bytes, pnpm CLI tarball and dependency archives | Reusable only under the same cryptographic identity, repository/package/seed slot, complete reviewed lock closure, and reviewed bounds. Reuse never supplies missing freshness evidence. |
| Resolution metadata | tag-ref and annotated-tag answers, package publish times, site signature/date/ancestry, pnpm metadata | Bound to the request/run and acquisition instant. Must satisfy the reviewed maximum age and the existing cooldown/order rules. |
| Vulnerability evidence | complete OSV batch and continuation answers for exact pnpm-lock name/version pairs | Fresh for the declared run under a separately reviewed maximum age; partial, reordered, or mixed batches fail. `mal` must be `none`. |
| Live-port evidence | status and body for experimental sections and every derived `llms.txt` slug, including `ai` before output filtering | Fresh for the declared author run. Missing/non-200 evidence fails acquisition; content drift keeps the existing advisory semantics unless separately changed and reviewed. |
| Derived evidence | source-resolution digest, inputs digest, inventory, signature audit, manifest/report and verdict | Recomputed from the accepted tuple and bound to purpose, run and exact head. It cannot be transplanted between author and re-derivation sessions. |

Clock rollback, future timestamps, evidence acquired outside its reviewed window, or a protected base
or Step 2B head change invalidates the affected run. A stable content hash does not extend metadata,
OSV, live, hosted, or human-review freshness.

Recheck the authenticated terminal disposition, request nonce/purpose, exact protected base, exact
head or declared pre-head transition, seed-lock binding, and every time-sensitive class immediately
before each sensitive boundary: trusted Git entry, archive extraction, frozen install, materialization
and inventory/signature audit, docs sync, ready-evidence publication, author snapshot output,
independent verdict creation, and final offline compare. Recheck the actual protected tip and exact
head again immediately before merge or release under the existing walkthrough. Any movement or
expiry stops before that boundary and requires the applicable new request/acquisition rather than
success-based fallback.

## 5. Independent acquisitions and anti-mixing

The author refresh and independent re-derivation are separate acquisitions. They use different
request identities, nonces, producer runs, authenticated terminal handovers, private scratch roots,
pnpm stores, archive sets, evidence-set digests, and consumer receipts. The second session must not
consume the author's accepted transfer/reference, verified object store, package archives,
metadata/OSV/live answers, inventory, or derived output. Equality is learned
only through the existing canonical verdict and offline exact-head `compare` flow, with the verdict
SHA-256 read independently from the second session.

The consumer refuses any mixture of evidence sets even when all individual signatures or hashes are
valid. This includes author Git objects plus re-derivation metadata, one run's pnpm tarball plus
another run's tarball claim, one seed lock plus another head, or fresh OSV evidence combined with a
stale resolution record. Repository slots cannot borrow objects from each other.

## 6. Private scratch and side-effect boundary

The handover supplies no producer filesystem path and grants no authority to producer repository
metadata. The eventual reviewed interface may copy, stream, or refer to evidence through an
authenticated capability or equivalent, but this draft does not choose that representation. The
consumer places admitted inert bytes into a new consumer-owned `0700` scratch root. Scratch names and
handover references must not expose secrets or become durable public evidence. No producer
configuration, hooks, shallow state, alternates, credentials, proxy variables, worktree state, or
repository-local metadata crosses the boundary.

Authenticated Egress authority, strict schema, tuple binding, freshness, evidence-set digest,
five-repository identity and selected closure, pnpm CLI and complete dependency-archive closure, and
required metadata/OSV/live completeness all pass before:

- a trusted Git reader enters the received store;
- ready evidence is published;
- an archive is extracted or a package is installed;
- materialization, inventory, signature audit, docs sync, snapshot output, or comparison begins; or
- any network or external-object fallback can occur.

On every refusal, assert zero such callbacks and zero external lookup. Cleanup may remove only the
consumer-created scratch root identified by the current accepted/failed attempt; it must not follow
producer paths or unverified links.

## 7. Recovery

Refusal is terminal for that attempted handover. Preserve a bounded, non-secret receipt naming the
failed class and exact request/run identity, destroy the private scratch safely, and request a
completely new verified handover. Do not patch, supplement, retry, or refresh an evidence set in
place. A head,
protected base, seed-lock blob, source selection, acquisition-window, or purpose change requires a
new request and both identity and freshness checks. Whether a transient consumer failure may retry
from the same immutable accepted evidence is an open representation/lifecycle choice; any approved
retry must reauthenticate authority and recheck protected base, head/transition and all time-sensitive
classes before the next sensitive boundary.

After author output is committed, the independent session obtains its own acquisition, produces a
fresh canonical verdict, and the operator runs offline compare from protected `main`. Any head change
invalidates the verdict, page review, and exact-head provenance and requires the established repeat
flow.

## 8. Negative test matrix for the future implementation

Every refusal below asserts: no trusted read, no ready publication, no extraction/install,
materialization, sync or snapshot callback, and no external lookup.

| Family | Required controls |
|---|---|
| Authority | unsigned/self-asserted bundle; wrong/untrusted issuer, audience, nonce, purpose or run; nonterminal/failed/revoked receipt; valid bytes delivered outside the authenticated Egress channel; replay under another request |
| Identity | wrong/missing/duplicate request or run; wrong protected base; pre-head evidence relabelled with a later head; wrong seed commit, seed blob, seed SHA-256 or head; contradictory repeated field |
| Anti-mixing | each pairwise author/rederive swap; metadata, OSV, live, pnpm CLI/dependency archive or one repository slot from another valid run; same valid evidence under a different purpose/base/head transition |
| Five Git repositories | wrong repository slot or commit; non-commit tip; copied commit/root/subtree/blob ID with distinct same-length foreign bytes; collision alarm; object-format mismatch; malformed/excessive parents; parentful positive control; each selected-closure level missing; extra object; invalid or unexpected mode/type; producer shallow/metadata; alternates/promisor/replacement/graft dependency; external-only object; local-history traversal beyond the reviewed bound |
| Package archives | wrong pnpm version, SHA-512 or CLI bytes; expected-set derivation mismatch; missing/extra/duplicate/crossed package archive; wrong name/version/integrity/lock digest; implicit cache/store or network fallback; truncated/oversized archive; path escape, duplicate path, special file, link or extraction-limit violation |
| Freshness | stale/future resolution metadata; publish time after cutoff or site commit date; stale/partial/mixed OSV batch; MAL hit; stale/missing/non-200/mixed live evidence; clock rollback |
| Scratch/custody | producer path or repository metadata; unauthenticated/reused/unknown/revoked transfer reference; non-private scratch; symlinked destination; injected config, shallow state, hooks, credentials or proxy environment |
| Ordering | one test per sensitive boundary proving authority, identity, current base/head/transition and freshness are rechecked first; post-verification mutation before trusted read; existing post-box comparator retains the verified baseline and rejects changed bytes |
| Recovery | refused evidence cannot be supplemented or replayed; cleanup cannot escape scratch; changed head/base/seed/purpose requires a new acquisition; transient retry obeys the eventually reviewed representation, authority, freshness and lifecycle rule |

Positive controls include authenticated independent handovers with complete evidence for all five
repository slots, exact pnpm CLI bytes and the complete reviewed dependency-archive set, complete
fresh metadata/OSV/live classes, ordered acceptance and boundary rechecks before trusted reads,
author output generation, a separate re-derivation acquisition, and exact-head offline compare. Each
positive control has a one-field or one-body negative twin so another rule cannot accidentally
satisfy the case.

## 9. Gate 1 exit and later Gate 2 evidence

Before implementation, resolve the open choices above in pseudocode, review this packet together
with the proposed R3 fixtures if they have landed, and obtain both security and general reviews under
the repository's implementation gates. Gate 1 must name the exact consumer API, limits, freshness
windows, clock, authenticated handover and retry/replay lifecycle, package-archive manifest, and
error semantics without transferring acquisition ownership from Egress.

Gate 2 requires the exact implementation commit, regression tests that fail against its parent,
the complete negative matrix, offline tests, applicable real-Podman checks, and exact-head review.
Hosted acquisition, publication, merge, or operator authorization is outside this draft.
