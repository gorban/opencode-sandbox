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

The consumer accepts two terminal, authenticated Egress handovers per declared purpose. Phase 1
contains inert GitHub resolution evidence and the five selected Git object closures. Wave 0 verifies
that evidence offline, reads only its own private verified Git store, and derives a closed Phase 2
request from the selected source trees. Phase 2 contains only the requested registry metadata,
pnpm/dependency archives, OSV responses, and purpose-permitted live-port responses. Egress validates
the manifest's canonical syntax, origin/path allowlists, bounds and required digests without parsing
untrusted lock YAML or Svelte Markdown. Each phase has its own nonce, run and terminal receipt;
Phase 2 is cryptographically back-bound to Phase 1 and the same outer identity tuple. Both terminal
receipts attest verified relay/control/netns teardown and retirement of the single-use object write
lease before Wave 0 accepts their authority. Acquisition
uses the confined Egress path; consumer verification, frozen install from the complete verified
archive set, docs sync and final comparison run without network. Acceptance is not an endorsement of upstream content and does not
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
- the acquisition-class freshness windows and trusted clock source for both phases;
- the exact mapping between the handover and current `svelte_docs.py` inputs;
- the runner and orchestration entry point, including how author and re-derivation sessions receive
  independently acquired evidence.

## 2. One outer identity, two bound evidence sets

Before any trusted Git read, authenticate Phase 1. Before extraction, install or any later callback,
authenticate Phase 2 and compare its back-binding to Phase 1. Both checks bind all of the following:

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
6. the selected Svelte site commit, four package-derived source commits, `sv_version`,
   `refresh_node`, exact pnpm version and tarball SHA-512, review date, applicable cooldown-exception
   decision and its protected-base rule. Canonical source-resolution/input digests are derived only
   after Phase 1 verification and committed in the Phase 2 manifest and handover;
7. Phase 1 request nonce, run ID and evidence digest; Phase 2 request nonce, run ID, evidence digest
   and canonical request-manifest SHA-256, with its authenticated back-binding to the Phase 1 run,
   digest and identical outer identity tuple. Each phase has separate terminal authorization and
   completed teardown/lease retirement evidence outside the bundle.

The outer fields are one identity tuple, and Phase 2 back-binds its derived fields to that tuple and
Phase 1's exact run and evidence digest. A valid field from another request, run, seed lock,
repository slot, acquisition time, or purpose must not repair or complete the tuple. Repeated fields
must be byte-for-byte identical after strict parsing; there is no precedence rule that selects one
copy. Unknown, missing, duplicated, non-canonical, or contradictory identity data fails closed.

## 3. Five-repository Git-object custody

Phase 1 acquires only from the closed `api.github.com:443` and `github.com:443` allowlists, fixed
to the five repository slots. It returns canonical bounded resolution responses and inert Git
objects under a terminal authenticated receipt. Wave 0 checks that receipt and verifies the raw
object graph before creating a trusted Git store or reading a source file.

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
cycles or resource-limit excesses, and an object supplied under another slot. Raw tree parsing also
rejects duplicate names, out-of-order entries under Git's canonical tree ordering, noncanonical
octal modes (including leading-zero aliases), and empty, `.`, `..`, `.git`, NUL or separator-bearing
entry names. A `120000` entry requires its referenced symlink-target blob in the exact closure;
materialization writes that target text as a regular file and never creates a symlink. A `160000`
gitlink is never dereferenced or fetched: its commit OID is explicitly outside the local object
closure and the entry is skipped by the current docs materializer. Policy must decide whether to
reject gitlinks entirely; it may never use the absent commit as a reason for external lookup.

Acceptance must not consult a network, producer shallow boundary, alternates, promisor remote,
partial-clone filter, replacement ref, graft, producer object database, or implicit host object
store. Missing evidence is a refusal, not a lookup trigger. A producer `.git/shallow` file or other
repository metadata is neither imported nor used to excuse missing selected closure. If a trusted
Git reader is used after verification, it sees only a clean, consumer-controlled store containing
the verified closure and consumer-controlled metadata. The current `svelte_docs.py:materialize()`
uses `0755` directories and `0644` files; implementation must tighten those to private `0700`
directories and `0600` files inside a new consumer-owned `0700` scratch root before Gate 1 exit.
The external R3 inert A/B graph proposes
copied-ID, missing-closure, cross-repository, producer-metadata, external-lookup, and post-box
comparator controls; it neither proves coverage nor chooses the production representation.

## 4. Package-archive closure and other non-Git evidence

The consumer verifies the exact pnpm CLI tarball bytes against the identity tuple before extraction
and applies reviewed archive bounds and path rules. The install also needs every package archive in
the reviewed svelte.dev `pnpm-lock.yaml`; verifying only the pnpm CLI tarball leaves a networked
dependency-fetch gap.

After Phase 1 verification, Wave 0 alone parses the selected pristine svelte.dev tree. It runs
`refuse_svelte_dev_tree` and a new strict pnpm lockfile v9 parser over the complete
`pnpm-lock.yaml`, including `resolution` integrity/locator data, importers, snapshots and the
pinned Linux x86_64 platform's optional `os`/`cpu`/`libc` selectors. The current
`parse_pnpm_lock_packages` skips the indented resolution data and is insufficient; it must be
replaced or supplemented by the reviewed strict parser. Reject aliases/flow forms, custom
`tarball:`, `git:`, `directory:` or other external/non-registry locators, malformed integrity,
ambiguous name/version pairs and contradictory platform reachability. The only non-registry
exception is a normalized internal `workspace:` or `link:` importer target proven to remain in the
verified svelte.dev tree as regular tracked content: no absolute path, `..` escape, symlink,
gitlink, missing target or recursive/ambiguous workspace edge. Such bytes come from the verified
Git closure and require no registry archive; they are excluded from the Phase 2 tarball set while
retained in the complete graph and inventory comparison. Test the exact selected pinned lock for
these forms before Gate 1 exit; do not assume either that they exist or that they are absent.
No lock YAML or Svelte Markdown parser belongs in Egress.

Wave 0 emits one canonical bounded Phase 2 request manifest, bound to the Phase 1 run/digest and
the same outer tuple, with fresh Phase 2 nonce and SHA-256. It names exact publish-time package
queries (four source packages, pnpm CLI, and every unique lock package), the pnpm CLI and complete
lock dependency tarball URLs and required SHA-512 values, exact sorted OSV `(name, version)` inputs
in `1..500`-item `/v1/querybatch` chunks, and for
`author-refresh` only the sections and `opt2`-derived `llms.txt` live URLs. Egress checks only
closed canonical encoding, allowed HTTPS origins/path grammar, counts/sizes and required digests,
then acquires exactly the manifest set under `registry.npmjs.org:443` and `api.osv.dev:443`, plus
`svelte.dev:443` only for author refresh. No redirect, fallback, extra origin or producer-side
lock/docs parser is allowed. The single narrow exception is bounded Egress OSV envelope parsing:
for each manifest pair, Egress may extract only a strict JSON `next_page_token` from the
`/v1/querybatch` result or a subsequent `/v1/query` page and construct a follow-up `POST
https://api.osv.dev/v1/query` body with the immutable manifest ecosystem `npm`, package name,
version and that exact token. It never takes an origin, package identity or `MAL-` decision from
an OSV response. The same Phase 2 run records every raw ordered batch/continuation request and
response; a terminal receipt is issued only after every chain ends without a token. Wave 0
independently checks exact batch lengths, per-pair token linkage and identity, zero duplicate/cyclic
tokens, complete terminal chains, strict vulnerability schemas and `mal == 'none'` across every
page. A `MAL-` advisory on page two is terminal even when page one is clean.

The proposed hard bounds are `<=16` continuation pages per package, `<=256` continuation calls per
Phase 2 run, `<=4096` printable-ASCII bytes per nonempty token, `<=16 MiB` per batch response,
`<=8 MiB` per continuation response, `<=64 MiB` total raw OSV response bytes and a monotonic
Phase 2 deadline. HTTP `200` and identity encoding are required; reject redirects, duplicate JSON
keys, nonfinite numbers, excessive nesting, conflicting response framing, chunk extensions and
trailers. Reaching any cap, seeing a non-null token on the final allowed page, or receiving a
malformed/extra/reordered response refuses Phase 2 with no partial handover. Paired Gate 1 must
freeze exact limits and token alphabet before implementation. Its terminal authenticated Phase 2 receipt binds both phase identities,
request-manifest SHA-256 and archive-set digest. Wave 0 independently re-derives the expected set
from the same verified lock/tree and refuses any missing, extra, duplicate, crossed
name/version, contradictory locator, integrity mismatch, or archive bytes under another package
identity. Package archives cannot be filled from a local pnpm cache, implicit store, network, or a
different evidence set.

Only after both phases' complete closure is verified may the consumer make a private, immutable
install input. The current `box.py` `refresh-install` step is relay-networked and lacks an offline
store slot. Paired Gate 1 must replace its `egress_step`, `EGRESS_SOCK_SLOT` and
`EGRESS_SHIM_SLOT` use with a strict `--network=none`, scripts-disabled `pnpm install
--frozen-lockfile --offline` step, add a read-only immutable archive/store mount, and retire
`refresh-install` from `egress.py:DASHBOARD_ALLOWLISTS`. Paired Gate 1 must also prove the exact
pnpm 11.5.3 verified-tarball-to-offline-store ingestion mechanism (or audited in-box networkless
equivalent) without executing package code during preparation; raw `.tgz` files alone are not an
installable pnpm store. Extraction
alone authorizes no execution. Installed-tree inventory verification and the inventory-bound confined
signature audit in the walkthrough still precede docs tooling or sync execution.

Evidence is classified before acceptance. Exact windows remain open for Gate 1 review.

| Class | Examples | Minimum binding and reuse rule |
|---|---|---|
| Immutable bytes | Git objects, seed-lock bytes, pnpm CLI tarball and dependency archives | Reusable only under the same cryptographic identity, repository/package/seed slot, complete reviewed lock closure, and reviewed bounds. Reuse never supplies missing freshness evidence. |
| Resolution metadata | tag-ref and annotated-tag answers, package publish times, site signature/date/ancestry, pnpm metadata | Bound to the request/run and acquisition instant. Must satisfy the reviewed maximum age and the existing cooldown/order rules. |
| Vulnerability evidence | complete OSV batch and bounded continuation chains for exact pnpm-lock name/version pairs | Fresh for the declared run under a separately reviewed maximum age; partial, reordered, cyclic, truncated or mixed batches/pages fail. Wave 0 independently recomputes the full chain and `mal` must be `none` on every page. |
| Live-port evidence | status and body for experimental sections and every derived `llms.txt` slug, including `ai` before output filtering | Fresh for the declared author run only. `independent-rederive` excludes `svelte.dev` and runs `offline_port_check()` on its own verified tree; missing/non-200 author evidence fails acquisition, while content drift keeps existing advisory semantics unless separately changed and reviewed. |
| Derived evidence | source-resolution digest, inputs digest, inventory, signature audit, manifest/report and verdict | Recomputed from the accepted tuple and bound to purpose, run and exact head. It cannot be transplanted between author and re-derivation sessions. |

Clock rollback, future timestamps, evidence acquired outside its reviewed window, or a protected base
or Step 2B head change invalidates the affected run. A stable content hash does not extend metadata,
OSV, live, hosted, or human-review freshness. Author refresh uses its reviewed date/cooldown window;
independent re-derivation uses `window=False` under the protected rule and its own fresh registry
and OSV responses. A cooldown exception, if applicable, is bound to the protected-base rule and
both phase receipts; it cannot be inferred from the producer's self-assertion.

Recheck the relevant phase's authenticated terminal disposition, nonces/purpose, exact protected
base, exact head or declared pre-head transition, seed-lock binding, phase back-binding and every
time-sensitive class already acquired immediately before each sensitive boundary: Phase 1 before
trusted Git entry; both phases before archive extraction, frozen install, materialization and
inventory/signature audit, docs sync, ready-evidence publication, author snapshot output,
independent verdict creation, and final offline compare. Recheck the actual protected tip and exact
head again immediately before merge or release under the existing walkthrough. Any movement or
expiry stops before that boundary and requires the applicable new request/acquisition rather than
success-based fallback.

## 5. Independent acquisitions and anti-mixing

The author refresh and independent re-derivation are separate pairs of Phase 1 and Phase 2
acquisitions. They use different request identities, phase nonces, producer runs, authenticated
terminal handovers, private scratch roots, pnpm stores, archive sets, evidence-set digests, and
consumer receipts. The second session must not
consume the author's accepted transfer/reference, verified object store, package archives,
metadata/OSV/live answers, inventory, or derived output. Equality is learned
only through the existing canonical verdict and offline exact-head `compare` flow, with the verdict
SHA-256 read independently from the second session.

The consumer refuses any mixture of evidence sets even when all individual signatures or hashes are
valid. This includes Phase 2 evidence not back-bound to its Phase 1 run, author Git objects plus
re-derivation metadata, one run's pnpm tarball plus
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

Before a trusted Git reader enters the consumer-owned verified store, Phase 1 authentication,
identity, freshness, raw five-repository closure and GitHub resolution completeness must pass. The
only permitted inter-phase callbacks are that bounded Git read, `refuse_svelte_dev_tree`, strict
lock/docs parsing, and canonical Phase 2 manifest derivation. Before archive extraction, install,
ready publication, materialization, inventory/signature audit, docs sync, snapshot output or
comparison, Phase 2 authentication, exact back-binding, freshness, pnpm CLI and dependency-archive
closure, registry/OSV and purpose-permitted live completeness must also pass. Neither phase allows
network or external-object fallback from the consumer.

On Phase 1 refusal, assert zero trusted reads and all downstream callbacks. On Phase 2 refusal,
assert zero extraction/install, ready publication and later callbacks, while permitting only the
already verified inter-phase reads and derivation. On either refusal, assert zero external lookup.
Cleanup may remove only the
consumer-created scratch root identified by the current accepted/failed attempt; it must not follow
producer paths or unverified links.

## 7. Recovery

Refusal is terminal for that attempted phase handover. Preserve a bounded, non-secret receipt naming
the failed phase/class and exact request/run identity, destroy the private scratch safely, and
request a completely new paired acquisition. Do not patch, supplement, retry, or refresh an evidence
set in place. A head,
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

Every Phase 1 refusal below asserts no trusted read or downstream callback. A Phase 2 refusal may
follow the verified bounded inter-phase Git read and request derivation, but asserts no ready
publication, extraction/install, materialization, sync or snapshot callback. Both assert no
external lookup from the consumer.

| Family | Required controls |
|---|---|
| Authority | unsigned/self-asserted Phase 1 or 2 bundle; wrong/untrusted issuer, audience, phase nonce, purpose or run; nonterminal/failed/revoked receipt; missing verified teardown or live object write lease; valid bytes outside authenticated Egress channel; replay under another request |
| Identity | wrong/missing/duplicate phase request or run; wrong protected base; pre-head evidence relabelled with later head; wrong seed commit/blob/SHA-256, `sv_version` or `refresh_node`; wrong Phase 1 run/digest in Phase 2, Phase 2 manifest SHA-256 or nonce; contradictory repeated field |
| Anti-mixing | each pairwise author/rederive or Phase 1/2 swap; metadata, OSV, live, pnpm CLI/dependency archive or one repository slot from another valid run; same valid evidence under a different purpose/base/head transition |
| Five Git repositories | wrong repository slot or commit; non-commit tip; copied commit/root/subtree/blob ID with distinct same-length foreign bytes; collision alarm; object-format mismatch; malformed/excessive parents; parentful positive control; each selected-closure level missing; extra object; duplicate/noncanonically sorted raw tree entries, noncanonical octal mode, `.`, `..`, `.git`, NUL or separator name; `120000` target blob missing or symlink materialized; `160000` dereference/external lookup; producer shallow/metadata; alternates/promisor/replacement/graft dependency; external-only object; local-history traversal beyond reviewed bound |
| Package archives | strict v9 lock resolution integrity, locator and optional-platform controls; internal `workspace:`/`link:` positive under verified regular tree and negative for escape, symlink, gitlink, missing/recursive/ambiguous target; wrong pnpm version, SHA-512 or CLI bytes; expected-set derivation mismatch; missing/extra/duplicate/crossed package archive; wrong name/version/integrity/lock digest; implicit cache/store or network fallback; offline store missing/incomplete or package code executed during preparation; truncated/oversized archive; path escape, duplicate path, special file, link or extraction-limit violation |
| Freshness | stale/future resolution metadata; publish time after cutoff or site commit date; stale/partial/mixed OSV batch or continuation; `MAL-` only on page two; repeated/cyclic/empty/non-string/oversized/control-token, crossed package token, truncated or extra page, page/byte/deadline cap, malformed JSON or HTTP framing; stale/missing/non-200/mixed live evidence; clock rollback |
| Scratch/custody | producer path or repository metadata; unauthenticated/reused/unknown/revoked transfer reference; non-private `0700` scratch or non-private materialized files; symlinked destination; injected config, shallow state, hooks, credentials or proxy environment |
| Ordering | one test per sensitive boundary proving correct phase authority, identity, current base/head/transition and freshness are rechecked first; Phase 1 refusal has zero trusted reads; Phase 2 refusal permits only verified inter-phase read/derivation; post-verification mutation before trusted read; existing post-box comparator retains verified baseline and rejects changed bytes |
| Recovery | refused evidence cannot be supplemented or replayed; cleanup cannot escape scratch; changed head/base/seed/purpose requires a new acquisition; transient retry obeys the eventually reviewed representation, authority, freshness and lifecycle rule |

Positive controls include authenticated independent Phase 1/Phase 2 pairs with complete evidence for all five
repository slots, exact pnpm CLI bytes and the complete reviewed dependency-archive set, complete
fresh metadata/OSV and author-only live classes, ordered acceptance and boundary rechecks before trusted reads,
author output generation, a separate re-derivation acquisition, and exact-head offline compare. Each
positive control has a one-field or one-body negative twin so another rule cannot accidentally
satisfy the case.

## 9. Gate 1 exit and later Gate 2 evidence

Before implementation, resolve the open choices above in pseudocode, review this packet together
with the proposed R3 fixtures if they have landed, and obtain both security and general reviews under
the repository's implementation gates. Gate 1 must name the exact consumer API, limits, freshness
windows, clock, both authenticated handovers and retry/replay lifecycle, package-archive manifest,
strict v9 lock parser, bounded OSV continuation envelope and its exact limits, offline pnpm store ingestion, `box.py`/`egress.py` removal of networked
`refresh-install`, and error semantics without transferring acquisition ownership from Egress.
The strict parser design must demonstrate the exact selected lock's internal workspace-link forms
and their verified-tree closure, with no network archive for internal links.
The external R3 fixture sheet must be reviewed and linked as a repo-local file before Gate 1 exit,
or explicitly removed if superseded; its current external SHA is provenance only.

Gate 2 requires the exact implementation commit, regression tests that fail against its parent,
the complete negative matrix, offline tests, applicable real-Podman checks, and exact-head review.
Hosted acquisition, publication, merge, or operator authorization is outside this draft.
