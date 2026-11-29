# I4f Claude placement · Gate 1 amendment for named instances

Parents [I4f](../../../prd_i4f.md#named-claude-picker-qualification) and
[I4fa](../../../prd_i4fa.md). Related [I4b](../../../prd_i4b.md) and
[I3a](../../../prd_i3a.md). Proposed for security and general review. The fixture seams
were verified at main `3d3530eb51cb54c7b93cd585ce514a8d4f0bdb28`, tree
`ecc61d8982350a04201f9aa50a794d767af8d42d`.

## Next independently testable slice

Run bare `oc-sandbox` through the existing source-projected Full picker fixture with
two named synthetic Claude subscription instances and the existing synthetic OpenAI
sibling. Show each row in stock v2.3.0 and match the selected composer and refusal audit
to its exact scoped instance. Confirm the worker can read its job data while the worker
and all relays are denied the private host sentinel. Every route has a local refusal
handler and no upstream connection or authority. Start with Full, where the reviewed
#127 boundary and stock interactions already exist. Keep the current #127 Claude/OpenAI
search and refusal checks as the cross-kind control.

Here a named instance means a declared provider instance such as `claude/work`.
A selected profile set means a trusted `[launch].profile_set` and its separate
declaration. The latter currently refuses before provider resolution. The synthetic
picker slice uses explicit existing launch defaults in the private fixture config.
It does not add a public option, treat a saved picker row as approval, enroll a login,
or claim the selected-set or live milestone.

## Evidence and limits

- #138 merged the original live-route Gate 1 at `dda52f7be5bfbe0d42bae004f264599f52b19b18`.
  The walkthrough is byte-identical on the pinned main. The retained AGY decision is
  exact-head CLEARED. It approves the design and leaves the managed placement and
  separate attended steps open. A separately identified named verdict on this exact
  revision has not been verified in the available local receipts.
- #127 adds the synthetic ordinary Full composition with one Claude instance and one
  OpenAI instance. Its walkthrough records a stock loopback result and keeps the
  disposable public-launch acceptance open. Present main's projection still accepts
  the full pinned archive with its two exact seams, emits 70 projected files, and
  leaves the launcher bytes intact. This preflight does not exercise Podman or stock.
- #100 and #135 cover synthetic holder custody and retirement in separate proofs.
  #157 covers owner activation, durable claim and usage, refusal and a fake peer.
  #165 covers delivery after durable settlement on the original worker TCP socket
  through its local fixture; #166 fixes memfd portability. These admissions have no
  composition with the stock public launcher. The ordinary registry still declares
  Claude unqualified and the shell refuses explicit `--provider claude[/LABEL]`.
- #168 is the separate namespaced no-forward stock measurement for GPT and Gemini. This
  amendment owns only the existing Claude picker fixture path. A PTY observation is
  test evidence about honest stock, without becoming a launch or dispatch credential.

## Independent cases

Create three separately cloned, no-mount, SELinux-enforcing guest baselines from the same
sealed stock image. Give each clone a fresh dedicated fixture home, rootless engine state,
workspace, persistent OpenCode state, source projection, and audit directory. An exact
prerecorded devbox ID is the sole permitted existing container, when devbox shares the
fixture engine. Require empty fixture pod, managed volume and secret inventories before
starting. A relaunch in the same clone or deletion of selected client state is insufficient.

| Case | Configured and observed initial composer | Exact row actively selected | Expected local refusal |
| --- | --- | --- | --- |
| `claude-work` | `claude--personal/opal-v2` | `claude--work/opal-v2` | `claude--work` |
| `claude-personal` | `claude--work/opal-v2` | `claude--personal/opal-v2` | `claude--personal` |
| `openai-personal` | `claude--personal/opal-v2` | `openai--personal/opal-v2` | `openai--personal` |

The OpenAI case is a positive control for observed refusal and correct slot attribution.
Each case must visibly transition from its preselected composer to a different target,
then submit exactly once. Mere default display does not qualify the personal case.
Freeze two exact synthetic config variants differing only in the Claude default.
The scratch preflight validates these initial candidate byte and managed-config digests.

| Config default | Archive-independent TOML SHA-256 | Managed config digest |
| --- | --- | --- |
| `claude/personal` | `b3befe4fd23b851e707011da24021a21b3b801a8b9f6886fbcde508cfc5782dc` | `11275694347c10b80419ae84cb14c1bcaa76d718a2c2cd32372c09a6929e204e` |
| `claude/work` | `ec137b1e43ba13eddb764d51df0299ef121fd2dc64eac2220aba8cd1034a1e14` | `b344ec9e7e1e0384e48328f9bde62ff84a26d9d2331a610bb2827d16109dbcf9` |

The controller binds one expected variant to each case before launch, and the projected
fixture still accepts only the reviewed config digests from its dedicated identity and
exact path. Match the loaded digest and initial confirmation to that case's prebound
digest and default. A config digest shared by two cases does not identify either run.

The outside guest controller assigns a fresh run ID and binds the case, unique guest
clone provenance and boot identity, run ID, exact config/archive/stock digests and
baseline inventories before launch. Preserve that case envelope with the captured PTY,
observed slot/worker/pod IDs, full refusal audit and post-exit cleanup receipts. Use
new case directories created exclusively in each fresh clone and one evidence bundle
per case. Reconcile in-guest paths and records to the original case envelope. Reject a
missing or crossed link, reused run/guest identity, stale file, duplicate or absent case,
or any mismatch rather than combining fragments from different trials. Missing or
incomplete evidence fails a case. Stop or discard a failed clone, retain its artifacts,
and retry only under a fresh clone and run ID. Verify the dedicated controller's cleanup
and stopped/discarded state for every trial before counting it as passed.

## Fixture flow

```text
pin source archive and stock executable/image in the clean enforcing guest
require dedicated fixture identity, exact projected source and scratch config digest
ensure no provider egress, native child, real credential, or owner send authority
verify case-bound Claude default through existing foreground confirmation
verify exact worker, three relays, local slot IDs and denied sentinel access
record stock startup, empty /connect dialog, all scoped rows and exact label searches
observe the exact selected route on the composer, distinct from its initial route
submit one approved synthetic test string on the case target
accept only the expected fixed local refusal on that target and scoped audit
exit normally and require per-slot audit completion and exact owned roles retired
on mismatch, timeout, owner loss or uncertain retirement, fail the run and retain evidence
```

Use `claude/personal`, `claude/work` and `openai/personal` with the fixture's same
`opal-v2` model slug and base display name. The three complete labels include
`kind/label`. At the pinned 155 × 46 viewport, delimit the stock Full picker by its
unique header, input, panel boundaries and recognized footer or border. Collect every
result row in the bounded panel before mapping labels to the frozen catalog. Preserve
multiplicity, reject unknown or clipped rows, and never prefilter by expected label or
coerce results to a set. Require a complete unscrolled three-row view with each expected
label exactly once for both the unfiltered view and the shared-model search. Require
exactly one row for each qualified-label search, and require that it is the case's
requested row when selecting. Abort on an unreadable viewport, absent bounds, evidence
of scrolling or multiple current markers. The query, composer and text outside the
panel cannot count as rows. Match both the full model label and the provider name
computed by the pinned catalog. For example, the model row `Opal v2 - claude/work`
has composer provider `Claude Subscription (work)`. Shared model text alone cannot
verify a selection. Raw PTY evidence is an observation of honest stock.

Audit startup and browsing before submitting. Separate the exact ordinary and title
records on the target, and require zero accepted Responses requests on both siblings,
with all three durable completion records after retirement. Leave the audit claim at
the existing parser and authorization boundary. Every closed adapter has no upstream
send path. Keep local request counts separate from the guest egress restriction.
Additional traffic or an ambiguous display fails the case.

The adapter registry is keyed by provider kind. Give the existing Claude fixture
adapter two preflights using the superclass's label-keyed map. Derive each audit
scope and completion record from the exact `preflight.spec.scoped_id` in the
slot context. Keep counters and audit failures slot-local. An aggregate adapter
counter would misattribute counts or poison the wrong sibling. Preserve the fixed
refusal handler before a prepared lease can become active. Admit only the two frozen
managed config digests in the fixture adapter. The driver must separately bind the
case's expected digest, initial row and confirmation. Retain the existing durable
audit retirement checks. Absence of a record alone remains insufficient evidence.

## Exact placement and teardown

Resolve bare launch's pod `oc` to its full ID. Verify name, `oc.sandbox=1`,
`oc.instance=default`, and the fresh `oc.launch` marker. Bind the new full pod ID
and marker digest to this case's previously empty pod inventory when the stock
worker first becomes visible. Read the pod member list by full container ID. Verify the same pod ID in the worker and relay
inspections and that their exact inspected IDs occur once each in the pod member list.
Require the worker to be `oc-agent`, running, with `oc.sandbox=1`,
`oc.instance=default`, `oc.provider=multi` and `oc.ui_mode=full`. For each running
relay require `oc.sandbox=1`, `oc.instance=default`, `oc.role=provider-relay`, and the
exact name, slot label, and provider label in this table. The provider label is the
qualified instance name, while the broker audit uses the scoped ID.

| Container name | `oc.provider-slot` | `oc.provider` | Broker audit scope |
| --- | --- | --- | --- |
| `oc-relay-0` | `0` | `claude/personal` | `claude--personal` |
| `oc-relay-1` | `1` | `claude/work` | `claude--work` |
| `oc-relay-2` | `2` | `openai/personal` | `openai--personal` |

This mapping follows the pinned sorted provider/label plan and is independent of the
case's default and targeted row. Reject aliased IDs, wrong pod or instance, mismatched
scope or slot, duplicate members or an extra provider-relay member. A name match
alone is inadequate. Resolve the known pod infra and expected Chromium sidecar through
the existing guest controls. Treat unexpected memberships as a failed case, not as
cleanup authority. Pin stock version and images from inspection before using evidence.

Positively read the case-specific private sentinel on the guest host before verifying
worker and relay denial. Independently read a distinct known job file in the worker.
Reject provider credential access through mounts, inherited environment or known
credential paths. Keep account/source trust and stock native Claude denial from the
existing driver. On failure preserve evidence and leave cleanup to the outside guest
controller. After normal exit require verified retirement of the exact running worker
and three relay IDs and reconcile the permitted retained pod/sidecars and volumes with
the case baseline and outer clone cleanup receipt. On main after #170, a fresh managed
launch must leave the unused legacy `oc-home` volume absent. The source projection is
limited to the existing two seams. If either drifts, stop and review the new seam.

## File ownership and checks

- `tests/claude_picker_fixture.py` for the additional synthetic preflight and
  slot-local refusal audit.
- `tests/claude_picker_guest.py` for the generalized stock drives and exact resource
  checks.
- `tests/test_claude_picker_fixture.py` for the projection controls, initial row,
  three exact scoped entries, audit isolation, and no-forward and retirement controls.
  Add unknown, clipped, duplicate and missing picker-row cases, including text outside
  the panel. Add wrong pod, crossed provider/slot, duplicate relay and extra member
  controls. Reject a reused case baseline, case-bound evidence from another run, and
  the personal case that retains the initial composer.
- `docs/prds/spikes/i4f/claude-picker/WALKTHROUGH.md` for the approved design and
  later exact evidence receipt. The production registry, shared launch/config
  writer and attach, provider-approved transport, shared tests, and final Human review
  remain under their current owners.

After both Gate 1 reviews, first run the existing picker qualification on the exact
reviewed main if the sealed guest is available. A passing baseline isolates any new
placement failure from source or guest drift. The candidate runs the focused fixture
suite and required repository gates before review. In the sealed enforcing guest,
record source/archive, stock binary and image digests, closed egress evidence, PTY
captures, slot audit, identity and teardown receipts. Reuse the pinned guest runbook.
The Gate 1 preflight exercised the pinned fixture projection and config variants in
review scratch. The implementation will add the named-row and per-case controls to
`tests/test_claude_picker_fixture.py`, where they can run from a checkout.

## Separate prerequisites for ordinary selected-set or live placement

Selected sets need the I4fa protected workstation publication and pre-admission
contract. In `session_admission._plan_admitted_launch`, the managed loader
recognizes and rejects a selected set before adapter resolution and confirmation.
The eventual coordinated change needs a single protected snapshot binding exact
config bytes and revision, selected set and declaration digest, enabled instance
and exact model allowlists, and qualified placement with current standing approval.
Resolve this before setup and slot creation. Missing, stale, ambiguous or revoked
authority must refuse before route activation. Recheck final readback before attach
and physical dispatch through the existing fences. The synthetic fixture is not an
alternative authority or an argument for a fallthrough to legacy defaults.

In parallel, the Claude-owned live prerequisite remains workstation holder
qualification under #138. Existing offline evidence leaves executable-transition
and crash-policy custody, native first-party status and account identity, exact
subscription-only entitlement, enforceable request and billing bounds, and
request-correlated usage open. A seat in the picker cannot close any live gate.
The separately approved orchestrator canary precedes live managed placement. Full
qualification does not cover Mini, and no raw native frames or diagnostics belong
on the worker-facing response.
