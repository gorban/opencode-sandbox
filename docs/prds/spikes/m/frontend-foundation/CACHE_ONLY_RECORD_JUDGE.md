# Gate 1: protected-main cache-only generator-record judge

Status: design walkthrough only. This does not implement or enrol the judge. It is a focused
companion to the [Wave 0 walkthrough](WALKTHROUGH.md) and the
[Step 2A prerequisites](../../../prd_m.md#wave-0-egress-relay).

This copy was composed against exact protected main
`adcc0c13ab18d797898e52fe2d4d7c8784ec76f9`, the merge of PR #367 head
`a389bcd0838d5c07d19f4a50678094fe2c6a63fa`. Those identifiers are documentation-composition
inputs, not review, implementation, or operational qualification claims.

## Decision

Add a `cache-record` command to the protected-main copy of `tools/dashboard/gate.py` and run it
inside the existing `dashboard-trusted` required job over the data-only test merge. The ordinary
pull-request workflow must remain an advisory mirror for early feedback; only the
`pull_request_target` job running protected main's code can contribute authoritative evidence.

The judge reads both the protected base and the merge-result trees. This resolves the activation
choice without trusting a branch name, PR text, or a file supplied by the pull request:

- pre-seed base + pre-seed result: pass as not yet applicable;
- pre-seed base + any non-pre-seed result: require the exact cache-only generator record;
- non-pre-seed base: always require the exact cache-only record in the result, so deletion or a
  downgrade cannot restore the exemption.

"Pre-seed" is the existing `gate.py` definition: no generator records, package manifest, lock or
review stamp, and only lane-owned regular `100644` files below `apps/dashboard/`. An empty app tree
is also pre-seed. Every other shape is seeded or invalid and therefore must pass the strict check.

The accepted record is the complete canonical `GENERATOR.md` that protected main's reviewed
generator would write using protected-base `toolchain.NODE_VERSION` and `generate.NODE_LTS`, read
as plain literals from protected-base source by the existing strict constant-reader pattern, with
this exact command in its fenced command block:

```text
/usr/bin/python3 -I -B tools/dashboard/generate.py run --cache-only
```

The legacy canonical record, an edited approximation, a record containing both commands, or any
extra text fails. The canonical `GENERATOR.manifest` header must name those same protected-base
Node and LTS values; a self-consistent alternate Node/LTS pair from the PR still fails. The
implementation keeps a small protected-base canonical renderer beside the judge, as `gate.py`
already does for generator manifest constants, and drift tests bind the renderer and manifest
expectations to both protected constants. It must not import or execute `generate.py` from the tree
under judgment.

## Normal path pseudocode

```text
trusted workflow on pull_request_target:
    assert checkout HEAD == MAIN_SHA supplied by the event
    fetch pull/PR_NUMBER/head without tags or submodules
    assert FETCH_HEAD == PR_HEAD_SHA supplied by the event
    print exactly one "judged pr_head=<PR_HEAD_SHA> base=<MAIN_SHA>" receipt

    MERGE_TREE = git merge-tree(MAIN_SHA, PR_HEAD_SHA)       # conflict is terminal
    MERGE_SHA = git commit-tree(MERGE_TREE,
                                parents=[MAIN_SHA, PR_HEAD_SHA])

    run protected-main gate.py cache-record
        --base-rev MAIN_SHA --rev MERGE_SHA

cache_record(base_tree, result_tree):
    base_state = classify_with_existing_pre_seed_predicate(base_tree)
    result_state = classify_with_existing_pre_seed_predicate(result_tree)

    if base_state == PRE_SEED and result_state == PRE_SEED:
        report NOTICE "cache record not applicable before the seed"
        pass

    if base_state != PRE_SEED and result_state == PRE_SEED:
        fail "a seeded protected base cannot return to pre-seed state"
        return

    manifest_entry = result_tree.get("apps/dashboard/GENERATOR.manifest")
    record_entry = result_tree.get("apps/dashboard/GENERATOR.md")
    require both entries to be regular non-executable blobs (mode 100644)
    read both with existing bounded Tree reads
    require strict UTF-8 and LF/canonical manifest structure
    expected_node = protected-base toolchain.NODE_VERSION
    expected_lts = protected-base generate.NODE_LTS
    require manifest Node/LTS header == (expected_node, expected_lts)
    expected = protected_base_cache_record(expected_node, expected_lts)
    require GENERATOR.md bytes == expected bytes
    report OK only when every requirement holds
```

The new command is base-aware, so `--base-rev` is mandatory. Rollout uses two reviewed PRs so the
existing `workflow-pin` cannot be changed in the same step that first depends on its new shape:

1. Land the command, tests, judge-order support, and both `dashboard.yml.template.next` and
   `dashboard-trusted.yml.template.next`. Leave the canonical templates and live workflows
   unchanged.
2. From that protected main, promote the reviewed next templates into the canonical templates and
   matching live workflows, remove the consumed `.next` files, and validate the exact actual-main
   result.

Before Step 2A, the second PR must have a fresh actual-main trusted result, the accepted-job and
missing-required-check hosted probes, and an operator ruleset readback proving the intended check is
accepted and absence blocks. Hosted probing uses only the runner's ephemeral checkout, which is
destroyed with that runner; any local reproduction uses a fresh temporary clone and explicitly
deletes it after preserving bounded receipts. Neither path reuses an active development checkout.
The protected workflow continues to run every base judge before any head code.

## Trust boundary and provenance

- The PR supplies only the named Git objects. No PR checkout, archive, import, executable, package
  code, title, body, or branch name is read.
- The trusted job checks out protected main at the event's `github.sha`; protected main supplies
  `gate.py`, `box.py`, the workflow, and the expected record renderer.
- `GitTree` resolves revisions to trees and reads them with hardened `ls-tree`/`cat-file`: system
  and global config are disabled, hooks and replacements are disabled, and failures are red.
- The judged result is the exact local merge tree with ordered parents `(MAIN_SHA, PR_HEAD_SHA)`.
  The raw PR head SHA and protected base SHA remain visible in the single receipt, so an identical
  tree under a different commit is not silently substituted.
- Authority is decided only by the exact **Trusted workflow provenance** and merge-checklist
  procedure in `tools/dashboard/README.md`; this walkthrough does not abbreviate or replace it.
  That procedure discovers every same-head attempt, selects the freshest attempt by its full timing
  rules, verifies the bound job/check and raw log, rejects unresolved attempts, performs both
  bounded same-name status/check-run sweeps, and requires the selected check ID.
- For the two tooling-rollout PRs only, immediately before PASS re-read PR state, target, exact head
  and current protected base, repeat the run/attempt comparison and both same-name sweeps, and do
  them again immediately before the existing
  `gh pr merge --merge --match-head-commit <PR_HEAD_SHA>` operation. A local result or the ordinary
  workflow is advisory only. That read-then-merge procedure does **not** authorize the Step 2A seed
  release. The seed remains blocked on a separate base-coupled release contract that has completed
  its own Gate 1 review, implementation, qualification and handoff, including atomic platform-
  authorization checks. That separate hosted npm/release design is not included or claimed landed
  by this cache-judge documentation change.
- `cache-record` can judge the base supplied to its invocation; it cannot detect that protected main
  moved later. A moved base, changed head, newer/unresolved attempt, or changed sweep requires a new
  event and the complete provenance procedure. Rerunning an old attempt cannot refresh its base.
- This static proof covers the committed generator record only. It does not replace generator-cache
  handover qualification, reproducibility runs, lock review, confined hosted npm operations, or
  their exact-head operational receipt.

## Failure and recovery

| Failure | Fail-closed behavior | Recovery |
|---|---|---|
| Fetch does not resolve to event `PR_HEAD_SHA`, base checkout differs from `MAIN_SHA`, histories conflict, or an object is missing | Stop before the judge; no qualification receipt | Correct the PR/base state and start a new trusted run |
| Protected base moved after a green run | The command cannot detect the later move; the provenance procedure marks the old result stale | Trigger a new event, then repeat the complete freshest-attempt/job/log/sweep proof on the unchanged final head and current base |
| Legacy canonical command is recorded | `cache-record` fails the required job | Regenerate the seed in a fresh reviewed checkout with the exact cache-only command; publish the corrected head |
| Record is missing, executable, a link/gitlink, oversized, non-UTF-8, CRLF, non-canonical, or has extra/ambiguous command text | Policy failure or `CANNOT-CHECK`; either exit is red | Correct the committed objects and publish a new head |
| Manifest is missing or malformed, or its Node header cannot be validated | Fail without deriving an expected record | Correct the seed records; rerun the complete record and register checks |
| Seeded protected main is changed back to a pre-seed tree | Fail even though a pre-seed base would have been exempt | Restore the seed and its exact cache-only record |
| Judge or workflow enrolment is changed by the seed PR | Protected main still runs its own judge; `workflow-pin` rejects a result that would remove or reorder the enrolled command | Split tooling changes into their own reviewed PR and land them first |
| Trusted job is absent, cancelled, timed out, unresolved, not the freshest attempt, missing from the check sweep, or only the advisory mirror is green | No qualification | Start a new event when required and repeat the exact README provenance procedure |

## Tests required before implementation review

Unit tests use `MemTree` and committed-object fixtures; workflow tests inspect exact run lines and
ordering. At minimum:

1. pre-seed base/result passes with a not-applicable notice;
2. pre-seed base to canonical cache-only seed passes;
3. canonical legacy record fails;
4. records with a missing option, prefix abbreviation, reordered option, both commands, added
   whitespace/comment, CRLF, invalid UTF-8, or alternate Node/LTS values fail, including when the
   record and manifest agree with each other but not with protected-base constants;
5. missing record or manifest, wrong mode, symlink, gitlink, oversized blob, and malformed manifest
   are red rather than skipped;
6. seeded base to pre-seed result fails, and seeded base to the same canonical cache-only result
   passes;
7. the command reads only Git-tree bytes: hostile working-tree files and config/hooks cannot change
   the verdict;
8. workflow fixtures require one exact base-run `cache-record --base-rev "$MAIN_SHA" --rev
   "$MERGE_SHA"` line before head code, reject omission, duplication, reordering, a head-run judge,
   or alternate arguments, and exercise the `.template.next` then live-template promotion sequence;
9. an integration fixture binds the printed receipt, ordered merge parents, exact head/base, and
   final `OK cache-record`; stale-base and mismatched-head cases fail;
10. drift tests bind both `toolchain.NODE_VERSION` and `generate.NODE_LTS` to the protected-base
    renderer and manifest validator, hold the rendered bytes equal to
    `generate.generator_md(toolchain.NODE_VERSION, True)`, and prove legacy and alternate Node/LTS
    records differ;
11. rollout probes record exact actual-main success, accepted-job behavior, missing-check blocking,
    and the operator's ruleset readback before Step 2A; ephemeral hosted state and temporary local
    clones are confirmed removed after bounded evidence is retained;
12. merge-procedure tests and documentation checks keep the existing read-then
    `gh pr merge --match-head-commit` checklist scoped to the two tooling-rollout PRs and refuse to
    represent it as Step 2A seed-release authority; the seed remains blocked on the separately
    reviewed, implemented, qualified and handed-off base-coupled release contract.

Implementation review must include negative tests for each new rule ID. Any material change to
activation, accepted bytes, tree selection, or workflow provenance returns to Gate 1 review.

## Coordination before implementation

The main coordinator confirmed no existing owner for this exact judge. PRD E and Sonar coverage
have separate work that also touches `gate.py`; the implementation owner must coordinate, rebase on
the then-current protected main, and re-run Gate 1 if integration changes this design. This work
does not alter or assume ownership of Egress acquisition or cache-handover code.
