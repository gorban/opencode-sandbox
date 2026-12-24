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

The judge reads both the protected base and the merge-result trees. This resolves activation
without trusting a branch name, PR text, or a file supplied by the pull request:

- pre-seed base + pre-seed result: pass as not yet applicable;
- pre-seed base + any non-pre-seed result: require the exact cache-only generator record;
- seeded base + seeded result: require both generator records to remain byte-for-byte identical to
  the accepted historical records in the protected base. Deletion, editing, or a downgrade cannot
  restore the exemption. A deliberate re-seed needs a separate reviewed design and proof.

"Pre-seed" is a shared strict classifier used by both `register` and `cache-record`: no leaf entry
at exactly `apps/dashboard`, no generator records, package manifest, lock or review stamp, and only
lane-owned regular `100644` files below `apps/dashboard/`. It runs the existing
`app_dependency_problem` exclusions before calling `pre_seed(rel)`, so a nested manifest or
`node_modules` path cannot receive a not-applicable result. An empty app tree is pre-seed. Every
other shape is seeded or invalid and must pass the strict check or fail closed.

For the first pre-seed-to-seeded transition, the accepted record is the complete canonical
`GENERATOR.md` that protected main's reviewed generator would write, including protected-base
`toolchain.NODE_VERSION`, `generate.NODE_LTS`, and all other record constants, with this exact
command in its fenced command block:

```text
/usr/bin/python3 -I -B tools/dashboard/generate.py run --cache-only
```

The legacy canonical record, an edited approximation, a record containing both commands, or any
extra text fails. At first seed, the canonical `GENERATOR.manifest` header must name the same
protected-base Node and LTS values; a self-consistent alternate pair from the PR fails. Read
`toolchain.py` and `generate.py` as bounded, regular blobs **from the supplied protected-base Git
tree**, using the existing strict plain-literal reader. Missing, non-regular, oversized or
unreadable source is `CANNOT-CHECK`; never use the working tree or a PR source file as fallback.
The judge keeps a small protected-base canonical renderer, as `gate.py` already does for manifest
constants. Drift tests compare its full output with protected-base `generate.generator_md(...)`.
The judge must not import or execute `generate.py` from the tree under judgment.

After the seed has merged, the manifest and `GENERATOR.md` are historical records. A later Node
pin or generator constant change must not rewrite the recorded generation event or cause the new
judge to reject otherwise unrelated PRs. The seeded-base branch compares the result's two record
blobs and modes with the protected base's accepted blobs and modes; it does **not** compare their
historical Node/LTS or other generator text with moving protected-base constants. Any intentional
re-seed is outside this Gate 1 design.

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

    run protected-main gate.py cache-record in its protected checkout
        --base-rev MAIN_SHA --rev MERGE_SHA

cache_record_cli(args):
    require --base-rev and --rev, each an explicit full commit ID, before open_tree
    refuse --dir and --base-dir; no index or worktree-content fallback
    select the Git object repository from explicit --repo when present, otherwise
        the protected checkout REPO_ROOT; require both revision objects there
    read judged records and protected constants only through those Git trees

cache_record(base_tree, result_tree):
    base_state = shared_strict_pre_seed_classifier(base_tree)
    result_state = shared_strict_pre_seed_classifier(result_tree)

    if base_state == PRE_SEED and result_state == PRE_SEED:
        report NOTICE "cache record not applicable before the seed"
        return

    if base_state != PRE_SEED and result_state == PRE_SEED:
        fail "a seeded protected base cannot return to pre-seed state"
        return

    result_manifest, result_record = bounded_regular_100644_record_blobs(result_tree)
    if base_state == PRE_SEED:
        node = strict_literal(base_tree, "tools/dashboard/toolchain.py", "NODE_VERSION")
        lts = strict_literal(base_tree, "tools/dashboard/generate.py", "NODE_LTS")
        # One shared strict manifest parser returns both validated entries/problems and
        # the Node/LTS header; do not ad hoc reparse or accept a partial header.
        require parsed_manifest_header(result_manifest) == (node, lts)
        expected = protected_base_cache_record(node, lts)
        require result_record == expected bytes
    else:
        base_manifest, base_record = bounded_regular_100644_record_blobs(base_tree)
        require (result_manifest, result_record) == (base_manifest, base_record)
        require the historical base record still names only the exact cache-only command
    report OK only when every requirement holds
```

The command uses policy reads for malformed, oversized, noncanonical or wrong-mode record/manifest
objects (`FAIL`, exit 1). Git-object failures or unreadable protected-base source/constants are
`CANNOT-CHECK` (exit 2). Both are red. The shared parser must expose the validated Node/LTS header
alongside the existing manifest entries and problems; it must not have a second, weaker header
parser.

The final ordinary base-judge sequence is `agent-config`, `exact-pins`, `workflow-pin`, `register`,
`cache-record`, `svelte-docs`, `plan`. The final trusted sequence is the same followed by
`lock-review`. The new ordinary line is exactly
`/usr/bin/python3 -I -B base/tools/dashboard/gate.py cache-record --repo head --base-rev "$BASE" --rev "$HEAD"`;
the new trusted line is exactly
`/usr/bin/python3 -I -B tools/dashboard/gate.py cache-record --base-rev "$MAIN_SHA" --rev "$MERGE_SHA"`.
`cache-record` is never a bootstrap head-run judge and must stay out of `BOOTSTRAP_HEAD_LINES`.
In the trusted job, omitted `--repo` selects the protected checkout's `REPO_ROOT` **only as the
Git object repository** after both full revisions are required; it never selects working-tree
files as judged evidence or constants. The ordinary advisory job explicitly uses `--repo head` to
select its separate data checkout.

Rollout uses three reviewed PRs because protected `adcc0c13` structurally rejects an unfamiliar
`.template.next` judge line, and strict addition to `JUDGES` would reject the still-old live
workflows:

1. Land the command, tests and a **transitional exact dual-shape** `workflow-pin` validator. Do not
   add `.template.next` or change canonical templates or live workflows. The validator accepts the
   old closed judge sequence only for the unchanged current live/canonical shapes; it knows the
   new closed sequence for proposed next templates, with the exact lines and order above. It does
   not make `cache-record` generally optional or add it to bootstrap head-run lines.
2. From that protected main, add both `dashboard.yml.template.next` and
   `dashboard-trusted.yml.template.next` with the exact new closed sequences. The transitional
   validator requires `cache-record` in these next templates; the old protected live workflows
   remain unchanged.
3. Promote the reviewed next templates into the canonical templates and matching live workflows,
   remove the consumed `.next` files, and **remove all old-shape acceptance**. The final validator
   requires the new sequence everywhere it applies. Its own PR check still runs PR 2's protected
   live workflow, so that check is not evidence that the new judge ran. After merging PR 3, verify
   the actual protected-main parents/tree, native Sonar and baseline, then trigger a dedicated
   probe PR/event against that exact new main. The probe's `pull_request_target` trusted job must
   show the newly enrolled `cache-record` line on `MAIN_SHA` equal to PR 3's actual main.

Before Step 2A, use that post-cutover probe for the accepted-job behavior, a separate missing-check
negative probe, and an operator ruleset readback proving the intended check is accepted and absence
blocks. A push to main alone does not trigger `dashboard-trusted`; the pre-merge PR 3 check cannot
substitute for the probe. Hosted probing uses only the runner's ephemeral checkout, which is
destroyed with that runner; any local reproduction uses a fresh temporary clone and explicitly
deletes it after preserving bounded receipts. Neither path reuses an active development checkout.
The protected workflow continues to run every base judge before any head code, and the final
`workflow-pin` rejects any omission, duplication or reordering of `cache-record`.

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
- For the three control-plane tooling-rollout PRs, reserve an exclusive merge window with the
  main coordinator and every active `gate.py`/workflow lane. Before PASS and again immediately
  before merge, confirm the publisher/merge queue is quiet, re-read PR state, target, exact head and
  current protected base, and repeat the full run/attempt comparison and both same-name sweeps.
  Abort and requalify on any movement. Use the existing
  `gh pr merge --merge --match-head-commit <PR_HEAD_SHA>` only inside that reserved window, then
  immediately verify the actual protected-main parents/tree and fresh actual-main native Sonar and
  baseline checks before advancing to the next phase. The post-PR-3 probe above supplies the fresh
  trusted result on that exact main. The command pins the head but does
  not atomically pin the base; coordination reduces this control-plane race and does not claim to
  eliminate an unannounced external merge. If the resulting tree differs from the reviewed one,
  freeze subsequent phases and return the combined control plane for review and repair. A local
  result or ordinary workflow is advisory only. This procedure does **not** authorize the Step 2A
  seed release. The seed remains blocked on a separately reviewed, implemented, qualified and
  handed-off base-coupled release contract with platform authorization checks.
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
| Record is missing, executable, a link/gitlink, oversized, non-UTF-8, CRLF, non-canonical, or has extra/ambiguous command text | Policy `FAIL` (exit 1) | Correct the committed objects and publish a new head |
| Manifest is missing, malformed or oversized, or its Node header cannot be validated on first seed | Policy `FAIL` (exit 1), without deriving an expected record | Correct the seed records; rerun the complete record and register checks |
| Required revision is missing, directory/index source requested, or protected-base source/constant cannot be read | `CANNOT-CHECK` (exit 2); no fallback to working-tree files | Supply exact full Git commit IDs and repair the protected source in a separate reviewed PR |
| A seeded base is followed by edited generator records, even when the current Node pin differs from the historical header | Policy `FAIL` (exit 1) | Restore byte-for-byte historical records; any intentional re-seed needs its own Gate 1 review |
| Seeded protected main is changed back to a pre-seed tree | Fail even though a pre-seed base would have been exempt | Restore the seed and its exact cache-only record |
| Judge or workflow enrolment is changed by the seed PR, or a next template omits the command during rollout | Protected main still runs its own judge; the transitional validator requires the exact new next-template shape, and the final `workflow-pin` requires the enrolled command | Split tooling changes into the three reviewed rollout PRs and land them first |
| A concurrent control-plane merge changes the actual result after the pre-merge readback | The coordinator freezes later rollout phases; a read-then-merge check is not atomic base protection | Review the actual combined tree, repair if needed, requalify exact current main and repeat fresh checks |
| Trusted job is absent, cancelled, timed out, unresolved, not the freshest attempt, missing from the check sweep, or only the advisory mirror is green | No qualification | Start a new event when required and repeat the exact README provenance procedure |

## Tests required before implementation review

Unit tests use `MemTree` and committed-object fixtures; workflow tests inspect exact run lines and
ordering. At minimum:

1. strict pre-seed base/result passes with a not-applicable notice; a leaf at exactly
   `apps/dashboard`, nested package manifest or `node_modules` path is never classified pre-seed;
   the shared classifier agrees with `register` on all such fixtures;
2. pre-seed base to canonical cache-only seed passes, with protected-base literal Node/LTS and the
   full generator record; missing, nonregular, oversized or unreadable protected source fails closed;
3. canonical legacy record fails;
4. first-seed records with a missing option, prefix abbreviation, reordered option, both commands,
   added whitespace/comment, CRLF, invalid UTF-8, or alternate Node/LTS values fail, including
   when the record and manifest agree with each other but not with protected-base constants;
5. missing record or manifest, wrong mode, symlink, gitlink, oversized blob, and malformed manifest
   are red rather than skipped;
6. seeded base to pre-seed result fails, and seeded base to unchanged historical manifest/record
   passes after a Node pin bump or a change to another generator constant; any edit to either
   historical record fails, even if it matches the new constants;
7. the command requires explicit full `--base-rev` and `--rev`, rejects `--dir`/`--base-dir`, and
   reads only Git-tree bytes: omitted revisions, hostile working-tree files and config/hooks cannot
   change the verdict; protected source read failures exit 2, judged record defects exit 1;
8. workflow fixtures require exactly the ordinary and trusted base-run lines and order stated
   above, reject omission, duplication, reordering, head-run `cache-record`, or alternate arguments;
   test old live shape and new next-template shape during transition, then strict final-only shape,
   across all three rollout PRs;
9. an integration fixture binds the printed receipt, ordered merge parents, exact head/base, and
   final `OK cache-record`; stale-base and mismatched-head cases fail;
10. first-seed drift tests bind `toolchain.NODE_VERSION`, `generate.NODE_LTS` and every other
    generator-record constant to the protected-base renderer and manifest validator, hold rendered
    bytes equal to `generate.generator_md(toolchain.NODE_VERSION, True)`, and prove legacy and
    alternate Node/LTS records differ without imposing moving constants on historical records;
11. rollout probes distinguish PR 3's old protected-workflow check from a new probe PR whose
    `MAIN_SHA` is PR 3's actual main; verify actual-main native Sonar/baseline, the new trusted
    command on the probe, accepted-job behavior, missing-check blocking, and the operator's
    ruleset readback before Step 2A; ephemeral hosted state and temporary local clones are
    confirmed removed after bounded evidence is retained;
12. merge-procedure tests and documentation checks enforce the exclusive merge-window and
    actual-main tree readback for all three tooling-rollout PRs, identify the residual base race in
    `gh pr merge --match-head-commit`, and refuse to represent it as Step 2A seed-release authority;
    the seed remains blocked on the separate release contract.

Implementation review must include negative tests for each new rule ID. Any material change to
activation, accepted bytes, tree selection, or workflow provenance returns to Gate 1 review.

## Coordination before implementation

The main coordinator confirmed no existing owner for this exact judge. PRD E and Sonar coverage
have separate work that also touches `gate.py`; the implementation owner must coordinate, rebase on
the then-current protected main, and re-run Gate 1 if integration changes this design. This work
does not alter or assume ownership of Egress acquisition or cache-handover code.
