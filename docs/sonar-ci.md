# CI coverage for SonarQube Cloud

[SonarQube Cloud](sonarqube.md) · [Coverage baselines](ci-baselines.md) ·
[PRD K1](prds/prd_k1.md#6--k1-a-gate-1-walkthrough)

Two workflows import Python coverage into SonarQube Cloud for every pull request and every
`main` commit. The design is K1-A in [PRD K1](prds/prd_k1.md). It passed its Gate 1 reviews as
walkthrough revision 2.

They are **on** since 2026-12-01: the owner set `SONAR_CI_ANALYSIS` to `on` and turned automatic
analysis off. Setting the variable to anything else makes them dormant again, and then automatic
analysis must be turned back on, as in [Switching on](#switching-on). Sonar rejects scanner runs
while automatic analysis is on.

## How it works

1. [`sonar-coverage.yml`](../.github/workflows/sonar-coverage.yml) (the producer) runs on
   `pull_request` and on `push` to `main`. It checks out nothing, has no permissions and no
   secrets. It only uploads the artifact `sonar-request`, kept for one day, holding a
   `meta.json` with exactly `schema`, `event`, `head_sha` and `pr`. It does not measure
   coverage. A PR controls its own copy of this workflow, so every field is a claim, and any
   other file in the artifact is rejected.
2. [`sonar-analysis.yml`](../.github/workflows/sonar-analysis.yml) (the consumer) runs on
   `workflow_run`, so GitHub always loads it from `main`. Its jobs bind the `main` commit the
   workflow's own checkout is, the newest `main` when GitHub created the run. Upstream `main`
   must still contain it; merges after that are expected and do not stop the run, but a
   rewritten `main` fails it. A run for a push to `main` analyzes that bound commit, whichever
   push's producer started it, so a late producer for an older push still publishes the current
   `main`. Runs for `main` queue in one concurrency group, and none publishes over a newer `main`
   analysis that Sonar already has.
   - `validate` has no environment and no secrets. It is the only code that reads the
     producer's files. It resolves the PR from the GitHub API, not from the artifact, and
     fetches the PR head (not the merge commit) as data. The PR is compared with the current
     `main` through their merge base, so it never has to be updated to the latest `main` first.
     Then it **measures coverage itself**.
     The pinned harness from `main` (`core_coverage.py`'s entry point, its hash-pinned
     Coverage.py wheel and include list) runs the PR's two core suites in a rootless container
     from a digest-pinned Python image. The container has no network, and the PR tree is
     mounted read-only. The result goes through `canonical_report`, and the job uploads only
     that report and a receipt. A PR cannot replace the harness or hand in a report of its
     own. It still runs inside the measurement: the PR's tests **and the measured source
     code** run in the same process as the tracer, and can affect the coverage data. Such a
     change is in the PR's diff, so the percentage is a reviewed quality signal, **not an
     attestation against hostile PR code**.
   - `scan` needs `validate` and is the only job with the `sonar-analysis` environment. Its
     steps run [`tools/ci/sonar_ci.py`](../tools/ci/sonar_ci.py) as four phases (see the
     list below). Only the last step has `SONAR_TOKEN`. The scanner is the digest-pinned
     image in [`sonar_sandbox.py`](../tools/ci/sonar_sandbox.py), run under rootless Podman
     with `pasta` networking. It gets the token on standard input. This sandbox was tried on
     the `ubuntu-24.04` runner on 2026-11-30. It verified its private store, pulled the
     scanner, and reached sonarcloud.io.
3. After a `main` analysis is confirmed, `scan` uploads `sonar-baseline-<sha>`, kept for 90 days.
   It does so even when `main`'s own quality gate fails: the run succeeds with a warning, and
   Sonar's check on that commit shows the failure. Otherwise one red `main` would block every PR.
   A PR run binds, just before its scan, to the newest `main` that keeps the PR's merge base,
   and accepts only the newest such receipt from a successful `main` consumer run at that
   commit, made by the same harness. It also requires that the receipt's analysis is Sonar's
   latest `main` analysis and that Sonar's imported counters match the receipt.
4. When a PR run cannot use the newest `main` (its merge base changed, the newer `main` changed
   the harness, that `main`'s baseline never appeared, or Sonar published a proven newer `main`
   during the run), it skips, and the `retry` job dispatches the consumer again for the same
   producer run, up to twice. `retry` holds `actions: write`, checks out nothing, reads no
   artifact, and does not dispatch once the PR is closed or its head has moved. Scans of one PR
   never overlap, whichever way their runs started.

The `scan` job runs these phases of `sonar_ci.py`:

- `prepare` checks the receipt, binds the `main` to scan against, and fetches the tree. On a PR,
  it finds that `main`'s baseline.
- `baseline` verifies that baseline against SonarQube Cloud.
- `scan` runs the scanner, then `confirm`.

Scanner settings come only from the trusted
[`tools/ci/sonar-project.properties`](../tools/ci/sonar-project.properties). The analyzed tree
must not have its own root `sonar-project.properties`.
`sonar.coverage.exclusions` lists every directory that is not measured. A contract test
fails if a tracked source file is neither measured nor excluded. Packages join one at a time,
each at 100%: add the package and its suites to `PACKAGES` in `core_coverage.py`, remove its
directory from the exclusions, and bring every file in it to full line and branch coverage, in
one PR. The `Python coverage baseline` job ([baselines](ci-baselines.md#python-coverage)) proves
on that PR that the consumer's container can measure it.

On a PR, the consumer counts new coverable lines itself, from the PR's diff against its merge
base and the canonical report. It requires Sonar's `new_lines_to_cover` to match.
- When both counts are 0, as on a documentation-only PR, it accepts a `new_coverage` condition
  that Sonar left out or reported without a value.
- Otherwise the condition must be computed, and must be 100 for a passing gate.
- It never accepts a gate with `ignoredConditions`.

## Switching on

Only the owner does these steps. Agents never change rulesets, environments, Actions policies or
Sonar settings.

1. In Sonar, create a token for a dedicated account that has only **Browse** and **Execute
   Analysis** on this project. Give it an expiry, and note when to rotate it.
2. In GitHub, create the environment `sonar-analysis` **before** setting the variable. GitHub
   creates a referenced environment automatically, without protections. Limit its deployment
   branches to `main`, and add the token as the environment secret `SONAR_TOKEN`. Never store
   it as a repository or Dependabot secret.
3. Optional, and proposed in [PRD K1 section 5](prds/prd_k1.md#5--restrictions-on-new-workflows):
   add an Actions policy that lets `.github/workflows/sonar-analysis.yml` start only on
   `workflow_run`, and exclude it from the block policy.
4. In the Sonar project's quality gate settings, turn off ignoring coverage and duplication on
   small changes. Otherwise every PR with fewer than 20 new lines fails the consumer, because
   it rejects ignored conditions. Check that the gate still has `new_coverage` less than 100
   as an error condition.
5. **Current-base prerequisite.** With "Require branches to be up to date" off, a PR's green
   Sonar check stays valid after `main` advances, so a PR can merge on an analysis of an older
   base. Before the window, either turn that rule on in the `main` ruleset, or have a revised
   Gate 1 verdict that explicitly accepts the owner's deferral recorded in
   [PRD K1](prds/prd_k1.md). Without either, do not switch on. While the deferral stands, any
   PR may merge with a check computed against an older `main`. The `main` analysis after the
   merge is the only signal. If it fails, fix it on `main`.
6. In a quiet window:
   1. Turn off automatic analysis (**Administration → Analysis Method**).
   2. Set the repository variable `SONAR_CI_ANALYSIS` to `on`.
   3. Re-run the latest producer run on `main`, and wait for the consumer to publish and upload
      `sonar-baseline-<sha>`.
   4. Re-run the producer on open PRs. Qualify one PR of each kind: same repository, fork,
      Dependabot, Renovate, documentation only, excluded Python only, and a comment-only change
      to a measured file.
   5. Record each Sonar task, App 12526 check, analyzed SHA and imported counters in
      [PRD K1](prds/prd_k1.md).
   6. Check which check contexts appear. If `SonarCloud` (App 57789) stops appearing, update
      the ruleset in the same window.
7. **Rollback**, in the same window, if any case fails: set `SONAR_CI_ANALYSIS` to anything
   other than `on`, and turn automatic analysis back on.

## Recovery

| Symptom | Cause | Fix |
|---|---|---|
| PR has no Sonar check | Producer failed, fork run awaiting approval, or three dispatched retries could not use a newer `main` while merges kept landing. A push to the PR starts its own new run | Fix tests, approve, or re-run the PR's producer when merges are quiet (updating the branch is not needed) |
| "No verified K1-A baseline for main" | The `main` consumer failed or has not finished | Re-run the `main` producer, then re-run the PR's producer |
| Authentication failure | Token expired or revoked | The owner rotates `SONAR_TOKEN` in the environment |
| "Git tree contains an unsupported file mode or path", or "exceeds size limits" | The tree has a path or size the consumer refuses. The repository-tree test in `tests/test_sonar_ci.py` should have failed on the PR that added it | Roll back the switch if it is on. Rename the path, or change the bounds in `tools/ci/sonar_checkout.py` in a reviewed PR |
| "Automatic Analysis is still enabled" | Variable on, automatic analysis on | Finish or roll back the switch |
