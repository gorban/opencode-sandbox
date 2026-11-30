# prd_k1 · Python test coverage in SonarQube Cloud

Parent: [prd_k](prd_k.md#first-merge-gate--sonarqube-cloud) · [Index](README.md) · related:
[prd_o2](prd_o2.md) (which Python suites CI runs), [prd_o3](prd_o3.md) (wheel caching),
[Coverage baselines](../ci-baselines.md), [Trusted publisher](../sonar-publisher.md),
[SonarQube Cloud](../sonarqube.md)

SonarQube Cloud shows no coverage for this project. Three things need deciding: how a coverage
report reaches Sonar without exposing an analysis token to pull request code, which code the
report measures, and whether GitHub's own coverage and code quality rules add anything. Nothing
here is implemented. The plan follows the
[implementation review gates](README.md#implementation-review-gates).

## Where things stand

- The project uses **automatic analysis**. Its settings are in `.sonarcloud.properties`. There is
  no `sonar-project.properties` and no scanner workflow. Automatic analysis cannot import
  coverage reports, so Sonar shows none.
- `tools/ci/core_coverage.py` (job `Python coverage baseline` in
  `.github/workflows/ci-baselines.yml`) measures statement and branch coverage of
  `oc_bridge_merge.py` and `oc_controller.py`. It uses a hash-pinned Coverage.py wheel in a
  private venv, writes `coverage.xml` to scratch and then discards it. Nothing is uploaded.
- The [maintainer-run publisher](../sonar-publisher.md) already measures those two cores in a
  rootless Podman sandbox, validates and rewrites the report (`tools/ci/sonar_coverage.py`), and
  runs a digest-pinned scanner image (`tools/ci/sonar_sandbox.py`) with the token on standard
  input. It is unqualified, and automatic analysis is still on.
- [PR #36](https://github.com/gorban/opencode-sandbox/pull/36) showed that Sonar imports
  coverage from a scanner run and that coverage on new code drives the gate.
- The `main` ruleset (id `27794764`) requires the checks `oc-sandbox / required`,
  `SonarCloud Code Analysis` and `SonarCloud`, and has a CodeQL code scanning rule.
  "Require branches to be up to date" is off on purpose.
- The repository is public and user-owned. Fork contributors, Dependabot and Renovate all open
  pull requests. Renovate pushes branches to this repository, so a Renovate PR runs `pull_request`
  workflows with ordinary repository secrets available.

## 1 · Getting coverage into Sonar

Coverage import needs CI-based analysis, and CI-based analysis needs automatic analysis turned
off. Sonar fails a scanner run while automatic analysis is on. From then on, every PR head and
every `main` commit needs a scanner run, or the required Sonar checks stay missing and block the
merge. The token can publish analyses that turn the PR gate green, so whatever holds it is part of
the merge gate.

- [ ] `(decision needed)` Choose how coverage reaches Sonar.

**K1-A · Two-workflow split: untrusted producer, trusted `workflow_run` consumer (recommended)**

The `pull_request` and `push` runs that execute PR code produce a report and have no secrets. A
separate workflow, started by `workflow_run` and loaded from `main`, validates that report as
data and runs the scanner.

- Pros: every PR is covered automatically, including fork, Dependabot and Renovate PRs, with no
  maintainer step. No job that runs PR code ever sees the token. Reuses the reviewed publisher's
  validation and pinned scanner image. `main` gets a branch analysis on every merge, and a PR
  analysis publishes only against Sonar's analysis of the exact current `main`.
- Cons: the most moving parts. `workflow_run` runs with secrets from the default branch, so its
  inputs (artifact, run metadata, PR number) need strict validation. The consumer file only runs
  from `main`, so it cannot be exercised on the PR that adds it (see the cutover below). A fork PR
  can still influence its own coverage numbers through its tests. Coverage stays a quality
  signal, not a security control, and reviewers still read test changes. The token is stored in
  GitHub.
- Estimate: about 3.5 to 4.5 days. That covers the Gate 1 walkthrough and reviews (0.5 day), the
  producer and consumer reusing the publisher modules, the base freshness check, and contract
  tests in `tests/test_ci.py` (2 to 2.5 days), and an attended cutover with qualification across
  every PR source (0.5 to 1 day).

**K1-B · Maintainer-run publisher only**

Qualify the existing [publisher](../sonar-publisher.md), turn off automatic analysis, and publish
each reviewed PR head and each `main` merge by hand.

- Pros: no Sonar secret in GitHub at all. The token is short-lived and typed at a hidden prompt.
  The code is already written. The maintainer reviews each revision before anything runs with
  the token.
- Cons: every PR, including each Renovate and Dependabot bump, waits on a manual run before its
  required Sonar check appears. `main` needs a rerun after every merge. It fails closed, which is
  safe, but it slows every merge, and a missed `main` rerun leaves PRs comparing against a stale
  baseline.
- Estimate: about 0.5 day to qualify and cut over, then about 5 to 10 minutes per PR head and per
  merge.

**K1-C · Scanner in the same `pull_request` job, with `SONAR_TOKEN` (rejected)**

- Pros: the simplest workflow (about 0.5 day). It matches Sonar's quick-start example.
- Cons: Renovate PRs, and any same-repository branch, run updated code in a job that holds the
  token. Fork PRs get no secret, so the required check never appears and those PRs cannot merge.
  Mixing in `pull_request_target` to fix forks would run contributor code with secrets.

**K1-D · Keep automatic analysis; enforce coverage in GitHub Actions only**

Keep Sonar as it is, and turn the [quality ratchet](prd_k.md#quality-ratchet) coverage floors into
a failing check inside `oc-sandbox / required`.

- Pros: no Sonar secret anywhere and no analysis-mode switch. The floor is enforced by code
  reviewed in this repository.
- Cons: Sonar still shows no coverage, which was the original request. There is no per-line
  coverage view on new code, and the floor applies to whole files rather than to new lines.
- Estimate: about 0.5 to 1 day. This is useful whatever is chosen above.

### K1-A design constraints (if chosen)

These go into the Gate 1 walkthrough. Each needs a regression or contract test.

- [ ] **No privileged trigger runs PR code.** Never use `pull_request_target` for this. The
  producer stays on `pull_request` (and `push` to `main`) with `permissions: contents: read`,
  `persist-credentials: false` and no secrets. It measures the PR **head** commit, not the merge
  commit, because GitHub counts the Sonar check only on the head SHA and the line numbers in the
  report must match the analyzed tree. It uploads only the framed report and a small
  metadata file (head SHA, PR number, base SHA) with a pinned `actions/upload-artifact` and one
  day of retention. It has no `paths` filter, so documentation-only PRs still get a check.
- [ ] **The consumer trusts nothing in the artifact.** `on: workflow_run` with `types: [completed]`,
  limited to the producer workflow. It proceeds only when the triggering run succeeded, its event
  is `pull_request` or `push`, its workflow path is the expected file, and its `head_sha` is a full
  SHA. It downloads exactly one named artifact by run ID with a pinned `actions/download-artifact`
  into an empty directory outside any checkout, and enforces a size cap. It accepts the report only
  through `canonical_report` (framing, size, measured-file allowlist, line and condition syntax),
  then writes its own rewritten copy.
- [ ] **PR identity comes from GitHub, not from the artifact.** For fork PRs
  `workflow_run.pull_requests` is empty, so the artifact's PR number is a claim. The consumer
  reads that PR from the API and requires that its head SHA equals `workflow_run.head_sha`, that it
  targets `main`, and that it is still open. If the PR head has moved since, it skips publishing so
  that the newer run publishes instead. Branch names and titles are passed as argument values,
  never interpolated into a shell.
- [ ] **The source is data.** Check out the PR head with `persist-credentials: false`, no LFS and no
  submodules, at the fetch depth Sonar needs for blame and new-code detection. Nothing from that
  tree is executed, sourced or installed. Scanner settings come from a trusted file in the `main`
  checkout (`project.settings`), never from the analyzed tree. Fail the run if the analyzed
  tree contains `sonar-project.properties`, or verify that the scanner ignores it. Scope changes
  then take effect only after they merge, which matches the existing classifier item in
  [prd_k](prd_k.md#first-merge-gate--sonarqube-cloud).
- [ ] **The token lives in a protected Environment.** Store it only as an Environment secret, for
  example `sonar-analysis`, with a deployment branch policy limited to `main`. A
  `workflow_run` job runs on the default branch, so it qualifies. A workflow added on a PR branch
  does not, even a same-repository one. Never store it as a repository or Dependabot secret. Use a
  dedicated Sonar account with only Browse and Execute Analysis on this one project, an expiry, and
  a written rotation step. The scanner receives the token on standard input, as the publisher does.
  Nothing prints it.
- [ ] **Least privilege.** The consumer job has `actions: read` (artifact), `contents: read` and
  `pull-requests: read`, nothing else. Sonar's GitHub App posts the check, so no `checks: write`
  is needed. `permissions: {}` at workflow level.
- [ ] `(decision needed)` **Scanner pinning.** (i) Run the digest-pinned `sonar-scanner-cli` image
  from `tools/ci/sonar_sandbox.py` under Podman on the runner, the same artifact the host
  publisher uses. Recommended: one reviewed scanner for both paths, and the token handling is
  already written. About 0.5 day more to qualify Podman on `ubuntu-24.04`. (ii)
  `SonarSource/sonarqube-scan-action` pinned by full commit SHA. Less code, but it fetches the
  scanner at run time, and that download needs its own checksum check. Either way, Renovate keeps
  the pin current and nothing runs from a tag.
- [ ] **Ordering and concurrency.** One concurrency group per PR and one for `main`, without
  cancelling runs already in progress. Pass the analyzed SHA explicitly (`sonar.scm.revision`)
  and PR keys explicitly (`sonar.pullrequest.key`, `.branch` and `.base`).
- [ ] **Exact-base freshness, failing closed.** Carry the publisher's baseline check
  (`verify_baseline` in `tools/ci/sonar_publish.py`) into the consumer. The separate concurrency
  groups do not order a PR analysis after the `main` analysis it compares with.
  - A `main` run publishes only if its pushed SHA is still GitHub's `main` tip when it starts and
    again just before the scanner runs. Otherwise it skips, because a newer run publishes. A
    failed `main` run blocks PR qualification until it is re-run.
  - A PR run binds to one exact `main` SHA: GitHub's tip when the run starts. The analyzed
    checkout fetches `main` at that SHA, so Sonar's new-code diff uses it. Before publishing, the
    run requires that Sonar's latest computed `main` analysis is for that SHA and contains every
    measured file. If the `main` analysis is queued, running or failed, the run rechecks for a
    bounded time (for example 10 minutes). It then fails with a message naming the missing
    baseline. No PR analysis is published, so the required check stays missing and the PR stays
    blocked until a re-run.
  - Just before publishing, the run checks again that the PR head and the bound `main` SHA are
    still current. If either has moved, it skips, and the run for the newer revision publishes.
  - `(decision needed)` **A merge-time gate on a current base, required before the K1-A
    cutover.** "Require branches to be up to date" is off, so a PR's green Sonar check stays green
    after `main` advances, and it can satisfy the ruleset before any new analysis posts. The checks
    above do not close that window. One of these must be in place before cutover:
    (b) The owner turns on "Require branches to be up to date". Recommended for the cutover:
    GitHub enforces it natively and it needs no new code. The cost is that after each merge,
    every other open PR must be updated before it can merge. Updating moves the head, so a fresh
    analysis against the current `main` follows. Dependabot and Renovate rebase their own PRs.
    About 0 days to build. Turning it on is the owner's ruleset change.
    (c) A trusted merge-time verifier, extending the companion verifier in
    [prd_k](prd_k.md#first-merge-gate--sonarqube-cloud). It is a required context that reports
    success only while the PR's Sonar analysis is bound to the current `main` SHA, and is
    invalidated on every open PR as soon as `main` advances. If invalidation fails for any open
    PR, its job fails. This avoids (b)'s update churn, but it needs its own design, Gate 1
    review and qualification, which no one has started. About 2 to 3 days. It can replace (b)
    later.
    (a) After each successful `main` analysis, a separate job with only `actions: write` re-runs
    the latest producer run for the current head of each open PR, up to a fixed limit. Producer
    runs hold no secrets, so re-running them is safe. This is only a supplement, because it narrows
    the stale window without closing it, and PRs beyond the limit stay stale. It is useful with
    (c). With (b) it is unnecessary. About 0.5 day.
  - Gate 1 tests cover: overlapping `main` runs that finish out of order; a failed `main` run; a
    PR run that starts before its `main` analysis exists; the PR head or `main` moving during an
    analysis; and an old green PR check after `main` advances.
- [ ] **Qualify the bot paths.** Confirm on a real Dependabot PR that the `workflow_run` consumer
  gets the Environment secret. GitHub restricts secrets on runs that Dependabot starts. If the
  consumer is restricted, the fallback is the maintainer publisher for those PRs, or a maintainer
  re-run of the consumer. Never a Dependabot secret. Confirm the same for a Renovate PR and a fork
  PR.
- [ ] **Dormant merge, attended cutover.** The consumer can only run from `main`, and Sonar rejects
  a scanner run while automatic analysis is on. So merge the consumer behind an owner-set
  repository variable (for example `SONAR_CI_ANALYSIS`), which keeps it a no-op until switched on.
  Prerequisites: the consumer has passed external and human review, and the merge-time
  current-base gate, (b) or a reviewed (c), is in place. If K1-A is chosen, this replaces the
  publisher prerequisite in [prd_k](prd_k.md#first-merge-gate--sonarqube-cloud). The publisher
  does not need to qualify before this cutover.
  Qualification can only happen during the switch, because Sonar rejects scanner runs while
  automatic analysis is on. So the switch is bounded and attended. In a quiet window: turn off
  automatic analysis, set the variable, analyze `main`, push or re-run one PR of each kind
  (same-repository, fork, Dependabot, Renovate, documentation-only), and record the Sonar task,
  App 12526 check, analyzed SHA and imported counters for each. If any case fails, roll back
  within the same window: unset the variable and turn automatic analysis back on. Re-run the
  producer on PRs that were open before the switch.
- [ ] **Required check names.** Record which contexts CI-based analysis posts. The ruleset requires
  both `SonarCloud Code Analysis` and `SonarCloud`. If one stops appearing, every PR blocks, so the
  owner updates the ruleset in the same cutover window. Agents never change it.
- [ ] Keep the publisher as the documented break-glass path, or retire it after a stable period
  `(decision needed)`. If it is kept, it stays unused until it passes its own qualification in
  [prd_k](prd_k.md#first-merge-gate--sonarqube-cloud). Update `docs/ci-baselines.md`,
  `docs/sonarqube.md` and `docs/sonar-publisher.md` in the implementing PR. If K1-A is chosen,
  also update the "free of GitHub Actions secrets" wording in
  [prd_k](prd_k.md#first-merge-gate--sonarqube-cloud).

## 2 · What the report measures

- [ ] Start with the two Python cores (`oc_bridge_merge.py`, `oc_controller.py`) that
  `core_coverage.py` and the publisher already measure. Change the job to keep the report instead
  of discarding it. This needs no new decision.
- [ ] `(decision needed)` Add `tools/dashboard/` after the `dashboard-gates` PR merges. Its
  stdlib-only suites run as `python3 -I -B`.
  - Pros: covers gate code that guards the dashboard lane. The tests are offline and fast, and
    need no third-party packages beyond the pinned Coverage.py wheel.
  - Cons: subprocesses that start `/usr/bin/python3 -I -B` separately are not measured, because
    subprocess tracing needs startup hooks that `-I` disables. Report those files as excluded rather
    than covered. Suites that need real Podman stay skipped on the hosted runner, so their lines
    count as uncovered.
  - Estimate: about 0.5 to 1 day, including the measured-file allowlist in `canonical_report`
    and contract tests.
  - Recommended: yes. Run the coverage interpreter with `-I -B` so the measured run uses the same
    isolation as the normal one.
- [ ] Other Python modules (`oc-bridge.py`, `oc-opencode-*.py`, the OpenAI and provider modules)
  follow the existing decision in [prd_o2](prd_o2.md) on expanding `core_coverage.py`. Keep the
  two lists in step. Add each module to the measured-file allowlist in the same PR that adds it
  to the measured suites.
- [ ] `(decision needed)` How Sonar treats Python files that are in scope but not yet measured.
  - (a) List them in `sonar.coverage.exclusions` in the trusted scanner settings, and remove entries
    as modules join the report. Recommended: the gate stays meaningful on measured code and does
    not fail PRs because of unmeasured files. Each removal is a reviewed scope change. About 1 hour
    plus upkeep.
  - (b) Count them. This is honest, but every PR touching unmeasured Python fails the coverage
    condition until its suites are measured. About 0 hours, with high friction.
  - (c) Lower the coverage condition. This hides gaps in measured code too. Not recommended.
- [ ] `(decision needed)` The coverage condition on new code. Use 100% on measured files, as
  qualified on PR #36 and assumed by the publisher, or Sonar's default of 80%. Recommended: 100%
  for the two cores, and review again when `tools/dashboard/` joins. The gate is project-wide, so
  pick the value that suits the strictest code it covers.
- [ ] Bash coverage of `oc-sandbox` and the other shell scripts: **not recommended now**.
  - Pros: the launcher is the largest trust boundary.
  - Cons: tools such as kcov or bashcov would need another pinned toolchain and Sonar's generic
    coverage format. The launcher paths that matter need real Podman, systemd and SELinux, which
    the hosted runner does not have. The stubbed `tests/security.sh` would report stub coverage, not
    real behavior. Sonar's results already omit the extensionless launcher
    ([prd_k](prd_k.md#first-merge-gate--sonarqube-cloud)).
  - Estimate: about 2 to 3 days, for little signal.
  - Instead: keep ShellCheck, the real Podman gates in `AGENTS.md`, and the behavior tests.
    Revisit if launcher logic moves into Python under `src/oc_sandbox/`.

## 3 · GitHub's own coverage and code quality rules

GitHub rulesets offer "Restrict code coverage" and "Require code quality results". Both evaluate
GitHub's own coverage and Code Quality results, not Sonar's.

- [ ] `(decision needed)` Turn either rule on. **Recommended: leave both off for now.**
  - Pros of turning them on: a coverage or quality gate held by GitHub, independent of the Sonar
    App and its token.
  - Cons: this repository feeds neither feature, so turning a rule on blocks every PR until it does.
    Feeding them is a second upload path with its own permissions and fork behavior to qualify, as
    CodeQL's SARIF upload was. The rule would duplicate the Sonar gate, and two coverage numbers
    from two tools would disagree on the same PR.
  - Estimate: about 1 to 2 days to feed and qualify either rule.
  - Revisit if Sonar is dropped, or if coverage should be enforced without any third-party token
    (compare K1-D).

## 4 · Ordering

Change this list together with the matching item in
[prd_k](prd_k.md#first-merge-gate--sonarqube-cloud).

1. The `dashboard-gates` PR merges first. It edits `.sonarcloud.properties`, and CI-based analysis
   moves those settings into the trusted scanner configuration, so they need to be settled before
   anything else changes.
2. The owner decides sections 1 to 3. The Gate 1 walkthrough and both reviews follow.
3. A feature PR from current `main`: the producer keeps the report, the consumer is added in its
   dormant state, scanner settings are added, and contract tests are added.
4. External and human review, then merge.
5. The merge-time current-base gate is in place: (b) is turned on, or (c) is reviewed and merged.
6. A bounded, attended switch, with qualification during it and rollback if it fails (section 1),
   including the exact-base freshness cases. The ruleset contexts are updated if needed. For K1-A,
   publisher qualification is not a prerequisite.
7. A separate PR adds `tools/dashboard/` to the measured scope.

Human review of this plan is part of [prd_k](prd_k.md)'s Human review checkbox.
