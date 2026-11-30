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

- [x] Choose how coverage reaches Sonar: **K1-A**. The owner chose it in chat on 2026-11-30, and
  this branch records it (`docs/sonar-k1a-gate1`). Requirements: capture coverage in CI on pull
  requests and on pushes to `main`, and gate on it. The design is in the
  [Gate 1 walkthrough](#6--k1-a-gate-1-walkthrough).

**K1-A · Two-workflow split: untrusted producer, trusted `workflow_run` consumer (chosen)**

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

### K1-A design constraints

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
2. The owner decides sections 1 to 3. K1-A was chosen on 2026-11-30. The
   [walkthrough](#6--k1-a-gate-1-walkthrough) proposes a resolution for each choice still open.
   The walkthrough gets both reviews, and the owner confirms the proposals.
3. A feature PR from current `main`: the producer keeps the report, the consumer is added in its
   dormant state, scanner settings are added, and contract tests are added. If `dashboard-gates`
   has merged by then, its closed list of workflow files gains the two new files first, in a
   change to `tools/dashboard/` ([section 5](#5--restrictions-on-new-workflows)).
4. External and human review, then merge.
5. The merge-time current-base gate is in place: (b) is turned on, or (c) is reviewed and merged.
6. A bounded, attended switch, with qualification during it and rollback if it fails (section 1),
   including the exact-base freshness cases. The ruleset contexts are updated if needed. For K1-A,
   publisher qualification is not a prerequisite.
7. A separate PR adds `tools/dashboard/` to the measured scope.

## 5 · Restrictions on new workflows

Read with GET requests only, on 2026-11-30. Recheck before the implementing PR and again at
cutover.

- [x] Scan the repository for anything that limits which workflow files, events or branches can
  start Actions (`docs/sonar-k1a-gate1`):
  - **Actions policies (workflow execution protections).** Two are active. Policy `18255` allows
    only `pull_request_target`, and only for `.github/workflows/dashboard-trusted.yml`. Policy
    `18256` covers every other workflow (`~ALL`, excluding that file). It allows 35 events,
    including `pull_request`, `push`, `schedule` and `workflow_run`, but not
    `pull_request_target`. So a `workflow_run` consumer can start today.
  - **Repository Actions settings.** All actions are allowed. SHA pinning is not enforced by
    GitHub; `tests/test_ci.py` enforces it instead. The default `GITHUB_TOKEN` is read-only.
    Workflows cannot approve pull requests. Fork PR runs from every external contributor need
    approval. Artifact and log retention is 90 days.
  - **Environments, secrets and variables.** The only environment is `copilot`, which has no
    branch policy. There are no repository, environment or Dependabot secrets, and no variables.
  - **Ruleset `27794764` on `main`.** It has no bypass actors. It requires a pull request, and
    "Require branches to be up to date" (`strict_required_status_checks_policy`) is off. Each
    required check is bound to its integration: `oc-sandbox / required` to `15368` (GitHub
    Actions), `SonarCloud Code Analysis` to `12526`, and `SonarCloud` to `57789`. A workflow job
    with the same name cannot satisfy those checks. The ruleset also has a CodeQL code scanning
    rule.
  - **`tests/test_ci.py`** pins the triggers, permissions and action SHAs of `ci-baselines.yml`.
  - **The `dashboard-gates` lane, not yet on `main`.** Its `tools/dashboard/gate.py` judges every
    PR from the base commit. Its judges allow workflow files only from a closed list (`pr.yml`,
    `ci-baselines.yml`, `dashboard.yml`, `dashboard-trusted.yml`). They also reject any other
    workflow that can write `checks` or `statuses`, or whose text holds the dashboard control
    names.
- [ ] Before the implementing PR, add `sonar-coverage.yml` and `sonar-analysis.yml` to the
  `dashboard-gates` closed list, if that lane is on `main` by then. Its judges run from the base
  commit, so the list must change on `main` before the PR that adds the files. Neither K1-A
  workflow needs `checks` or `statuses` write. Option (c), the merge-time verifier, would need
  `statuses: write` and conflicts with that judge. This is one more reason for (b).
- [ ] `(decision needed)` **Actions policy for the consumer.** (i) Change nothing. The current
  block policy already allows `workflow_run`. About 0 hours. (ii) Mirror the `dashboard-trusted`
  pattern: add an allow policy for `.github/workflows/sonar-analysis.yml` with only
  `workflow_run`, and exclude that path from the block policy. Then the consumer file cannot be
  started by any other event, even if a later edit adds one. This becomes required if the block
  policy moves to its narrow form (only `pull_request`, `push` and `schedule`), which blocks
  `workflow_run`. About 30 minutes for the owner, plus a read-back check. Proposed: (ii), done by
  the owner before cutover. Agents never change Actions policies.

## 6 · K1-A Gate 1 walkthrough

Revision 1, for the security review and the general PR-style review required by the
[implementation review gates](README.md#implementation-review-gates). Nothing here is
implemented. Section 6.5 lists the proposed resolution of every open K1-A choice. The owner
confirms or changes each one.

### 6.1 Files

| File | Role | Trust |
|---|---|---|
| `.github/workflows/sonar-coverage.yml` (name `oc-sandbox sonar coverage`) | Producer: measures coverage and uploads the report | Runs PR code. No secrets. |
| `.github/workflows/sonar-analysis.yml` (name `oc-sandbox sonar analysis`) | Consumer: validates the report and runs the scanner | Loaded from `main`. Holds the token. Never runs PR code. |
| `tools/ci/core_coverage.py` | Gains `--report-dir DIR`, which writes the framed report and `meta.json` | Runs in the producer |
| `tools/ci/sonar_ci.py` (new) | Consumer logic. Reuses `sonar_checkout`, `sonar_coverage`, `sonar_cloud`, `sonar_sandbox` and `sonar_exec` | Runs from the `main` checkout |
| `tools/ci/sonar-project.properties` (new) | Trusted scanner settings: scope, exclusions, Python versions, coverage exclusions | Read only from the `main` checkout |
| `tests/test_ci.py`, `tests/test_sonar_ci.py` (new) | Contract and unit tests | |

`ci-baselines.yml` is unchanged, so CodeQL's workflow path, job and categories stay as they are.
The existing `Python coverage baseline` job stays advisory until the cutover, then is removed in a
later PR. No job or workflow name contains `SonarCloud`.

### 6.2 Producer: normal flow

```text
on: pull_request (branches [main]; types opened, synchronize, reopened, edited)
    push (branches [main])
permissions: {}            # workflow level
concurrency: sonar-coverage-<PR number, or run id on main>, cancel-in-progress only for PRs
job measure (permissions: contents: read; timeout 10 min; ubuntu-24.04):
  sha = pull_request ? event.pull_request.head.sha : github.sha
  checkout sha, persist-credentials false, fetch-depth 1, no LFS, no submodules
  assert HEAD == sha
  python3 -IB tools/ci/core_coverage.py --report-dir $RUNNER_TEMP/sonar-coverage
     # same pinned wheel and private venv as today; also writes
     #   report.xml : b'OC-COVERAGE-XML\n' + Coverage.py XML (the framing canonical_report expects)
     #   meta.json  : {"event", "head_sha": sha, "pr": number or null, "base_ref": "main"}
  upload-artifact (pinned SHA) name sonar-coverage, those two files only,
     retention-days 1, if-no-files-found error
```

It measures the PR **head**, not the merge commit, because GitHub counts Sonar's check only on the
head SHA, and the report's line numbers must match the analyzed tree. It has no `paths` filter, so
documentation-only PRs still get an analysis. If the tests fail, the job fails and uploads nothing.

### 6.3 Consumer: normal flow

```text
on: workflow_run (workflows ["oc-sandbox sonar coverage"]; types [completed])
permissions: {}
concurrency: sonar-analysis-<"main" for push, else head_repository/head_branch>,
             cancel-in-progress false
job analyze:
  if: vars.SONAR_CI_ANALYSIS == 'on'
      && workflow_run.conclusion == 'success'
      && workflow_run.path == '.github/workflows/sonar-coverage.yml'
      && workflow_run.event in (pull_request, push)
  environment: sonar-analysis   # deployment branches: main only; secret SONAR_TOKEN
  permissions: actions: read, contents: read, pull-requests: read
  timeout 20 min
  steps:
    checkout github.sha (main) into trusted/, persist-credentials false
    download-artifact (pinned SHA) name sonar-coverage, run-id workflow_run.id,
        into $RUNNER_TEMP/in (created empty)
    python3 -IB trusted/tools/ci/sonar_ci.py --event $GITHUB_EVENT_PATH --input $RUNNER_TEMP/in
        env SONAR_TOKEN only on this step
```

`sonar_ci.py` does the rest:

```text
token = pop SONAR_TOKEN from os.environ; fail if empty      # never in argv or child env
run = event.workflow_run
require run.head_sha is 40 hex; run.path and run.event as above
files = input dir: exactly {report.xml, meta.json}, regular files, no links,
        report <= REPORT_LIMIT, meta <= 4 KiB
meta = strict JSON with exactly the expected keys; meta.head_sha == run.head_sha
M = GitHub main tip (git/ref/heads/main)                   # the bound base
if run.event == 'push':
    require run.head_branch == 'main' and meta.pr is null
    if run.head_sha != M: skip (newer run publishes)
    revision = sonar_checkout.resolve(github, head=M, base=M)
else:
    n = meta.pr (a claim: run.pull_requests is empty for fork PRs)
    revision = sonar_checkout.resolve(github, head=run.head_sha, base=M, number=n)
        # existing check: PR n is open, targets main of this repository, base.sha == M,
        # head.sha == run.head_sha, branch name matches a strict pattern
    require revision.repository == run.head_repository.full_name
source = sonar_checkout.checkout(scratch, revision)        # fetches main and the PR head into a
        # private repo with object and size limits, then writes the head tree as plain files;
        # no hooks, filters, LFS or submodules
coverage = canonical_report(report, source, CORES)         # rewrites the only accepted data
if PR: wait_for_main(M, limit 10 min)                      # Sonar's latest computed main
       # analysis is for M and has every measured file; else fail "no Sonar analysis of main M"
recheck: PR head and M still current (push: M still the tip); else skip
sonar_sandbox.scanner(image pinned by digest, read-only tree, trusted properties from
                      trusted/tools/ci/sonar-project.properties, canonical report,
                      token on stdin, sonar.scm.revision = head,
                      PR keys or none for main, sonar.qualitygate.wait=true)
sonar_cloud.confirm(revision, task, metrics)               # task, revision, imported counters
                                                           # and App 12526 check on the head
```

Branch names and titles are only ever passed as argument values, and no workflow expression puts
PR-controlled text into a `run:` line. The consumer job never checks out PR code into its
workspace. The scanner reads the head tree only as data, in a container with no write mount.

### 6.4 Failure and recovery

| Case | Result | Recovery |
|---|---|---|
| Producer fails, or a fork run is still awaiting approval | No consumer job and no Sonar check, so the PR stays blocked | Fix the tests, or approve the run |
| Consumer is dormant (variable unset) | Job skipped. Automatic analysis keeps posting the checks | None needed |
| Artifact missing, extra, oversized or malformed | Consumer fails before the token is used | Re-run the producer |
| PR claim mismatch (number, head, base, repository) | Fails | Investigate; possible spoofing |
| PR's `base.sha` is not the current `main` (the existing `resolve` check) | Fails | Update the branch; required anyway under (b) |
| PR head or `main` moved before the scan | Skips with a notice | The newer run publishes |
| Sonar's `main` analysis queued, failed or for another SHA | Waits 10 minutes, then fails naming the missing baseline | Re-run the `main` consumer, then this one |
| Overlapping `main` runs finish out of order | An older run skips, because it is no longer the tip | None needed |
| Scanner, network or Sonar error | Fails. A partial task is not confirmed | Re-run |
| Token expired or revoked | Fails at authentication. The token is not printed | The owner rotates the Environment secret |
| Green check left over after `main` advances | Blocked by the merge-time gate (b): the PR must update, which starts a new run | Update the branch |
| Cutover qualification fails | The owner unsets the variable and turns automatic analysis back on in the same window | Fix, then re-review |

### 6.5 Proposed resolutions for the open choices

The owner confirms each one. Each is marked `(decision needed)` in sections 1 to 3 and 5.

| Choice | Proposed |
|---|---|
| Merge-time current-base gate | (b) "Require branches to be up to date", turned on before cutover |
| Scanner pinning | (i) the digest-pinned scanner image under rootless Podman. If rootless Podman with pasta cannot run on `ubuntu-24.04`, fall back to (ii) the action pinned by SHA, plus a checksum check on the scanner download |
| Measured scope | The two cores now. `tools/dashboard/` follows in a separate PR after `dashboard-gates` |
| Unmeasured Python | (a) list it in `sonar.coverage.exclusions` in the trusted properties. A contract test fails if any tracked Python file is neither measured nor excluded |
| Coverage condition on new code | 100% on measured files, set by the owner in the Sonar quality gate |
| Publisher | Keep it as break-glass, unused until it is qualified |
| Actions policy | Section 5 (ii), done by the owner before cutover |
| Bash coverage | None |

### 6.6 Tests

- Contract tests (`tests/test_ci.py`):
  - Both workflow files: exact triggers and types, workflow-level `permissions: {}`, the job
    permissions listed above, `persist-credentials: false`, and action pins with version comments.
  - The consumer: its `if:` condition, the Environment name, the token on one step only, and no
    `${{ github.event.* }}` text in any `run:` line.
  - Names: no `pull_request_target`, and no job or workflow name containing `SonarCloud`.
  - The trusted properties file covers every tracked Python file through the measured list or
    the exclusions.
- Unit tests (`tests/test_sonar_ci.py`, with GitHub, Sonar, Git and Podman stubbed and a scratch
  `HOME`):
  - every artifact rejection;
  - a forged PR number, head, base or repository;
  - a fork event with an empty `pull_requests`;
  - the PR head or `main` moving before the scan;
  - the `main` analysis missing, failed, out of order or for another SHA;
  - a `main` run that is no longer the tip;
  - the token never appearing in argv, a child environment, logs or exceptions;
  - every skip path exiting without calling the scanner.
- Regression rule from `AGENTS.md`: each review finding gets a test that fails on the previous
  commit and passes on the new one.
- Live qualification happens only during the attended cutover (section 1): `main` plus a
  same-repository, fork, Dependabot, Renovate and documentation-only PR, an old green check after
  `main` advances, and a failed `main` run.

Human review of this plan is part of [prd_k](prd_k.md)'s Human review checkbox.
