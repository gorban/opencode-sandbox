# prd_k1 · Python test coverage in SonarQube Cloud

Parent: [prd_k](prd_k.md#first-merge-gate--sonarqube-cloud) · [Index](README.md) · related:
[prd_o2](prd_o2.md) (which Python suites CI runs), [prd_o3](prd_o3.md) (wheel caching),
[Coverage baselines](../ci-baselines.md), [Trusted publisher](../sonar-publisher.md),
[SonarQube Cloud](../sonarqube.md)

SonarQube Cloud shows no coverage for this project. Three things need deciding: how a coverage
report reaches Sonar without exposing an analysis token to pull request code, which code the
report measures, and whether GitHub's own coverage and code quality rules add anything. The plan
follows the [implementation review gates](README.md#implementation-review-gates). K1-A is
implemented on `sonar-ci-coverage`, dormant until the owner switches it on
([CI coverage for SonarQube Cloud](../sonar-ci.md)).

## Where things stand

- The project uses **automatic analysis**. Its settings are in `.sonarcloud.properties`.
  Automatic analysis cannot import coverage reports, so Sonar shows none. `sonar-ci-coverage`
  adds the trusted `tools/ci/sonar-project.properties` and the two K1-A workflows, which stay
  dormant until the owner switches them on.
- `tools/ci/core_coverage.py` (job `Python coverage baseline` in
  `.github/workflows/ci-baselines.yml`) measures statement and branch coverage of
  `oc_bridge_merge.py` and `oc_controller.py`. It uses a hash-pinned Coverage.py wheel in a
  private venv, and writes `coverage.xml` to scratch, then discards it. On `sonar-ci-coverage`
  the K1-A consumer runs the same harness itself (see the trusted measurement item below).
- The [maintainer-run publisher](../sonar-publisher.md) already measures those two cores in a
  rootless Podman sandbox, validates and rewrites the report (`tools/ci/sonar_coverage.py`), and
  runs a digest-pinned scanner image (`tools/ci/sonar_sandbox.py`) with the token on standard
  input. It is unqualified, and automatic analysis is still on.
- [PR #36](https://github.com/gorban/opencode-sandbox/pull/36) showed that Sonar imports
  coverage from a scanner run and that coverage on new code drives the gate.
- Read without credentials on 2026-11-30: the project's quality gate
  (`opencode-sandbox zero new issues`, id `167354`) already fails on `new_coverage` below 100.
  It never applies today. Automatic analysis imports no coverage, so `main` has no coverage
  measures and every PR reports 0 new lines to cover, even PR #197 with 739 new lines. When
  that count is 0, Sonar leaves the `new_coverage` condition out of the PR's gate result
  entirely (PRs #196 to #198 show five conditions). On a documentation-only PR, Sonar also
  omits `new_lines_to_cover` itself.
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

These go into the Gate 1 walkthrough. Each needs a regression or contract test. Checked items
are implemented, with their tests, on `sonar-ci-coverage`.

- [x] **No privileged trigger runs PR code.** Never use `pull_request_target` for this. The
  producer stays on `pull_request` (and `push` to `main`) with `permissions: {}` and no secrets.
  Since revision 3 it checks out nothing and measures nothing. It uploads only a small metadata
  file with exactly the keys in [section 6.2](#62-producer-normal-flow): schema version, event,
  head SHA and PR number. It has no base SHA, because the consumer binds the base itself. The
  upload uses a pinned `actions/upload-artifact` with one day of retention. It has no `paths`
  filter, so documentation-only PRs still get a check.
- [x] **Coverage is measured by trusted code** (revision 3, from the PR #209 review). When a PR
  ran its own `core_coverage.py`, it could hand in any hit counts. `canonical_report` checks
  syntax, not that tests produced the numbers. So `validate` measures the PR **head** itself. It
  uses the pinned harness from the trusted `main` checkout: `core_coverage.COVERAGE_ENTRY`, the
  hash-pinned Coverage.py wheel and the include list. These run the PR's two core suites through
  `sonar_sandbox.measure`, in a rootless container from a digest-pinned image with
  `--network=none`, all capabilities dropped and the PR tree mounted read-only. The head, not
  the merge commit, because GitHub counts the Sonar check only on the head SHA and the report's
  line numbers must match the analyzed tree. The artifact may hold only `meta.json`, so a report
  in it is rejected. Residual: the PR's tests **and the measured source code** run in the same
  process as the tracer, and the coverage data file is writable there. So PR code can still
  affect the measured hits, through Coverage.py's in-process API or its data file. Such a change
  is in the PR's test or source diff, which review covers. The trusted harness and the artifact
  boundary stop a PR from replacing the harness or handing in its own report. They do not make
  the percentage **an attestation against hostile PR code**: it is a reviewed quality signal.
  The PR #209 re-review accepted this residual on those terms. Tests: a forged all-covered
  report in the artifact fails, and a PR that rewrites its coverage script still gets main's
  harness.
- [x] **The consumer trusts nothing in the artifact.** `on: workflow_run` with `types: [completed]`,
  limited to the producer workflow. It proceeds only when the triggering run succeeded, its event
  is `pull_request` or `push`, its workflow path is the expected file, and its `head_sha` is a full
  SHA. It downloads exactly one named artifact by run ID with a pinned `actions/download-artifact`
  into an empty directory outside any checkout, and enforces a size cap. It accepts only its own
  measurement, through `canonical_report` (framing, size, measured-file allowlist, line and
  condition syntax), and writes a rewritten copy.
- [x] **Untrusted bytes never reach a token-bearing process.** The consumer has two jobs, each on
  a fresh runner. `validate` has no Environment and no secrets. It downloads the producer's
  artifact, validates it, and uploads only a canonical, bounded report and a small identity
  receipt. `scan` needs `validate` and is the only job with the Environment. It checks the
  receipt and the report's hash, and hands the canonical report to the scanner as a file. Its
  Python never parses the producer's bytes. If validation fails, `scan` never starts, so the
  token is never loaded. Inside `scan`, the PR head is fetched in a step without the token. With
  the token, the untrusted tree is read only by the scanner in its container, as with the
  publisher.
- [x] **PR identity comes from GitHub, not from the artifact.** For fork PRs
  `workflow_run.pull_requests` is empty, so the artifact's PR number is a claim. The consumer
  reads that PR from the API and requires that its head SHA equals `workflow_run.head_sha`, that it
  targets `main`, and that it is still open. If the PR head has moved since, it skips publishing so
  that the newer run publishes instead. Branch names and titles are passed as argument values,
  never interpolated into a shell.
- [x] **The source is data.** Check out the PR head with `persist-credentials: false`, no LFS and no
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
- [x] **Least privilege.** Each consumer job has `actions: read` (artifacts), `contents: read`
  and `pull-requests: read`, nothing else. Only `scan` names the Environment. Sonar's GitHub App
  posts the check, so no `checks: write` is needed. `permissions: {}` at workflow level.
- [ ] `(decision needed)` **Scanner pinning.** (i) Run the digest-pinned `sonar-scanner-cli` image
  from `tools/ci/sonar_sandbox.py` under Podman on the runner, the same artifact the host
  publisher uses. Recommended: one reviewed scanner for both paths, and the token handling is
  already written. About 0.5 day more to qualify Podman on `ubuntu-24.04`. (ii)
  `SonarSource/sonarqube-scan-action` pinned by full commit SHA. Less code, but a pinned action
  and a download checksum do not give the read-only container, private store, source-as-data and
  standard-input token boundaries that (i) has. So (ii) is not a fallback. It can be chosen only
  after its own design for isolation, credentials, artifacts and scanner settings passes a
  separate Gate 1 review. If (i) cannot qualify on `ubuntu-24.04`, the cutover stays blocked
  until it does or a reviewed alternative exists. Either way, Renovate keeps the pin current and
  nothing runs from a tag. `sonar-ci-coverage` implements (i). A probe with no token on
  `ubuntu-24.04` (2026-11-30) verified the private rootless store, pulled the pinned scanner, ran
  SonarScanner 8.4 and reached sonarcloud.io through `pasta`. The probe branch was deleted.
- [x] **Ordering and concurrency.** One concurrency group per PR and one for `main`, without
  cancelling runs already in progress. Pass the analyzed SHA explicitly (`sonar.scm.revision`)
  and PR keys explicitly (`sonar.pullrequest.key`, `.branch` and `.base`).
- [x] **Exact-base freshness, failing closed.** The separate concurrency groups do not order a
  PR analysis after the `main` analysis it compares with. So every consumer run binds to one exact
  `main` SHA, `M`, and runs trusted code from that same SHA.
  - Both consumer jobs require that `github.sha`, the commit the workflow was loaded from, is
    GitHub's current `main` tip, and check out `trusted/` at exactly that SHA. If `main` moved
    first, the run stops without publishing. Code, properties and exclusions therefore always come
    from the `main` the analysis compares with, never from an older one.
  - A `main` run publishes only if its pushed SHA is still GitHub's `main` tip when it starts and
    again just before the scanner runs. Otherwise it skips, because a newer run publishes. A
    failed `main` run blocks PR qualification until it is re-run.
  - A PR run binds to one exact `main` SHA: GitHub's tip when the run starts. The analyzed
    checkout fetches `main` at that SHA, so Sonar's new-code diff uses it. Before publishing, the
    run requires a verified K1-A baseline for that SHA (next item). If the `main` analysis is
    queued, running or failed, the run rechecks for a bounded time (for example 10 minutes). It
    then fails with a message naming the missing baseline. No PR analysis is published, so the
    required check stays missing and the PR stays blocked until a re-run.
  - **The `main` analysis must be a K1-A coverage baseline.** This replaces the publisher's
    `verify_baseline` and its host state file. When a `main` run's `confirm` succeeds, its `scan`
    job uploads a receipt artifact named `sonar-baseline-<M>`. The receipt holds the Sonar task,
    analysis key and date, the identity (trusted commit `M`, scanner digest, wheel hash,
    properties hash, measured files), the gate policy from `mode_policy`, and the imported
    counters. A PR run accepts only a receipt from a successful `workflow_run` run of
    `.github/workflows/sonar-analysis.yml` on `main` at commit `M`. Then it requires:
    - that the receipt's identity equals its own (both run trusted code `M`);
    - that its policy equals the current policy, with automatic analysis off;
    - that Sonar's latest `main` analysis is the receipt's analysis, at `M`;
    - that Sonar's imported counters for every measured file equal the receipt's.

    An automatic or other analysis of the same `M`, or one with missing or different coverage,
    fails. The receipt's contents are claims checked against Sonar, not trusted on their own.
  - Just before publishing, the run checks again that the PR head and the bound `main` SHA are
    still current. If either has moved, it skips, and the run for the newer revision publishes.
  - **A merge-time gate on a current base: deferred by the owner on 2026-11-30**, until most
    of the currently planned functionality lands, so that parallel work is not slowed. The owner
    accepts the risk: a PR's green Sonar check can be computed against an older `main`, and
    PRs that are green on their own can combine into a `main` that fails. The `main` analysis
    after every merge detects this, but does not prevent it. The Gate 1 reviews made this gate
    a cutover prerequisite, so the reviewers re-check the deferral before the switch.
    The PR #209 review held that the deferral needs an explicit revised Gate 1 verdict. So the
    switch-on runbook ([CI coverage](../sonar-ci.md), step 5) does not proceed until either (b)
    is on or such a verdict is recorded here.
    **Revised Gate 1 verdict, recorded:** the PR #209 re-review at `92e4c75` accepted the
    owner's temporary deferral for this quality gate. Its stated consequence: after `main`
    moves, a PR's earlier green check can still let it merge, and a failing `main` analysis
    after the merge detects that failure but cannot prevent it. The acceptance does not make
    checks current-base bound at merge time. (b) stays recommended once parallel-branch churn
    is acceptable, and (c) still needs its own review.
    "Require branches to be up to date" is off, so a PR's green Sonar check stays green
    after `main` advances, and it can satisfy the ruleset before any new analysis posts. The checks
    above do not close that window. The options when it is revisited:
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
  - Gate 1 tests cover:
    - overlapping `main` runs that finish out of order;
    - a failed `main` run;
    - a PR run that starts before its `main` analysis exists;
    - `main` moving before a run binds it;
    - the PR head or `main` moving during an analysis;
    - a same-SHA `main` analysis without the receipt, or with absent or mismatched imported
      coverage;
    - an old green PR check after `main` advances.
- [ ] **A fresh check, including when no new line is coverable.** Keep every input of the
  existing `confirm`, which compares checks from before and after the scan:
  - the latest App 12526 check ID, and a timestamp taken just before the scanner starts;
  - the canonical counters;
  - the measured files the PR changes.

  `confirm` then requires a newer, completed check on the head after that time, whose
  conclusion matches the gate (implemented on `sonar-ci-coverage`). A documentation-only PR has
  no new coverable lines. Neither does
  one that changes only excluded Python, or only comments in a measured file. The existing
  `gate_for` rejects a PR whose `new_coverage` condition has no value. So the consumer counts new
  coverable lines itself, from the diff between the merge base and the head over the measured
  files, intersected with the canonical report's coverable lines. It accepts a `new_coverage`
  condition that is missing or has no value only when that count is 0 and Sonar's
  `new_lines_to_cover` is also 0. Sonar omits both when nothing is coverable (see above), so an
  omitted measure counts as 0.
  Otherwise it requires a computed value, which must be 100 when the gate passes. It never
  accepts `ignoredConditions`. The owner turns off the project setting that ignores coverage and
  duplication on changes under 20 lines. It is on by default in SonarQube Cloud, and its key
  cannot be read without credentials, so the consumer does not read it. Instead, rejecting
  `ignoredConditions` makes a small PR fail closed while the setting is on. The cutover records
  Sonar's actual response for each of these PRs. If it differs from this rule, the switch rolls
  back, and the rule is revised and reviewed again.
- [ ] **Qualify the bot paths.** Confirm on a real Dependabot PR that the `workflow_run` consumer
  gets the Environment secret. GitHub restricts secrets on runs that Dependabot starts. If the
  consumer is restricted, the fallback is the maintainer publisher for those PRs, or a maintainer
  re-run of the consumer. Never a Dependabot secret. Confirm the same for a Renovate PR and a fork
  PR.
- [ ] **Dormant merge, attended cutover.** The consumer can only run from `main`, and Sonar rejects
  a scanner run while automatic analysis is on. So merge the consumer behind an owner-set
  repository variable (for example `SONAR_CI_ANALYSIS`), which keeps it a no-op until switched on.
  Prerequisites: the consumer has passed external and human review, and one of these holds:
  the merge-time current-base gate, (b) or a reviewed (c), is in place; or a revised Gate 1
  verdict accepting the owner's deferral is recorded (section 1; recorded at `92e4c75`). Under
  the deferral, a PR's older green check can satisfy the ruleset, and only the `main` analysis
  after the merge detects a combined failure. If K1-A is chosen, this replaces the
  publisher prerequisite in [prd_k](prd_k.md#first-merge-gate--sonarqube-cloud). The publisher
  does not need to qualify before this cutover.
  Qualification can only happen during the switch, because Sonar rejects scanner runs while
  automatic analysis is on. So the switch is bounded and attended. In a quiet window: turn off
  automatic analysis, set the variable, analyze `main`, push or re-run one PR of each kind
  (same-repository, fork, Dependabot, Renovate, documentation-only, excluded Python only, and a
  comment-only change to a measured file), and record the Sonar task, App 12526 check, analyzed
  SHA and imported counters for each. If any case fails, roll back
  within the same window: unset the variable and turn automatic analysis back on. Re-run the
  producer on PRs that were open before the switch.
  - First attempt, 2026-12-01 (PR #209 merged as `483f3ad`): failed on the first `main` run
    and was rolled back within about two minutes. The consumer's tree check
    (`sonar_checkout.parse_tree`) rejected `main` at `370d940`. A web-UI spike had added SvelteKit
    route folders named `[section]`, and brackets were not allowed in a path. `main` had also
    grown to 16.6 MB, over the 16 MB tree limit, so a second check would have failed next.
    `validate` failed before any scan, so nothing reached Sonar and the token step never ran.
    Every open PR kept its green check from automatic analysis.
  - The fix (`sonar-ci-bracket-paths`) allows `[`, `]` and `=` in path components and raises
    the bounds to 10,000 files and 64 MB, with a 4 MB listing cap. `.`, `..`, `.git`, links,
    submodules, control characters, backslashes and wildcards stay rejected. A contract test now
    runs `parse_tree` over the repository's own tree, so a PR that would break the consumer
    fails its own tests. A dry run of the real checkout passed for `main` at `370d940`
    (718 files) and for PR #211.
  - Second attempt, 2026-12-01 (#213 merged as `d60b800`): `validate` measured `main`, and
    the scanner ran in the rootless sandbox and published analysis `1645c21a…` (task
    `AaIwLy5g…`). Sonar imported coverage for the first time: 862 lines to cover with 17
    uncovered, and 230 conditions with 16 uncovered, equal to the trusted measurement. Then
    `confirm` refused the task: for the main branch SonarQube Cloud leaves the task's `branch`
    empty, and `task_snapshot` required `'main'`. So no baseline receipt was kept, PR runs had
    nothing to compare against, and the owner rolled back after about 13 minutes. PRs pushed in
    that window (#185, #212, #215, #216) were left without a Sonar check until a new push.
  - The fix (`sonar-ci-main-task`) accepts an empty `branch` on a `main` task, still with no
    `pullRequest`. The exact task ID and its analysis ID remain the binding. A replay of the
    whole `main` `confirm` against the published analysis, with Sonar's token-free reads,
    passed with this change: task, analysis identity, gate (`ERROR`) and imported counters.
  - Observed during that replay: `api/ce/component` ignores `branch` and `pullRequest` and
    returns the project's latest task and the whole queue. On 2026-12-24 six concurrent PR
    publications overlapped within 42 seconds and 5 of 6 failed confirmation (`A different Sonar
    task is current` or `A competing Sonar analysis was queued during publication`) even though
    SonarQube Cloud processed all six cleanly. Fixed by querying our own task's state directly
    from `api/ce/task?id=<TASK_ID>` (pinned alongside `api/ce/component` in `CE_URL` in both
    `sonar_cloud.py` and `sonar_http.py`), ignoring only clearly foreign PR tasks (and empty/main
    tasks during PR runs) in the shared `api/ce/component` scan while failing closed on same-target
    or untargeted competitors, and tightening `confirm()`'s final check so `now != observed` or
    any `project_pull_requests/list` / `latest_main` change fails closed.
  - `main`'s gate is `ERROR` under both methods. Automatic analysis already counted 1 new
    issue (a C const cast). The scanner adds 3 S3415 issues in spike scripts, and 97.2%
    coverage on new code, because the new-code definition is "previous version" and no
    version was ever set. PR gates use only the PR's own changes.
  - The PR #217 review found that a red `main` gate still blocked every PR. `scan` exited 1 for
    any gate other than `OK`, so the receipt upload (GitHub's default `success()` condition)
    was skipped, and PR runs accept only successful `main` runs. Now a verified `main` analysis
    exits 0 and keeps its receipt whatever its gate says, with a warning naming the gate. The
    receipt proves which analysis is `main`'s latest and what it imported, not that it passed.
    Sonar's own check on the `main` commit still shows the failing gate. A PR's gate still
    decides its run.
  - Third attempt, 2026-12-01 (#217 merged as `8c059b8`): the `main` run succeeded end to end.
    It confirmed analysis `6d645d1c…`, warned that `main`'s gate is `ERROR`, and kept
    `sonar-baseline-8c059b8…`. The first PR, #211, failed in `validate` with "The open pull
    request does not match the approved head and base". `resolve` required GitHub's
    `base.sha` to equal the current `main`, but that field is `main` as of the PR's last push.
    So every PR not pushed since the latest merge was refused, which was stricter than
    "Require branches to be up to date", the rule the owner had deferred. Rolled back after
    about 8 minutes.
  - The fix (`sonar-ci-pr-base`), as the owner asked: a PR runs against the **latest** `main`,
    without being updated to it. The consumer still binds each run to the current `main` tip,
    whose analysis is the verified baseline that Sonar compares the PR with. It no longer
    requires the PR's own `base.sha` to be that tip. The PR's changes are computed from the
    merge base of the PR head and the current `main`, which is how Sonar's scanner finds the
    PR's new lines, so the two counts still agree. The PR head is measured and checked,
    because GitHub and Sonar attach the check to the head commit. The maintainer publisher
    keeps the stricter rule.
  - Fixed after the fourth attempt (`sonar-ci-moving-main`): merges landing every few minutes made
    almost every run fail. A run that bound one `main` failed at its next check with "The approved
    base is no longer the current upstream main", or waited ten minutes for a baseline that a
    superseded `main` never published, and a pushed PR failed instead of skipping. Now:
    - Runs for `main` queue in one concurrency group and each publishes its own commit, even after
      later merges. Upstream `main` must still contain it; a rewritten `main` fails. GitHub does
      not order queued runs by commit, so before the scanner a `main` run checks Sonar's latest
      `main` analysis: a newer one makes this run skip, and one outside its history fails
      (PR #233 review, P2).
    - A PR binds to the newest `main` in `prepare`, not the one `validate` saw. Its coverage does
      not depend on `main`, and its new lines are counted from its merge base, which must be
      unchanged. That `main`'s own run must have published a baseline with the same harness.
      Merges during the scan alone do not stop it.
    - A pushed or closed PR skips: its newer head has its own run.
    - When a PR still cannot use the newest `main` (its merge base changed, the newer `main`
      changed the harness, its baseline never appeared, or a newer `main` analysis was published
      during the run), the run skips and the `retry` job dispatches the workflow again for the same
      producer run, up to twice (three tries in all). `retry` holds `actions: write`, checks
      out nothing and reads no artifact, and does not dispatch once the PR's head has moved.
    - A published `main` analysis counts as newer only if its revision descends from the bound
      commit and upstream `main` still contains it. Another analysis at the bound commit, or an
      older or unrelated revision, fails at every check. A harness change is retried only after
      the baseline's `main` and policy match and it measured every core (PR #233 review). With
      the same harness, a baseline for the bound commit must measure exactly the files the
      trusted tree's inventory lists. A baseline for a newer `main` may add or drop package
      files, so each one must only be within the include list.
    - The scan job holds a concurrency group per PR (or `main`), so a dispatched retry and a
      producer run never scan the same PR at once (PR #233 review, P3).
  - Fourth attempt, 2026-12-01 (#219 merged as `9a53a0b`): **succeeded, and left on.** The owner
    turned off automatic analysis and paused merges, and the variable was set at 14:19 UTC.
    - `main` at `9a53a0b`: consumer run 46666058018, task `AaIx_BD4KruWrccPC2FP`, analysis
      `6bda10b1…`. Imported `oc_bridge_merge.py` 375 lines (3 uncovered) and 94 conditions
      (1 uncovered), and `oc_controller.py` 487 lines (14 uncovered) and 136 conditions
      (15 uncovered), which match the trusted measurement. `main`'s own gate is `ERROR`, with
      new coverage 97.2. The run warned and kept `sonar-baseline-9a53a0b…`, as designed.
    - All 13 open PRs with a producer run were analyzed against `main` `9a53a0b`, although
      GitHub's `base.sha` for each was an older `main` (`8c059b8`, `d60b800` or `370d940`).
      Every run measured the PR head and confirmed a newer App 12526 check whose conclusion
      matched the gate:

      | PR | Kind | Head | Task | App 12526 check | Gate |
      |---|---|---|---|---|---|
      | #225 | excluded Python only | `71fea63` | `AaIx_4JV3lhZu1riqttx` | 142712670997 | OK |
      | #224 | excluded Python and docs | `c2c9108` | `AaIyAwAWqzqFiCtChj9a` | 142715299546 | OK |
      | #223 | excluded Python and docs | `0fc01b9` | `AaIyBfJlMcTcds9bIXE7` | 142717544036 | OK |
      | #222 | excluded Python and docs | `c51aa58` | `AaIyCSfj3lhZu1riqvfW` | 142719939472 | OK |
      | #221 | excluded Python and docs | `6a70e55` | `AaIyDDpbTWBbTSWRTjak` | 142722251301 | OK |
      | #220 | excluded Python and docs | `3de456a` | `AaIyD4xaUxbtMMkbmyvY` | 142725310449 | ERROR (its own new issues) |
      | #218 | no Python | `c4a316b` | `AaIyE0WXUxbtMMkbmzFa` | 142727822557 | ERROR (its own new issues) |
      | #218 | no Python, fresh push | `ceb601a` | `AaIyF26l-CGfbgM8_m3P` | 142731074452 | OK |
      | #216 | excluded Python only | `df56354` | `AaIyFluEzDuw0DNKIR8s` | 142730239562 | OK |
      | #215 | excluded Python and docs | `fba4f9a` | `AaIyGgBr-CGfbgM8_nIX` | 142732647947 | OK |
      | #214 | no Python | `354b47e` | `AaIyHNSNRbu_2x0vkDWq` | 142734787809 | OK |
      | #212 | excluded Python and docs | `63e41f3` | `AaIyH8B3umCXnVJ8ej5r` | 142737016517 | ERROR (its own new issues) |
      | #211 | documentation only | `2df1e90` | `AaIyIxnhGyTn6M6tkUSY` | 142739589419 | OK |
      | #185 | Renovate | `7ae8ab1` | `AaIyJj6_Cu0js6MxSE_2` | 142742069333 | OK |

      No PR changes a measured file, so each had 0 new coverable lines, and Sonar omitted
      `new_coverage`, as predicted. The three `ERROR` gates fail on new issues and ratings,
      which match what automatic analysis reported for those PRs before the switch. #218's
      fresh push at 14:48 ran unattended: its producer and consumer started from the push,
      with no re-run.
    - Not yet qualified, because no open PR is of these kinds: a fork PR, a Dependabot PR, a
      comment-only change to a measured file, and a PR with new coverable lines in a measured
      file. The last is the path that enforces 100% coverage on new code. The Renovate run was
      a maintainer re-run, not one started by Renovate's own push.
- [x] **Required check names.** Record which contexts CI-based analysis posts. The ruleset requires
  both `SonarCloud Code Analysis` and `SonarCloud`. If one stops appearing, every PR blocks, so the
  owner updates the ruleset in the same cutover window. Agents never change it.
  Recorded in the fourth attempt: CI-based analysis posts both. `SonarCloud Code Analysis`
  (App 12526) is posted for every analysis. `SonarCloud` (App 57789) reports new alerts in the
  PR's changed code. It is posted once per commit, so a re-run on a commit that automatic
  analysis already checked keeps the earlier one. #218's fresh push `ceb601a` received both from
  CI-based analysis (14:52 UTC), as did #185, which had neither before. The ruleset needs no
  change.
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
- [x] Other Python modules join **by package, each at 100%** (`codex/sonar-root-cores`),
  decided by the owner on 2026-12-01
  (also recorded in [prd_o2](prd_o2.md)). One PR per package adds it and its suites to
  `PACKAGES` in `core_coverage.py`, removes its directory from `sonar.coverage.exclusions`, and
  brings every file in it to 100% of lines and branches. The owner merges one at a time, each
  with green CI.
  - Measured locally on 2026-12-01, with the CI suites under Coverage.py (lines and branches
    combined, a lower bound because subprocesses are not traced): about 38,000 statements of
    production Python, about 79% covered. Sonar then imported 761 statements, from the two cores.
  - Order, smallest gap first. Coverage at the start is in brackets:
    - [x] `oc_claude` [94%] (`sonar-coverage-oc-claude`).
    - [x] `oc_providers` [92.5%] (`sonar-coverage-oc-providers`). The measurement now sets
      `TMPDIR=/tmp`. With the earlier `TMPDIR=/measure`, a world-writable tmpfs that is not
      `/tmp`, the config directory walk refused every scratch directory as unprotected. That walk
      trusts a world-writable parent only at the sticky `/tmp`, as on the runner. One unreachable
      check was removed: no two canonical labels normalize alike, and TOML keys are unique.
      In the container, the member refusals in the profile set parser showed as uncovered,
      although the tests passed. Coverage.py's Python tracer on Python 3.12 drops the last arc of a
      raising function called from a generator expression. A direct test of the member parser
      covers them. A lock race in the standing approval writer was covered only by timing, so a
      direct test now covers it.
    - [x] `oc_google` [88.7%] (`sonar-coverage-oc-google`). Three changes to the measurement:
      - The suites run from a write-protected copy of the tree, owned by the measuring user,
        under `/measure/home`. The relay builder pins its own checkout, and it trusts only a parent
        that the user owns. The read-only mount at `/work` sits under the root-owned `/`. On the
        runner the checkout's parent belongs to the user.
      - `REPORT_LIMIT` rose from 500,000 to 4,000,000 bytes. With oc_google the report was 515 KB,
        about 42 bytes per statement.
      - The native CLI verifier test patched `os.fspath` before resolving `builtins.open`. The
        tracer then called the patched function on new code. It now patches its own targets
        first.

      An in-process peer runs the offline ACP dialogue, because the fixture's namespace tests
      need Bubblewrap, which the container lacks. Two checks that no input could reach were
      removed, the relay's argv delta and a cleanup branch in registration.
    - [x] `oc_workflow` [85.6%] (`sonar-coverage-oc-workflow`). No change to the measurement.
      The probe suite needs `git`, which the Debian image has. The measurement copy leaves out
      `.git`, and the probe tests build their own repositories.
      - Most of the change is new tests: `tests/test_oc_workflow_module_edges.py` for the
        smaller modules, and new classes in the existing suites, which reuse their fixtures.
      - The six Wave 2A supervision modules that PRD N brought in are included. Their four
        suites joined the package's measured suites.
      - One real fix: a kernel boot id that is not ASCII now maps to `BOOT_ID_UNAVAILABLE`
        instead of escaping as `UnicodeDecodeError`.
      - Checks that an earlier step already guarantees were removed, or became asserts that keep
        the type narrowing. Each is justified in its commit. Compare-and-set misses are forced in
        tests with SQLite TEMP triggers.
      - The measurement receipt grew to about 13.5 KB of the 16 KB `RECEIPT_LIMIT`.
    - [x] `RECEIPT_LIMIT` rose from 16 KiB to 64 KiB (`sonar-receipt-limit`) and
      later to 128 KiB. The receipt and baseline include per-file counters. Growth tests
      use twice the file inventory with wide counters and keep a quarter of the limit free.
      After the trusted reader pins landed, the CI and local publisher limits rose
      together to 256 KiB with a 192 KiB test ceiling. A rollback needs its own pin stage.
    - [x] `oc_orchestrator` [68%] (`sonar-coverage-oc-orchestrator`). No change to the
      measurement.
      - The proof drives real Podman through `host-spawn` and runs parts of itself inside
        namespaces. The new `tests/test_orchestrator_module_edges.py` therefore runs those parts
        in process:
        - `runtime` runs against an in-memory fake host that answers its Podman calls;
        - the Claude fixture's entry points run through `runpy`, the shim through a symlink
          named `claude-shim`;
        - owner and relay run with patched descriptors, paths and sockets.
      - One check is removed, with its proof in the commit: `reply_bytes` limited the size of a
        body built from two fixed frames.
      - `claude.seed` reads its size bound from a new `OPENCODE_SIZE_LIMIT` constant, so a test
        can lower it.
    - [x] `tools` [80%] (`sonar-coverage-tools`). The CI and Sonar tooling in `tools/ci` is now
      measured like any package, by its seven suites.
      - Most paths drive Git, Podman, Sonar, GitHub or signals, so the new
        `tests/test_ci_module_edges.py` and edge classes in `test_sonar_ci.py` and
        `test_ci_toolchain.py` run them in process against fakes. Nothing reaches a real
        engine, network or terminal.
      - The script entry points run through `runpy`. The attended publisher's handler is reached
        through a `sys.flags` whose `isolated` raises, so `main()` never clears the test
        process's environment.
      - Two checks no input could reach are restructured, each with its proof in the commit:
        the supervisor's `drained` guard in `execute`, and the publisher's parent walk in
        `trusted_directory`.
    - [x] `oc_openai` [74%] (`sonar-coverage-register-oc-openai`), after six test PRs: #275
      (`managed`), #278 (the canary modules), #281 (session broker and protocol), #282 (worker and
      shell cleanup owner), #283 (the remaining 19 modules) and #284 (owner-check pins), each
      reviewed and merged on its own.
      - Most of the new tests drive the package's refusals directly, against scratch directories,
        loopback and socket pairs, scripted Podman and provider fakes, `runpy` for the pod-side
        script entry points, and a stand-in JWT module for the checks around signature
        verification. Each PR checked a set of one-line weakenings of its security checks.
      - Production changes are limited to unreachable branches written plainly, each with its
        proof: an atomic grant state, `run_worker`'s post-cleanup checks, two retry loops and a
        few guards in the session broker.
      - Three admission tests inject an interruption from their own `sys.settrace` hook. Under
        the pure-Python tracer a hook that raises corrupts the tracer's frame stack, and on
        Python 3.12 the suite crashed at exit. They skip only when a tracer is installed, and
        direct-injection tests reach the same recovery code under coverage.
      - The measurement changed in two ways. The measured copy of the tree moved from
        `/measure/home/work` to a private, user-owned tmpfs at `/src`: `oc-sandbox` refuses a
        source tree with a group- or world-writable ancestor unless a private ancestor of the
        user's comes first, so the proof harness and session broker suites refused to run under
        the world-writable `/measure`. The passwd home tmpfs is now `noexec`.
      - The measurement now takes about 520 s of its 600 s `MEASURE_TIMEOUT` on a workstation,
        up from about 340 s without oc_openai. The hosted coverage job ran about 15% faster than the
        workstation before this change, so the hosted margin is about a quarter of the limit. The
        harness change that measures a package's own suites in a second container
        (`ci/measure-dashboard-tools`) raises the limit to 1200 s per container.
    - [x] The ten root Python scripts (`oc-*.py`) are measured at 100% (`codex/sonar-root-registration`).
      - The pinned Python 3.12 container measures 1,827/1,827 statements and 620/620 branches.
      - The portable suites exercise the entry points in-process using scratch directories and
        controlled process, descriptor and service observations.
      - The coverage inventory lists the root script names and their suites explicitly.
    - [x] Require 100% statements and branches in both root cores (`codex/sonar-root-cores`).
      - `oc_bridge_merge.py` measures 375/375 statements and 94/94 branches. The merge suite
        checks that a digest failure enters recovery and retains the original inputs.
      - `oc_controller.py` measures 1,290/1,290 statements and 544/544 branches. The controller suite
        checks invalid fixture inputs, denial without state changes, and dispatch at the attempt cap.
      - The local report and hosted coverage baseline both reject an uncovered core line or branch.
  - The measurement container had to match the CI runner first. The first container was a
    minimal Alpine image that ran the suites as root, with a read-only `/tmp` and `/dev/shm`, no
    `git` and no `/usr/bin` coreutils. Three of the six `oc_claude` suites failed in it, and
    `oc_providers` and `oc_workflow` had a failing suite each. It is now the pinned
    `python:3.12-bookworm` image. The suites run as an unprivileged user mapped from the runner
    user (`--userns=keep-id`), with private tmpfs `/tmp` and `/dev/shm`, still with no network,
    no capabilities and a read-only tree and inputs. Limits rose to 256 processes, 2 GB and
    10 minutes.
  - The `Python coverage baseline` job now runs this same container on every PR, with no token
    (`tools/ci/coverage_check.py`). It fails below 100% on a measured package, or when the
    consumer could not measure the PR. So each package PR proves the measurement before merge,
    on the runner's own Podman. The job stays advisory unless the owner makes it required.
  - The report must hold every module of a measured package. A module that no measured suite
    imports is missing, and the run fails. A module that holds no statements, such as a
    docstring-only `__init__.py`, is accepted without lines and left out of the counters. Each
    root core must still have its own branch data (PR #229 review, P2).
  - The inventory of measured files refuses a link anywhere in a measured package, including a
    linked package directory, and anything but regular files and directories. One budget is
    shared by all measured packages: 5,000 entries of any kind, charged as each entry streams in
    so a very wide directory is refused without being listed whole, and 32 MB of Python source.
    Other files count as entries but not as bytes. The inventory opens the checkout once, each
    package as one component relative to it, and every directory below through its open parent.
    Each listed name is looked up again relative to that pinned parent when it is opened, with
    `O_NOFOLLOW`, and its type is checked on the opened descriptor, so a link or special file
    swapped in after the listing is refused, not followed. The consumer's checkout is already a
    bounded regular-file tree, but `coverage_check.py` reads an ordinary checkout (PR #229
    review, P3s).
  - Two lines of unreachable code were restructured, not excluded: the trailing `raise` in
    `fixture_protocol.read_answer` and the `parent is None` check in
    `PinnedProfile.verify_directory`. A contract test rejects `pragma: no cover` in measured files.
- [x] How Sonar treats Python files that are in scope but not yet measured: **(a)**. It follows
  from the owner's by-package decision on 2026-12-01: unmeasured packages stay excluded, so
  they do not fail PRs. The exclusions now list directories, not files, so a new top-level
  directory counts as unmeasured until it is measured or listed. The C helper in `oc_claude` stays
  excluded until C coverage is planned.
  - (a) List them in `sonar.coverage.exclusions` in the trusted scanner settings, and remove entries
    as modules join the report. Recommended: the gate stays meaningful on measured code and does
    not fail PRs because of unmeasured files. Each removal is a reviewed scope change. About 1 hour
    plus upkeep.
  - (b) Count them. This is honest, but every PR touching unmeasured Python fails the coverage
    condition until its suites are measured. About 0 hours, with high friction.
  - (c) Lower the coverage condition. This hides gaps in measured code too. Not recommended.
- [x] The coverage condition on new code: 100% on measured files. The owner's quality gate
  `167354` already has it, verified read-only on 2026-11-30. The other option was Sonar's
  default of 80%. Recommended: 100%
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
  - [Standalone Bash qualification replay](spikes/k1/bash-qualification/README.md) records
    the local paired-build and synthetic parse evidence. Shipped runtime measurement, hosted
    collection, and scanner registration remain open.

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

1. Done on branch `dashboard-gates`. On 2026-11-30 the owner chose to implement K1-A first
   (`sonar-ci-coverage`). So when `dashboard-gates` rebased onto current `main`, it added
   both workflow files to its closed list. It also mirrors its `.sonarcloud.properties` changes in
   `tools/ci/sonar-project.properties`, and a contract test keeps the shared keys equal.
2. The owner decides sections 1 to 3. K1-A was chosen on 2026-11-30. The
   [walkthrough](#6--k1-a-gate-1-walkthrough) proposes a resolution for each choice still open.
   The walkthrough gets both reviews, and the owner confirms the proposals.
3. A feature PR from current `main`: the producer keeps the report, the consumer is added in its
   dormant state, scanner settings are added, and contract tests are added. The `dashboard-gates`
   closed list of workflow files already holds the two new files (item 1), so no change to
   `tools/dashboard/` is needed for them ([section 5](#5--restrictions-on-new-workflows)).
4. External and human review, then merge.
5. The merge-time current-base gate is in place: (b) is turned on, or (c) is reviewed and merged.
   Or a revised Gate 1 verdict accepting the owner's deferral is recorded (recorded at
   `92e4c75`, [section 1](#1--getting-coverage-into-sonar)). Under the deferral, a PR's older
   green check can satisfy the ruleset, and only the `main` analysis after the merge detects a
   combined failure.
6. A bounded, attended switch, with qualification during it and rollback if it fails (section 1),
   including the exact-base freshness cases. The ruleset contexts are updated if needed. For K1-A,
   publisher qualification is not a prerequisite.
7. A separate PR adds `tools/dashboard/` to the measured scope.

### Coverage by area and parallel measurement

Keep one trusted analysis per admitted revision. Separate three questions. Which tests can
a change affect? Which collector owns each measured file? Which collectors share a runner?
A shared input can affect every area while each final coverage row has exactly one owner.
The advisory baseline checks the test merge. The trusted consumer measures the verified
head against its bound main. Keep those results distinct.

Start with parallel coverage lanes, then separate module dependencies and test ownership.
Consider selection by area only once an area builds independently. The immediate goal of
the boundaries is to let teams work independently with fewer collisions.

In a model of the last 60 first-parent PR merges through `4d0bdefb`, the proposed path
rules predicted full work on all 60, saving **zero minutes**. With separate registrations
and fixtures for dashboard, workflow, remote and provider tests, nine changes looked local
enough to consider partial runs. The other 51 still needed everything. Structural changes,
shared inputs and unknown paths kept the full run. These are projections only.

The most frequent shared blocker was `tests/test_openai_session_broker.py` (15 PRs).
Four other paths each affected 11 PRs, including `tools/dashboard/gate.py`, `docs/operations.md`,
`oc_openai/session_broker.py` and `tests/test_mixed_provider_launch.py`. Counts overlap.
The dashboard gate was the sole blocker on five PRs. Treating the entire gate as local would
raise the projection to 14 partial runs. Keep repository pins and workflow checks shared
when separating dashboard validation. Changing ownership alone saves no pin stage.

- [ ] **Prove equivalent reports in one trusted job.** Bind the expected parts, tests,
      requirements and file inventory to the protected base and exact source. Run untrusted
      tests in isolation without credentials. Verify complete disjoint ownership, canonical
      Python and generic report bytes, branch and line counts, and required cases. Keep the
      [UI test pyramid](prd_m3a3.md#test-pyramid) and the existing coverage thresholds.
      Only the publisher receives the analysis credential.
- [ ] **Compare placements on identical inputs.** Freeze the design before the first
      dispatch. Use the first three valid rounds in at most five attempts. A provisional
      round occupies its place permanently. Only independently verified external overlap
      outside the participants’ control can justify a replacement. Never repeat a round
      because of its result. Stop at three occupied places or when three become impossible.
      A frozen series or incomplete evidence gives no decision. Keep serial.
      Start with serial and compare, in order, shared execution on one runner, separate
      core and dashboard runners, then two core workers alongside the separate dashboard.
      Change the leading layout only when the challenger beats the same incumbent by at
      least 120 seconds in each of the three rounds. The two-worker layout must also beat
      unsplit core with the same dashboard result by that margin in every round.
      Report all attempts, including failures. Fewer than three valid rounds gives no
      decision. The comparison can only nominate a candidate for separate review.
- [ ] **Qualify the candidate separately.** Require at least 120 seconds saved on the
      last required result in every one of three paired runs for both PR and main.
      Compare with serial and the displaced layout. Repeat the additional comparison
      with unsplit core for two workers. Include actual queues, transfers, verification,
      publication and baseline readiness. Report runner time, retries, failures and
      time between qualified merges. Keep serial on uncertainty.
- [ ] **Before any distributed rollout**, use fixed named jobs. Only trusted wrappers may
      set outputs after untrusted work ends. Bind part and plan, artifact ID and digest, and
      the current run attempt through direct job outputs. Fetch by ID, verify the digest
      and forbid overwrites. Require a complete, successful join with proof for every
      expected part before the scan starts. Perform every blocking input check before
      submitting the scan. Without a scan the two required Sonar checks stay missing
      for a new head. A final diagnostic job in the downstream workflow cannot serve
      as a required PR check. Keep the current required checks unchanged.
      Reject missing, skipped, failed or canceled work. For any parallel layout,
      require all workers, validation or join, and scan to use the same run and
      current attempt. Reject jobs and reports from an earlier attempt even if their
      IDs and digests match. Never retry the scan alone. On an attempt mismatch,
      display “Use Re-run all jobs. This attempt needs matching reports.”
      An authorized retry remeasures every part and repeats validation and scanning.
      Count all attempts and repeated work in the comparison.
- [ ] **Separate ownership.** Give each area a public interface, owned fixtures and
      suite registration. Keep cross-area contracts and their consumers explicit.
      Retain the complete requirement, line and branch checks through each move.
- [ ] **Observe after the first separate build exists.** Only then revisit selection.
      Print affected areas and reasons alongside all current work.
      Include core, dashboard tools, web and the desktop shell. Treat shared contracts,
      fixtures, control files, unknown paths and uncertain dependencies conservatively.
      Include both sides of moves and deletions. A read observed in a pull request can add
      a dependency. Failure to observe a read there cannot remove one. Only reviewed main
      runs can provide evidence of absence. No new permission, trusted artifact, required
      check or skipped test in this step.
- [ ] **Omitting PR checks (decision needed).** Keep the full measurement for PRs
      targeting main and for pushes to main. The weekly schedule covers CodeQL alone.
      Before proposing any omission, compare predictions with a separately verified
      full run for each of at least 20 representative PRs, including
      deliberate failures and cross-area changes. Record every dashboard tools, web,
      desktop and coverage job failure by area, including failures outside the
      prediction. No misses are acceptable. Missing evidence requires full work.
      Any omission needs an explicit user decision and protected base approval.
      Reserve a field in the report for each area's status and reason. A future
      omitted area must appear
      by name as “not run” in PR coverage with its last full main result and commit.
      It earns no current coverage credit.

### TypeScript coverage dependency order

- [ ] If the final relay has no qualified hosted placement and no reviewed equivalent runner
      observation is available, land the exact trusted admission before adding the temporary
      manual K1 observation workflow. In the assigned TypeScript window, dispatch it from the
      verified protected main on the reviewed ubuntu-24.04 runner. The credential-free workflow
      collects bounded placement facts without checking out analyzed code or fetching packages.
      Verify the run, job, workflow, runner and observation externally before using those facts
      to qualify the relay.
- [ ] K1 coverage owns the two retirement steps once a reviewed live placement check supersedes
      the observation or the attempt is retired. Remove the workflow, verify green protected
      main, then remove the exact admission in a separate PR. The
      [Slice 1 migration](prd_l1a.md#ordering-and-cross-links) owns any separate temporary fetch
      cleanup. An already qualified relay skips the temporary fetch and any duplicate placement
      observation.
- [ ] Use the [Slice 1 `registries-only` relay route](prd_l1a.md#ordering-and-cross-links) when it
      is qualified for the token-free coverage runner. If qualified before the temporary fetch
      lands, ship coverage using the relay and skip the fetch exception.
- [ ] If the relay is still pending, the operator authorized a temporary fetch on 2026-12-03
      for the existing [UI contract harness lockfile](spikes/m/ui-contract/harness/package-lock.json).
      The token-free job may fetch only the pinned npm tarballs on `registry.npmjs.org`, verify
      each SHA-512 integrity digest, and reject off-registry redirects. Installation and tests run
      offline. [M Wave 0](prd_m.md#wave-0-egress-relay) records the separate scope of this decision.
- [ ] If the temporary fetch lands first, [the Slice 1 migration](prd_l1a.md#ordering-and-cross-links)
      owns switching this job to the relay and removing temporary fetch code, cache staging, and
      the CI exception in that change. Keep the offline test and per-file coverage checks through
      the migration.

## 5 · Restrictions on new workflows

- [ ] Stage temporary [TypeScript runner observation](#typescript-coverage-dependency-order)
      admission in the trusted judge first. Verify green protected main with the workflow file
      absent, then add the exact workflow in a separate PR. When the live relay supersedes the
      observation or the attempt ends, remove the workflow file first. Verify green protected
      main without it, then remove the exact admission in a separate PR.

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
  - **The `dashboard-gates` lane is now on `main`.** Its `tools/dashboard/gate.py` judges every
    PR from the base commit. Its judges allow workflow files only from a closed list (`pr.yml`,
    `ci-baselines.yml`, `dashboard.yml`, `dashboard-trusted.yml`, `sonar-coverage.yml`,
    `sonar-analysis.yml`, `ci-images-mirror.yml`). `sonar-analysis.yml` is held byte for byte to the pinned copy
    `tools/dashboard/sonar-analysis.yml.template`, so a change to it takes two pull requests (the
    template first, then the workflow). It alone is admitted with `workflow_run`, the name
    `oc-sandbox sonar coverage` is reserved for `sonar-coverage.yml`, and a `workflow_run` trigger
    in any other workflow is red. The code the consumer runs is pinned in the same two-pull-request
    way, and so is the listing of `tools/ci/`: a new path there is a two-pull-request change too.
    They also reject any other workflow that can write `checks` or `statuses`, or whose text
    holds the dashboard control names.
    The exact admission for `.github/workflows/k1-placement-observation.yml` is already on
    `main` (#373). The trusted judge pins the optional workflow by mode and bytes.
- [x] The `dashboard-gates` lane added `sonar-coverage.yml` and `sonar-analysis.yml` to the
  closed list on `main` before the implementing PR. Its judges run from the base commit,
  so future entries must land on `main` before the PR that adds the files. Neither K1-A
  workflow needs `checks` or `statuses` write. Option (c), the merge-time verifier, would need
  `statuses: write` and conflicts with that judge. This is one more reason for (b). Done on branch
  `dashboard-gates`, together with the mirror of its `.sonarcloud.properties` changes in
  `tools/ci/sonar-project.properties`.
- [ ] `(decision needed)` **Actions policy for the consumer.** (i) Change nothing. The current
  block policy already allows `workflow_run`. About 0 hours. (ii) Mirror the `dashboard-trusted`
  pattern: add an allow policy for `.github/workflows/sonar-analysis.yml` with only
  `workflow_run`, and exclude that path from the block policy. Then the consumer file cannot be
  started by any other event, even if a later edit adds one. This becomes required if the block
  policy moves to its narrow form (only `pull_request`, `push` and `schedule`), which blocks
  `workflow_run`. About 30 minutes for the owner, plus a read-back check. Proposed: (ii), done by
  the owner before cutover. Agents never change Actions policies.

## 6 · K1-A Gate 1 walkthrough

Revision 2, for the security review and the general PR-style review required by the
[implementation review gates](README.md#implementation-review-gates). Nothing here is
implemented. Section 6.5 lists the proposed resolution of every open K1-A choice. The owner
confirms or changes each one.

- [x] Gate 1 security and general reviews of this walkthrough: both **CLEAR**, with no P1 to P3
  findings, at revision 2 (`2f4c63d`, `docs/sonar-k1a-gate1`). This clears the design for the
  owner's decisions in 6.5. It does not qualify workflow code, the token, a scanner run, a ruleset
  change or the analysis-mode switch. The implementation gets its own exact-head reviews.

Revision 3 (`sonar-ci-coverage`) answers the PR #209 implementation review:

- The producer no longer measures. `validate` measures the PR head with the trusted harness
  from `main` in a network-less rootless container, and a report in the artifact is rejected.
- Switching on needs "Require branches to be up to date", or a revised Gate 1 verdict that
  accepts the owner's deferral.

Revision 5 (`sonar-ci-pr-base`, after the third switch-on attempt):

- A PR run compares the PR with the current `main` through their merge base, and no longer
  requires the PR's `base.sha` to be the current `main`. Every other binding is unchanged: the
  trusted code and the baseline are the current `main` tip, and the PR head is what is measured.

Revision 4 answers the PR #209 re-review of `92e4c75` (security CLEAR, two P3s):

- The trust claim is narrowed. PR tests and measured source can affect the in-process coverage
  data, so the percentage is a reviewed quality signal, not an attestation against hostile PR
  code. The workflow comment, the runbook and this PRD say the same.
- The re-review's acceptance of the owner's deferral is recorded in section 1. The cutover
  prerequisite in section 1 and step 5 of the order in section 4 now name that verdict as the
  alternative to (b) or (c), as the runbook does.

Revision 2 answers the first round of both reviews:

- Validation moves to a job with no token, and the token job never parses the producer's bytes.
- The scanner fallback is removed.
- The trusted code is bound to the exact `main` it compares with.
- The `main` analysis must carry a verified K1-A baseline receipt.
- `confirm` keeps its fresh-check inputs, and a rule covers PRs with no new coverable lines.
- One metadata schema is defined, and section 3's choice is listed in 6.5.

### 6.1 Files

| File | Role | Trust |
|---|---|---|
| `.github/workflows/sonar-coverage.yml` (name `oc-sandbox sonar coverage`) | Producer: records which revision to analyze | PR-controlled. Checks out nothing, no permissions, no secrets. |
| `.github/workflows/sonar-analysis.yml` (name `oc-sandbox sonar analysis`) | Consumer: `validate` measures coverage without a token; `scan` runs the scanner | Loaded from `main`. Only `scan` holds the token. PR code runs only as the PR's suites, inside the network-less measurement container. |
| `tools/ci/core_coverage.py` | Unchanged. Its pinned wheel, entry point and include list are the trusted harness | Read from the `main` checkout |
| `tools/ci/sonar_ci.py` (new) | Consumer logic: `validate`, `prepare` and `scan`. Reuses `sonar_checkout`, `sonar_coverage`, `sonar_cloud`, `sonar_sandbox` and `sonar_exec` | Runs from the `main` checkout at `M` |
| `tools/ci/sonar-project.properties` (new) | Trusted scanner settings: scope, exclusions, Python versions, coverage exclusions | Read only from the `main` checkout at `M` |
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
job record (permissions: {}; timeout 5 min; ubuntu-24.04; no checkout):
  write meta.json : exactly {"schema": 1, "event": "pull_request" | "push",
                             "head_sha": PR head sha or github.sha, "pr": number | null}
  upload-artifact (pinned SHA) name sonar-request, meta.json only,
     retention-days 1, if-no-files-found error
```

It has no `paths` filter, so documentation-only PRs still get an analysis. Since revision 3 it
measures nothing (see 6.3). `meta.json` has no base SHA. Every field in it is a claim that the
consumer checks against GitHub.

### 6.3 Consumer: normal flow

```text
on: workflow_run (workflows ["oc-sandbox sonar coverage"]; types [completed])
    workflow_dispatch (inputs producer_run, attempt)   # retries; a maintainer may dispatch too
permissions: {}
concurrency: sonar-analysis-<retry-<producer_run> for a dispatch, "main" for push,
             else head_repository/head_branch>, cancel-in-progress false
validate and scan:
  if: vars.SONAR_CI_ANALYSIS == 'on'
      && (dispatch || workflow_run.conclusion == 'success'
          && workflow_run.path == '.github/workflows/sonar-coverage.yml'
          && workflow_run.event in (pull_request, push))
  permissions: actions: read, contents: read, pull-requests: read
  first step: checkout github.sha into trusted/, persist-credentials false

job validate:                  # no environment, no secrets; timeout 20 min
  download-artifact (pinned SHA) name sonar-request, run-id workflow_run.id,
      into $RUNNER_TEMP/in (created empty)
  python3 -IB trusted/tools/ci/sonar_ci.py validate --event $GITHUB_EVENT_PATH
      --input $RUNNER_TEMP/in --output $RUNNER_TEMP/out
  upload-artifact (pinned SHA) name sonar-validated: report.xml and receipt.json only,
      retention-days 1, if-no-files-found error

job scan:
  needs: validate
  environment: sonar-analysis  # deployment branches: main only; secret SONAR_TOKEN
  concurrency: sonar-analysis-scan-<validate's target: PR number or main>   # one scan per PR
  timeout 25 min
  download-artifact (pinned SHA) name sonar-validated from this run, into an empty directory
  python3 -IB trusted/tools/ci/sonar_ci.py prepare ...      # no token in this step
  python3 -IB trusted/tools/ci/sonar_ci.py scan ...         # env SONAR_TOKEN only on this step
  push only: upload-artifact (pinned SHA) name sonar-baseline-<M>: baseline.json only,
      retention-days 90, if-no-files-found error

job retry:                     # runs no repository code, reads no artifact
  needs: validate, scan; if: always() && a PR run skipped with retry
  permissions: actions: write, pull-requests: read
  require producer_run, attempt, PR number and head to match strict patterns
  stop if the PR is closed or its head moved, or after attempt 3
  gh workflow run sonar-analysis.yml --ref main -f producer_run -f attempt+1
```

`sonar_ci.py validate` runs without a token, and is the only code that reads the producer's bytes:

```text
run = event.workflow_run, or for a dispatch GitHub's actions/runs/<producer_run>, which must
      be a pull request run
require run.head_sha is 40 hex; run.path and run.event as above
M = github.sha, which trusted/ HEAD must equal             # the bound main
require GitHub main tip == M or descends from M            # merges since are fine; a
                                                           # rewritten main fails
files = input dir: exactly {meta.json}, a regular file, no link, <= 1 KiB
meta = strict JSON with exactly the four keys; meta.event == run.event;
       meta.head_sha == run.head_sha
if run.event == 'push':
    require run.head_branch == 'main', meta.pr is null, and run.head_sha in M's history
    revision = sonar_checkout.resolve(github, head=M, base=M)   # always M: a late producer
                                                                # for an older push publishes M
else:
    n = meta.pr (a claim: run.pull_requests is empty for fork PRs)
    revision = sonar_checkout.resolve(github, head=run.head_sha, base=M, number=n)
        # a closed PR or a moved head skips (checkout.Moved): the newer head has its own run
        # PR n is open, targets main of this repository, head.sha == run.head_sha, and its
        # branch name matches a strict pattern. Its base.sha need not be M: the PR is compared
        # with M through their merge base (pr_base_current=False; the publisher keeps base.sha == M)
    require revision.repository == run.head_repository.full_name
source, git_env, merge_base = sonar_checkout.checkout(scratch, revision)
        # fetches main and the PR head into a private repo with object and size limits,
        # then writes the head tree as plain files; no hooks, filters, LFS or submodules
raw = sonar_sandbox.measure(private rootless store, source, trusted tooling, core_coverage)
        # trusted tooling: main's COVERAGE_ENTRY, hash-checked wheel, include list;
        # PYTHON image by digest, --network=none, cap-drop all, source mounted read-only
coverage = canonical_report(raw, source, measured_files(source))  # rewrites the measured data
required = changed_cores(source, git_env, merge_base, revision, coverage.metrics)  # all on main
new_coverable = per measured file, lines added or changed in
        git diff -U0 --no-ext-diff --no-textconv --no-renames merge_base head
        that the canonical report marks coverable           # 0 for documentation-only PRs
write report.xml = coverage.xml
write receipt.json = {schema, workflow_run id, event, head, base M, pr, branch, repository,
        merge_base, report_sha256, counts: coverage.metrics, required, new_coverable}
```

`sonar_ci.py prepare` runs in `scan` without the token, and parses no producer bytes:

```text
receipt = strict JSON <= 16 KiB with exactly the schema keys; its workflow_run id is this
          run's; sha256(report.xml) == receipt.report_sha256 (the XML is not parsed)
require github.sha == trusted/ HEAD == receipt.base == M, which GitHub main still contains
B = M for push; for a PR, B = GitHub main tip now                      # late binding
revision = sonar_checkout.resolve(... as in validate, base B ...), equal to the receipt's
           fields with base B
source, git_env, merge_base = sonar_checkout.checkout(scratch, revision)   # main ref reset to B
require merge_base == receipt.merge_base, else skip with retry     # so new_coverable holds
automatic, policy = sonar_cloud.mode_policy()
require automatic is false   # small-change ignoring is caught as ignoredConditions in confirm
identity = {trusted: B, scanner and python image digests, wheel hash,
            sha256 of trusted/tools/ci/sonar-project.properties, measured files}
if PR: baseline = wait_for_baseline(B, limit 15 min)
    # the artifact sonar-baseline-<B> whose run is a successful workflow_run run of
    # .github/workflows/sonar-analysis.yml on main with head_sha B; strict JSON <= 16 KiB in an
    # empty directory; baseline.main == B, policy == policy, every core measured;
    # then baseline.identity == identity, except that a late-bound B whose harness differs
    # skips with retry; then the measured files are the trusted tree's inventory, or for a
    # late-bound B (a newer tree) all within the include list;
    # latest_main() == (baseline.analysis, B), before and after
    # verify_metrics(Revision(B, B), baseline.measures, all measured files); a proven newer
    # main (it descends from B and upstream main contains it) skips with retry, and any
    # other revision or analysis fails
    # no baseline by the limit: skip with retry if main moved past B, else fail
write state.json for the next step (base B, identity, policy, baseline analysis)
```

`sonar_ci.py scan` is the only process with the token:

```text
token = pop SONAR_TOKEN from os.environ; fail if empty      # never in argv or child env
read state.json and receipt.json (both written by trusted code); check report.xml's hash again
recheck: the PR still open at its head, and B still in upstream main; mode_policy() unchanged;
         PR: latest_main() still the baseline's analysis (a proven newer main: skip with retry);
         push: Sonar's latest main is not newer than M (newer: skip; outside M's history: fail)
previous_check_id = sonar_cloud.native_check_id(revision) if PR
since = sonar_cloud.now()
result = sonar_sandbox.scanner(image pinned by digest, read-only tree, trusted properties,
                               report.xml, token on stdin, sonar.scm.revision = head,
                               PR keys or none for main, sonar.qualitygate.wait=true)
del token
outcome = sonar_cloud.confirm(revision, result, since, receipt.counts, receipt.required,
                              previous_check_id)
        # existing: task snapshot, analysis identity, gate, imported counters for the changed
        # measured files, and for a PR a newer completed App 12526 check on the head, after
        # `since`, whose conclusion matches the gate; the identity must not change meanwhile
coverage rule (replaces gate_for's PR coverage check):
    never accept ignoredConditions; the condition is ('new_coverage', LT, 100)
    if receipt.new_coverable == 0 and Sonar's new_lines_to_cover is 0 or omitted:
        accept the condition omitted, or present without an actualValue and status OK
    else: require new_lines_to_cover == receipt.new_coverable, a computed actualValue,
          and 100 when the gate is OK
recheck policy, and for a PR the baseline analysis, unchanged
push: write baseline.json = {schema, main_sha M, identity, policy, task, analysis, date,
      measures: outcome.measures}
```

Branch names and titles are only ever passed as argument values, and no workflow expression puts
PR-controlled text into a `run:` line. The consumer never checks out PR code into its workspace.
The scanner reads the head tree only as data, in a container with no write mount. The untrusted
tree is fetched by `git` in steps without the token, and read with the token only by the
scanner in its container, as with the publisher.

### 6.4 Failure and recovery

| Case | Result | Recovery |
|---|---|---|
| Producer fails, or a fork run is still awaiting approval | No consumer job and no Sonar check, so the PR stays blocked | Fix the tests, or approve the run |
| Consumer is dormant (variable unset) | Both jobs skipped. Automatic analysis keeps posting the checks | None needed |
| Artifact missing, extra, oversized or malformed, or holding a report | `validate` fails. `scan`, the only job with the Environment, never starts | Re-run the producer |
| The PR's core suites fail, or are missing, in the measurement container | `validate` fails | Fix the tests |
| PR claim mismatch (number, head, base, repository) | `validate` fails | Investigate; possible spoofing |
| PR's `base.sha` is older than the current `main` | Accepted. The PR is compared with the current `main` through their merge base | None needed |
| `main` moved on by merges after GitHub created the run | The run keeps the `main` it was created for, which upstream `main` must still contain. A rewritten `main` fails | None needed. The branch need not be updated |
| PR head moved, or the PR closed, during the run | Skips with a notice | The push started a newer producer run, which publishes |
| `main` moved before the scan | A PR binds to the newest `main` if its merge base is unchanged and that `main` has a baseline from the same harness. Otherwise it skips | `retry` dispatches the workflow again, up to twice. After that, re-run the producer when merges are quiet |
| No verified baseline for `M`: no receipt, a receipt from another workflow, event or commit, Sonar's latest `main` analysis is not the receipt's, or its imported counters differ | Waits 10 minutes, then fails naming the missing baseline | Re-run the `main` producer, so its consumer publishes a baseline, then re-run this one |
| Several merges in quick succession | `main` runs queue in one group and publish in order. GitHub cancels a waiting run when a newer one queues, so only a superseded `main` goes without a baseline | None needed |
| Automatic analysis on, or the gate policy changed | Fails before the scanner | The owner restores the reviewed settings |
| Small-change ignoring on (`ignoredConditions`) | Fails after the scan, so the check is not accepted | The owner turns the setting off |
| `main`'s own gate is `ERROR` | The `main` run succeeds, keeps its baseline and warns. Sonar's check on the `main` commit shows the failure | Fix `main`'s issues or coverage. PRs are not blocked |
| No newer App 12526 check after the scan, or one that disagrees with the gate | Fails | Re-run |
| Documentation-only PR, or no new coverable lines | Published. The coverage condition is accepted without a value only if both counts are 0 | None needed |
| Scanner, network or Sonar error | Fails. A partial task is not confirmed | Re-run |
| Token expired or revoked | Fails at authentication. The token is not printed | The owner rotates the Environment secret |
| Green check left over after `main` advances | Not blocked while the merge-time gate is deferred. The `main` analysis after the merge shows any failure | Fix on `main`. Revisit (b) or (c) |
| A path or size the tree check refuses ("Git tree contains an unsupported file mode or path", or "exceeds size limits") | `validate` fails before any scan | Roll back if it happens during the switch. The repository-tree contract test should catch it on the PR that adds the path |
| Rootless Podman cannot run on `ubuntu-24.04` | Fails at qualification. The cutover stays blocked | Fix it, or design and review another scanner path |
| Cutover qualification fails | The owner unsets the variable and turns automatic analysis back on in the same window | Fix, then re-review |

### 6.5 Proposed resolutions for the open choices

The owner confirms each one. Each is marked `(decision needed)` in sections 1, 2, 3 or 5, and
stays unchecked there until the owner confirms it.

| Choice | Proposed |
|---|---|
| Merge-time current-base gate (section 1) | Deferred by the owner on 2026-11-30. Revisit with (b) or (c) |
| Scanner pinning (section 1) | (i) the digest-pinned scanner image under rootless Podman, with no fallback. If it cannot run on `ubuntu-24.04`, the cutover stays blocked until it can or another path passes its own Gate 1 review |
| Measured scope (section 2) | The two cores now. `tools/dashboard/` follows in a separate PR after `dashboard-gates` |
| Unmeasured Python (section 2) | (a) list it in `sonar.coverage.exclusions` in the trusted properties. A contract test fails if any tracked Python file is neither measured nor excluded |
| Coverage condition on new code (section 2) | 100% on measured files: already in gate `167354`. The owner also turns off ignoring coverage on small changes |
| GitHub's coverage and code quality rules (section 3) | Leave both off |
| Publisher (section 1) | Keep it as break-glass, unused until it is qualified |
| Actions policy (section 5) | (ii), done by the owner before cutover |
| Bash coverage (section 2) | None |

### 6.6 Tests

- Contract tests (`tests/test_ci.py`):
  - Both workflow files: exact triggers and types, workflow-level `permissions: {}`, the job
    permissions listed above, `persist-credentials: false`, and action pins with version comments.
  - The consumer: its `if:` conditions; `validate` has no `environment` and no `secrets.`
    reference; `scan` needs `validate` and is the only job with the Environment; the token is on
    the `scan` step only; only `scan` uploads `sonar-baseline-*`, and only for `push`; no
    `${{ github.event.* }}` text in any `run:` line.
  - Names: no `pull_request_target`, and no job or workflow name containing `SonarCloud`.
  - The trusted properties file covers every tracked Python file through the measured list or
    the exclusions.
- Unit tests (`tests/test_sonar_ci.py`, with GitHub, Sonar, Git and Podman stubbed and a scratch
  `HOME`):
  - every artifact rejection, each raised in `validate` before any `scan` entry point runs;
  - a forged all-covered report in the artifact, and a PR that rewrites its own coverage script:
    the first is rejected, and the second still gets main's harness (revision 3);
  - `prepare` and `scan` never parsing the producer's report, and rejecting a report whose
    hash differs from the receipt;
  - `meta.json` with a missing, extra or mistyped key;
  - a forged PR number, head, base or repository;
  - a fork event with an empty `pull_requests`;
  - `main` moving before binding, so `github.sha` is not the tip;
  - the PR head or `main` moving before the scan;
  - the `main` analysis missing, failed, out of order or for another SHA;
  - baseline receipts: none; from another workflow path, event, branch or commit; more than one
    match; a same-SHA automatic analysis; imported coverage absent or different; a changed policy
    or identity;
  - a `main` run that is no longer the tip;
  - the fresh check: no newer check, one completed before `since`, or a conclusion that
    disagrees with the gate;
  - the coverage rule: documentation-only and excluded-only PRs accepted only when both counts
    are 0; a missing value rejected when either count is above 0; `ignoredConditions` and
    small-change ignoring rejected;
  - the token never appearing in argv, a child environment, logs or exceptions;
  - every skip path exiting without calling the scanner.
- Regression rule from `AGENTS.md`: each review finding gets a test that fails on the previous
  commit and passes on the new one.
- Live qualification happens only during the attended cutover (section 1):
  - `main`;
  - a same-repository, fork, Dependabot, Renovate and documentation-only PR;
  - a PR that changes only excluded Python;
  - a comment-only change to a measured file;
  - an old green check after `main` advances;
  - a failed `main` run.

Human review of this plan is part of [prd_k](prd_k.md)'s Human review checkbox.
