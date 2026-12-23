# Coverage and security baselines

The [baseline workflow](../.github/workflows/ci-baselines.yml) runs on pull requests to `main`.
Its CodeQL job also runs on every push to `main` and once a week. The coverage and Dependency
Review jobs are advisory, and their failures stay visible for triage. CodeQL results are
[required to merge](#codeql-merge-requirement).

## Python coverage

The `Python coverage baseline` job runs `python3 -IB tools/ci/coverage_check.py` with no
token. It measures the pull request in the [CI Sonar consumer's](sonar-ci.md) own container:
the same pinned Debian Python image, harness, suites and report checks, run as an unprivileged
user with no network and a read-only tree. It reports lines and branches for every measured file.
It fails when a measured file (`CORES`, `ROOT_SCRIPTS` and `PACKAGES` in
[`core_coverage.py`](../tools/ci/core_coverage.py)) is below 100%, when a module in a measured
package is missing from the report, or when a measured suite fails in the container. A measured
package must hold only regular files and directories, with no links, within fixed size limits.
To run it yourself, set `RUNNER_TEMP` to a new, empty directory; it needs rootless Podman.

`python3 -IB tools/ci/core_coverage.py` runs the same suites on the host, with Python 3, venv
support and network access to the pinned Coverage.py wheel, and applies the same rules. Host
results can differ from the container's, because some suites take environment-specific paths;
the container is what SonarQube Cloud imports. Subprocesses and separately launched interpreters
are outside this measurement, so a measured package needs in-process tests for code that only a
subprocess runs. Lines marked `pragma: no cover` are not allowed in measured files.
Compare counts from the same Python version because the set of traced statements can vary.
The pinned wheel is pure Python, so the container traces with Coverage.py's Python tracer. On
Python 3.12 that tracer can drop the last arc of a function that raises when it is called from a
generator expression. Cover such refusals with a direct call too. The container's `TMPDIR` is the
sticky `/tmp`, as on the runner. The suites run from a write-protected copy of the tree that the
measuring user owns, so code that pins its own checkout sees a user-owned parent, as on the runner.
Code that only a namespace or another process can reach, such as a Bubblewrap fixture, needs an
in-process test too, because the container provides neither.

A package may keep suites beside its code (`OWN_SUITES` in `core_coverage.py`: `tools/dashboard/tests`).
They run only when that directory exists in the tree, from it, in one `unittest discover` with the
repository root as the top-level directory. A directory that exists but holds no `test_*.py` file
fails the run. A new test file there is run without a change to the harness. The files in that
directory are tests, not measured code: Coverage.py omits them, no report holds them, and
`sonar.coverage.exclusions` lists the directory.
Nested folders that contain tests must have `__init__.py` so `unittest discover` enters them;
test filenames must also be ASCII Python module names. The inventory refuses a tree that would
silently skip either kind of test.

A measured file, including either core, must not import from that directory or root `tests/`.
The guard checks `import`, `from ... import`, relative and absolute names, and `importlib` or
`__import__` calls with a literal name. Code in those directories is in no report and in no
analysis, so logic moved into it would count for nothing. The check is static, so a
name built at run time is not seen and stands out in review; never import test-directory code at
run time from measured code.

Those suites get a container of their own, after the root suites, on `PYTHON_OWN` (Python 3.14)
instead of `PYTHON` (Python 3.12), with their own `own.ini`. Coverage.py 7.11 measures branches
through `sys.monitoring` only from Python 3.14. It is several times faster than the pure-Python
tracer, and it keeps measuring when a test provokes a `RecursionError`, which silently ends the
tracing of the rest of the process under the pure-Python tracer of Python 3.12. The root packages
stay on Python 3.12, because the set of coverable lines and arcs differs between the versions. Each
file is measured by exactly one of the two containers: a container's report is refused when it holds
a file that is not its own, then the two reports are merged and checked as one. The own suites copy
the tree and write beside themselves, so their container makes its copy of the tree writable.

The container's script stops at the first failing command (`sh -e`), and `coverage run` returns the
suite's exit status. So a failing test in an own suite, or one that runs no test, fails the
measurement (a nonzero container exit, `5` for no tests under current `unittest`), as a failing
root suite does. The failed run does not leave a report with lower coverage. Expect about 13
minutes for both containers on a workstation, and a worst case of 70 minutes with both pulls
(the hosted jobs allow 75).

SonarQube Cloud automatic analysis continues to report the required zero-new-issues gate.
It cannot import [coverage reports](https://docs.sonarsource.com/sonarqube-cloud/analyzing-source-code/test-coverage/overview).
This baseline gives CI and local coverage counts. [CI coverage for SonarQube Cloud](sonar-ci.md)
imports the same report for every PR and `main` commit once the owner switches it on.
[The trusted publisher](sonar-publisher.md) stays an attended break-glass path.

## CodeQL merge requirement

Since 2026-11-27 the `main` ruleset requires code scanning results from CodeQL. A pull request
cannot merge while its CodeQL analysis is running or missing, or when it adds a security alert
rated high or critical or any other alert at error level. Warnings, notes, and medium or low
security alerts do not block. The thresholds live in the ruleset, not in this repository.

GitHub finds the alerts a pull request adds by comparing its analysis with the one for `main`.
The same job therefore scans three things:

| Event | Commit scanned | Purpose |
|---|---|---|
| Pull request to `main` | synthetic merge commit | results for the ruleset |
| Push to `main` | the pushed commit | the trusted result pull requests are compared with |
| Weekly schedule | tip of `main` | unchanged code against the queries in the pinned CodeQL release |

Keep the three in one workflow file and job, with the same categories. Code scanning matches a
pull request's results to `main`'s by workflow path, job and category, so a separate workflow
would leave pull requests without a matching result. Runs on `main` are never cancelled.
Do not add `paths` filters: a skipped scan gives the rule no result to evaluate.

Open items:

- SARIF upload is unqualified for fork pull requests. Their token is read-only, and a failed
  upload now blocks the merge. Dependabot's pull request upload completed for both categories
  on [PR 91](https://github.com/gorban/opencode-sandbox/pull/91).
- Merge Dependabot pull requests with a merge commit. GitHub
  [documents](https://docs.github.com/en/code-security/code-scanning/troubleshooting-code-scanning/resource-not-accessible)
  that a squash-merge commit is authored by Dependabot, so its push run on `main` gets a
  read-only token and cannot upload. The repository settings allow merge commits only; keep
  squash merging off. Re-running such a run keeps the read-only token. The next merge or the
  weekly run restores the `main` result.
- The first push and scheduled runs on `main` have not been observed yet. Confirm both
  categories appear for `refs/heads/main` under the repository's code scanning tool status.
- A failed run on `main` leaves the previous analysis in place. Re-run the failed job.
- GitHub disables scheduled workflows in a public repository after 60 days without activity.
  The next push to `main` still scans; re-enable the workflow to restore the weekly refresh.

## CodeQL and dependency review

- **CodeQL** scans Python and GitHub Actions without building the project. Check the two job
  logs and GitHub code scanning results.
- **Dependency Review** compares the GitHub dependency graph for the PR's base and head.
  The job fails if GitHub reports a new high or critical dependency advisory. Check the job
  summary even when the graph has no changes. Mise tools, direct runtime downloads, and packages
  installed in images need separate inventory and scanning.
- **Dependabot version updates** propose new commits for the pinned Actions each week, once a
  release is seven days old. Review the upstream changes between the two commits before merging.
  Dependabot security updates are a repository setting and are not delayed.
- **Renovate** (`.github/renovate.json`) proposes updates only for image references pinned by
  digest in the launcher and for the mise tools under `tools/ci`. It opens no dashboard issue
  or vulnerability pull requests and never merges. The seven-day cooldown on Docker Hub uses
  the tag's last-pushed timestamp. A pull request labelled `no-release-age-check` can lack a
  release timestamp. Check its age yourself, or leave it open for a week before merging.
  For a `needs-checksum-update` PR, update the checksums in `tools/ci/mise.lock` and
  `tools/ci/toolchain.py` manually. Renovate skips mise artifact updates.
