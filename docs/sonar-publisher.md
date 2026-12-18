# Publish SonarCloud coverage from a trusted host

[SonarQube Cloud](sonarqube.md) · [PRD K](prds/prd_k.md#first-merge-gate--sonarqube-cloud)

The maintainer reviews an exact main or PR revision, then publishes from an
owner-controlled Linux checkout using rootless Podman. The first publisher
measures the registered coverage scope. Sonar keeps its existing source
scope and quality gate. GitHub Actions continues running the advisory coverage
job without a Sonar token.

## Prepare and approve a revision

Use a logged-in Linux host terminal with Git, Python 3.11+, Podman, pasta and prlimit. Keep the
publisher checkout outside the sandbox home. Make sure it is clean and at the
reviewed publisher commit. For a PR, review its exact head, current main as
target, and any test changes that can influence coverage. Use the full SHAs in
the command. The PR can come from a fork.

Set the variables below to the reviewed values. The Bash function executes the
publisher directly from that Git commit. The publisher loads its other code and
config from the same commit.

```bash
trusted="$HOME/code/opencode-sandbox"
publisher_sha=FULL_REVIEWED_PUBLISHER_SHA
main_sha=FULL_CURRENT_MAIN_SHA

publish_coverage() (
  set -o pipefail
  /usr/bin/env -i PATH=/usr/bin:/bin HOME=/nonexistent GIT_CONFIG_NOSYSTEM=1 \
    GIT_CONFIG_GLOBAL=/dev/null GIT_NO_REPLACE_OBJECTS=1 \
    /usr/bin/git --no-pager -C "$trusted" show "${publisher_sha}:tools/ci/sonar_publish.py" |
    /usr/bin/env -i PATH=/usr/bin:/bin HOME=/nonexistent \
      CONTAINER_ID="${CONTAINER_ID-}" \
      /usr/bin/python3 -IB - --checkout "$trusted" --publisher "$publisher_sha" "$@"
)

publish_coverage --head "$main_sha" --prepare-only
```

To prepare an approved PR, use `--pr NUMBER --head FULL_PR_HEAD_SHA --base "$main_sha" --prepare-only`.
Preparation runs the two suites without network access or credentials and prints a
diagnostic report digest and counts. Publication measures again and accepts only its own
report. Maintainer review is part of admission because PR code and tests can influence
in-process coverage.

## Switch modes and publish

After external and human review, choose a quiet window with no other Sonar
publications or merges. Use a short-lived token for a Sonar analysis account with
only project Browse and Execute Analysis access. Keep it out of GitHub secrets,
shell variables, and files. Enter it at the hidden local prompt.

1. Switch off **Automatic Analysis** under **Administration → Analysis Method**.
2. Run `publish_coverage --head "$main_sha"`. Verify the published receipt has
   both measured files and the current main SHA. A computed failing main gate
   still records the imported baseline and returns exit 1. The publisher requires
   a fresh main receipt after a merge or change to the publisher or gate policy.
3. Run `publish_coverage --pr NUMBER --head FULL_PR_HEAD_SHA --base "$main_sha"`.
   Verify the published receipt and the SonarCloud Code Analysis check for that
   head. Only a computed 100% coverage result with a passing gate qualifies.
   If Sonar omits or waives coverage, the publisher refuses qualification. GitHub's
   native check may still report success for other conditions. The maintainer must
   check the publisher result before merging.
4. Confirm main and a real PR are covered during cutover. If either qualification
   fails, turn Automatic Analysis back on and revoke the temporary token. For
   later operations, rerun main after every merge and publish each reviewed PR
   head before merging. Revoke tokens after use.

[Analysis Method](https://sonarcloud.io/project/analysis_method?id=gorban_opencode-sandbox) ·
[SonarCloud analysis modes](https://docs.sonarsource.com/sonarqube-cloud/analyzing-source-code/ci-based-analysis/overview-of-integrated-cis)

The coverage container has a read-only snapshot and no writable host mount.
After it is removed, the publisher validates and rewrites its report. A separate
scanner receives a read-only source snapshot, trusted settings and the canonical
report. It receives the token through standard input. The publisher confirms the
scanner's exact Sonar task, revision and gate, and looks for a new check ID on
the approved PR head. Public attestation requests use the host system trust
store and direct network access. The publisher verifies imported counters on
main and on changed measured files Sonar indexes for a PR. The private main
receipt lives under `~/.local/state/oc-sandbox/sonar-publisher/`.

## Temporary hosted CE compatibility recovery

The hosted recovery candidate keeps both authenticated CE confirmations. It uses
the existing scanner credential only for the exact project CE endpoint, in a
bounded child process through standard input. The credential must independently
qualify for project Browse and analysis; its presence in an Environment does not
prove its permissions. Measurement and preparation remain token-free.

The temporary code-origin route is separate from ordinary publication. Its only
proposed ref is the protected lightweight tag
`sonar-ce-auth-bootstrap-20261225-6b8712d4`, expiring at
`2026-12-25T00:00:00Z`. The earlier tags
`sonar-ce-auth-bootstrap-20261218-8e5cf2a9` (expired at `2026-12-18T00:00:00Z`)
and `sonar-ce-auth-bootstrap-20261218-a3fbc26d` stay on their original commits
and are not moved or reused. The earlier proposed tag
`sonar-ce-auth-bootstrap-20261215-b7c2e941` and its `2026-12-17T00:00:00Z`
expiry are historical and are not reused. A reviewed code commit and workflow are distinct from the
actual main or PR being measured. The same successful tagged baseline issuer
must supply both its baseline and validated reports. The original successful
producer attempt, unique request artifact, digest, expiry and chronology must
remain bound to that original issuer. Rerunning the producer cannot renew old
evidence; a fresh checkpoint needs a separate allocation and fresh checks.

When a bounded command in token-free Measure runs out of time, `validate` prints
one `::notice::measure-timeout v1` line. It names the fixed call site, whether
the time ran out while reading output or while waiting for exit, the budgets and
elapsed milliseconds, which output streams were still open, and whether the exit
was already known. It never includes the command, its environment, paths, URLs,
payloads, credentials, child output or exception text. No other phase prints it,
and the elapsed figures alone cannot identify why a command was slow.

The earlier tag `sonar-ce-auth-bootstrap-20261215-a15e4f6d` remains a protected
historical identity for commit `3aba0f1e619d4f62ad8ead3a6988304c636897ef`
under rule `29636633`. Do not retarget or delete that tag or weaken its
protection. Its first B0, run `49680466208`, failed in token-free Measure before
publication and earned no baseline or successful checkpoint credit. Its
temporary Environment admission was withdrawn, and complete main-only policy
was independently read back. Withdrawing admission does not retire the immutable
tag. The new proposed tag needs fresh source qualification, control checks and
allocation before use; the failed B0 cannot be retried or renewed as evidence.

Before use, qualify the final source and pins, owner-controlled launches, tag
protection, exact tag-only Environment admission, credential scope and actual
attempt/artifact mapping. Record the complete main-only Environment policy and
confirm that its administrator will remain available for withdrawal. A source
check cannot distinguish processes sharing the owner account or authenticate an
external coordination record. Missing controls prevent admission. This section
does not authorize a tag, configuration change, credential use or dispatch.

Drain old automatic consumers and their retries before each tagged checkpoint
and any baseline reliance. Preserve their actual failures. Intermediate results
are bootstrap checkpoints; they do not establish ordinary main health. Keep the
ordered pin stage and adoption. At the end of each tagged checkpoint, remove
temporary tag admission and independently confirm the full main-only policy.
Withdraw earlier on failure or uncertainty under the rules below. After
adoption, verify fresh automatic publication on main and a real ordinary PR
before declaring recovery complete and handing back.

Abandonment, uncertain launch control, allocation expiry or the hard deadline
triggers withdrawal independently of success. Stop new launches and reliance;
the accountable administrator must remove temporary tag admission and obtain
independent complete main-only policy readback within five minutes. Account for
already admitted and queued work under the existing job and cleanup bounds:
withdrawing admission does not revoke credentials already injected. Unknown or
late withdrawal, unresolved work or cleanup remains a failure requiring owner
intervention, with the sole allocation retained. Emergency withdrawal earns no
success or handback. A renewed window needs a separate disposition; extending
the literal deadline requires reviewed source and pins. Refusing dormant code
may remain after retirement; no extra cleanup PR is required solely to remove it.
