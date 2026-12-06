#!/usr/bin/env python3
"""Measure coverage as the K1-A consumer does, and require 100% on every measured Python file.

`ci-baselines.yml` runs this on each pull request, with no token. It uses the consumer's own
measurement container, image, harness and report checks, so a pull request learns before it
merges whether the consumer can measure it and whether each measured file is fully covered.
"""

import os
from pathlib import Path
import sys

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))  # `-I` leaves the script's own directory off the path.

import core_coverage as wheel  # noqa: E402
import sonar_coverage as coverage  # noqa: E402
import sonar_sandbox as sandbox  # noqa: E402
from sonar_exec import PublishError  # noqa: E402

ROOT = TOOLS.parents[1]


def incomplete(metrics):
    """Measured files with an uncovered line or branch."""
    return sorted(name for name, counts in metrics.items()
                  if counts['uncovered_lines'] or counts['uncovered_conditions'])


def measure(root, scratch):
    measured = wheel.measured_files(root)
    assets = coverage.checkout_generic_assets(root) if coverage.GENERIC_COHORTS else None
    if assets is not None:
        config = (TOOLS / 'sonar-project.properties').read_bytes()
        return sandbox.measure_checkout(root, scratch / 'tooling', scratch / 'store', measured,
                                        assets=assets, trusted_settings=config, allow_git_worktree=True)
    return sandbox.measure_checkout(root, scratch / 'tooling', scratch / 'store', measured, assets=assets)


def main():
    scratch = Path(os.environ['RUNNER_TEMP']) / 'coverage-check'
    scratch.mkdir(mode=0o700)
    try:
        report = measure(ROOT, scratch)
    except PublishError as error:
        print(f'::error::{error}. A measured suite may have failed in the measurement container; '
              'the tests job runs the same suites with their output.')
        return 1
    for name, counts in sorted(report.metrics.items()):
        print(f"{name}: {counts['lines_to_cover'] - counts['uncovered_lines']}/{counts['lines_to_cover']} lines, "
              f"{counts['conditions_to_cover'] - counts['uncovered_conditions']}/{counts['conditions_to_cover']} "
              'branches')
    missing = incomplete(report.metrics)
    if missing:
        print('::error::Measured files must be fully covered: ' + ', '.join(missing))
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
