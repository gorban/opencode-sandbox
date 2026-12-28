#!/usr/bin/env python3
"""Measure coverage as the K1-A consumer does, and require 100% on every measured file.

`ci-baselines.yml` runs this on each pull request, with no token. It uses the consumer's own
measurement container, image, harness and report checks, so a pull request learns before it
merges whether the consumer can measure it and whether each measured file is fully covered.
"""

import os
from pathlib import Path
import sys
import time

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))  # `-I` leaves the script's own directory off the path.

import core_coverage as wheel  # noqa: E402
import sonar_coverage as coverage  # noqa: E402
import sonar_sandbox as sandbox  # noqa: E402
from sonar_exec import PublishError  # noqa: E402

ROOT = TOOLS.parents[1]
REPORT_WARN_PERCENT = 80


def incomplete(metrics):
    """Measured files with an uncovered line or branch."""
    return sorted(name for name, counts in metrics.items()
                  if counts['uncovered_lines'] or counts['uncovered_conditions'])


def report_limit_notices(report):
    """Early-warning notices when a report exceeds REPORT_WARN_PERCENT of REPORT_LIMIT."""
    notices = []
    for label, data in (('Python coverage report', report.xml), ('Generic coverage report', report.generic_xml)):
        if data is not None and len(data) * 100 > coverage.REPORT_LIMIT * REPORT_WARN_PERCENT:
            percent = len(data) * 100 // coverage.REPORT_LIMIT
            notices.append(
                f'::notice::{label} uses {len(data)} of {coverage.REPORT_LIMIT} bytes '
                f'({percent}% of REPORT_LIMIT)'
            )
    return notices


def measure(root, scratch, trial='serial'):
    measured = wheel.measured_files(root)
    assets = coverage.checkout_generic_assets(root) if coverage.GENERIC_COHORTS else None
    if assets is not None:
        config = (TOOLS / 'sonar-project.properties').read_bytes()
        return sandbox.measure_checkout(root, scratch / 'tooling', scratch / 'store', measured,
                                        assets=assets, trusted_settings=config, allow_git_worktree=True, trial=trial)
    if trial != 'serial':
        raise PublishError('Parallel trials require the reviewed native source scope')
    return sandbox.measure_checkout(root, scratch / 'tooling', scratch / 'store', measured, assets=assets)


def main(args=()):
    scratch = Path(os.environ['RUNNER_TEMP']) / 'coverage-check'
    scratch.mkdir(mode=0o700)
    trial = args[0] if args else 'serial'
    if len(args) > 1 or trial not in ('serial', 'shared', 'core', 'dashboard'):
        raise SystemExit('Expected shared, core or dashboard, or no argument for serial')
    print(f'Coverage trial mode={trial}', flush=True)
    start = time.monotonic_ns()
    try:
        report = measure(ROOT, scratch, trial)
    except PublishError as error:
        print(f'::error::{error}. A measured suite may have failed in the measurement container; '
              'the tests job runs the same suites with their output.')
        return 1
    finally:
        sandbox.print_timing('job', 'measure', start)
    for notice in report_limit_notices(report):
        print(notice)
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
    raise SystemExit(main(sys.argv[1:]))
