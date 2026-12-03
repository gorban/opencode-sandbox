#!/usr/bin/env python3
"""Measure coverage as the K1-A consumer does, and require 100% on every measured package.

`ci-baselines.yml` runs this on each pull request, with no token. It uses the consumer's own
measurement container, image, harness and report checks, so a pull request learns before it
merges whether the consumer can measure it, and whether a measured package is fully covered.
"""

import os
from pathlib import Path
import sys

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))  # `-I` leaves the script's own directory off the path.

import core_coverage as wheel  # noqa: E402
import sonar_cloud as cloud  # noqa: E402
import sonar_coverage as coverage  # noqa: E402
import sonar_sandbox as sandbox  # noqa: E402
from sonar_exec import PublishError  # noqa: E402

ROOT = TOOLS.parents[1]


def incomplete(metrics):
    """Measured package files with an uncovered line or branch. The two cores are reported only."""
    return sorted(name for name, counts in metrics.items()
                  if name not in wheel.CORES and (counts['uncovered_lines'] or counts['uncovered_conditions']))


def measure(root, scratch):
    measured = wheel.measured_files(root)
    tooling = scratch / 'tooling'
    tooling.mkdir(mode=0o700)
    sandbox.measurement_inputs(tooling, wheel, cloud.download(wheel.WHEEL, 300_000, mode='wheel'))
    with sandbox.private_store(scratch / 'store') as store:
        raw = sandbox.measure(store, root, tooling, wheel)
    return coverage.canonical_report(raw, root, measured, wheel.CORES)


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
        print('::error::Measured packages must be fully covered: ' + ', '.join(missing))
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
