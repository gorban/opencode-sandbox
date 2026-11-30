#!/usr/bin/env python3
"""Measure statement and branch coverage of the two offline Python cores."""

import argparse
import json
import os
import re
import tempfile
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from xml.etree import ElementTree


ROOT = Path(__file__).resolve().parents[2]
WHEEL = (
    'https://files.pythonhosted.org/packages/5f/04/'
    '642c1d8a448ae5ea1369eac8495740a79eb4e581a9fb0cbdce56bbf56da1/'
    'coverage-7.11.0-py3-none-any.whl'
)
WHEEL_HASH = '4b7589765348d78fb4e5fb6ea35d07564e387da2fc5efff62e0222971f155f68'
COVERAGE_ENTRY = '''
from pathlib import Path
import sys

import coverage

if not Path(coverage.__file__).resolve().is_relative_to(Path(sys.prefix).resolve()):
    raise SystemExit('Coverage.py must load from the private virtual environment')

from coverage.cmdline import main

if sys.argv[1] == 'run':
    sys.path.append(str(Path.cwd()))

raise SystemExit(main())
'''
# The framing that sonar_coverage.canonical_report expects before the XML.
REPORT_HEADER = b'OC-COVERAGE-XML\n'
CORES = {
    'oc_bridge_merge.py': 'bridge_merge_core.py',
    'oc_controller.py': 'test_controller_core.py',
}


def install_coverage(scratch):
    subprocess.run([sys.executable, '-Im', 'venv', str(scratch / 'venv')],
                   cwd=scratch, check=True, timeout=60)
    python = str(scratch / 'venv/bin/python')
    requirements = scratch / 'requirements.txt'
    requirements.write_text(f'{WHEEL} --hash=sha256:{WHEEL_HASH}\n', encoding='ascii')
    subprocess.run(
        [python, '-Im', 'pip', '--isolated', '--disable-pip-version-check', 'install',
         '--no-index', '--no-cache-dir', '--no-deps', '--require-hashes',
         '--only-binary=:all:', '-r', str(requirements)],
        cwd=scratch, env={**os.environ, 'PIP_CONFIG_FILE': os.devnull}, check=True, timeout=120,
    )
    return python


def report_coverage(json_report, xml_report):
    files = json.loads(json_report.read_text(encoding='utf-8'))['files']
    xml_files = [entry.attrib['filename'] for entry in ElementTree.parse(xml_report).iter('class')]
    if files.keys() != CORES.keys() or sorted(xml_files) != sorted(CORES):
        raise ValueError('coverage reports must contain both core modules with repository-relative paths')
    for name, info in files.items():
        summary = info['summary']
        statements, branches = summary['num_statements'], summary['num_branches']
        if not statements or not branches:
            raise ValueError(f'expected both statements and branches in coverage data for {name}')
        print(f"{name}: {summary['covered_lines']}/{statements} statements, "
              f"{summary['covered_branches']}/{branches} branches")


def report_metadata(event, head_sha, pr):
    """The four keys the Sonar consumer accepts. Every value is a claim it checks against GitHub."""
    if not re.fullmatch(r'[0-9a-f]{40}', head_sha):
        raise ValueError('expected a full commit SHA')
    if event == 'push' and not pr:
        number = None
    elif event == 'pull_request' and re.fullmatch(r'[1-9]\d{0,8}', pr or '', re.ASCII):
        number = int(pr)
    else:
        raise ValueError('expected a push without a PR number, or a pull request with one')
    return {'schema': 1, 'event': event, 'head_sha': head_sha, 'pr': number}


def report_directory(requested):
    """A new directory inside the runner's temporary directory, never elsewhere."""
    base = os.path.realpath(os.environ.get('RUNNER_TEMP') or tempfile.gettempdir())
    target = os.path.realpath(os.path.join(base, requested))
    if not target.startswith(base + os.sep) or os.path.dirname(target) != base:
        raise ValueError(f'--report-dir must name a new directory directly inside {base}')
    return Path(target)


def write_report(directory, xml_report, metadata):
    """Keep the report for the Sonar consumer: the framed XML and its metadata, nothing else."""
    directory.mkdir(mode=0o700)
    (directory / 'report.xml').write_bytes(REPORT_HEADER + xml_report.read_bytes())
    (directory / 'meta.json').write_text(json.dumps(metadata, sort_keys=True) + '\n', encoding='ascii')


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report-dir', help='new directory, inside $RUNNER_TEMP or the temporary '
                        'directory, for report.xml and meta.json')
    parser.add_argument('--event', choices=('pull_request', 'push'))
    parser.add_argument('--head-sha')
    parser.add_argument('--pr', default='')
    opts = parser.parse_args(argv)
    opts.metadata = None
    if opts.report_dir is not None:
        if opts.event is None or opts.head_sha is None:
            parser.error('--report-dir needs --event and --head-sha')
        try:
            opts.metadata = report_metadata(opts.event, opts.head_sha, opts.pr)
            opts.report_dir = report_directory(opts.report_dir)
        except ValueError as error:
            parser.error(str(error))
    return opts


def main(argv=None):
    opts = arguments(argv)
    with TemporaryDirectory(prefix='oc-core-coverage-') as directory:
        scratch = Path(directory).resolve()
        python = install_coverage(scratch)
        config = scratch / 'coverage.ini'
        config.write_text('[run]\nbranch = true\nrelative_files = true\ninclude =\n    '
                          + '\n    '.join(CORES) + '\n', encoding='ascii')
        env = {name: value for name, value in os.environ.items() if not name.startswith('COVERAGE_')}
        env.update(COVERAGE_RCFILE=str(config), COVERAGE_FILE=str(scratch / '.coverage'))

        def coverage(*args):
            subprocess.run([python, '-IB', '-c', COVERAGE_ENTRY, *args],
                           cwd=ROOT, env=env, check=True, timeout=60)

        for suite in CORES.values():
            coverage('run', '--append', '-m', 'unittest', 'discover', '-s', 'tests', '-p', suite)
        json_report = scratch / 'coverage.json'
        xml_report = scratch / 'coverage.xml'
        coverage('json', '-o', str(json_report))
        coverage('xml', '-o', str(xml_report))
        report_coverage(json_report, xml_report)
        if opts.report_dir is not None:
            write_report(opts.report_dir, xml_report, opts.metadata)


if __name__ == '__main__':
    main()
