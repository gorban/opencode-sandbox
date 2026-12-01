#!/usr/bin/env python3
"""K1-A Sonar consumer: validate the producer's report without a token, then publish it.

Runs from the trusted `main` checkout in `.github/workflows/sonar-analysis.yml`. The phases are
separate processes, and only `scan` ever holds the Sonar token:

- `validate` (its own job, no secrets): the only code that reads the producer's artifact, which
  only names the revision. It measures coverage itself: the reviewed harness from this trusted
  checkout runs the PR's suites in a network-less rootless container, with the PR tree mounted
  read-only as data. It writes the canonical report and a receipt.
- `prepare` (scan job, no token): checks the receipt, fetches the analyzed tree, and finds the
  `main` baseline receipt for a PR.
- `baseline` (scan job, no token): verifies that receipt against SonarQube Cloud.
- `scan` (scan job, token): the scanner in its rootless container, then `confirm`.

See docs/prds/prd_k1.md section 6.
"""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
from xml.etree import ElementTree

sys.path.insert(0, str(Path(__file__).resolve().parent))

import core_coverage as wheel  # noqa: E402
import sonar_checkout as checkout  # noqa: E402
import sonar_cloud as cloud  # noqa: E402
import sonar_coverage as coverage  # noqa: E402
from sonar_exec import PublishError  # noqa: E402
import sonar_sandbox as sandbox  # noqa: E402


PRODUCER = '.github/workflows/sonar-coverage.yml'
CONSUMER = '.github/workflows/sonar-analysis.yml'
EVENTS = ('pull_request', 'push')
META_KEYS = {'schema', 'event', 'head_sha', 'pr'}
RECEIPT_KEYS = {'schema', 'run_id', 'event', 'head', 'base', 'pr', 'branch', 'repository',
                'merge_base', 'report_sha256', 'counts', 'required', 'new_coverable'}
STATE_KEYS = {'schema', 'run_id', 'identity', 'policy', 'baseline_run', 'baseline'}
BASELINE_KEYS = {'schema', 'main', 'identity', 'policy', 'task', 'analysis', 'date', 'measures'}
META_LIMIT = 1024
RECEIPT_LIMIT = 16_384
BASELINE_WAIT = 600
REPORT = 'report.xml'
META = 'meta.json'
RECEIPT = 'receipt.json'
STATE = 'state.json'
BASELINE = 'baseline.json'
PROPERTIES = 'sonar-project.properties'
SETTINGS = Path(__file__).resolve().with_name(PROPERTIES)
SHA = re.compile(r'[0-9a-f]{40}')
HUNK = re.compile(rb'^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@', re.MULTILINE)


class Skip(Exception):
    """A newer run publishes instead. Not an error."""


def fail(message):
    raise PublishError(message)


def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            fail('Duplicate JSON key')
        result[key] = value
    return result


def reject_constant(name):
    fail(f'Unsupported JSON constant {name}')


def read_bytes(path, limit):
    """Read one regular file, never through a link, within a byte limit."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            fail(f'{path.name} is not a regular file within {limit} bytes')
        data = stream.read(limit + 1)
    if len(data) > limit:
        fail(f'{path.name} exceeds {limit} bytes')
    return data


def read_json(path, limit, keys):
    try:
        value = json.loads(read_bytes(path, limit).decode('utf-8'), object_pairs_hook=no_duplicates,
                           parse_constant=reject_constant)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise PublishError(f'{path.name} is not valid JSON') from error
    if not isinstance(value, dict) or set(value) != keys or value.get('schema') != 1:
        fail(f'{path.name} does not have exactly the expected keys')
    return value


def exact_files(directory, names):
    present = set(os.listdir(directory))
    if present != set(names):
        fail(f'Expected exactly {sorted(names)} in {directory.name}')
    for name in names:
        if not stat.S_ISREG(os.lstat(directory / name).st_mode):
            fail(f'{name} is not a regular file')


def write_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True) + '\n', encoding='utf-8')


def output(name, value):
    with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as stream:
        stream.write(f'{name}={value}\n')


def workflow_run():
    """The triggering producer run, from the event GitHub wrote for this trusted workflow."""
    event = json.loads(read_bytes(Path(os.environ['GITHUB_EVENT_PATH']), 4_000_000))
    run = event['workflow_run']
    if (run['path'] != PRODUCER or run['event'] not in EVENTS or run['conclusion'] != 'success'
            or not SHA.fullmatch(run['head_sha']) or not isinstance(run['id'], int)
            or run['repository']['full_name'] != checkout.REPOSITORY):
        fail('The triggering run is not a successful producer run in this repository')
    return run


def bind_main(trusted):
    """Bind this run to one exact `main`, and require the trusted code to be that same commit."""
    tip = cloud.github('git/ref/heads/main')['object']['sha']
    head = subprocess.run(['/usr/bin/git', '-C', str(trusted), 'rev-parse', '--verify', 'HEAD^{commit}'],
                          capture_output=True, text=True, check=True, timeout=30).stdout.strip()
    if os.environ['GITHUB_SHA'] != tip or head != tip:
        raise Skip('main moved before this run bound it; the run for the newer main publishes')
    return tip


def revision_for(run, base, number):
    if run['event'] == 'push':
        if run['head_branch'] != 'main' or number is not None:
            fail('A push run must be for main and name no pull request')
        if run['head_sha'] != base:
            raise Skip('This main commit is no longer the tip; a newer run publishes')
        return checkout.resolve(cloud.github, base, base)
    if not isinstance(number, int) or isinstance(number, bool) or number < 1:
        fail('A pull request run must name a pull request')
    # The PR is analyzed against the current main, the one Sonar compares it with, through their
    # merge base. It need not be updated to that main first.
    revision = checkout.resolve(cloud.github, run['head_sha'], base, number, pr_base_current=False)
    if revision.repository != run['head_repository']['full_name']:
        fail('The pull request head repository differs from the producer run')
    return revision


def new_coverable(repo, env, merge_base, revision, report_xml):
    """Lines the PR adds or changes in measured files that the report marks as coverable."""
    if revision.number is None:
        return None
    coverable = {}
    for entry in ElementTree.fromstring(report_xml).iter('class'):
        coverable[entry.get('filename')] = {int(line.get('number')) for line in entry.iter('line')}
    total = 0
    for name, lines in sorted(coverable.items()):
        diff = checkout.git(repo, env, 'diff', '-U0', '--no-ext-diff', '--no-textconv', '--no-renames',
                            '--no-color', merge_base, revision.head, '--', name, limit=4_000_000)
        for match in HUNK.finditer(diff):
            start, count = int(match[1]), int(match[2] or 1)
            total += len(lines.intersection(range(start, start + count)))
    return total


def scratch(name):
    path = Path(os.environ['RUNNER_TEMP']) / name
    path.mkdir(mode=0o700)
    return path


def measured_files(tree):
    """The files the trusted harness requires in a report of this tree."""
    try:
        return wheel.measured_files(tree)
    except (OSError, RecursionError, SyntaxError, ValueError) as error:
        fail(f'Could not list the measured files: {error}')


def measure(repo):
    """Coverage of the PR tree, measured by this trusted checkout's pinned harness.

    The PR supplies its code and suites only. The harness (`core_coverage.COVERAGE_ENTRY`, the
    hash-pinned Coverage.py wheel, the suites and the include list) comes from main, and the PR
    tree is mounted read-only in a container with no network. A report in the producer's artifact
    is never read.
    """
    measured = measured_files(repo)
    tooling = scratch('sonar-measure')
    sandbox.measurement_inputs(tooling, wheel, cloud.download(wheel.WHEEL, 300_000, mode='wheel'))
    with sandbox.private_store(Path(os.environ['RUNNER_TEMP']) / 'sonar-measure-store') as store:
        raw = sandbox.measure(store, repo, tooling, wheel)
    return coverage.canonical_report(raw, repo, measured, wheel.CORES)


def validate(opts):
    run = workflow_run()
    base = bind_main(opts.trusted)
    exact_files(opts.input, (META,))
    meta = read_json(opts.input / META, META_LIMIT, META_KEYS)
    if meta['event'] != run['event'] or meta['head_sha'] != run['head_sha']:
        fail('Request metadata does not match the producer run')
    revision = revision_for(run, base, meta['pr'])
    repo, env, merge_base = checkout.checkout(scratch('sonar-validate'), revision)
    if (repo / PROPERTIES).exists():
        fail('The analyzed tree has its own sonar-project.properties')
    report = measure(repo)
    opts.output.mkdir(mode=0o700)
    (opts.output / REPORT).write_bytes(report.xml)
    write_json(opts.output / RECEIPT, {
        'schema': 1, 'run_id': run['id'], 'event': run['event'], 'head': revision.head,
        'base': revision.base, 'pr': revision.number, 'branch': revision.branch,
        'repository': revision.repository, 'merge_base': merge_base,
        'report_sha256': sha256(report.xml).hexdigest(), 'counts': report.metrics,
        'required': sorted(checkout.changed_cores(repo, env, merge_base, revision, report.metrics)),
        'new_coverable': new_coverable(repo, env, merge_base, revision, report.xml),
    })
    print(f'Measured the {run["event"]} revision {revision.head} against main {base}.')


def load_receipt(directory, run):
    exact_files(directory, (REPORT, RECEIPT))
    receipt = read_json(directory / RECEIPT, RECEIPT_LIMIT, RECEIPT_KEYS)
    data = read_bytes(directory / REPORT, coverage.REPORT_LIMIT)  # hashed, never parsed
    if receipt['run_id'] != run['id'] or sha256(data).hexdigest() != receipt['report_sha256']:
        fail('The validated report does not match its receipt')
    return receipt


def receipt_revision(receipt):
    return checkout.Revision(receipt['head'], receipt['base'], receipt['pr'], receipt['branch'],
                             receipt['repository'])


def identity(base):
    return {'trusted': base, 'scanner': sandbox.SCANNER, 'python': sandbox.PYTHON,
            'wheel': wheel.WHEEL_HASH, 'properties': sha256(SETTINGS.read_bytes()).hexdigest(),
            'cores': sorted(wheel.INCLUDE)}


def current_policy():
    automatic, policy = cloud.mode_policy()
    if automatic:
        fail('Automatic Analysis is still enabled for the project')
    return policy


def find_baseline(base, wait=BASELINE_WAIT):
    """The newest successful main consumer run at `base` that kept a baseline receipt."""
    name = f'sonar-baseline-{base}'
    deadline = time.monotonic() + wait
    while True:
        runs = cloud.github(f'actions/workflows/sonar-analysis.yml/runs?event=workflow_run'
                            f'&branch=main&status=success&head_sha={base}&per_page=20')['workflow_runs']
        found = []
        for item in runs:
            if (item['path'] != CONSUMER or item['event'] != 'workflow_run' or item['head_branch'] != 'main'
                    or item['head_sha'] != base or item['conclusion'] != 'success'
                    or item['repository']['full_name'] != checkout.REPOSITORY):
                continue
            artifacts = cloud.github(f'actions/runs/{item["id"]}/artifacts?name={name}')['artifacts']
            if any(a['name'] == name and not a['expired'] for a in artifacts):
                found.append(item['id'])
        if found:
            return max(found)
        if time.monotonic() >= deadline:
            fail(f'No verified K1-A baseline for main {base}: run the main producer, then re-run this')
        time.sleep(20)


def prepare(opts):
    run = workflow_run()
    receipt = load_receipt(opts.input, run)
    base = bind_main(opts.trusted)
    if receipt['base'] != base:
        raise Skip('main moved after validation; the run for the newer main publishes')
    revision = receipt_revision(receipt)
    if revision_for(run, base, receipt['pr']) != revision:
        fail('GitHub no longer matches the validated revision')
    opts.work.mkdir(mode=0o700)
    _, _, merge_base = checkout.checkout(opts.work, revision)
    if merge_base != receipt['merge_base']:
        fail('The merge base changed after validation')
    state = {'schema': 1, 'run_id': run['id'], 'identity': identity(base), 'policy': current_policy(),
             'baseline_run': find_baseline(base) if revision.number else None, 'baseline': None}
    write_json(opts.work / STATE, state)
    output('main', base)
    output('baseline-run', state['baseline_run'] or '')


def baseline(opts):
    """Accept a PR's main only if it is the analysis the K1-A main run published and recorded."""
    run = workflow_run()
    receipt = load_receipt(opts.input, run)
    state = read_json(opts.work / STATE, RECEIPT_LIMIT, STATE_KEYS)
    if state['run_id'] != run['id'] or receipt['pr'] is None or state['baseline_run'] is None:
        fail('No pull request baseline is expected for this run')
    exact_files(opts.baseline, (BASELINE,))
    record = read_json(opts.baseline / BASELINE, RECEIPT_LIMIT, BASELINE_KEYS)
    base = receipt['base']
    if (record['main'] != base or record['identity'] != state['identity']
            or record['policy'] != state['policy']
            or set(record['measures']) != measured_files(opts.trusted)[0]):
        fail('The main baseline was not published by this trusted code and policy')
    if cloud.latest_main()[:2] != (record['analysis'], base):
        fail('Sonar latest main analysis is not the recorded K1-A baseline')
    cloud.verify_metrics(checkout.Revision(base, base), record['measures'], set(record['measures']))
    if cloud.latest_main()[:2] != (record['analysis'], base):
        fail('The main analysis changed during verification')
    state['baseline'] = record['analysis']
    write_json(opts.work / STATE, state)


def scanner_properties(revision):
    from sonar_publish import scanner_properties as properties

    return properties(revision, cloud)


def admitted(run, receipt, state, revision):
    """Everything the scan depends on is still exactly what was validated."""
    if revision_for(run, receipt['base'], receipt['pr']) != revision:
        raise Skip('The pull request head or main moved; the run for the newer revision publishes')
    if current_policy() != state['policy']:
        fail('The Sonar gate policy changed during this run')
    if revision.number and cloud.latest_main()[:2] != (state['baseline'], revision.base):
        fail('Sonar latest main analysis changed during this run')


def scan(opts):
    token = os.environ.pop('SONAR_TOKEN', '').encode('ascii')
    try:
        if not token:
            fail('SONAR_TOKEN is empty')
        run = workflow_run()
        receipt = load_receipt(opts.input, run)
        state = read_json(opts.work / STATE, RECEIPT_LIMIT, STATE_KEYS)
        revision = receipt_revision(receipt)
        if state['run_id'] != run['id'] or (revision.number and not state['baseline']):
            fail('This run has no verified main baseline')
        inputs = scratch('sonar-inputs')
        (inputs / 'coverage.xml').write_bytes(read_bytes(opts.input / REPORT, coverage.REPORT_LIMIT))
        (inputs / PROPERTIES).write_bytes(SETTINGS.read_bytes())
        if sha256((inputs / 'coverage.xml').read_bytes()).hexdigest() != receipt['report_sha256']:
            fail('The report changed after validation')
        with sandbox.private_store(Path(os.environ['RUNNER_TEMP']) / 'sonar-store') as store:
            store.require('pull', '--quiet', sandbox.SCANNER, timeout=300)
            admitted(run, receipt, state, revision)
            previous = cloud.native_check_id(revision) if revision.number else None
            since = cloud.now()
            result = sandbox.scanner(store, opts.work / 'source', inputs, scanner_properties(revision), token)
    finally:
        del token
    outcome = cloud.confirm(revision, result, since, receipt['counts'], set(receipt['required']),
                            previous, receipt['new_coverable'])
    admitted(run, receipt, state, revision)
    print(json.dumps({'head': revision.head, 'base': revision.base, 'pr': revision.number,
                      'result': outcome}, sort_keys=True))
    if revision.number is None:
        opts.output.mkdir(mode=0o700)
        write_json(opts.output / BASELINE, {
            'schema': 1, 'main': revision.base, 'identity': state['identity'], 'policy': state['policy'],
            'task': outcome['task'], 'analysis': outcome['analysis'], 'date': outcome['date'],
            'measures': outcome['measures']})
        output('baseline', 'written')
        # The baseline proves which analysis is main's latest and what it imported, not that
        # main's gate passed. A failing main gate must not stop every PR from publishing; Sonar's
        # own check on the main commit still shows it.
        if outcome['gate'] != 'OK':
            print(f"::warning::Main quality gate is {outcome['gate']}. Coverage was published and the "
                  'baseline kept. See the Sonar check on this commit.')
        return 0
    return int(outcome['gate'] != 'OK')


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.partition('\n')[0])
    parser.add_argument('phase', choices=('validate', 'prepare', 'baseline', 'scan'))
    parser.add_argument('--trusted', type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--work', type=Path)
    parser.add_argument('--baseline', type=Path)
    opts = parser.parse_args(argv)
    needed = {'validate': ('output',), 'prepare': ('work',), 'baseline': ('work', 'baseline'),
              'scan': ('work', 'output')}[opts.phase]
    for name in needed:
        if getattr(opts, name) is None:
            parser.error(f'{opts.phase} needs --{name}')
    return opts


def main(argv=None):
    opts = arguments(argv)
    # Read-only Actions token for GitHub API reads. It goes to the HTTP child on stdin only.
    cloud.GITHUB_TOKEN = os.environ.pop('GITHUB_TOKEN', '') or None
    if opts.phase != 'scan' and 'SONAR_TOKEN' in os.environ:
        fail(f'{opts.phase} must run without the Sonar token')
    try:
        return {'validate': validate, 'prepare': prepare, 'baseline': baseline, 'scan': scan}[opts.phase](opts) or 0
    except Skip as skip:
        print(f'::notice::Skipped: {skip}')
        if 'GITHUB_OUTPUT' in os.environ:
            output('skip', 'true')
        return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except PublishError as error:
        print(f'::error::{error}', file=sys.stderr)
        sys.exit(1)
