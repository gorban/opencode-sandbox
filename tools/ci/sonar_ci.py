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

sys.path.insert(0, str(Path(__file__).resolve().parent))

import core_coverage as wheel  # noqa: E402
import sonar_checkout as checkout  # noqa: E402
import sonar_cloud as cloud  # noqa: E402
import sonar_coverage as coverage  # noqa: E402
from sonar_coverage import new_coverable  # noqa: E402
from sonar_exec import PublishError  # noqa: E402
import sonar_sandbox as sandbox  # noqa: E402


PRODUCER = '.github/workflows/sonar-coverage.yml'
CONSUMER = '.github/workflows/sonar-analysis.yml'
EVENTS = ('pull_request', 'push')
META_KEYS = {'schema', 'event', 'head_sha', 'pr'}
RECEIPT_KEYS = {'schema', 'run_id', 'event', 'head', 'base', 'pr', 'branch', 'repository',
                'merge_base', 'report_sha256', 'generic_report_sha256', 'counts', 'required', 'new_coverable'}
STATE_KEYS = {'schema', 'run_id', 'base', 'identity', 'policy', 'baseline_run', 'baseline'}
BASELINE_KEYS = {'schema', 'main', 'identity', 'policy', 'task', 'analysis', 'date', 'measures'}
META_LIMIT = 1024
# A receipt and a main baseline record name every measured file with its counters. The plan holds
# every production Python file to 100%, so size them for all of those, with room to grow.
RECEIPT_LIMIT = 131_072
# Long enough for the bound main's own run, queued behind the previous main's run, to publish.
BASELINE_WAIT = 900
REPORT = 'report.xml'
META = 'meta.json'
RECEIPT = 'receipt.json'
STATE = 'state.json'
BASELINE = 'baseline.json'
PROPERTIES = 'sonar-project.properties'
SETTINGS = Path(__file__).resolve().with_name(PROPERTIES)
SHA = re.compile(r'[0-9a-f]{40}')


class Skip(Exception):
    """Not an error. A newer run publishes instead, or, with `retry`, a dispatched retry does."""

    def __init__(self, message, *, retry=False):
        super().__init__(message)
        self.retry = retry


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
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            fail(f'{path.name} is not a regular file within {limit} bytes')
        data = stream.read(limit + 1)
    if len(data) > limit:
        fail(f'{path.name} exceeds {limit} bytes')
    return data


def read_json(path, limit, keys, *, digest=None):
    data = read_bytes(path, limit)
    if digest is not None and sha256(data).hexdigest() != digest:
        fail(f'{path.name} changed after preparation')
    try:
        value = json.loads(data.decode('utf-8'), object_pairs_hook=no_duplicates,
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
    path.write_bytes(json_bytes(value))


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode('utf-8')


def output(name, value):
    with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as stream:
        stream.write(f'{name}={value}\n')


def workflow_run():
    """The producer run this run serves.

    Normally the event GitHub wrote for this trusted workflow. A retry is a `workflow_dispatch` of
    this workflow on main that names a pull request producer run; that run is read from GitHub and
    held to the same checks.
    """
    event = json.loads(read_bytes(Path(os.environ['GITHUB_EVENT_PATH']), 4_000_000))
    if os.environ.get('GITHUB_EVENT_NAME') == 'workflow_dispatch':
        producer = str((event.get('inputs') or {}).get('producer_run', ''))
        if not re.fullmatch(r'[1-9]\d{0,19}', producer, re.ASCII):
            fail('A retry must name a producer run')
        run = cloud.github(f'actions/runs/{producer}')
        if run.get('id') != int(producer) or run.get('event') != 'pull_request':
            fail('A retry is only for a pull request producer run')
    else:
        run = event['workflow_run']
    if (run['path'] != PRODUCER or run['event'] not in EVENTS or run['conclusion'] != 'success'
            or not SHA.fullmatch(run['head_sha']) or not isinstance(run['id'], int)
            or run['repository']['full_name'] != checkout.REPOSITORY):
        fail('The triggering run is not a successful producer run in this repository')
    return run


def bind_main(trusted):
    """The main commit this run's trusted code is, which upstream main must still contain.

    Main may have moved on by merges since GitHub created this run. Its own run is queued in the
    same concurrency group, so runs for main publish in order; a rewritten main is refused.
    """
    head = subprocess.run(['/usr/bin/git', '-C', str(trusted), 'rev-parse', '--verify', 'HEAD^{commit}'],
                          capture_output=True, text=True, check=True, timeout=30).stdout.strip()
    if os.environ['GITHUB_SHA'] != head or not SHA.fullmatch(head):
        fail('The trusted checkout is not the commit GitHub ran this workflow from')
    checkout.main_at_or_after(cloud.github, head)
    return head


def revision_for(run, base, number):
    if run['event'] == 'push':
        if run['head_branch'] != 'main' or number is not None:
            fail('A push run must be for main and name no pull request')
        # Every main run analyzes the main its trusted code is, the newest when GitHub created it,
        # whichever push's producer finished last. A late producer for an older push then still
        # publishes the current main, even when it displaced that main's own waiting run.
        if checkout.comparison(cloud.github, run['head_sha'], base) not in ('identical', 'ahead'):
            fail('The push is not in the history of the main this run binds')
        return checkout.resolve(cloud.github, base, base, base_moved_ok=True)
    if not isinstance(number, int) or isinstance(number, bool) or number < 1:
        fail('A pull request run must name a pull request')
    # The PR is analyzed against a main that upstream main still contains, the one Sonar compares
    # it with, through their merge base. It need not be updated to that main first.
    try:
        revision = checkout.resolve(cloud.github, run['head_sha'], base, number, pr_base_current=False,
                                    base_moved_ok=True)
    except checkout.Moved as moved:
        raise Skip(f'{moved}; the run for its newer head publishes, if it is still open') from None
    if revision.repository != run['head_repository']['full_name']:
        fail('The pull request head repository differs from the producer run')
    return revision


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


def measure(repo, *, assets=None, trusted_settings=None):
    """Coverage of the PR tree, measured by this trusted checkout's pinned harness.

    The PR supplies its code and suites only. The harness (`core_coverage.COVERAGE_ENTRY`, the
    hash-pinned Coverage.py wheel, the suites and the include list) comes from main, and the PR
    tree is mounted read-only in a container with no network. A report in the producer's artifact
    is never read.
    """
    measured = measured_files(repo)
    temporary = Path(os.environ['RUNNER_TEMP'])
    if trusted_settings is not None:
        measurement = scratch('sonar-measure')
        return sandbox.measure_checkout(repo, measurement / 'tooling', measurement / 'measure-store', measured,
                                        assets=assets, trusted_settings=trusted_settings,
                                        scanner_inputs=(temporary / 'sonar-inputs', temporary / 'work'))
    return sandbox.measure_checkout(repo, temporary / 'sonar-measure', temporary / 'sonar-measure-store', measured,
                                    assets=assets)


def validate(opts):
    run = workflow_run()
    base = bind_main(opts.trusted)
    exact_files(opts.input, (META,))
    meta = read_json(opts.input / META, META_LIMIT, META_KEYS)
    if meta['event'] != run['event'] or meta['head_sha'] != run['head_sha']:
        fail('Request metadata does not match the producer run')
    revision = revision_for(run, base, meta['pr'])
    repo, env, merge_base = checkout.checkout(scratch('sonar-validate'), revision, base_moved_ok=True)
    if (repo / PROPERTIES).exists():
        fail('The analyzed tree has its own sonar-project.properties')
    assets = coverage.checkout_generic_assets(opts.trusted) if coverage.GENERIC_COHORTS else None
    config = SETTINGS.read_bytes() if assets is not None else None
    report = measure(repo, assets=assets, trusted_settings=config) if config is not None else measure(repo, assets=assets)
    opts.output.mkdir(mode=0o700)
    (opts.output / REPORT).write_bytes(report.xml)
    generic_digest = None
    if report.generic_xml is not None:
        (opts.output / coverage.GENERIC_REPORT).write_bytes(report.generic_xml)
        generic_digest = sha256(report.generic_xml).hexdigest()
    receipt = {
        'schema': 1, 'run_id': run['id'], 'event': run['event'], 'head': revision.head,
        'base': revision.base, 'pr': revision.number, 'branch': revision.branch,
        'repository': revision.repository, 'merge_base': merge_base,
        'report_sha256': sha256(report.xml).hexdigest(), 'generic_report_sha256': generic_digest,
        'counts': report.metrics,
        'required': sorted(checkout.changed_cores(repo, env, merge_base, revision, report.metrics)),
        'new_coverable': new_coverable(repo, env, merge_base, revision, report.xml, report.generic_xml),
    }
    if assets is not None:
        receipt['coverage_inputs'] = {'assets': dict(assets.digests), 'settings': sha256(config).hexdigest()}
    write_json(opts.output / RECEIPT, receipt)
    output('target', revision.number or 'main')
    output('head', revision.head)
    print(f'Measured the {run["event"]} revision {revision.head} against main {base}.')


def receipt_metadata(directory, run, *, digest=None):
    keys = RECEIPT_KEYS | {'coverage_inputs'} if coverage.GENERIC_COHORTS else RECEIPT_KEYS
    receipt = read_json(directory / RECEIPT, RECEIPT_LIMIT, keys, digest=digest)
    if receipt['run_id'] != run['id']:
        fail('The validated report does not match its receipt')
    return receipt


def load_receipt(directory, run):
    names = (REPORT, RECEIPT)
    if coverage.GENERIC_COHORTS:
        names += (coverage.GENERIC_REPORT,)
    exact_files(directory, names)
    receipt = receipt_metadata(directory, run)
    if coverage.GENERIC_COHORTS and receipt['coverage_inputs'] != {
            'assets': coverage.generic_asset_digests(), 'settings': sha256(SETTINGS.read_bytes()).hexdigest()}:
        fail('The validated reports used different assets or scanner settings')
    checked_reports(directory, receipt)
    return receipt


def write_scanner_input(path, data):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    with os.fdopen(os.open(path, flags, 0o600), 'wb') as stream:
        stream.write(data)


def checked_reports(directory, receipt, inputs=None):
    """Verify exact report hashes and optionally write fresh scanner copies without parsing XML."""
    python_digest = receipt['report_sha256']
    generic_digest = receipt['generic_report_sha256']
    reports = [(REPORT, 'coverage.xml', python_digest)]
    if coverage.GENERIC_COHORTS:
        if not isinstance(generic_digest, str) or generic_digest == python_digest:
            fail('The generic coverage digest is missing or matches the Python report')
        reports.append((coverage.GENERIC_REPORT, coverage.GENERIC_REPORT, generic_digest))
    elif generic_digest is not None:
        fail('Generic coverage was supplied without a configured cohort')
    mismatch = ('The validated report does not match its receipt' if inputs is None
                else 'The report changed after validation')
    for filename, target, digest in reports:
        data = read_bytes(directory / filename, coverage.REPORT_LIMIT)
        if sha256(data).hexdigest() != digest:
            fail(mismatch)
        if inputs is None:
            continue
        copy = inputs / target
        write_scanner_input(copy, data)
        if sha256(read_bytes(copy, coverage.REPORT_LIMIT)).hexdigest() != digest:
            fail('The scanner report copy does not match its receipt')


def receipt_revision(receipt, base=None):
    return checkout.Revision(receipt['head'], base or receipt['base'], receipt['pr'], receipt['branch'],
                             receipt['repository'])


def identity(base):
    return sandbox.coverage_identity('trusted', base, SETTINGS.read_bytes())


def state_keys():
    return STATE_KEYS | {'staged_scanner'} if coverage.GENERIC_COHORTS else STATE_KEYS


def active_scanner_hashes(receipt):
    return {'coverage.xml': receipt['report_sha256'], coverage.GENERIC_REPORT: receipt['generic_report_sha256'],
            PROPERTIES: receipt['coverage_inputs']['settings']}


def stage_active_scanner(work, artifacts, receipt):
    inputs = work / 'inputs'
    inputs.mkdir(mode=0o700)
    checked_reports(artifacts, receipt, inputs)
    write_scanner_input(inputs / PROPERTIES, SETTINGS.read_bytes())
    return {'receipt': sha256(json_bytes(receipt)).hexdigest(),
            'inputs': sandbox.scanner_inputs(inputs, active_scanner_hashes(receipt))}


def prepared_scanner(state):
    staged = state['staged_scanner']
    if not isinstance(staged, dict) or set(staged) != {'receipt', 'inputs'} or not isinstance(staged['receipt'], str):
        fail('This run has no prepared scanner input receipt')
    return staged


def current_policy():
    automatic, policy = cloud.mode_policy()
    if automatic:
        fail('Automatic Analysis is still enabled for the project')
    return policy


def main_consumer_run(item, base):
    """True for a successful run of this workflow on main, for `base`, in this repository."""
    return (type(item.get('id')) is int and item['id'] > 0 and item.get('status') == 'completed'
            and item['path'] == CONSUMER and item['event'] == 'workflow_run' and item['head_branch'] == 'main'
            and item['head_sha'] == base and item['conclusion'] == 'success'
            and item['repository']['full_name'] == checkout.REPOSITORY)


def baseline_runs(base, deadline):
    """Find unexpired main baselines without admitting an incomplete poll."""
    if time.monotonic() >= deadline:
        return []
    name = f'sonar-baseline-{base}'
    # GitHub's status filter can omit a completed run that its metadata already reports.
    runs = cloud.github(f'actions/workflows/sonar-analysis.yml/runs?event=workflow_run'
                        f'&branch=main&head_sha={base}&per_page=100')['workflow_runs']
    found = []
    for item in (item for item in runs if main_consumer_run(item, base)):
        if time.monotonic() >= deadline:
            return []
        artifacts = cloud.github(f'actions/runs/{item["id"]}/artifacts?name={name}')['artifacts']
        if any(a['name'] == name and not a['expired'] for a in artifacts):
            found.append(item['id'])
    return found if time.monotonic() < deadline else []


def find_baseline(base, wait=BASELINE_WAIT):
    """The newest successful main consumer run at `base` that kept a baseline receipt."""
    deadline = time.monotonic() + wait
    while True:
        found = baseline_runs(base, deadline)
        if found:
            return max(found)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            if checkout.main_at_or_after(cloud.github, base) != base:
                raise Skip(f'No baseline was published for main {base} before main moved on', retry=True)
            fail(f'No verified K1-A baseline for main {base}: run the main producer, then re-run this')
        time.sleep(min(20, remaining))


def prepare(opts):
    """Bind the scan to a main. A PR binds to the newest main now, not the one validate saw.

    A PR's coverage does not depend on main, and its new lines are counted from its merge base,
    so the scan can use any main that contains the validated one and keeps that merge base. That
    main's own run must have published its baseline (`baseline` checks it was made by the same
    harness). A main run analyzes exactly its own commit.
    """
    run = workflow_run()
    receipt = load_receipt(opts.input, run)
    bound = bind_main(opts.trusted)
    if receipt['base'] != bound:
        fail('The receipt was validated against another main')
    base = bound if receipt['pr'] is None else checkout.main_at_or_after(cloud.github, bound)
    revision = receipt_revision(receipt, base)
    if revision_for(run, base, receipt['pr']) != revision:
        fail('GitHub no longer matches the validated revision')
    opts.work.mkdir(mode=0o700)
    _, _, merge_base = checkout.checkout(opts.work, revision, base_moved_ok=True)
    if merge_base != receipt['merge_base']:
        raise Skip('Main moved into the pull request merge base; a retry measures it again', retry=True)
    state = {'schema': 1, 'run_id': run['id'], 'base': base, 'identity': identity(base),
             'policy': current_policy(), 'baseline_run': find_baseline(base) if revision.number else None,
             'baseline': None}
    if coverage.GENERIC_COHORTS:
        state['staged_scanner'] = stage_active_scanner(opts.work, opts.input, receipt)
    write_json(opts.work / STATE, state)
    output('main', base)
    output('baseline-run', state['baseline_run'] or '')


def baseline(opts):
    """Accept a PR's main only if it is the analysis the K1-A main run published and recorded."""
    run = workflow_run()
    receipt = load_receipt(opts.input, run)
    state = read_json(opts.work / STATE, RECEIPT_LIMIT, state_keys())
    if state['run_id'] != run['id'] or receipt['pr'] is None or state['baseline_run'] is None:
        fail('No pull request baseline is expected for this run')
    exact_files(opts.baseline, (BASELINE,))
    record = read_json(opts.baseline / BASELINE, RECEIPT_LIMIT, BASELINE_KEYS)
    base = state['base']
    if (record['main'] != base or record['policy'] != state['policy']
            or not isinstance(record['measures'], dict) or not set(wheel.CORES) <= set(record['measures'])):
        fail('The main baseline was not published by this trusted code and policy')
    if record['identity'] != state['identity']:
        claimed = record['identity'] if isinstance(record['identity'], dict) else {}
        if base != receipt['base'] and claimed.get('trusted') == base:
            # Bound late to a newer main whose harness differs from this run's trusted code. A
            # retry dispatched now runs that main's code.
            raise Skip(f'Main {base} changed the coverage harness; a retry runs its code', retry=True)
        fail('The main baseline was not published by this trusted code and policy')
    baseline_measures(opts.trusted, base == receipt['base'], record['measures'])
    published_is_bound(base, record['analysis'])
    cloud.verify_metrics(checkout.Revision(base, base), record['measures'], set(record['measures']))
    published_is_bound(base, record['analysis'])
    state['baseline'] = record['analysis']
    write_json(opts.work / STATE, state)


def baseline_measures(trusted, same_tree, measures):
    """Require the files a main baseline measured to be the ones this harness measures there.

    The trusted checkout is the bound main's tree only when the run did not bind late. A newer
    main may add or remove measured files, so then every file must be within the include list,
    which the harness identity has already proved is this one. Every core is checked earlier.
    """
    exact_python = measured_files(trusted)[0] if same_tree else None
    if not coverage.baseline_scope(measures, exact_python):
        fail('The main baseline did not measure the files this harness measures')


def scanner_properties(revision):
    from sonar_publish import scanner_properties as properties

    return properties(revision, cloud, generic=bool(coverage.GENERIC_COHORTS))


def published_is_bound(base, analysis):
    """Require Sonar's latest main analysis to be `analysis` at the bound `base`.

    A newer main, one that descends from `base` and that upstream main still contains, means
    merges moved on during the run: skip, and a retry binds to it. Anything else fails: another
    analysis at `base`, or an older, unrelated or rewritten revision.
    """
    latest_analysis, revision = cloud.latest_main()[:2]
    if revision == base:
        if latest_analysis != analysis:
            fail('Sonar latest main analysis is not the recorded K1-A baseline')
        return
    if checkout.comparison(cloud.github, base, revision) == 'ahead':
        checkout.main_at_or_after(cloud.github, revision)
        raise Skip('A newer main was published during this run; a retry binds to it', retry=True)
    fail('Sonar latest main analysis is neither the bound main nor a newer one')


def main_not_superseded(base):
    """A main run publishes only a main newer than Sonar's latest, or the same one again.

    The main concurrency group queues runs, but GitHub does not order them by commit, so a delayed
    older run must not publish after a newer analysis.
    """
    published = cloud.latest_main(allow_none=True)
    if published is None or published[1] == base:
        return
    relation = checkout.comparison(cloud.github, published[1], base)
    if relation == 'behind':
        raise Skip('Sonar already has a newer main analysis; this older main is superseded')
    if relation != 'ahead':
        fail('Sonar latest main analysis is not in the history of this main')


def admitted(run, receipt, state, revision):
    """Everything the scan depends on is still what was validated and bound.

    Main moving on by merges does not matter by itself. For a PR, a newer main analysis in Sonar
    does: a retry binds to it. A main run never publishes over a newer main analysis.
    """
    if revision_for(run, state['base'], receipt['pr']) != revision:
        fail('GitHub no longer matches the validated revision')
    if current_policy() != state['policy']:
        fail('The Sonar gate policy changed during this run')
    if revision.number:
        published_is_bound(revision.base, state['baseline'])
    else:
        main_not_superseded(revision.base)


def scan(opts):
    token = os.environ.pop('SONAR_TOKEN', '').encode('ascii')
    try:
        if not token:
            fail('SONAR_TOKEN is empty')
        run = workflow_run()
        generic = bool(coverage.GENERIC_COHORTS)
        receipt = None if generic else load_receipt(opts.input, run)
        state = read_json(opts.work / STATE, RECEIPT_LIMIT, state_keys())
        if generic:
            staged = prepared_scanner(state)
            receipt = receipt_metadata(opts.input, run, digest=staged['receipt'])
            inputs = opts.work / 'inputs'
        revision = receipt_revision(receipt, state['base'])
        if state['run_id'] != run['id'] or (revision.number and not state['baseline']):
            fail('This run has no verified main baseline')
        if not generic:
            inputs = scratch('sonar-inputs')
            checked_reports(opts.input, receipt, inputs)
            write_scanner_input(inputs / PROPERTIES, SETTINGS.read_bytes())
        with sandbox.private_store(Path(os.environ['RUNNER_TEMP']) / 'sonar-store') as store:
            store.require('pull', '--quiet', sandbox.SCANNER, timeout=300)
            admitted(run, receipt, state, revision)
            previous = cloud.native_check_id(revision) if revision.number else None
            since = cloud.now()
            if generic and sandbox.scanner_inputs(inputs, active_scanner_hashes(receipt)) != staged['inputs']:
                fail('The prepared scanner input identities changed')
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
    previous_umask = os.umask(0o077)
    try:
        # Read-only Actions token for GitHub API reads. It goes to the HTTP child on stdin only.
        cloud.GITHUB_TOKEN = os.environ.pop('GITHUB_TOKEN', '') or None
        if opts.phase != 'scan' and 'SONAR_TOKEN' in os.environ:
            fail(f'{opts.phase} must run without the Sonar token')
        return {'validate': validate, 'prepare': prepare, 'baseline': baseline, 'scan': scan}[opts.phase](opts) or 0
    except Skip as skip:
        print(f'::notice::Skipped: {skip}')
        if 'GITHUB_OUTPUT' in os.environ:
            output('skip', 'true')
            output('retry', 'true' if skip.retry else 'false')
        return 0
    finally:
        os.umask(previous_umask)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except PublishError as error:
        print(f'::error::{error}', file=sys.stderr)
        sys.exit(1)
