#!/usr/bin/env python3
"""K1-A Sonar consumer: validate the producer's report without a token, then publish it.

Runs from the trusted `main` checkout in `.github/workflows/sonar-analysis.yml`. The phases are
separate processes, and only `scan` ever holds the Sonar token:

- `validate` (its own job, no secrets): the only code that reads the producer's artifact, which
  only names the revision. It measures coverage itself: the reviewed harness from this trusted
  checkout runs the PR's suites in a network-less rootless container, with the PR tree mounted
  read-only as data. It writes the canonical report and a receipt.
- `readiness` (its own job, no secrets): waits for an exact `main` baseline before a PR
  joins the project-wide publisher queue.
- `prepare` (scan job, no token): rechecks the receipt and baseline pointer without
  waiting for another publisher, then fetches the analyzed tree.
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
from urllib.error import HTTPError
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
STATE_KEYS = {'schema', 'run_id', 'base', 'identity', 'policy', 'baseline_run', 'baseline'}
BASELINE_KEYS = {'schema', 'main', 'identity', 'policy', 'task', 'analysis', 'date', 'measures'}
META_LIMIT = 1024
# A receipt and a main baseline record name every measured file with its counters. The plan holds
# every production Python file to 100%, so size them for all of those, with room to grow.
RECEIPT_LIMIT = 65_536
# Long enough for the bound main's own run, queued behind the previous main's run, to publish.
BASELINE_WAIT = 900
REPORT = 'report.xml'
META = 'meta.json'
RECEIPT = 'receipt.json'
STATE = 'state.json'
BASELINE = 'baseline.json'
BASELINE_RUN_OUTPUT = 'baseline-run'
REVISION_MISMATCH = 'GitHub no longer matches the validated revision'
PROPERTIES = 'sonar-project.properties'
SETTINGS = Path(__file__).resolve().with_name(PROPERTIES)
SHA = re.compile(r'[0-9a-f]{40}')
RUN_ID = re.compile(r'[1-9][0-9]{0,19}')
HUNK = re.compile(rb'^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@', re.MULTILINE)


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
    """The producer run this run serves.

    Normally the event GitHub wrote for this trusted workflow. A retry is a `workflow_dispatch` of
    this workflow on main that names a pull request producer run; that run is read from GitHub and
    held to the same checks.
    """
    event = json.loads(read_bytes(Path(os.environ['GITHUB_EVENT_PATH']), 4_000_000))
    if os.environ.get('GITHUB_EVENT_NAME') == 'workflow_dispatch':
        producer = str((event.get('inputs') or {}).get('producer_run', ''))
        if not RUN_ID.fullmatch(producer):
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
    repo, env, merge_base = checkout.checkout(scratch('sonar-validate'), revision, base_moved_ok=True)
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
    output('target', revision.number or 'main')
    output('head', revision.head)
    print(f'Measured the {run["event"]} revision {revision.head} against main {base}.')


def load_receipt(directory, run):
    exact_files(directory, (REPORT, RECEIPT))
    receipt = read_json(directory / RECEIPT, RECEIPT_LIMIT, RECEIPT_KEYS)
    data = read_bytes(directory / REPORT, coverage.REPORT_LIMIT)  # hashed, never parsed
    if receipt['run_id'] != run['id'] or sha256(data).hexdigest() != receipt['report_sha256']:
        fail('The validated report does not match its receipt')
    return receipt


def receipt_revision(receipt, base=None):
    return checkout.Revision(receipt['head'], base or receipt['base'], receipt['pr'], receipt['branch'],
                             receipt['repository'])


def identity(base):
    return {'trusted': base, 'scanner': sandbox.SCANNER, 'python': sandbox.PYTHON, 'python_own': sandbox.PYTHON_OWN,
            'wheel': wheel.WHEEL_HASH, 'properties': sha256(SETTINGS.read_bytes()).hexdigest(),
            'cores': sorted(wheel.INCLUDE)}


def current_policy():
    automatic, policy = cloud.mode_policy()
    if automatic:
        fail('Automatic Analysis is still enabled for the project')
    return policy


def main_consumer_run(item, base):
    """True for a successful run of this workflow on main, for `base`, in this repository."""
    if type(item) is not dict or type(item.get('repository')) is not dict:
        return False
    return (type(item.get('id')) is int and item['id'] > 0 and item.get('status') == 'completed'
            and item.get('path') == CONSUMER and item.get('event') == 'workflow_run'
            and item.get('head_branch') == 'main' and item.get('head_sha') == base
            and item.get('conclusion') == 'success'
            and item['repository'].get('full_name') == checkout.REPOSITORY)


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


def bound_receipt(opts):
    """A PR may bind to a newer main. A main run analyzes its own trusted commit."""
    run = workflow_run()
    receipt = load_receipt(opts.input, run)
    bound = bind_main(opts.trusted)
    if receipt['base'] != bound:
        fail('The receipt was validated against another main')
    base = bound if receipt['pr'] is None else checkout.main_at_or_after(cloud.github, bound)
    revision = receipt_revision(receipt, base)
    if revision_for(run, base, receipt['pr']) != revision:
        fail(REVISION_MISMATCH)
    return run, receipt, revision


def readiness(opts):
    """Wait for the PR's baseline without holding the scan concurrency group."""
    run, receipt, revision = bound_receipt(opts)
    if revision.number is None:
        fail('Only a pull request needs baseline readiness')
    baseline_run = find_baseline(revision.base)
    if checkout.main_at_or_after(cloud.github, revision.base) != revision.base:
        raise Skip('Main moved during baseline readiness', retry=True)
    if revision_for(run, revision.base, receipt['pr']) != revision:
        fail(REVISION_MISMATCH)
    output('main', revision.base)
    output(BASELINE_RUN_OUTPUT, baseline_run)
    output('retry', 'false')
    output('ready', 'true')


def candidate_artifacts(run_id, name):
    result = cloud.github(f'actions/runs/{run_id}/artifacts?name={name}&per_page=100')
    if type(result) is not dict or type(result.get('artifacts')) is not list:
        fail('GitHub returned an invalid main baseline artifact list')
    artifacts = result['artifacts']
    if type(result.get('total_count')) is not int or result['total_count'] != len(artifacts):
        fail('GitHub returned an incomplete main baseline artifact list')
    count = 0
    for artifact in artifacts:
        if (type(artifact) is not dict or type(artifact.get('name')) is not str
                or type(artifact.get('expired')) is not bool):
            fail('GitHub returned an invalid main baseline artifact')
        if artifact['name'] == name and not artifact['expired']:
            count += 1
    if count > 1:
        fail('GitHub returned duplicate main baseline artifacts')
    return count


def verify_baseline_pointer(revision, validated_base):
    """Verify one candidate under the publish group without polling for a baseline."""
    base = os.environ.get('BASELINE_MAIN', '')
    raw_id = os.environ.get('BASELINE_RUN', '')
    if revision.number is None:
        if base or raw_id:
            fail('Main cannot use a pull request baseline pointer')
        return None
    if not SHA.fullmatch(base) or not RUN_ID.fullmatch(raw_id):
        fail('Invalid main baseline pointer')
    run_id = int(raw_id)
    try:
        run = cloud.github(f'actions/runs/{run_id}')
        if not main_consumer_run(run, base) or run['id'] != run_id:
            fail('The main baseline run does not match its pointer')
        found = candidate_artifacts(run_id, f'sonar-baseline-{base}')
    except HTTPError as error:
        error.close()
        raise PublishError('GitHub could not verify the main baseline pointer') from None
    if base != revision.base:
        if (checkout.comparison(cloud.github, validated_base, base) not in ('identical', 'ahead')
                or checkout.comparison(cloud.github, base, revision.base) != 'ahead'):
            fail('The main baseline pointer is outside the approved history')
        raise Skip('Main moved while the scan was waiting to publish', retry=True)
    if not found:
        raise Skip('The verified main baseline artifact is unavailable', retry=True)
    return run_id


def prepare(opts):
    """Revalidate the queued revision and prepare its measured source for scanning."""
    run, receipt, revision = bound_receipt(opts)
    baseline_run = verify_baseline_pointer(revision, receipt['base'])
    opts.work.mkdir(mode=0o700)
    _, _, merge_base = checkout.checkout(opts.work, revision, base_moved_ok=True)
    if merge_base != receipt['merge_base']:
        raise Skip('Main moved into the pull request merge base; a retry measures it again', retry=True)
    base = revision.base
    state = {'schema': 1, 'run_id': run['id'], 'base': base, 'identity': identity(base),
             'policy': current_policy(), 'baseline_run': baseline_run,
             'baseline': None}
    write_json(opts.work / STATE, state)
    output('main', base)
    output(BASELINE_RUN_OUTPUT, state['baseline_run'] or '')


def baseline(opts):
    """Accept a PR's main only if it is the analysis the K1-A main run published and recorded."""
    run = workflow_run()
    receipt = load_receipt(opts.input, run)
    state = read_json(opts.work / STATE, RECEIPT_LIMIT, STATE_KEYS)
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
    names = set(measures)
    if same_tree:
        expected = names == measured_files(trusted)[0]
    else:
        expected = all(wheel.within(name) for name in names)
    if not expected:
        fail('The main baseline did not measure the files this harness measures')


def scanner_properties(revision):
    from sonar_publish import scanner_properties as properties

    return properties(revision, cloud)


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
        fail(REVISION_MISMATCH)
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
        receipt = load_receipt(opts.input, run)
        state = read_json(opts.work / STATE, RECEIPT_LIMIT, STATE_KEYS)
        revision = receipt_revision(receipt, state['base'])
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
    parser.add_argument('phase', choices=('validate', 'readiness', 'prepare', 'baseline', 'scan'))
    parser.add_argument('--trusted', type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--work', type=Path)
    parser.add_argument('--baseline', type=Path)
    opts = parser.parse_args(argv)
    needed = {'validate': ('output',), 'readiness': (), 'prepare': ('work',), 'baseline': ('work', 'baseline'),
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
        return {'validate': validate, 'readiness': readiness, 'prepare': prepare,
                'baseline': baseline, 'scan': scan}[opts.phase](opts) or 0
    except Skip as skip:
        print(f'::notice::Skipped: {skip}')
        if 'GITHUB_OUTPUT' in os.environ:
            output('skip', 'true')
            output('retry', 'true' if skip.retry else 'false')
            if opts.phase == 'readiness':
                output('ready', 'false')
                output('main', '')
                output(BASELINE_RUN_OUTPUT, '')
        return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except PublishError as error:
        print(f'::error::{error}', file=sys.stderr)
        sys.exit(1)
