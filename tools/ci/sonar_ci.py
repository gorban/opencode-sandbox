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
from contextlib import suppress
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
from sonar_exec import PublishError, timeout_notice  # noqa: E402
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


BOOTSTRAP_TAG = 'sonar-ce-auth-bootstrap-20261225-6b8712d4'
BOOTSTRAP_DEADLINE = '2026-12-25T00:00:00Z'
BOOTSTRAP_OWNER = 1393236
BOOTSTRAP_REPOSITORY = 1459197050


def tagged_mode():
    """Route every tag to strict admission; an unrelated tag cannot fall back to main."""
    return os.environ.get('GITHUB_REF_TYPE') == 'tag' or os.environ.get('GITHUB_REF', '').startswith('refs/tags/')


def _tag_id(value):
    if type(value) is not int or not 0 < value < 2**63:
        fail('Invalid bootstrap numeric identity')
    return value


def _tag_number(value):
    if type(value) is not str or not value.isascii() or not value.isdecimal() or value.startswith('0'):
        fail('Invalid bootstrap numeric input')
    if not 1 <= len(value) <= 19:
        fail('Invalid bootstrap numeric input')
    return _tag_id(int(value))


def _tag_sha(value):
    if type(value) is not str or not SHA.fullmatch(value):
        fail('Invalid bootstrap commit identity')
    return value


def _tag_stamp(value):
    if (type(value) is not str or len(value) != 20 or not value.isascii()
            or value[4] != '-' or value[7] != '-' or value[10] != 'T' or value[-1] != 'Z'
            or value[13] != ':' or value[16] != ':'
            or not (value[:4] + value[5:7] + value[8:10] + value[11:13]
                    + value[14:16] + value[17:19]).isdecimal()):
        fail('Invalid bootstrap server timestamp')
    try:
        return cloud.stamp(value)
    except (ValueError, TypeError):
        fail('Invalid bootstrap server timestamp')


def _tag_window():
    deadline = _tag_stamp(BOOTSTRAP_DEADLINE)
    if cloud.now() >= deadline:
        fail('Bootstrap admission expired')
    return deadline


def _tag_repository(row):
    if type(row) is not dict or row.get('full_name') != checkout.REPOSITORY:
        fail('Bootstrap repository differs')
    owner = row.get('owner')
    if (_tag_id(row.get('id')) != BOOTSTRAP_REPOSITORY or type(owner) is not dict
            or _tag_id(owner.get('id')) != BOOTSTRAP_OWNER):
        fail('Bootstrap repository owner differs')


def _tag_times(run):
    # Resource creation is not an execution-start clock, including on attempt rows.
    created, started, updated = (_tag_stamp(run.get(key))
                                 for key in ('created_at', 'run_started_at', 'updated_at'))
    deadline = _tag_window()
    if not (created <= updated < deadline and started < deadline):
        fail('Bootstrap run chronology differs')
    return created, started, updated


def _tag_actor(run):
    for field in ('actor', 'triggering_actor'):
        actor = run.get(field)
        if type(actor) is not dict or _tag_id(actor.get('id')) != BOOTSTRAP_OWNER:
            fail('Bootstrap consumer actor differs')


def _tag_consumer(run, code, successful=False):
    """Validate a fetched consumer row; discovery still needs full tagged_context admission."""
    if type(run) is not dict:
        fail('Invalid bootstrap consumer')
    _tag_id(run.get('id'))
    _tag_repository(run.get('repository'))
    _tag_repository(run.get('head_repository'))
    _tag_actor(run)
    if (run.get('path') != CONSUMER or run.get('event') != 'workflow_dispatch'
            or run.get('head_branch') != BOOTSTRAP_TAG or _tag_sha(run.get('head_sha')) != _tag_sha(code)
            or _tag_id(run.get('run_attempt')) != 1):
        fail('Bootstrap consumer origin differs')
    if successful:
        if run.get('status') != 'completed' or run.get('conclusion') != 'success':
            fail('Bootstrap issuer did not succeed')
    elif run.get('status') != 'in_progress' or run.get('conclusion') is not None:
        fail('Bootstrap consumer is not running')
    _tag_times(run)
    return run


def _tag_workflow(run):
    number = _tag_id(run.get('workflow_id'))
    workflow = cloud.github(f'actions/workflows/{number}')
    if (type(workflow) is not dict or _tag_id(workflow.get('id')) != number
            or workflow.get('path') != CONSUMER or workflow.get('state') != 'active'):
        fail('Bootstrap workflow identity differs')


def _tag_event(producer_id=None):
    if (os.environ.get('GITHUB_EVENT_NAME') != 'workflow_dispatch'
            or os.environ.get('GITHUB_REF_TYPE') != 'tag'
            or os.environ.get('GITHUB_REF') != f'refs/tags/{BOOTSTRAP_TAG}'
            or os.environ.get('GITHUB_REPOSITORY') != checkout.REPOSITORY
            or os.environ.get('GITHUB_RUN_ATTEMPT') != '1'):
        fail('Bootstrap event origin differs')
    event = json.loads(read_bytes(Path(os.environ['GITHUB_EVENT_PATH']), 4_000_000))
    if type(event) is not dict or event.get('ref') != f'refs/tags/{BOOTSTRAP_TAG}':
        fail('Bootstrap event ref differs')
    _tag_repository(event.get('repository'))
    sender, inputs = event.get('sender'), event.get('inputs')
    if type(sender) is not dict or _tag_id(sender.get('id')) != BOOTSTRAP_OWNER:
        fail('Bootstrap event actor differs')
    if type(inputs) is not dict or set(inputs) != {'producer_run', 'attempt'} or inputs.get('attempt') != '1':
        fail('Bootstrap dispatch inputs differ')
    producer = _tag_number(inputs.get('producer_run'))
    if producer_id is not None and producer != producer_id:
        fail('Bootstrap dispatch producer changed')
    return event


def _tag_ref():
    ref = cloud.github(f'git/ref/tags/{BOOTSTRAP_TAG}')
    if (type(ref) is not dict or ref.get('ref') != f'refs/tags/{BOOTSTRAP_TAG}'
            or type(ref.get('object')) is not dict or ref['object'].get('type') != 'commit'):
        fail('Bootstrap tag is not a direct commit')
    code = _tag_sha(ref['object'].get('sha'))
    try:
        cloud.github(f'git/ref/heads/{BOOTSTRAP_TAG}')
    except cloud.HTTPError as error:
        try:
            if type(error.code) is not int or error.code != 404:
                raise
        finally:
            error.close()
    else:
        fail('Bootstrap tag has a same-name branch')
    return code


def _tag_main():
    main = cloud.github('git/ref/heads/main')
    if (type(main) is not dict or main.get('ref') != 'refs/heads/main'
            or type(main.get('object')) is not dict or main['object'].get('type') != 'commit'):
        fail('Bootstrap main ref differs')
    return _tag_sha(main['object'].get('sha'))


def tagged_checkpoint(base=None):
    """Close a tagged phase boundary after its work, checking time after any ref read."""
    if not tagged_mode():
        return
    if base is not None and _tag_main() != base:
        fail('The tagged main changed during preparation or publication')
    _tag_window()


def tagged_context(trusted_head, issuer_id=None, *, producer_id=None):
    """Return (P*, current M, ORIGINAL B id, ORIGINAL B created_at), never a local allocation grant.

    trusted_head is the existing caller's exact observed Git HEAD; an initial workflow_run call
    may pass env SHA only if bind_main subsequently repeats this with the actual Git HEAD.
    Every invocation authenticates current C. An explicit issuer_id separately authenticates
    successful original B; current C's env/input fields are never attributed to B.
    """
    _tag_window()
    _tag_event(producer_id)
    code = _tag_ref()
    if (_tag_sha(trusted_head) != code or os.environ.get('GITHUB_SHA') != code
            or os.environ.get('GITHUB_WORKFLOW_SHA') != code
            or os.environ.get('GITHUB_WORKFLOW_REF') != f'{checkout.REPOSITORY}/{CONSUMER}@refs/tags/{BOOTSTRAP_TAG}'):
        fail('Bootstrap checkout or workflow code differs')
    current_id = _tag_number(os.environ.get('GITHUB_RUN_ID'))
    current = _tag_consumer(cloud.github(f'actions/runs/{current_id}'), code)
    if current['id'] != current_id:
        fail('Bootstrap consumer ID differs')
    _tag_workflow(current)
    issuer = current
    if issuer_id is not None:
        issuer_id = _tag_id(issuer_id)
        issuer = _tag_consumer(cloud.github(f'actions/runs/{issuer_id}'), code, successful=True)
        if issuer['id'] != issuer_id or _tag_stamp(issuer['created_at']) > _tag_stamp(current['created_at']):
            fail('Bootstrap original issuer differs')
        _tag_workflow(issuer)
    main = _tag_main()
    _tag_window()
    return code, main, issuer['id'], issuer['created_at']


def _tag_producer_row(run, number):
    if type(run) is not dict or _tag_id(run.get('id')) != number:
        fail('Bootstrap producer ID differs')
    _tag_repository(run.get('repository'))
    if (run.get('path') != PRODUCER or run.get('event') not in ('push', 'pull_request')
            or run.get('status') != 'completed' or run.get('conclusion') != 'success'):
        fail('Bootstrap producer did not succeed')
    _tag_id(run.get('run_attempt'))
    _tag_sha(run.get('head_sha'))
    if type(run.get('head_branch')) is not str or not run['head_branch']:
        fail('Bootstrap producer branch differs')
    _tag_times(run)


def _tag_producer_origin(run):
    """Hold source identity separately from the unchanged eleven-field request witness."""
    source = run.get('head_repository')
    if run['event'] == 'push':
        source = run.get('head_repository', run['repository'])
        _tag_repository(source)
    if type(source) is not dict or type(source.get('full_name')) is not str or not source['full_name']:
        fail('Bootstrap producer source repository differs')
    return run['event'], run['head_sha'], run['head_branch'], _tag_id(source.get('id')), source['full_name']


def _tag_attempt(run, issuer_created, origin):
    number, attempt = run['id'], run['run_attempt']
    actual = cloud.github(f'actions/runs/{number}/attempts/{attempt}')
    _tag_producer_row(actual, number)
    # updated_at is each endpoint's own resource clock, not attempt identity: the run and attempt
    # rows can record the same finished attempt at different seconds. Validate each clock against
    # the attempt start, deadline, and original issuer, and intersect them for Q.created_at.
    fields = ('run_attempt', 'path', 'event', 'head_sha', 'head_branch', 'run_started_at')
    if (_tag_producer_origin(actual) != origin
            or any(actual.get(key) != run.get(key) for key in fields)):
        fail('Bootstrap producer attempt changed')
    _, run_started, run_updated = _tag_times(run)
    _, started, updated = _tag_times(actual)
    if not (run_started <= run_updated < issuer_created and started <= updated < issuer_created):
        fail('Bootstrap producer attempt does not predate original issuer')
    return actual, started, min(run_updated, updated)


def _tag_request_list(run):
    result = cloud.github(f'actions/runs/{run["id"]}/artifacts?name=sonar-request&per_page=100')
    if type(result) is not dict or type(result.get('artifacts')) is not list:
        fail('Bootstrap request inventory unavailable')
    rows, count = result['artifacts'], result.get('total_count')
    if type(count) is not int or not 0 <= count <= 100 or count != len(rows) or len(rows) != 1:
        fail('Bootstrap request inventory is ambiguous or truncated')
    return rows[0]


def _tag_request_identity(request, run):
    if type(request) is not dict or request.get('name') != 'sonar-request' or request.get('expired') is not False:
        fail('Bootstrap request is missing or expired')
    _tag_id(request.get('id'))
    linked = request.get('workflow_run')
    if (type(linked) is not dict or _tag_id(linked.get('id')) != run['id']
            or _tag_id(linked.get('repository_id')) != BOOTSTRAP_REPOSITORY
            or linked.get('head_sha') != run['head_sha'] or linked.get('head_branch') != run['head_branch']):
        fail('Bootstrap request producer differs')
    digest = request.get('digest')
    if (type(digest) is not str or len(digest) != 71 or not digest.startswith('sha256:')
            or any(char not in '0123456789abcdef' for char in digest[7:])):
        fail('Bootstrap request API digest unavailable')


def _tag_producer_unchanged(run, origin):
    fresh = cloud.github(f'actions/runs/{run["id"]}')
    _tag_producer_row(fresh, run['id'])
    fields = ('run_attempt', 'path', 'event', 'head_sha', 'head_branch', 'created_at',
              'run_started_at', 'updated_at')
    if (_tag_producer_origin(fresh) != origin
            or any(fresh.get(key) != run.get(key) for key in fields)):
        fail('Bootstrap producer changed during request verification')


def _tag_request_live(witness):
    """A held request must remain live after the last metadata read, not just when fetched."""
    if type(witness) is not tuple or len(witness) != 11:
        fail('Bootstrap original request witness is unavailable')
    if cloud.now() >= _tag_stamp(witness[6]):
        fail('Bootstrap original request expired')


def tagged_producer(context, producer_id, expected=None, *, origin=None):
    """Return fresh R and immutable original request witness; this does not download Q.

    Witness = (R,A,Astart,Aupdated,Qid,Qcreated,Qexpires,Q_API_digest,Rhead,Bid,Bcreated).
    API digest is the artifact ZIP digest, NOT meta.json's hash. Independent owner original
    ZIP/digest comparison and allocation/drain evidence remain operating obligations. expected
    compares a held same-checkpoint witness only. Existing caller must separately validate the
    downloaded exact meta/receipt and resolve the genuine current PR; no PR number is inferred.
    """
    if type(context) is not tuple or len(context) != 4:
        fail('Bootstrap context unavailable')
    code, main, issuer_id, issued = context
    _tag_sha(code)
    _tag_sha(main)
    _tag_id(issuer_id)
    original = _tag_stamp(issued)
    _tag_window()
    run = cloud.github(f'actions/runs/{_tag_id(producer_id)}')
    _tag_producer_row(run, producer_id)
    observed_origin = _tag_producer_origin(run)
    if origin is not None and observed_origin != origin:
        fail('Bootstrap original producer source changed')
    if run['event'] == 'push' and (run['head_branch'] != 'main' or run['head_sha'] != main):
        fail('Bootstrap push is not the exact current main')
    actual, started, upper = _tag_attempt(run, original, observed_origin)
    request = _tag_request_list(run)
    _tag_request_identity(request, run)
    created, expires = _tag_stamp(request.get('created_at')), _tag_stamp(request.get('expires_at'))
    if not started <= created <= upper < original or created >= expires or cloud.now() >= expires:
        fail('Bootstrap request chronology or expiry differs')
    _tag_producer_unchanged(run, observed_origin)
    witness = (run['id'], actual['run_attempt'], actual['run_started_at'], actual['updated_at'], request['id'],
               request['created_at'], request['expires_at'], request['digest'], run['head_sha'], issuer_id, issued)
    if expected is not None and (type(expected) is not tuple or expected != witness
                                 or any(type(a) is not type(b) for a, b in zip(expected, witness))):
        fail('Bootstrap original request witness changed')
    _tag_request_live(witness)
    _tag_window()
    return run, witness


def tagged_workflow_run(producer, request):
    """Keep an immutable binding in the phase's private holder; never mutate the API row."""
    context = tagged_context(os.environ.get('GITHUB_SHA'), producer_id=int(producer))
    run, witness = tagged_producer(context, int(producer))
    if request is not None:
        if type(request) is not list or request:
            fail('Bootstrap phase request holder is invalid')
        request.append((context, witness, _tag_producer_origin(run)))
    return run


def tagged_handoff(request, base=None, baseline_binding=None, *, refresh=False):
    """Recheck original evidence after bounded work and its expiry at each acceptance boundary."""
    if not tagged_mode():
        return
    if type(request) is not list or len(request) != 1:
        fail('Bootstrap phase request binding is unavailable')
    context, witness, origin = request[0]
    if refresh:
        current = tagged_context(os.environ.get('GITHUB_SHA'), producer_id=witness[0])
        if current != context:
            fail('Bootstrap phase origin or main changed')
        tagged_producer(current, witness[0], expected=witness, origin=origin)
    tagged_checkpoint(base)
    _tag_event(witness[0])
    _tag_request_live(witness)
    if baseline_binding is not None:
        _tag_baseline_live(baseline_binding)
    _tag_window()


def workflow_run(*, request=None):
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
        if tagged_mode():
            run = tagged_workflow_run(producer, request)
        else:
            run = cloud.github(f'actions/runs/{producer}')
            if run.get('id') != int(producer) or run.get('event') != 'pull_request':
                fail('A retry is only for a pull request producer run')
    else:
        run = event['workflow_run']
    if (run['path'] != PRODUCER or run['event'] not in EVENTS or run['conclusion'] != 'success'
            or not SHA.fullmatch(run['head_sha']) or not isinstance(run['id'], int)
            or run['repository']['full_name'] != checkout.REPOSITORY):
        fail('The triggering run is not a successful producer run in this repository')
    tagged_checkpoint()
    if request is not None:
        tagged_handoff(request)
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
    if tagged_mode():
        return tagged_context(head)[1]
    checkout.main_at_or_after(cloud.github, head)
    return head


def revision_for(run, base, number):
    if tagged_mode():
        return tagged_revision(run, base, number)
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


def _tag_pr_read(endpoint, number, repository_id):
    row = cloud.github(endpoint)
    if endpoint == f'pulls/{number}':
        head = row.get('head') if type(row) is dict else None
        source = head.get('repo') if head is not None and type(head) is dict else None
        if source is None or type(source) is not dict or _tag_id(source.get('id')) != repository_id:
            fail('The tagged pull request source repository ID differs from its producer')
    return row


def tagged_revision(run, base, number):
    origin = _tag_producer_origin(run)
    context = tagged_context(os.environ.get('GITHUB_SHA'), producer_id=run['id'])
    fresh, witness = tagged_producer(context, run['id'], origin=origin)
    if context[1] != base or fresh['head_sha'] != run['head_sha']:
        fail('The tagged subject or producer changed')
    if fresh['event'] == 'push':
        if number is not None or fresh['head_branch'] != 'main' or fresh['head_sha'] != base:
            fail('A tagged push must name the exact current main')
        revision = checkout.resolve(cloud.github, base, base)
        tagged_checkpoint(base)
        _tag_request_live(witness)
        _tag_window()
        return revision
    if type(number) is not int or number < 1:
        fail('A tagged pull request producer must name its pull request')
    revision = checkout.resolve(lambda endpoint: _tag_pr_read(endpoint, number, origin[3]),
                                fresh['head_sha'], base, number, pr_base_current=False)
    if (revision.repository != fresh['head_repository']['full_name']
            or revision.branch != fresh['head_branch']):
        fail('The tagged pull request head repository or branch differs from its producer')
    tagged_checkpoint(base)
    _tag_request_live(witness)
    _tag_window()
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
    request = []
    run = workflow_run(request=request)
    base = bind_main(opts.trusted)
    exact_files(opts.input, (META,))
    meta = read_json(opts.input / META, META_LIMIT, META_KEYS)
    if meta['event'] != run['event'] or meta['head_sha'] != run['head_sha']:
        fail('Request metadata does not match the producer run')
    revision = revision_for(run, base, meta['pr'])
    repo, env, merge_base = checkout.checkout(scratch('sonar-validate'), revision, base_moved_ok=not tagged_mode())
    if (repo / PROPERTIES).exists():
        fail('The analyzed tree has its own sonar-project.properties')
    assets = coverage.checkout_generic_assets(opts.trusted) if coverage.GENERIC_COHORTS else None
    config = SETTINGS.read_bytes() if assets is not None else None
    tagged_handoff(request, base, refresh=True)
    report = measure(repo, assets=assets, trusted_settings=config) if config is not None else measure(repo, assets=assets)
    tagged_handoff(request, base, refresh=True)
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
    tagged_handoff(request, base, refresh=True)
    write_json(opts.output / RECEIPT, receipt)
    tagged_handoff(request)
    output('target', revision.number or 'main')
    output('head', revision.head)
    tagged_handoff(request)
    print(f'Measured the {run["event"]} revision {revision.head} against main {base}.')


def receipt_metadata(directory, run, *, digest=None):
    keys = RECEIPT_KEYS | {'coverage_inputs'} if coverage.GENERIC_COHORTS else RECEIPT_KEYS
    receipt = read_json(directory / RECEIPT, RECEIPT_LIMIT, keys, digest=digest)
    if receipt['run_id'] != run['id']:
        fail('The validated report does not match its receipt')
    if tagged_mode():
        origin = _tag_producer_origin(run)
        if (receipt['event'], receipt['head'], receipt['branch'], receipt['repository']) != origin[:3] + origin[4:]:
            fail('The validated receipt producer source differs')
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


def prepared_identity(base):
    return identity(os.environ['GITHUB_SHA'] if tagged_mode() else base)


def state_keys():
    return STATE_KEYS | {'staged_scanner'} if coverage.GENERIC_COHORTS else STATE_KEYS


def tagged_state(opts, receipt, state, *, require_baseline=False):
    """Authenticate the real checkout and the same measured main at a later tagged phase."""
    if not tagged_mode():
        return
    if receipt['base'] != state['base'] or bind_main(opts.trusted) != state['base']:
        fail('The tagged state or trusted checkout differs from the validated main')
    if require_baseline and receipt['pr'] is not None and not state['baseline_run']:
        fail('The tagged pull request has no baseline issuer')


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


def _tagged_baseline_inventory(endpoint, field):
    result = cloud.github(endpoint)
    if (type(result) is not dict or type(result.get('total_count')) is not int
            or type(result.get(field)) is not list
            or not 0 <= result['total_count'] <= 100
            or len(result[field]) != result['total_count']
            or any(type(row) is not dict for row in result[field])):
        fail('Tagged baseline inventory is incomplete or invalid')
    ids = [_tag_id(row.get('id')) for row in result[field]]
    if len(ids) != len(set(ids)):
        fail('Tagged baseline inventory contains duplicate identities')
    return result[field]


def _tagged_baseline_context(trusted_head, base, issuer_id=None):
    context = tagged_context(trusted_head, issuer_id=issuer_id)
    if context[1] != base:
        fail('Tagged baseline main changed')
    return context


def _tagged_baseline_artifact(row, context, lifetime):
    code, _, issuer, started = context
    artifact = _tag_id(row.get('id'))
    workflow = row.get('workflow_run')
    digest = row.get('digest')
    if (type(workflow) is not dict or _tag_id(workflow.get('id')) != issuer
            or _tag_id(workflow.get('repository_id')) != BOOTSTRAP_REPOSITORY
            or workflow.get('head_sha') != code or workflow.get('head_branch') != BOOTSTRAP_TAG
            or type(digest) is not str or len(digest) != 71 or not digest.startswith('sha256:')
            or any(char not in '0123456789abcdef' for char in digest[7:])):
        fail('Tagged baseline artifact issuer or digest differs')
    created, expires = _tag_stamp(row.get('created_at')), _tag_stamp(row.get('expires_at'))
    now = cloud.now()
    if (type(row.get('expired')) is not bool or not _tag_stamp(started) <= created <= now
            or expires <= created):
        fail('Tagged baseline artifact has invalid issuer chronology')
    if row['expired'] or now >= expires or (now - created).total_seconds() > lifetime:
        return None
    return artifact, digest, row['created_at'], row['expires_at']


def _tagged_baseline_artifacts(context, base):
    issuer = context[2]
    rows = _tagged_baseline_inventory(
        f'actions/runs/{issuer}/artifacts?per_page=100&page=1', 'artifacts')
    baseline = [row for row in rows if row.get('name') == f'sonar-baseline-{base}']
    if not baseline:
        return None
    validated = [row for row in rows if row.get('name') == 'sonar-validated']
    if len(baseline) > 1 or len(validated) > 1:
        fail('Tagged baseline and validated artifacts are not unique')
    if not validated:
        return None
    pair = (_tagged_baseline_artifact(baseline[0], context, 90 * 86400),
            _tagged_baseline_artifact(validated[0], context, 86400))
    if None in pair:
        return None
    return pair


def _tag_baseline_live(binding):
    """Recheck held request and artifact deadlines after the final metadata/ref read."""
    _tag_request_live(binding[0])
    now = cloud.now()
    for artifact, lifetime in zip(binding[1:3], (90 * 86400, 86400)):
        if (now >= _tag_stamp(artifact[3])
                or (now - _tag_stamp(artifact[2])).total_seconds() > lifetime):
            fail('The original tagged baseline artifact expired')


def tagged_baseline_runs(base, trusted_head):
    """One complete finite listing; no polling, fallback or normal-issuer relaxation."""
    _tagged_baseline_context(trusted_head, base)
    rows = _tagged_baseline_inventory(
        'actions/workflows/sonar-analysis.yml/runs?event=workflow_dispatch'
        f'&branch={BOOTSTRAP_TAG}&head_sha={trusted_head}&per_page=100&page=1', 'workflow_runs')
    found = []
    for row in rows:
        if row.get('status') != 'completed' or row.get('conclusion') != 'success':
            continue
        _tag_consumer(row, trusted_head, successful=True)
        context = _tagged_baseline_context(trusted_head, base, row['id'])
        if _tagged_baseline_artifacts(context, base) is not None:
            found.append(row['id'])
    _tagged_baseline_context(trusted_head, base)
    return sorted(found)


def _tagged_baseline_receipt(receipt, run, state, record):
    base = state['base']
    if (type(receipt['counts']) is not dict or type(record['measures']) is not dict
            or run['event'] != 'push' or run['head_sha'] != base or run['head_branch'] != 'main'
            or receipt['run_id'] != run['id'] or receipt['event'] != 'push'
            or receipt['head'] != base or receipt['base'] != base or receipt['pr'] is not None
            or receipt['branch'] != 'main' or receipt['repository'] != checkout.REPOSITORY
            or receipt['merge_base'] != base or receipt['new_coverable'] is not None
            or receipt['required'] != sorted(record['measures'])
            or record['main'] != base
            or json_bytes(record['identity']) != json_bytes(state['identity'])
            or json_bytes(record['policy']) != json_bytes(state['policy'])
            or json_bytes(receipt['counts']) != json_bytes(record['measures'])):
        fail('Tagged baseline receipt does not bind its main, harness, policy and measures')


def tagged_baseline_evidence(opts, state, record):
    """Repeat metadata/report fences without materialization; no persisted new fields."""
    code, base, issuer = state['identity']['trusted'], state['base'], state['baseline_run']
    context = _tagged_baseline_context(code, base, issuer)
    artifacts = _tagged_baseline_artifacts(context, base)
    if artifacts is None:
        fail('The tagged baseline issuer has no live artifact pair')
    baseline_directory = opts.baseline if opts.baseline is not None else opts.work.parent / 'baseline'
    directory = baseline_directory.parent / 'baseline-validated'
    keys = RECEIPT_KEYS | {'coverage_inputs'} if coverage.GENERIC_COHORTS else RECEIPT_KEYS
    claim = read_json(directory / RECEIPT, RECEIPT_LIMIT, keys)
    producer = _tag_id(claim['run_id'])
    run, binding = tagged_producer(context, producer)
    origin = _tag_producer_origin(run)
    receipt = load_receipt(directory, run)
    _tagged_baseline_receipt(receipt, run, state, record)
    final = _tagged_baseline_context(code, base, issuer)
    _, final_binding = tagged_producer(final, producer, expected=binding, origin=origin)
    if final != context or final_binding != binding or _tagged_baseline_artifacts(final, base) != artifacts:
        fail('Tagged baseline issuer, producer or artifact evidence changed')
    evidence = (binding, artifacts[0], artifacts[1], sha256(json_bytes(receipt)).hexdigest(),
                sha256(json_bytes(record)).hexdigest(), origin)
    _tag_baseline_live(evidence)
    _tag_window()
    return receipt, evidence


def tagged_baseline_scope(state, record):
    """Baseline phase only: inventory actual M once under the existing trusted harness."""
    code, base = state['identity']['trusted'], state['base']
    _tagged_baseline_context(code, base, state['baseline_run'])
    tree, _, merge_base = checkout.checkout(
        scratch('sonar-baseline-source'), checkout.Revision(base, base), base_moved_ok=False)
    if merge_base != base:
        fail('Tagged main roster checkout differs from the bound main')
    baseline_measures(tree, True, record['measures'])
    _tagged_baseline_context(code, base, state['baseline_run'])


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
    if tagged_mode():
        found = tagged_baseline_runs(base, os.environ['GITHUB_SHA'])
        if not found:
            fail('No current tagged main baseline with same-issuer evidence')
        return max(found)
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
    """Bind an ordinary PR to the newest main; tagged recovery keeps its validated main.

    A PR's coverage does not depend on main, and its new lines are counted from its merge base,
    so the scan can use any main that contains the validated one and keeps that merge base. That
    main's own run must have published its baseline (`baseline` checks it was made by the same
    harness). A main run analyzes exactly its own commit. Tagged recovery refuses movement.
    """
    request = []
    run = workflow_run(request=request)
    receipt = load_receipt(opts.input, run)
    bound = bind_main(opts.trusted)
    if receipt['base'] != bound:
        fail('The receipt was validated against another main')
    tagged = tagged_mode()
    base = bound if tagged or receipt['pr'] is None else checkout.main_at_or_after(cloud.github, bound)
    revision = receipt_revision(receipt, base)
    if revision_for(run, base, receipt['pr']) != revision:
        fail('GitHub no longer matches the validated revision')
    opts.work.mkdir(mode=0o700)
    _, _, merge_base = checkout.checkout(opts.work, revision, base_moved_ok=not tagged)
    if merge_base != receipt['merge_base']:
        raise Skip('Main moved into the pull request merge base; a retry measures it again', retry=True)
    tagged_handoff(request, base, refresh=True)
    state = {'schema': 1, 'run_id': run['id'], 'base': base, 'identity': prepared_identity(base),
             'policy': current_policy(), 'baseline_run': find_baseline(base) if revision.number else None,
             'baseline': None}
    if coverage.GENERIC_COHORTS:
        state['staged_scanner'] = stage_active_scanner(opts.work, opts.input, receipt)
    tagged_handoff(request, base, refresh=True)
    write_json(opts.work / STATE, state)
    tagged_handoff(request)
    output('main', base)
    output('baseline-run', state['baseline_run'] or '')
    tagged_handoff(request)


def baseline(opts):
    """Accept a PR's main only if it is the analysis the K1-A main run published and recorded."""
    request = []
    run = workflow_run(request=request)
    receipt = load_receipt(opts.input, run)
    state = read_json(opts.work / STATE, RECEIPT_LIMIT, state_keys())
    tagged_state(opts, receipt, state)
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
    baseline_binding = None
    if tagged_mode():
        _, baseline_binding = tagged_baseline_evidence(opts, state, record)
        tagged_baseline_scope(state, record)
    else:
        baseline_measures(opts.trusted, base == receipt['base'], record['measures'])
    published_is_bound(base, record['analysis'])
    cloud.verify_metrics(checkout.Revision(base, base), record['measures'], set(record['measures']))
    published_is_bound(base, record['analysis'])
    require_tagged_baseline(opts, state, baseline_binding, preparing=True)
    tagged_handoff(request, base, baseline_binding, refresh=True)
    state['baseline'] = (sha256(json_bytes(baseline_binding)).hexdigest() if tagged_mode()
                         else record['analysis'])
    write_json(opts.work / STATE, state)
    tagged_handoff(request, baseline_binding=baseline_binding)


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


def tagged_scan_evidence(opts, state):
    """Authenticate the same complete tagged record accepted in the baseline process."""
    if not tagged_mode() or state['baseline_run'] is None:
        return None, None
    directory = opts.work.parent / 'baseline'
    exact_files(directory, (BASELINE,))
    record = read_json(directory / BASELINE, RECEIPT_LIMIT, BASELINE_KEYS)
    if (record['main'] != state['base']
            or record['identity'] != state['identity'] or record['policy'] != state['policy']):
        fail('The tagged main baseline changed after verification')
    _, binding = tagged_baseline_evidence(opts, state, record)
    if sha256(json_bytes(binding)).hexdigest() != state['baseline']:
        fail('The tagged main baseline changed after verification')
    return record, binding


def tagged_scan_baseline(opts, state):
    """Reauthenticate original tagged baseline provenance at each scan boundary."""
    return tagged_scan_evidence(opts, state)[1]


def scan_admission_state(opts, state):
    """Expose only the verified analysis to admission, retaining the persisted binding separately."""
    record, binding = tagged_scan_evidence(opts, state)
    admission = dict(state, baseline=record['analysis']) if record is not None else state
    return admission, binding


def require_tagged_baseline(opts, state, expected, *, preparing=False):
    if preparing and tagged_mode():
        record = read_json(opts.baseline / BASELINE, RECEIPT_LIMIT, BASELINE_KEYS)
        _, current = tagged_baseline_evidence(opts, state, record)
    else:
        current = tagged_scan_baseline(opts, state)
    if current != expected:
        fail('The original tagged baseline binding changed across scan')


def require_tagged_main_gate(outcome):
    if tagged_mode() and outcome['gate'] != 'OK':
        fail('The tagged main quality gate did not pass')


def scan(opts):
    token = os.environ.pop('SONAR_TOKEN', '')
    try:
        if not token:
            fail('SONAR_TOKEN is empty')
        if type(token) is not str or not re.fullmatch(r'[A-Za-z0-9_-]{25,128}', token):
            fail('Unexpected Sonar credential format')
        token = token.encode('ascii')
        request = []
        run = workflow_run(request=request)
        generic = bool(coverage.GENERIC_COHORTS)
        receipt = None if generic else load_receipt(opts.input, run)
        state = read_json(opts.work / STATE, RECEIPT_LIMIT, state_keys())
        if generic:
            staged = prepared_scanner(state)
            receipt = receipt_metadata(opts.input, run, digest=staged['receipt'])
            inputs = opts.work / 'inputs'
        tagged_state(opts, receipt, state, require_baseline=True)
        revision = receipt_revision(receipt, state['base'])
        if state['run_id'] != run['id'] or (revision.number and not state['baseline']):
            fail('This run has no verified main baseline')
        admission_state, baseline_binding = scan_admission_state(opts, state)
        if not generic:
            inputs = scratch('sonar-inputs')
            checked_reports(opts.input, receipt, inputs)
            write_scanner_input(inputs / PROPERTIES, SETTINGS.read_bytes())
        tagged_handoff(request, revision.base, baseline_binding, refresh=True)
        with sandbox.private_store(Path(os.environ['RUNNER_TEMP']) / 'sonar-store') as store:
            store.require('pull', '--quiet', sandbox.SCANNER, timeout=300)
            admitted(run, receipt, admission_state, revision)
            require_tagged_baseline(opts, state, baseline_binding)
            previous = cloud.native_check_id(revision) if revision.number else None
            since = cloud.now()
            if generic and sandbox.scanner_inputs(inputs, active_scanner_hashes(receipt)) != staged['inputs']:
                fail('The prepared scanner input identities changed')
            properties = scanner_properties(revision)
            tagged_handoff(request, revision.base, baseline_binding, refresh=True)
            result = sandbox.scanner(store, opts.work / 'source', inputs, properties, token)
        tagged_checkpoint(revision.base)
        require_tagged_baseline(opts, state, baseline_binding)
        tagged_handoff(request, revision.base, baseline_binding, refresh=True)
        outcome = cloud.confirm(revision, result, since, receipt['counts'], set(receipt['required']),
                                previous, receipt['new_coverable'], ce_credential=token)
    finally:
        del token
    admitted(run, receipt, admission_state, revision)
    require_tagged_baseline(opts, state, baseline_binding)
    tagged_handoff(request, revision.base, baseline_binding, refresh=True)
    print(json.dumps({'head': revision.head, 'base': revision.base, 'pr': revision.number,
                      'result': outcome}, sort_keys=True))
    if revision.number is None:
        require_tagged_main_gate(outcome)
        opts.output.mkdir(mode=0o700)
        tagged_handoff(request, baseline_binding=baseline_binding)
        write_json(opts.output / BASELINE, {
            'schema': 1, 'main': revision.base, 'identity': state['identity'], 'policy': state['policy'],
            'task': outcome['task'], 'analysis': outcome['analysis'], 'date': outcome['date'],
            'measures': outcome['measures']})
        tagged_handoff(request, baseline_binding=baseline_binding)
        output('baseline', 'written')
        # The baseline proves which analysis is main's latest and what it imported, not that
        # main's gate passed. A failing main gate must not stop every PR from publishing; Sonar's
        # own check on the main commit still shows it.
        if outcome['gate'] != 'OK':
            print(f"::warning::Main quality gate is {outcome['gate']}. Coverage was published and the "
                  'baseline kept. See the Sonar check on this commit.')
        tagged_handoff(request, baseline_binding=baseline_binding)
        return 0
    tagged_handoff(request, baseline_binding=baseline_binding)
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


def run_phase(opts):
    # Read-only Actions token for GitHub API reads. It goes to the HTTP child on stdin only.
    cloud.GITHUB_TOKEN = os.environ.pop('GITHUB_TOKEN', '') or None
    if opts.phase != 'scan' and 'SONAR_TOKEN' in os.environ:
        fail(f'{opts.phase} must run without the Sonar token')
    return {'validate': validate, 'prepare': prepare, 'baseline': baseline, 'scan': scan}[opts.phase](opts) or 0


def report_skip(skip):
    if tagged_mode():
        fail('A tagged checkpoint cannot skip or request a retry')
    print(f'::notice::Skipped: {skip}')
    if 'GITHUB_OUTPUT' in os.environ:
        output('skip', 'true')
        output('retry', 'true' if skip.retry else 'false')
    return 0


def report_timeout(phase, error):
    if phase != 'validate':
        return
    # Measure only: one line of fixed names and bounded numbers for an expired command.
    notice = timeout_notice(error)
    if notice is not None:
        with suppress(OSError):
            print(notice, flush=True)


def main(argv=None):
    opts = arguments(argv)
    previous_umask = os.umask(0o077)
    try:
        return run_phase(opts)
    except Skip as skip:
        return report_skip(skip)
    except PublishError as error:
        report_timeout(opts.phase, error)
        raise
    finally:
        os.umask(previous_umask)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except PublishError as error:
        print(f'::error::{error}', file=sys.stderr)
        sys.exit(1)
