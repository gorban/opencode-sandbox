"""Read-only Cloud/GitHub confirmation of the publisher's exact analysis."""

from datetime import datetime, timedelta, timezone
from decimal import Decimal
import json
from pathlib import Path
import re
import sys
import time
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urlsplit

from sonar_checkout import REPOSITORY
from sonar_exec import UNKNOWN, PublishError, capture


ORGANIZATION = 'gorban'
PROJECT = 'gorban_opencode-sandbox'
SONAR = 'https://sonarcloud.io'
TASK_ID = re.compile(r'[A-Za-z0-9_-]{10,90}', re.ASCII)
ANALYSIS_ID = re.compile(r'[A-Za-z0-9_-]{10,90}', re.ASCII)
PR_NUMBER = re.compile(r'[1-9]\d{0,9}', re.ASCII)
CE_TOKEN = re.compile(rb'[A-Za-z0-9_-]{25,128}', re.ASCII)
CE_URL = re.compile(
    r'https://sonarcloud\.io/api/ce/(?:'
    r'component\?component=gorban_opencode-sandbox&(?:branch=main|pullRequest=[1-9]\d{0,9})'
    r'|task\?id=[A-Za-z0-9_-]{10,90})', re.ASCII,
)
SKEW = timedelta(seconds=10)
METRICS = 'lines_to_cover,uncovered_lines,conditions_to_cover,uncovered_conditions'
METRIC_KEYS = frozenset(METRICS.split(','))
METRIC_VALUE = re.compile(r'\d{1,9}', re.ASCII)
METRIC_PAGE_SIZE = 500
MAX_METRIC_PAGES = 20
METRIC_LAG_WAIT = 15
METRIC_LAG_INTERVAL = 2
# The CI consumer sets a read-only Actions token here. The host publisher leaves it unset.
GITHUB_TOKEN = None


def ce_token(raw):
    """Validate and return the caller's existing Sonar credential bytes."""
    try:
        if type(raw) is not bytes or CE_TOKEN.fullmatch(raw) is None:
            raise PublishError('A valid Sonar CE credential is required')
        return raw
    finally:
        del raw


def download(url, limit, *, mode='api', ce_credential=None, label=UNKNOWN):
    payload = None
    try:
        if mode == 'ce':
            if (type(url) is not str or CE_URL.fullmatch(url) is None
                    or type(limit) is not int or not 0 < limit <= 2_000_000):
                raise PublishError('Invalid Sonar CE request scope')
            payload = ce_token(ce_credential) + b'\n'
        elif ce_credential is not None:
            raise PublishError('Sonar CE credential is limited to CE requests')
        elif mode == 'api' and GITHUB_TOKEN and urlsplit(url).netloc == 'api.github.com':
            mode, payload = 'github', GITHUB_TOKEN.encode('ascii') + b'\n'
        tooling = Path(__file__).resolve().parent
        status, body, diagnostic = capture(
            [sys.executable, '-IB', str(tooling / 'sonar_http.py'), url, str(limit), mode],
            cwd=tooling, env={'PATH': '/usr/bin:/bin', 'LANG': 'C'}, timeout=12, limit=limit + 8,
            payload=payload, label=label,
        )
    finally:
        del ce_credential, payload
    if status == 1 and re.fullmatch(rb'[345]\d{2}\n', diagnostic):
        raise HTTPError(url, int(diagnostic), 'Publisher API request failed', None, None)
    if status or diagnostic or len(body) > limit:
        raise PublishError('Publisher API request failed or exceeded the response limits')
    return body


def github(endpoint):
    return json.loads(download(f'https://api.github.com/repos/{REPOSITORY}/{endpoint}', 2_000_000, label='github_api'))


def sonar(endpoint, **params):
    return json.loads(download(f'{SONAR}/api/{endpoint}?' + urlencode(params), 2_000_000, label='sonar_api'))


def stamp(value):
    result = datetime.fromisoformat(value)
    if result.tzinfo is None:
        raise PublishError('Remote timestamp lacks a time zone')
    return result


def mode_policy():
    navigation = sonar('navigation/component', component=PROJECT)
    gate_id = navigation['qualityGate']['key']
    policy = sonar('qualitygates/show', id=gate_id, organization=ORGANIZATION)
    conditions = sorted((c['metric'], c['op'], c['error']) for c in policy['conditions'])
    if (policy['id'] != gate_id or ('new_coverage', 'LT', '100') not in conditions
            or ('new_violations', 'GT', '0') not in conditions):
        raise PublishError('Sonar project does not have the reviewed coverage and issue policies')
    settings = sonar('settings/values', component=PROJECT,
                     keys='sonar.leak.period,sonar.qualitygate.ignoreSmallChanges')['settings']
    code_period = next((s for s in settings if s['key'] == 'sonar.leak.period'), None)
    if not code_period or not code_period.get('value'):
        raise PublishError('Could not verify the Sonar new-code definition')
    policy = {'gate': gate_id, 'conditions': [list(c) for c in conditions],
              'settings': sorted(settings, key=lambda setting: setting['key'])}
    return navigation['autoscanEnabled'], policy


def latest_main(*, allow_none=False):
    latest = sonar('project_analyses/search', project=PROJECT, branch='main', ps=1)['analyses']
    if not latest:
        if allow_none:
            return None
        raise PublishError('Sonar has no published main analysis')
    return latest[0]['key'], latest[0]['revision'], stamp(latest[0]['date'])


def context(revision):
    return {'branch': 'main'} if revision.number is None else {'pullRequest': revision.number}


def _ce_component(number, *, ce_credential):
    try:
        if number is not None and (type(number) is not int or not 1 <= number <= 9_999_999_999):
            raise PublishError('Invalid Sonar CE pull request number')
        scope = {'branch': 'main'} if number is None else {'pullRequest': number}
        url = f'{SONAR}/api/ce/component?' + urlencode({'component': PROJECT, **scope})
        return json.loads(download(url, 2_000_000, mode='ce', ce_credential=ce_credential, label='ce_api'))
    finally:
        del ce_credential


def _ce_task(task, *, ce_credential):
    try:
        if type(task) is not str or TASK_ID.fullmatch(task) is None:
            raise PublishError('Invalid Sonar CE task ID')
        url = f'{SONAR}/api/ce/task?' + urlencode({'id': task})
        return json.loads(download(url, 2_000_000, mode='ce', ce_credential=ce_credential, label='ce_api'))
    finally:
        del ce_credential


def _is_foreign_ce_task(revision, item):
    """True only when a shared CE task clearly names another PR (or main during a PR run)."""
    if type(item) is not dict or item.get('componentKey') != PROJECT:
        return False
    pr, branch = item.get('pullRequest'), item.get('branch')
    if branch is None and type(pr) is str and PR_NUMBER.fullmatch(pr) is not None:
        return revision.number is None or pr != str(revision.number)
    return revision.number is not None and pr is None and branch in (None, 'main')


def _check_ce_competitors(revision, task, result):
    if type(result) is not dict or type(result.get('queue')) is not list:
        raise PublishError('Invalid Sonar CE component response')
    for item in result['queue']:
        if type(item) is not dict or type(item.get('id')) is not str or TASK_ID.fullmatch(item['id']) is None:
            raise PublishError('Invalid Sonar CE queue entry')
        if item['id'] != task and not _is_foreign_ce_task(revision, item):
            raise PublishError('A competing Sonar analysis was queued during publication')
    current = result.get('current')
    if current is None:
        return
    if type(current) is not dict or type(current.get('id')) is not str or TASK_ID.fullmatch(current['id']) is None:
        raise PublishError('Invalid Sonar CE current task entry')
    if current['id'] != task and not _is_foreign_ce_task(revision, current):
        raise PublishError('A different Sonar task is current')


def _validate_own_task(revision, task, since, result):
    if type(result) is not dict or type(result.get('task')) is not dict:
        raise PublishError('Invalid Sonar CE task response')
    item = result['task']
    if item.get('id') != task or item.get('componentKey') != PROJECT:
        raise PublishError('The exact Sonar task did not complete successfully')
    status = item.get('status')
    if status in ('PENDING', 'IN_PROGRESS'):
        return None
    if status != 'SUCCESS':
        raise PublishError('The exact Sonar task did not complete successfully')
    branch, pr = item.get('branch'), item.get('pullRequest')
    if revision.number is None:
        # SonarQube Cloud leaves `branch` empty on a task for the main branch (seen 2026-12-01).
        valid = branch in (None, 'main') and pr is None
    else:
        valid = branch is None and type(pr) is str and pr == str(revision.number)
    analysis_id = item.get('analysisId')
    if not valid or type(analysis_id) is not str or not ANALYSIS_ID.fullmatch(analysis_id):
        raise PublishError('Sonar task has the wrong branch, PR or analysis ID')
    submitted, started, executed = (stamp(item[k]) for k in ('submittedAt', 'startedAt', 'executedAt'))
    if not since - SKEW <= submitted <= started <= executed:
        raise PublishError('Sonar task timestamps do not match this submission')
    return analysis_id, executed


def task_snapshot(revision, task, since, *, ce_credential):
    try:
        ce_token(ce_credential)
        component = _ce_component(revision.number, ce_credential=ce_credential)
        _check_ce_competitors(revision, task, component)
        detail = _ce_task(task, ce_credential=ce_credential)
    finally:
        del ce_credential
    return _validate_own_task(revision, task, since, detail)


def pr_identity(revision):
    requests = sonar('project_pull_requests/list', project=PROJECT)['pullRequests']
    item = next((item for item in requests if item['key'] == str(revision.number)), None)
    if (not item or item['branch'] != revision.branch or item['target'] != 'main'
            or (item.get('commit') or {}).get('sha') != revision.head):
        raise PublishError('Sonar PR analysis does not identify the approved revision')
    return item['commit']['sha'], stamp(item['analysisDate'])


def analysis_identity(revision, analysis_id, since, executed):
    if revision.number is None:
        key, sha, date = latest_main()
        if key != analysis_id:
            raise PublishError('Sonar main analysis was superseded')
    else:
        sha, date = pr_identity(revision)
    # Sonar's analysis date can be the client scan timestamp, prior to CE submission.
    if sha != revision.head or not since - SKEW <= date <= executed + SKEW:
        raise PublishError('Sonar analysis revision or timing did not match this scan')
    return sha, date


class _MetricLagError(PublishError):
    """Transient mismatch or missing required file while component_tree settles."""


def _parse_metric_counts(measures, path):
    if type(measures) is not list:
        raise PublishError(f'Sonar returned malformed measures for {path}')
    if not measures:
        return {}
    actual = {}
    for item in measures:
        if type(item) is not dict:
            raise PublishError(f'Sonar returned a malformed measure entry for {path}')
        metric, raw = item.get('metric'), item.get('value')
        if (metric not in METRIC_KEYS or metric in actual
                or type(raw) is not str or METRIC_VALUE.fullmatch(raw) is None):
            raise PublishError(f'Sonar returned an invalid coverage measure for {path}')
        actual[metric] = int(raw)
    if 'lines_to_cover' not in actual or 'uncovered_lines' not in actual:
        raise PublishError(f'Sonar returned incomplete coverage counters for {path}')
    actual.setdefault('conditions_to_cover', 0)
    actual.setdefault('uncovered_conditions', 0)
    if (actual['uncovered_lines'] > actual['lines_to_cover']
            or actual['uncovered_conditions'] > actual['conditions_to_cover']):
        raise PublishError(f'Sonar returned inconsistent coverage counters for {path}')
    return actual


def _validate_tree_page(result, page, expected_total):
    if type(result) is not dict:
        raise PublishError('Invalid Sonar component tree response')
    base, paging = result.get('baseComponent'), result.get('paging')
    if type(base) is not dict or base.get('key') != PROJECT or type(paging) is not dict:
        raise PublishError('Invalid Sonar component tree metadata')
    index, size, total = paging.get('pageIndex'), paging.get('pageSize'), paging.get('total')
    if (type(index) is not int or index != page
            or type(size) is not int or size != METRIC_PAGE_SIZE
            or type(total) is not int or total < 0):
        raise PublishError('Invalid Sonar component tree paging')
    if expected_total is not None and total != expected_total:
        raise PublishError('Sonar component tree total changed during pagination')
    if total > METRIC_PAGE_SIZE * MAX_METRIC_PAGES:
        raise PublishError('Sonar component tree exceeds the page limit')
    components = result.get('components')
    if type(components) is not list or len(components) > METRIC_PAGE_SIZE:
        raise PublishError('Invalid Sonar component tree listing')
    return total, components


def _parse_tree_item(item, seen):
    if type(item) is not dict or item.get('qualifier') != 'FIL':
        raise PublishError('Invalid Sonar component tree file entry')
    path = item.get('path')
    if type(path) is not str or not path or item.get('key') != f'{PROJECT}:{path}':
        raise PublishError('Invalid Sonar component tree file identity')
    if path in seen:
        raise PublishError(f'Sonar component tree returned duplicate path {path}')
    seen[path] = _parse_metric_counts(item.get('measures'), path)


def _fetch_metric_tree(revision):
    seen = {}
    expected_total = None
    scope = context(revision)
    for page in range(1, MAX_METRIC_PAGES + 1):
        result = sonar('measures/component_tree', component=PROJECT, qualifiers='FIL',
                       metricKeys=METRICS, ps=METRIC_PAGE_SIZE, p=page, **scope)
        total, components = _validate_tree_page(result, page, expected_total)
        expected_total = total
        for item in components:
            _parse_tree_item(item, seen)
        if len(seen) >= total or not components:
            break
    if len(seen) != expected_total:
        raise PublishError('Sonar component tree count does not match paging total')
    return seen


def _has_covered_counts(actual):
    return (actual['uncovered_lines'] < actual['lines_to_cover']
            or actual['uncovered_conditions'] < actual['conditions_to_cover'])


def _verify_metrics_once(revision, expected, required):
    if set(required) - set(expected):
        raise PublishError('Required coverage path is not in expected metrics')
    tree = _fetch_metric_tree(revision)
    for path, actual in tree.items():
        if path not in expected and actual and _has_covered_counts(actual):
            raise PublishError(f'Sonar reported unexpected covered file {path}')
    verified = {}
    for path, counts in expected.items():
        if path not in tree:
            if path in required:
                raise _MetricLagError(f'Sonar did not index required file {path}')
            continue
        actual = tree[path]
        if actual != counts:
            raise _MetricLagError(f'Sonar did not import the expected coverage counters for {path}')
        verified[path] = actual
    return verified


def verify_metrics(revision, expected, required):
    deadline = time.monotonic() + METRIC_LAG_WAIT
    while True:
        try:
            return _verify_metrics_once(revision, expected, required)
        except _MetricLagError:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            time.sleep(min(METRIC_LAG_INTERVAL, remaining))


def new_lines_to_cover(revision):
    """Sonar's count of new coverable lines on a PR. Sonar omits the measure when there are none."""
    result = sonar('measures/component', component=PROJECT, metricKeys='new_lines_to_cover',
                   pullRequest=revision.number)['component']
    measure = next((m for m in result['measures'] if m['metric'] == 'new_lines_to_cover'), None)
    if measure is None:
        return 0
    value = measure.get('period', {}).get('value')
    if value is None:
        periods = measure.get('periods') or [{}]
        value = periods[0].get('value')
    if value is None or not re.fullmatch(r'\d{1,9}', value):
        raise PublishError('Sonar reported an invalid count of new lines to cover')
    return int(value)


def gate_for(revision, analysis_id, expected_gate, coverable=None):
    """Check the gate. With `coverable` (the CI consumer's own count), also check Sonar's count."""
    gate = sonar('qualitygates/project_status', analysisId=analysis_id)['projectStatus']
    if gate['status'] != expected_gate:
        raise PublishError('Published gate does not match the scanner result')
    if revision.number is None:
        return gate
    condition = next((c for c in gate['conditions'] if c['metricKey'] == 'new_coverage'), None)
    if coverable is not None and nothing_to_cover(revision, gate, condition, coverable):
        return gate
    computed_coverage(gate, condition, expected_gate)
    return gate


def reviewed_condition(condition):
    return condition.get('errorThreshold') == '100' and condition.get('comparator') == 'LT'


def nothing_to_cover(revision, gate, condition, coverable):
    """True when the PR has no new coverable lines and Sonar agrees, so no value is expected."""
    if gate.get('ignoredConditions'):
        raise PublishError('Sonar ignored a quality gate condition')
    if new_lines_to_cover(revision) != coverable:
        raise PublishError('Sonar and the consumer disagree on new lines to cover')
    if coverable or (condition is not None and 'actualValue' in condition):
        return False
    # Sonar leaves the condition out, or reports it without a value.
    if condition is not None and (not reviewed_condition(condition) or condition['status'] != 'OK'):
        raise PublishError('PR coverage condition is not the reviewed policy')
    return True


def computed_coverage(gate, condition, expected_gate):
    if (gate.get('ignoredConditions') or not condition or not reviewed_condition(condition)
            or condition['status'] not in ('OK', 'ERROR') or 'actualValue' not in condition):
        raise PublishError('PR coverage condition is absent, waived or uncomputed')
    value = Decimal(condition['actualValue'])
    if (not value.is_finite() or not 0 <= value <= 100
            or (value == 100) != (condition['status'] == 'OK')
            or (expected_gate == 'OK' and value != 100)):
        raise PublishError('Computed PR coverage does not match the native gate result')


def check_context(check, revision):
    details = urlsplit(check.get('details_url') or '')
    fields = parse_qs(details.query)
    return (details.scheme == 'https' and details.netloc == 'sonarcloud.io'
            and fields.get('id') == [PROJECT] and fields.get('pullRequest') == [str(revision.number)])


def latest_native_check(revision):
    filters = urlencode({'check_name': 'SonarCloud Code Analysis', 'app_id': 12526,
                         'filter': 'all', 'per_page': 100})
    result = github(f'commits/{revision.head}/check-runs?{filters}')
    if result['total_count'] > len(result['check_runs']):
        raise PublishError('Could not inventory the existing native GitHub checks')
    native = [c for c in result['check_runs'] if c['name'] == 'SonarCloud Code Analysis'
              and c['app']['id'] == 12526 and c['head_sha'] == revision.head
              and check_context(c, revision)]
    return max(native, key=lambda c: c['id'], default=None)


def native_check_id(revision):
    current = latest_native_check(revision)
    return current['id'] if current else 0


def wait_for_check(revision, gate, since, previous_id):
    expected = 'success' if gate == 'OK' else 'failure'
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        last = latest_native_check(revision)
        if last and last['id'] > previous_id and last['status'] == 'completed' and last['completed_at']:
            if stamp(last['completed_at']) >= since.replace(microsecond=0):
                if last['conclusion'] != expected:
                    raise PublishError('Native GitHub check disagrees with the computed Sonar gate')
                return last['html_url']
        time.sleep(10)
    raise PublishError('A fresh native GitHub check was not observed on the approved revision')


def confirm(revision, output, since, counts, required, previous_check_id, coverable=None, *, ce_credential):
    try:
        ce_token(ce_credential)
        if len(output) != 2 or output[0] not in ('OK', 'ERROR') or not TASK_ID.fullmatch(output[1]):
            raise PublishError('Scanner did not emit a valid task receipt')
        gate, task = output
        observed = task_snapshot(revision, task, since, ce_credential=ce_credential)
        if observed is None:
            raise PublishError('Sonar did not expose the completed scanner task for verification')
        analysis_id, executed = observed
        identity = analysis_identity(revision, analysis_id, since, executed)
        result = gate_for(revision, analysis_id, gate, coverable)
        matched = verify_metrics(revision, counts, required)
        check = wait_for_check(revision, gate, since, previous_check_id) if revision.number else None
        now = task_snapshot(revision, task, since, ce_credential=ce_credential)
        if now != observed or analysis_identity(revision, analysis_id, since, executed) != identity:
            raise PublishError('Sonar analysis identity changed during verification')
        coverage = next((c.get('actualValue') for c in result['conditions']
                         if c['metricKey'] == 'new_coverage'), None)
        return {'task': task, 'analysis': analysis_id, 'gate': gate, 'new_coverage': coverage,
                'measures': matched, 'check': check, 'date': identity[1].isoformat()}
    finally:
        del ce_credential


def now():
    return datetime.now(timezone.utc)
