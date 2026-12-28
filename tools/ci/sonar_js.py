"""R5 fixture-generator collector component. A scoped reader and separate store are required."""

import base64
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import re
from types import MappingProxyType

from sonar_exec import PublishError


PROOF = Path('tests/js-generator-coverage')
FIXTURES = Path('apps/dashboard/src/lib/fixtures')
GENERATE = FIXTURES / 'generate'
GENERATORS = tuple(GENERATE / name for name in (
    'commands.mjs', 'common.mjs', 'crew-parts.mjs', 'crew-views.mjs', 'crew.mjs',
    'design.mjs', 'events.mjs', 'gaps.mjs', 'host.mjs', 'hostile.mjs', 'lib.mjs',
    'main.mjs', 'mergemap.mjs', 'meta.mjs', 'mini.mjs', 'negative.mjs', 'policy.mjs',
))
HELPERS = tuple(FIXTURES / name for name in ('canary.ts', 'clean.ts', 'digests.ts', 'hello.ts', 'patch.ts'))
REGEN_SPEC = PROOF / 'fixture-generation.test.mjs'
EDGE_SPEC = PROOF / 'coverage-edges.test.mjs'
EXECUTABLES = (
    *GENERATORS, *HELPERS, Path('docs/prds/spikes/m/web-ui/fixtures/workspace.mjs'), REGEN_SPEC, EDGE_SPEC,
)
INPUTS = (
    *EXECUTABLES,
    FIXTURES.parent / 'contract/schema/queries.schema.json',
    FIXTURES.parent / 'contract/schema/unicode-policy.json',
    Path('docs/prds/spikes/m/dashboard-design/brief/fixtures/workspace.json'),
)
PACKER = PROOF / 'pack.mjs'
PATH_LIST = PROOF / 'expected-fixture-paths.txt'
PATH_LIST_HASH = '44855e75a650c8a467f334906b7c60d16b0c93b3e348a59ae1d9b724257cb745'
SOURCE_LIMIT = 1_048_576
STAGE_LIMIT = 4_194_304
FIXTURE_LIMIT = 262_144
FIXTURE_TOTAL = 3_145_728
RESULT_LIMIT = 8_388_608
LCOV_LIMIT = 131_072
NODE_DIGEST = 'sha256:d8d97e479cdc64f052f81f129362168717c59783ade8dcc1abd22e1cca8dbd7c'
IMAGE = f'docker.io/library/node:24.22.3-alpine@{NODE_DIGEST}'
IMAGE_INSPECT = (
    f'{NODE_DIGEST}|b791832e17c3a8a5897bdb5087381ffbc07b77bc634d204bf603b5f63c1ffe57'
    '|2026-11-11 20:16:40.615693014 +0000 UTC|amd64|linux'
)
FIXTURE_PATH = re.compile(r'(?:[A-Za-z0-9_-]+/)?[A-Za-z0-9_.-]+\.json')
IGNORE_DIRECTIVE = re.compile(rb'node:coverage|(?:v8|c8|istanbul)[ \t\r\n*]+ignore\b', re.I)
FRAME = b'OC-JS-COVERAGE 1\n'
INTEGER = re.compile(r'0|[1-9]\d{0,9}', re.ASCII)
FUNCTION = re.compile(r'[A-Za-z0-9_.$-]{1,128}')
PROFILE = re.compile(r'coverage-[1-9]\d{0,8}-[1-9]\d{12}-0\.json', re.ASCII)
BUILTIN_LABEL = re.compile(r'node:[A-Za-z0-9_./-]{1,120}')
FILE_PREFIX = 'file:///work/repo/'
RUN = r'''
test "$(uname -m)" = x86_64
test "$(id -u)" != 0
test "$(id -g)" != 0
test "$(node --version)" = v24.22.3
test -z "$NODE_OPTIONS"
test -z "$NODE_PATH"
awk '
    $5 == "/run/secrets" || index($5, "/run/secrets/") == 1 ||
    $5 == "/var/run/secrets" || index($5, "/var/run/secrets/") == 1 {
        print "Unexpected inherited secret mount" > "/dev/stderr"
        exit 1
    }
' /proc/self/mountinfo
mkdir /reports/v8
mode=$1
shift
NODE_V8_COVERAGE=/reports/v8 node --test --test-isolation=process \
    --test-concurrency=1 --test-timeout=15000 --experimental-test-coverage \
    --test-reporter=spec --test-reporter=lcov \
    --test-reporter-destination=/reports/test.log \
    --test-reporter-destination=/reports/coverage.lcov "$@" > /reports/runner.log 2>&1 || {
    cat /reports/test.log /reports/runner.log >&2
    fixtures=/work/repo/apps/dashboard/src/lib/fixtures
    unexpected=$(find "$fixtures" -mindepth 1 -maxdepth 1 ! -name generate ! -name canary.ts \
        ! -name clean.ts ! -name digests.ts ! -name hello.ts ! -name patch.ts -print -quit)
    if [ -n "$unexpected" ]; then exit 2; fi
    if [ "$mode" = missing ] && { [ -e "$fixtures/hello.ts" ] || [ -L "$fixtures/hello.ts" ]; }; then exit 2; fi
    exit 41
}
case "$mode" in
    golden) tests=1; passed=1; skipped=0 ;;
    full) tests=10; passed=10; skipped=0 ;;
    *) exit 2 ;;
esac
for result in "tests $tests" "pass $passed" "fail 0" "cancelled 0" "skipped $skipped" "todo 0"; do
    grep -Fxq "ℹ $result" /reports/test.log || {
        printf 'Unexpected Node test summary, expected %s\n' "$result" >&2
        grep -E '^ℹ (tests|pass|fail|cancelled|skipped|todo) [0-9]+$' /reports/test.log >&2
        exit 2
    }
done
unset NODE_V8_COVERAGE
node /trusted/pack.mjs "$mode"
'''

# The independently qualified ledger derives from native LF/BRF/FNF, never from an admitted report.
DENOMINATORS = MappingProxyType({
    str(GENERATE / 'commands.mjs'): (192, 69, 33),
    str(GENERATE / 'crew-views.mjs'): (132, 79, 32),
    str(GENERATE / 'events.mjs'): (56, 10, 6),
    str(GENERATE / 'gaps.mjs'): (41, 1, 0),
    str(GENERATE / 'host.mjs'): (167, 26, 19),
    str(GENERATE / 'hostile.mjs'): (176, 39, 21),
    str(GENERATE / 'lib.mjs'): (150, 65, 26),
    str(GENERATE / 'main.mjs'): (41, 2, 1),
    str(GENERATE / 'mergemap.mjs'): (236, 109, 46),
    str(GENERATE / 'meta.mjs'): (95, 45, 18),
    str(GENERATE / 'mini.mjs'): (64, 18, 8),
    str(GENERATE / 'policy.mjs'): (27, 17, 8),
})
# Temporary transition for the approval fixtures. Each digest binds the exact
# source bytes to an independently measured (LF, BRF, FNF) triple for this path.
REVIEWED_GENERATORS = MappingProxyType({
    str(GENERATE / 'common.mjs'): (
        ('b8a4d918a78728ee9f0881ea09fc17422736dfcac9bd787418bfbd18ab2cead5', (35, 8, 7)),
        ('e6aac7237bd9e87efa7709e849357953bfad5c2a82096cfd65ef655e676fc388', (43, 9, 8)),
    ),
    str(GENERATE / 'crew-parts.mjs'): (
        ('8b527bc0050a1b5bd86a575cfb7f2ec26da43a35376718eb8437f39c6513bba3', (186, 54, 20)),
        ('8f21c55d38c472a062c7af545f5191723f6773b9e69b17c4bf5fbbc3b6890885', (208, 64, 21)),
    ),
    str(GENERATE / 'crew.mjs'): (
        ('380e9366cb9e9a61996da784075e85697a7dac6f3acfe9edc970015326d217d8', (308, 125, 58)),
        ('d1ccc1fcc23318984b6c9e740741b97212548021870b92a1bba86a84dc5b5dca', (309, 124, 57)),
    ),
    str(GENERATE / 'design.mjs'): (
        ('2d7b09bee0880e2151d358b6e387c5f17599c3489419ec7a0585939f7c37399b', (276, 84, 37)),
        ('5259bf4c667980db4f44a8050a8a8a8e5b1efd3320f7e1b77d4fe238f292343d', (275, 83, 36)),
    ),
    str(GENERATE / 'negative.mjs'): (
        ('1fb1d95281dca37d5d03a3dbbd07a3c7a37f881c93ccfb88ef55f99ef908cc87', (204, 43, 20)),
        ('0c8364a0349c38e27c25ba7bd5a1c8df9e272e4b2a8143e4df1194d0406c44eb', (204, 43, 20)),
    ),
})
PATHS = tuple(str(path) for path in GENERATORS)
ASSETS = (
    (str(REGEN_SPEC), '4bd2a3dff93a0516b5857438ec28164d48ddcfa9e459b7d30e0bf05ca0dc085a'),
    (str(EDGE_SPEC), 'e9164f40a868b24c00ff11e1bc34d0a932baf1837a95f0bc1f1ddbc776d27b52'),
    (str(PACKER), '980e2f405210b203956e2956ba76b0e9d6e1a997095383e4f93998f64e9a31e0'),
    (str(PATH_LIST), PATH_LIST_HASH),
)
PINS = (IMAGE, 'b791832e17c3a8a5897bdb5087381ffbc07b77bc634d204bf603b5f63c1ffe57',
        'OC-JS-COVERAGE 1', '91f862531c9fbe713285cb8b0b97f213d262abf6476b241271330082f8e52335')


@dataclass(frozen=True)
class CoverageRecord:
    totals: tuple[int, int, int]
    hits: tuple[int, int, int]
    lines: tuple[int, ...]
    functions: tuple[tuple[int, str], ...]
    rows: tuple[tuple[int, bool, int, int], ...]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def integer(value):
    require(INTEGER.fullmatch(value), 'Invalid LCOV or V8 decimal')
    number = int(value)
    require(number <= 2**31 - 1, 'LCOV or V8 decimal is out of bounds')
    return number


def bounded_integer(value):
    return type(value) is int and 0 <= value <= 2**31 - 1


def strict_json(data):
    def pairs(entries):
        result = {}
        for key, value in entries:
            require(key not in result, 'Duplicate JSON key')
            result[key] = value
        return result

    def decimal(text):
        value = float(text)
        require(math.isfinite(value), 'Nonfinite JSON number')
        return value

    def reject(_):
        raise ValueError('Invalid JSON constant')

    return json.loads(data.decode('utf-8'), object_pairs_hook=pairs, parse_float=decimal, parse_constant=reject)


def object_keys(value, keys):
    return isinstance(value, dict) and value.keys() == set(keys)


def decoded(value, maximum):
    require(isinstance(value, str) and 0 < len(value) <= 4 * ((maximum + 2) // 3),
            'Invalid proof base64 length')
    result = base64.b64decode(value, validate=True)
    require(0 < len(result) <= maximum and base64.b64encode(result).decode('ascii') == value,
            'Invalid proof base64 payload')
    return result


def parse_frame(data, keys):
    require(type(data) is bytes and 0 < len(data) <= RESULT_LIMIT and data.startswith(FRAME) and data.endswith(b'\n'),
            'Invalid proof frame')
    body = data[len(FRAME):-1]
    require(b'\n' not in body and b'\r' not in body and body.startswith(b'{') and body.endswith(b'}'),
            'Invalid proof frame body')
    result = strict_json(body)
    require(object_keys(result, keys), 'Unexpected proof envelope keys')
    return result


def lcov_fields(row, tag, count):
    prefix, sep, body = row.partition(':')
    values = body.split(',')
    require(sep and prefix == tag and len(values) == count, 'Invalid LCOV row grammar')
    return values


def read_lcov_group(rows, tag, count, following, first=None):
    """Read a series ending at its required numeric summary."""
    values = []
    row = next(rows, '') if first is None else first
    while row and not row.startswith(following + ':'):
        values.append(lcov_fields(row, tag, count))
        row = next(rows, '')
    total = integer(lcov_fields(row, following, 1)[0])
    return values, total


def function_counters(rows, last_line):
    functions = []
    row = next(rows, '')
    while row.startswith('FN:'):
        line, name = lcov_fields(row, 'FN', 2)
        functions.append((integer(line), name))
        row = next(rows, '')
    require(all(1 <= line <= last_line and FUNCTION.fullmatch(name) for line, name in functions),
            'Invalid function declaration')
    require(len(set(functions)) == len(functions), 'Duplicate function declaration')
    raw_counts, total = read_lcov_group(rows, 'FNDA', 2, 'FNF', first=row)
    hits = integer(lcov_fields(next(rows, ''), 'FNH', 1)[0])
    counts = [(integer(count), name) for count, name in raw_counts]
    require([v[1] for v in functions] == [v[1] for v in counts], 'Function declaration and hit counts differ')
    require(total == len(functions) and hits == sum(v[0] > 0 for v in counts), 'Invalid function summary')
    return functions, total, hits


def branch_counters(rows, last_line):
    branches = {}
    raw, total = read_lcov_group(rows, 'BRDA', 4, 'BRF')
    hits = integer(lcov_fields(next(rows, ''), 'BRH', 1)[0])
    for line, block, branch, hit in raw:
        key = (integer(line), integer(block), integer(branch))
        require(1 <= key[0] <= last_line and key not in branches, 'Invalid or duplicate branch')
        branches[key] = 0 if hit == '-' else integer(hit)
    require(total == len(branches) and hits == sum(hit > 0 for hit in branches.values()), 'Invalid branch summary')
    return branches, total, hits


def line_counters(rows, last_line):
    hits_by_line = {}
    raw, hits = read_lcov_group(rows, 'DA', 2, 'LH')
    total = integer(lcov_fields(next(rows, ''), 'LF', 1)[0])
    for line, hit in raw:
        coordinate = integer(line)
        require(1 <= coordinate <= last_line and coordinate not in hits_by_line, 'Invalid or duplicate line')
        hits_by_line[coordinate] = integer(hit)
    require(total == len(hits_by_line) and hits == sum(hit > 0 for hit in hits_by_line.values()),
            'Invalid line summary')
    return hits_by_line, total, hits


def generator_totals(sources):
    """Choose a single measured column using the captured bytes, never LCOV values."""
    selected = dict(DENOMINATORS)
    slots = set()
    for name, versions in REVIEWED_GENERATORS.items():
        digest = sha256(sources[name]).hexdigest()
        matches = [i for i, (pin, _) in enumerate(versions) if pin == digest]
        require(len(matches) == 1, 'Unreviewed or ambiguous generator source')
        slot = matches[0]
        slots.add(slot)
        selected[name] = versions[slot][1]
    require(len(slots) == 1, 'Mixed generator versions')
    return selected


def read_file_record(rows, name, last_line, expected):
    functions, fnf, fnh = function_counters(rows, last_line)
    branches, brf, brh = branch_counters(rows, last_line)
    hits, lf, lh = line_counters(rows, last_line)
    require(all(line in hits and (hits[line] > 0 or hit == 0) for (line, _, _), hit in branches.items()),
            'LCOV line and branch hits disagree')
    require(next(rows, '') == 'end_of_record', 'Missing LCOV record boundary')
    totals = lf, brf, fnf
    require(lf == last_line and totals == expected, 'Unexpected independent generator denominator')
    if name in REVIEWED_GENERATORS:
        require(lh == lf and brh == brf and fnh == fnf,
                'Reviewed generator has uncovered lines, branches or functions')
    line_branches = Counter(key[0] for key in branches)
    covered_branches = Counter(key[0] for key, hit in branches.items() if hit > 0)
    report_rows = tuple((line, hits[line] > 0, line_branches[line], covered_branches[line])
                        for line in sorted(hits))
    return CoverageRecord(totals, (lh, brh, fnh), tuple(sorted(hits)), tuple(functions), report_rows)


def parse_lcov(data, sources):
    require(set(sources) == set(PATHS), 'LCOV source roster differs from the generator cohort')
    require(type(data) is bytes and 0 < len(data) <= LCOV_LIMIT and data.endswith(b'\n'), 'Invalid LCOV size/framing')
    expected = generator_totals(sources)
    lines = data.decode('ascii').split('\n')[:-1]
    require(0 < len(lines) <= 5000 and lines.pop(0) == 'TN:', 'Invalid LCOV header')
    require(all(0 < len(row) <= 256 for row in lines), 'Invalid LCOV row size')
    rows = iter(lines)
    result = {}
    for row in rows:
        name = lcov_fields(row, 'SF', 1)[0]
        require(name in sources and name not in result, 'Duplicate or unknown LCOV source')
        result[name] = read_file_record(rows, name, len(sources[name].splitlines()), expected[name])
    require(result.keys() == sources.keys(), 'Incomplete LCOV source set')
    return result


def utf16_length(text):
    # Node's V8 range offsets count UTF-16 code units, including surrogate pairs.
    return len(text.encode('utf-16-le')) // 2


def fixture_paths(raw_list, blob):
    require(sha256(raw_list).hexdigest() == PATH_LIST_HASH, 'Unexpected frozen fixture path list')
    listed = raw_list.decode('ascii').splitlines()
    require(len(listed) == len(set(listed)) == 157
            and all(FIXTURE_PATH.fullmatch(path) and not path.startswith('conformance/') for path in listed),
            'Invalid frozen fixture path list')
    fixture_manifest = strict_json(blob)
    require(isinstance(fixture_manifest, dict) and isinstance(fixture_manifest.get('files'), dict),
            'Invalid Git fixture manifest')
    require(listed == sorted(['manifest.json', *fixture_manifest['files']]),
            'Git fixture manifest differs from the reviewed fixture paths')
    return listed


def compare_fixtures(output, paths, golden):
    result = parse_frame(output, ('fixtures',))
    rows = result['fixtures']
    require(isinstance(rows, list) and all(object_keys(row, ('path', 'data')) for row in rows),
            'Invalid fixture result')
    require(tuple(row['path'] for row in rows) == paths, 'Result differs from the exact fixture path list')
    total = 0
    for row in rows:
        name = row['path']
        data = decoded(row['data'], FIXTURE_LIMIT)
        total += len(data)
        require(data == golden[str(FIXTURES / name)], f'Fixture differs from analyzed source bytes: {name}')
    require(total <= FIXTURE_TOTAL, 'Generated fixtures exceed the total byte limit')


def v8_ranges(ranges, maximum):
    require(isinstance(ranges, list) and 1 <= len(ranges) <= 256, 'Invalid V8 range list')
    for entry in ranges:
        require(object_keys(entry, ('startOffset', 'endOffset', 'count')), 'Unexpected V8 range keys')
        start, end, count = (entry[key] for key in ('startOffset', 'endOffset', 'count'))
        require(all(map(bounded_integer, (start, end, count))) and start < end <= maximum,
                'Invalid V8 range bounds')


def script_bound(url, sources, observations):
    if BUILTIN_LABEL.fullmatch(url):
        return 8_000_000
    path = url.removeprefix(FILE_PREFIX)
    require(url.startswith(FILE_PREFIX) and path in sources, 'Unlisted V8 file label')
    observations[path] += 1
    # The exact pinned Node runtime adds a source-map suffix to TypeScript helpers.
    return utf16_length(sources[path].decode('utf-8')) + (256 if path.endswith('.ts') else 0)


def validate_worker(scripts, sources, observations):
    require(isinstance(scripts, list) and 1 <= len(scripts) <= 256, 'Invalid V8 script list')
    urls, ids = set(), set()
    function_count = range_count = 0
    for script in scripts:
        require(object_keys(script, ('url', 'scriptId', 'functions')), 'Unexpected V8 script keys')
        url, script_id, functions = script['url'], script['scriptId'], script['functions']
        require(isinstance(url, str) and len(url) <= 256 and url not in urls, 'Invalid or duplicate V8 URL')
        require(isinstance(script_id, str) and integer(script_id) > 0 and script_id not in ids,
                'Invalid or duplicate V8 script ID')
        urls.add(url)
        ids.add(script_id)
        maximum = script_bound(url, sources, observations)
        require(isinstance(functions, list), 'Invalid V8 function list')
        function_count += len(functions)
        require(function_count <= 8000, 'Too many V8 functions')
        for function in functions:
            require(object_keys(function, ('functionName', 'isBlockCoverage', 'ranges')),
                    'Unexpected V8 function keys')
            function_name = function['functionName']
            require(isinstance(function_name, str) and len(function_name) <= 256
                    and type(function['isBlockCoverage']) is bool, 'Invalid V8 function fields')
            ranges = function['ranges']
            v8_ranges(ranges, maximum)
            range_count += len(ranges)
            require(range_count <= 32768, 'Too many V8 ranges')


def validate_profiles(rows, sources):
    require(isinstance(rows, list) and len(rows) == 2, 'Expected two raw V8 workers')
    worker_names = set()
    observations = Counter()
    for row in rows:
        require(object_keys(row, ('name', 'data')), 'Unexpected V8 profile envelope')
        name = row['name']
        require(isinstance(name, str) and PROFILE.fullmatch(name) and name not in worker_names,
                'Invalid or duplicate V8 worker name')
        worker_names.add(name)
        worker = strict_json(decoded(row['data'], SOURCE_LIMIT))
        require(object_keys(worker, ('timestamp', 'result')), 'Unexpected V8 worker keys')
        timestamp = worker['timestamp']
        require(type(timestamp) in (int, float) and 0 < timestamp <= 10**15, 'Invalid V8 timestamp')
        validate_worker(worker['result'], sources, observations)
    require(observations.keys() == sources.keys(), 'V8 reported file labels differ from the staged sources')
    require(any(count == 2 for count in observations.values()), 'Expected shared file labels across V8 workers')


@dataclass(frozen=True)
class CapturedInputs:
    staged: object
    tooling: object
    golden: object
    paths: tuple[str, ...]
    signatures: object


def captured_input(reader, path, limit):
    value = reader(str(path), limit)
    require(type(value) is bytes and 0 < len(value) <= limit, 'Generator source input exceeds its bound')
    return value


def capture_set(path_names, read_source, per_file, total, initial=None):
    files = {} if initial is None else dict(initial)
    remaining = total - sum(map(len, files.values()))
    for name in path_names:
        if name not in files:
            require(remaining > 0, 'Generator materialized inputs exceed their aggregate cap')
            files[name] = captured_input(read_source, name, min(per_file, remaining))
            remaining -= len(files[name])
    return files


def prepare(read_source, read_asset):
    """Read exclusively through the coordinator's held source and reviewed asset capabilities."""
    try:
        return prepare_inputs(read_source, read_asset)
    except (OSError, ValueError, RecursionError) as error:
        raise PublishError('JavaScript coverage input custody or inventory failed') from error


def prepare_inputs(read_source, read_asset):
    assets = {}
    for name, expected in ASSETS:
        content = read_asset(name)
        require(type(content) is bytes and 0 < len(content) <= 65_536 and sha256(content).hexdigest() == expected,
                'Unexpected reviewed generator asset')
        assets[name] = content

    specs = {str(path): assets[str(path)] for path in (REGEN_SPEC, EDGE_SPEC)}
    source = capture_set((str(path) for path in INPUTS if str(path) not in assets), read_source,
                         SOURCE_LIMIT, STAGE_LIMIT - sum(map(len, specs.values())))
    require(all(not IGNORE_DIRECTIVE.search(source[name]) for name in PATHS),
            'A coverage ignore directive occurs in a measured generator')
    staged = source | specs

    manifest_name = str(FIXTURES / 'manifest.json')
    manifest = captured_input(read_source, manifest_name, FIXTURE_LIMIT)
    paths = tuple(fixture_paths(assets[str(PATH_LIST)], manifest))
    golden = capture_set((str(FIXTURES / path) for path in paths), read_source, FIXTURE_LIMIT,
                         FIXTURE_TOTAL, {manifest_name: manifest})
    tooling = {
        'pack.mjs': assets[str(PACKER)],
        'fixture-paths.json': json.dumps(paths, ensure_ascii=True).encode('ascii'),
        'resolv.conf': b'',
    }
    signatures = {name: (len(data), sha256(data).hexdigest(), len(data.splitlines()))
                  for name, data in (source | golden).items()}
    return CapturedInputs(MappingProxyType(staged), MappingProxyType(tooling), MappingProxyType(golden),
                          paths, MappingProxyType(signatures))


def parse_measurement(frame, inputs):
    """Check the native receipt and the reviewed transition before generic canonicalization."""
    try:
        envelope = parse_frame(frame, ('coverage', 'lcov'))
        executable = {str(path): inputs.staged[str(path)] for path in EXECUTABLES}
        validate_profiles(envelope['coverage'], executable)
        report = parse_lcov(decoded(envelope['lcov'], LCOV_LIMIT), {name: executable[name] for name in PATHS})
        return {name: report[name].rows for name in PATHS}
    except (ValueError, RecursionError) as error:
        raise PublishError('JavaScript coverage native receipt failed validation') from error


def acquire_image(store):
    """Acquire only within the caller's already admitted empty JS child store."""
    store.check_pins()
    store.require('pull', '--quiet', '--platform=linux/amd64', f'--authfile={store.root}/auth.json',
                  IMAGE, timeout=360, limit=131_072, label='pull_js')
    store.check_pins()
    observed = store.require('image', 'inspect', IMAGE, '--format',
                             '{{.Digest}}|{{.Id}}|{{.Created}}|{{.Architecture}}|{{.Os}}',
                             timeout=30, limit=4096, label='inspect_js')
    if observed.rstrip(b'\n') != IMAGE_INSPECT.encode('ascii') or observed.count(b'\n') > 1:
        raise PublishError('JavaScript coverage image identity differs')
    store.check_pins()


def bind(path, target):
    require(path.is_absolute() and re.fullmatch(r'(?:/[A-Za-z0-9_.@+-]+)+', str(path))
            and '..' not in path.parts, 'Generator mount source spelling is invalid')
    return f'-v={path}:{target}:ro,Z'


def run_case(store, source, trusted, mode):
    require(mode in ('golden', 'full'), 'Unexpected active generator role')
    options = [
        '--network=none', '--no-hosts', '--http-proxy=false', '--userns=keep-id',
        '--cpus=2', '--pids-limit=128', '--memory=1g', '--timeout=35',
        '--tmpfs=/home/proof:rw,nosuid,nodev,noexec,size=4m,mode=0700,U',
        '--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=8m,mode=0700,U',
        '--tmpfs=/reports:rw,nosuid,nodev,noexec,size=8m,mode=0700,U',
        f'--tmpfs=/work/repo/{FIXTURES}:rw,nosuid,nodev,noexec,size=8m,mode=0700,U',
        bind(source, '/work/repo'), bind(trusted, '/trusted'),
        bind(trusted / 'resolv.conf', '/etc/resolv.conf'),
        bind(source / GENERATE, f'/work/repo/{GENERATE}'),
        *(bind(source / path, f'/work/repo/{path}') for path in HELPERS),
        '--workdir=/work/repo', '--env=HOME=/home/proof', '--env=TMPDIR=/tmp',
        '--env=NODE_OPTIONS=', '--env=NODE_PATH=',
    ]
    args = [f'--test-coverage-include={path}' for path in GENERATORS]
    args.append(str(REGEN_SPEC))
    if mode == 'full':
        args.append(str(EDGE_SPEC))
    uid, gid = os.getuid(), os.getgid()
    require(uid > 0 and gid > 0, 'JavaScript coverage requires a non-root caller')
    store.check_pins()
    status, output, errors = store.run(IMAGE, options, ('-ec', RUN, 'js-coverage', mode, *args),
                                       timeout=45, limit=RESULT_LIMIT, user=f'{uid}:{gid}', label='run_js')
    store.check_pins()
    require(type(status) is int and status == 0 and not errors and type(output) is bytes
            and 0 < len(output) <= RESULT_LIMIT,
            'An isolated JavaScript generator role failed')
    return output


def measure_prepared(store, inputs, stage):
    """Return tentative rows after two role runs. The coordinator must verify store retirement."""
    try:
        acquire_image(store)
        with stage('golden', inputs.staged, inputs.tooling) as (source, trusted):
            golden = run_case(store, source, trusted, 'golden')
        compare_fixtures(golden, inputs.paths, inputs.golden)
        with stage('full', inputs.staged, inputs.tooling) as (source, trusted):
            frame = run_case(store, source, trusted, 'full')
        return parse_measurement(frame, inputs)
    except (OSError, ValueError, RecursionError) as error:
        raise PublishError('JavaScript coverage measurement or golden verification failed') from error
