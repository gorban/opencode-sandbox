#!/usr/bin/env python3
"""Qualify the dashboard fixture generators with the pinned Node reporter."""

import argparse
import base64
from collections import Counter
from dataclasses import dataclass
from hashlib import sha1, sha256
import json
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]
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
KEYWORD_SOURCE = str(GENERATE / 'negative.mjs')
DECLINE_PATTERN = '^a schema negative without a keyword is rejected before writing$'
MISSING_HELPER = FIXTURES / 'hello.ts'
UNLISTED_IMPORT = 'unlisted-dependency.mjs'
UNLISTED_MARKER = 'UNLISTED_WOULD_EXECUTE'
SOURCE_LIMIT = 1_048_576
STAGE_LIMIT = 4_194_304
FIXTURE_LIMIT = 262_144
FIXTURE_TOTAL = 3_145_728
RESULT_LIMIT = 8_388_608
LCOV_LIMIT = 131_072
FULL_TOTALS = (2386, 794, 360)

# Linux amd64 leaf created and pushed on November 11, 2026. Pin the leaf,
# because Docker Hub can republish the tag's multi-platform index.
NODE_DIGEST = 'sha256:d8d97e479cdc64f052f81f129362168717c59783ade8dcc1abd22e1cca8dbd7c'
IMAGE = f'docker.io/library/node:24.22.3-alpine@{NODE_DIGEST}'
IMAGE_INSPECT = (
    f'{NODE_DIGEST}|b791832e17c3a8a5897bdb5087381ffbc07b77bc634d204bf603b5f63c1ffe57'
    '|2026-11-11 20:16:40.615693014 +0000 UTC|amd64|linux'
)

GIT = ('/usr/bin/git', '--no-pager', '--literal-pathspecs', '-c', 'core.hooksPath=/dev/null',
       '-c', 'core.fsmonitor=false')
TREE_ID = re.compile(r'[a-f0-9]{40}')
TREE_ENTRY = re.compile(rb'(100644|100755) blob ([0-9a-f]{40})\t([^\t\r\n\0]+)')
FIXTURE_PATH = re.compile(r'(?:[A-Za-z0-9_-]+/)?[A-Za-z0-9_.-]+\.json')
IGNORE_DIRECTIVE = re.compile(rb'node:coverage|(?:v8|c8|istanbul)[ \t\r\n*]+ignore\b', re.I)

FRAME = b'OC-JS-COVERAGE 1\n'
INTEGER = re.compile(r'0|[1-9][0-9]{0,9}')
FUNCTION = re.compile(r'[A-Za-z0-9_.$-]{1,128}')
PROFILE = re.compile(r'coverage-[1-9][0-9]{0,8}-[1-9][0-9]{12}-0\.json')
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
    decline) tests=9; passed=9; skipped=0 ;;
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


@dataclass(frozen=True)
class CoverageRecord:
    totals: tuple[int, int, int]
    hits: tuple[int, int, int]
    lines: tuple[int, ...]
    functions: tuple[tuple[int, str], ...]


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
    require(0 < len(data) <= RESULT_LIMIT and data.startswith(FRAME) and data.endswith(b'\n'),
            'Invalid proof frame')
    body = data[len(FRAME):-1]
    require(b'\n' not in body and b'\r' not in body and body.startswith(b'{') and body.endswith(b'}'),
            'Invalid proof frame body')
    result = strict_json(body)
    require(object_keys(result, keys), 'Unexpected proof envelope keys')
    return result


def parse_lcov(data, sources):
    require(0 < len(data) <= LCOV_LIMIT and data.endswith(b'\n'), 'Invalid LCOV size/framing')
    rows = data.decode('ascii').split('\n')[:-1]
    require(0 < len(rows) <= 5000 and rows.pop(0) == 'TN:', 'Invalid LCOV header')
    require(all(0 < len(row) <= 256 for row in rows), 'Invalid LCOV row size')
    rows = iter(rows)
    result = {}

    def fields(row, tag, count):
        prefix, sep, body = row.partition(':')
        values = body.split(',')
        require(sep and prefix == tag and len(values) == count, 'Invalid LCOV row grammar')
        return values

    def consume(tag, count):
        return fields(next(rows, ''), tag, count)

    def group(tag, count, following):
        values = []
        for row in rows:
            if row.startswith(following + ':'):
                return values, integer(fields(row, following, 1)[0])
            values.append(fields(row, tag, count))
        raise ValueError('Truncated LCOV sequence')

    for row in rows:
        name = fields(row, 'SF', 1)[0]
        require(name in sources and name not in result, 'Duplicate or unknown LCOV source')
        lines = len(sources[name].splitlines())

        fn = []
        next_row = next(rows, '')
        while next_row.startswith('FN:'):
            line, fn_name = fields(next_row, 'FN', 2)
            fn.append((integer(line), fn_name))
            next_row = next(rows, '')
        require(all(1 <= line <= lines and FUNCTION.fullmatch(fn_name) for line, fn_name in fn),
                'Invalid function declaration')
        require(len(set(fn)) == len(fn), 'Duplicate function declaration')
        fn_counts = []
        while next_row.startswith('FNDA:'):
            count, fn_name = fields(next_row, 'FNDA', 2)
            fn_counts.append((integer(count), fn_name))
            next_row = next(rows, '')
        fnf = integer(fields(next_row, 'FNF', 1)[0])
        fnh = integer(consume('FNH', 1)[0])
        require([v[1] for v in fn] == [v[1] for v in fn_counts], 'Function declaration and hit counts differ')
        require(fnf == len(fn) and fnh == sum(v[0] > 0 for v in fn_counts), 'Invalid function summary')

        branch_rows, brf = group('BRDA', 4, 'BRF')
        brh = integer(consume('BRH', 1)[0])
        branches = {}
        for line, block, branch, hit in branch_rows:
            key = (integer(line), integer(block), integer(branch))
            require(1 <= key[0] <= lines and key not in branches, 'Invalid or duplicate branch')
            branches[key] = 0 if hit == '-' else integer(hit)
        require(brf == len(branches) and brh == sum(hit > 0 for hit in branches.values()),
                'Invalid branch summary')

        line_rows, lh = group('DA', 2, 'LH')
        lf = integer(consume('LF', 1)[0])
        hits = {}
        for line, hit in line_rows:
            key = integer(line)
            require(1 <= key <= lines and key not in hits, 'Invalid or duplicate line')
            hits[key] = integer(hit)
        require(lf == len(hits) and lh == sum(hit > 0 for hit in hits.values()), 'Invalid line summary')
        require(all(line in hits and (hits[line] > 0 or hit == 0)
                    for (line, _, _), hit in branches.items()), 'LCOV line and branch hits disagree')
        require(next(rows, '') == 'end_of_record', 'Missing LCOV record boundary')
        result[name] = CoverageRecord((lf, brf, fnf), (lh, brh, fnh), tuple(sorted(hits)), tuple(fn))
    require(result.keys() == sources.keys(), 'Incomplete LCOV source set')
    return result


def v8_ranges(ranges, maximum, guard_offset):
    require(isinstance(ranges, list) and 1 <= len(ranges) <= 256, 'Invalid V8 range list')
    containing = []
    for entry in ranges:
        require(object_keys(entry, ('startOffset', 'endOffset', 'count')), 'Unexpected V8 range keys')
        start, end, count = (entry[key] for key in ('startOffset', 'endOffset', 'count'))
        require(all(map(bounded_integer, (start, end, count))) and start < end <= maximum,
                'Invalid V8 range bounds')
        if guard_offset is not None and start <= guard_offset < end:
            containing.append((end - start, count))
    return containing


def utf16_length(text):
    # Node's V8 range offsets count UTF-16 code units, including surrogate pairs.
    return len(text.encode('utf-16-le')) // 2


def validate_profiles(rows, sources):
    require(isinstance(rows, list) and len(rows) == 2, 'Expected two raw V8 workers')
    worker_names = set()
    file_labels = Counter()
    guards = []
    guard_source = sources[KEYWORD_SOURCE].decode('utf-8')
    offset = utf16_length(guard_source[:guard_source.index('throw new Error(`schema negative')])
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
        scripts = worker['result']
        require(isinstance(scripts, list) and 1 <= len(scripts) <= 256, 'Invalid V8 script list')
        urls = set()
        ids = set()
        guard = None
        function_count = range_count = 0
        for script in scripts:
            require(object_keys(script, ('url', 'scriptId', 'functions')), 'Unexpected V8 script keys')
            url, script_id, functions = script['url'], script['scriptId'], script['functions']
            require(isinstance(url, str) and len(url) <= 256 and url not in urls,
                    'Invalid or duplicate V8 URL')
            require(isinstance(script_id, str) and integer(script_id) > 0 and script_id not in ids,
                    'Invalid or duplicate V8 script ID')
            urls.add(url)
            ids.add(script_id)

            path = None
            # Builtin-shaped labels are opaque. File labels only corroborate the staged path list.
            if BUILTIN_LABEL.fullmatch(url):
                maximum = 8_000_000
            else:
                require(url.startswith(FILE_PREFIX) and url[len(FILE_PREFIX):] in sources,
                        'Unlisted V8 file label')
                path = url[len(FILE_PREFIX):]
                file_labels[path] += 1
                maximum = utf16_length(sources[path].decode('utf-8'))
                if path.endswith('.ts'):
                    maximum += 256  # The pinned Node runtime adds a source-map suffix.

            require(isinstance(functions, list), 'Invalid V8 function list')
            function_count += len(functions)
            require(function_count <= 8000, 'Too many V8 functions')
            for function in functions:
                require(object_keys(function, ('functionName', 'isBlockCoverage', 'ranges')),
                        'Unexpected V8 function keys')
                function_name = function['functionName']
                require(isinstance(function_name, str) and len(function_name) <= 256
                        and type(function['isBlockCoverage']) is bool, 'Invalid V8 function fields')
                target_guard = path == KEYWORD_SOURCE and function_name == 'annotateSchemaKeywords'
                ranges = function['ranges']
                containing = v8_ranges(ranges, maximum, offset if target_guard else None)
                range_count += len(ranges)
                require(range_count <= 32768, 'Too many V8 ranges')
                if target_guard:
                    require(guard is None and containing, 'Missing or repeated V8 guard range')
                    guard = min(containing)[1]
        require(guard is not None, 'Schema keyword guard missing in V8 worker')
        guards.append(guard)

    require(file_labels.keys() == sources.keys(), 'V8 reported file labels differ from the staged sources')
    require(any(count == 2 for count in file_labels.values()), 'Expected shared file labels across V8 workers')
    return sum(guards)


def git_reader(capture, home):
    env = {
        'PATH': '/usr/bin:/bin', 'HOME': str(home), 'LANG': 'C', 'GIT_CONFIG_NOSYSTEM': '1',
        'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_NO_REPLACE_OBJECTS': '1', 'GIT_TERMINAL_PROMPT': '0',
    }

    def git(*args, limit=131_072):
        command = [*GIT, *map(str, args)]
        status, output, _ = capture(command, cwd=ROOT, env=env, timeout=30, limit=limit)
        require(status == 0, f'Git {args[0]} failed while reading proof inputs')
        return output

    return git


def fetch_blobs(git, tree, paths, *, per_blob, aggregate):
    records = git('ls-tree', '-z', '--full-tree', tree, '--', *paths)
    require(records.endswith(b'\0'), 'Missing files in the selected proof tree')
    expected = {str(path) for path in paths}
    files = {}
    manifest = []
    total = 0
    for record in records[:-1].split(b'\0'):
        entry = TREE_ENTRY.fullmatch(record)
        require(entry, 'Expected a regular Git blob in the proof tree')
        mode, oid, name = (entry[index].decode('ascii') for index in (1, 2, 3))
        require(name in expected and name not in files, 'Unexpected or repeated path in the proof tree')
        size = int(git('cat-file', '-s', oid, limit=64).strip())
        total += size
        require(1 <= size <= per_blob and total <= aggregate, f'Git proof blob is oversized: {name}')
        data = git('cat-file', 'blob', oid, limit=size)
        header = f'blob {size}\0'.encode('ascii')
        require(len(data) == size and sha1(header + data, usedforsecurity=False).hexdigest() == oid,
                f'Git blob did not match its tree entry: {name}')
        files[name] = data
        manifest.append(f'{name}\t{mode}\t{oid}\t{sha256(data).hexdigest()}\t{size}')
    require(files.keys() == expected, 'Git proof tree does not contain the exact expected paths')
    return files, ('\n'.join(sorted(manifest)) + '\n').encode('ascii')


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


def read_staged(directory, path):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC
    current = os.open(directory, flags)
    try:
        for part in path.parts[:-1]:
            following = os.open(part, flags, dir_fd=current)
            os.close(current)
            current = following
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        with os.fdopen(os.open(path.name, flags, dir_fd=current), 'rb') as stream:
            before = os.fstat(stream.fileno())
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                    and 0 < before.st_size <= SOURCE_LIMIT, f'Invalid staged file: {path}')
            data = stream.read(before.st_size + 1)
            after = os.fstat(stream.fileno())
            require(len(data) == before.st_size == after.st_size and before.st_mtime_ns == after.st_mtime_ns,
                    f'Staged file changed: {path}')
            return data
    finally:
        os.close(current)


def stage_inputs(scratch, mode, source):
    stage = scratch / mode
    stage.mkdir(mode=0o700)
    staged = dict(source)
    if mode == 'missing':
        del staged[str(MISSING_HELPER)]
        print(f'Missing-input control omits {MISSING_HELPER}', flush=True)
    if mode == 'unlisted':
        entry = str(GENERATE / 'main.mjs')
        staged[entry] = f"import './{UNLISTED_IMPORT}';\n".encode('ascii') + source[entry]
        marker = scratch / UNLISTED_IMPORT
        marker.write_text(f"throw new Error('{UNLISTED_MARKER}');\n", encoding='ascii')
        print(f'Unlisted-import control changes {entry} to SHA-256 {sha256(staged[entry]).hexdigest()}',
              flush=True)

    require(sum(map(len, staged.values())) <= STAGE_LIMIT, 'Staged coverage inputs exceed the byte limit')
    for name, data in staged.items():
        relative = Path(name)
        destination = stage / relative
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with destination.open('xb') as stream:
            stream.write(data)
        require(read_staged(stage, relative) == data, f'Staged bytes did not match: {name}')
    require({str(path.relative_to(stage)) for path in stage.rglob('*') if path.is_file()} == staged.keys(),
            'Unexpected stage inventory')
    return stage


def configure_private_store(store):
    home = Path(store.env['HOME'])
    config_home = Path(store.env['XDG_CONFIG_HOME'])
    configs = (home / '.config' / 'containers', config_home / 'containers')
    for directory in dict.fromkeys(configs):
        directory.mkdir(mode=0o700, parents=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        os.close(os.open(directory / 'mounts.conf', flags, 0o600))

    require(not store.require('images', '--quiet').strip(), 'Private store already contains an image')
    store.require('pull', '--quiet', '--platform=linux/amd64', f'--authfile={store.root}/auth.json',
                  IMAGE, timeout=360, limit=131_072)
    inspect = store.require('image', 'inspect', IMAGE, '--format',
                            '{{.Digest}}|{{.Id}}|{{.Created}}|{{.Architecture}}|{{.Os}}')
    require(inspect.decode('ascii').strip() == IMAGE_INSPECT, 'Unexpected Node image identity')


def run_case(store, stage, trusted, mode):
    options = [
        '--network=none', '--no-hosts', '--http-proxy=false', '--userns=keep-id',
        '--cpus=2', '--pids-limit=128', '--memory=1g', '--timeout=35',
        '--tmpfs=/home/proof:rw,nosuid,nodev,noexec,size=4m,mode=0700,U',
        '--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=8m,mode=0700,U',
        '--tmpfs=/reports:rw,nosuid,nodev,noexec,size=8m,mode=0700,U',
        f'--tmpfs=/work/repo/{FIXTURES}:rw,nosuid,nodev,noexec,size=8m,mode=0700,U',
        f'-v={stage}:/work/repo:ro,Z', f'-v={trusted}:/trusted:ro,Z',
        f'-v={trusted / "resolv.conf"}:/etc/resolv.conf:ro,Z',
        f'-v={stage / GENERATE}:/work/repo/{GENERATE}:ro,Z',
        *(f'-v={stage / path}:/work/repo/{path}:ro,Z' for path in HELPERS
          if mode != 'missing' or path != MISSING_HELPER),
        '--workdir=/work/repo', '--env=HOME=/home/proof', '--env=TMPDIR=/tmp',
        '--env=NODE_OPTIONS=', '--env=NODE_PATH=',
    ]
    args = [f'--test-coverage-include={path}' for path in GENERATORS]
    if mode == 'decline':
        args.append(f'--test-skip-pattern={DECLINE_PATTERN}')
    args.append(str(REGEN_SPEC))
    if mode != 'golden':
        args.append(str(EDGE_SPEC))
    return store.run(IMAGE, options, ('-ec', RUN, 'js-coverage', mode, *args), timeout=45,
                     limit=RESULT_LIMIT, user=f'{os.getuid()}:{os.getgid()}')


def compare_fixtures(output, paths, golden):
    result = parse_frame(output, ('fixtures',))
    rows = result['fixtures']
    require(isinstance(rows, list) and all(object_keys(row, ('path', 'data')) for row in rows),
            'Invalid fixture result')
    require([row['path'] for row in rows] == paths, 'Result differs from the exact fixture path list')
    total = 0
    for row in rows:
        name = row['path']
        data = decoded(row['data'], FIXTURE_LIMIT)
        total += len(data)
        require(data == golden[str(FIXTURES / name)], f'Fixture differs from Git bytes: {name}')
    require(total <= FIXTURE_TOTAL, 'Generated fixtures exceed the total byte limit')


def coverage_totals(report, counts):
    return tuple(sum(getattr(record, counts)[index] for record in report.values()) for index in range(3))


def verify_coverage(output, files, full=None):
    result = parse_frame(output, ('coverage', 'lcov'))
    executable = {str(path): files[str(path)] for path in EXECUTABLES}
    guard_hits = validate_profiles(result['coverage'], executable)
    measured = {str(path): executable[str(path)] for path in GENERATORS}
    report = parse_lcov(decoded(result['lcov'], LCOV_LIMIT), measured)
    require(coverage_totals(report, 'totals') == FULL_TOTALS, 'Unexpected generator coverage denominators')
    gaps = {path for path, record in report.items() if record.hits != record.totals}
    if full is None:
        require(not gaps and guard_hits == 1, 'The full run did not reach 100% generator coverage')
        return report

    require(gaps == {KEYWORD_SOURCE} and guard_hits == 0
            and coverage_totals(report, 'hits') == (2386, 793, 360),
            'The decline did not miss exactly the schema keyword branch')
    require(all((record.totals, record.lines, record.functions)
                == (full[path].totals, full[path].lines, full[path].functions)
                for path, record in report.items()), 'Coverage denominators shifted in the decline control')
    return report


def measure(store, scratch, trusted, files, paths, golden):
    configure_private_store(store)
    full = None
    for mode in ('golden', 'full', 'decline', 'missing', 'unlisted'):
        stage = stage_inputs(scratch, mode, files)
        status, output, errors = run_case(store, stage, trusted, mode)
        if mode in ('missing', 'unlisted'):
            expected = MISSING_HELPER if mode == 'missing' else GENERATE / UNLISTED_IMPORT
            message = f"Error [ERR_MODULE_NOT_FOUND]: Cannot find module '/work/repo/{expected}'".encode('ascii')
            require(status == 41 and not output and message in errors and UNLISTED_MARKER.encode() not in errors,
                    f'{mode} did not stop before fixture output with the expected missing-module error')
            print(f'{mode}: rejected the unavailable module before fixture output', flush=True)
            continue
        require(status == 0, f'{mode} run failed (exit {status}): {errors[:1000]!r}')
        if mode == 'golden':
            compare_fixtures(output, paths, golden)
            print(f'{len(paths)} generated fixtures match Git bytes', flush=True)
        else:
            report = verify_coverage(output, files, full)
            if mode == 'full':
                full = report
            lines, branches, functions = coverage_totals(report, 'hits')
            print(f'{mode}: {len(report)} modules, {lines}/2386 lines, {branches}/794 branches, '
                  f'{functions}/360 functions', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tree', help='full reviewed Git tree ID (default: HEAD tree)')
    parser.add_argument('--show-manifests', action='store_true', help='print the canonical path and digest manifests')
    opts = parser.parse_args()
    require(os.environ.get('OC_TEST_NO_PODMAN') != '1', 'JavaScript coverage was not measured because Podman is disabled')
    require(os.getuid() != 0 and os.getgid() != 0, 'Run the JavaScript proof as a non-root user')
    require(opts.tree is None or TREE_ID.fullmatch(opts.tree), 'Use a full lowercase Git tree ID')

    sys.path.insert(0, str(ROOT / 'tools' / 'ci'))
    from sonar_exec import capture
    from sonar_sandbox import private_store

    with TemporaryDirectory(prefix='oc-js-generator-coverage-') as directory:
        scratch = Path(directory)
        git = git_reader(capture, scratch)
        tree = opts.tree or git('rev-parse', 'HEAD^{tree}', limit=64).decode('ascii').strip()
        require(TREE_ID.fullmatch(tree) and git('cat-file', '-t', tree, limit=64) == b'tree\n',
                'Expected an exact proof Git tree')
        files, source_manifest = fetch_blobs(git, tree, INPUTS, per_blob=SOURCE_LIMIT, aggregate=STAGE_LIMIT)
        for path in GENERATORS:
            require(not IGNORE_DIRECTIVE.search(files[str(path)]), f'Coverage ignore directive in {path}')
        support, support_manifest = fetch_blobs(git, tree, (PACKER, PATH_LIST), per_blob=32_768, aggregate=65_536)
        name = FIXTURES / 'manifest.json'
        manifest, _ = fetch_blobs(git, tree, (name,), per_blob=FIXTURE_LIMIT, aggregate=FIXTURE_LIMIT)
        paths = fixture_paths(support[str(PATH_LIST)], manifest[str(name)])
        golden, golden_manifest = fetch_blobs(git, tree, tuple(FIXTURES / path for path in paths),
                                              per_blob=FIXTURE_LIMIT, aggregate=FIXTURE_TOTAL)
        trusted = scratch / 'trusted'
        trusted.mkdir(mode=0o700)
        (trusted / PACKER.name).write_bytes(support[str(PACKER)])
        require(read_staged(trusted, Path(PACKER.name)) == support[str(PACKER)], 'Staged packer bytes differ from Git')
        (trusted / 'fixture-paths.json').write_text(json.dumps(paths), encoding='ascii')
        (trusted / 'resolv.conf').write_bytes(b'')
        print(f'Measuring Git tree {tree} with the pinned Node image', flush=True)
        with private_store(scratch / 'store') as store:
            measure(store, scratch, trusted, files, paths, golden)

    print('Proof containers and private image store cleaned')
    for name, manifest in (('staged source', source_manifest), ('trusted support', support_manifest),
                           ('golden fixtures', golden_manifest)):
        print(f'{name} manifest SHA-256: {sha256(manifest).hexdigest()}')
        if opts.show_manifests:
            print(manifest.decode('ascii'), end='')


if __name__ == '__main__':
    try:
        main()
    except (OSError, RecursionError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
