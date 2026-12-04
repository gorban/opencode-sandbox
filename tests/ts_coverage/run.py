#!/usr/bin/env python3
"""Measure the reviewed TypeScript harness in an isolated offline container."""

import argparse
from base64 import b64decode, b64encode
from collections import defaultdict
from contextlib import ExitStack, contextmanager
from hashlib import sha256, sha512
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tempfile


TOOLING = Path(__file__).resolve().parent
ROOT = TOOLING.parents[1]
sys.path.insert(0, str(ROOT / 'tools/ci'))
from sonar_exec import PublishError, capture  # noqa: E402

HOST = 'registry.npmjs.org'
ORIGIN = f'https://{HOST}'
HARNESS = 'docs/prds/spikes/m/ui-contract/harness'
LOCK_PINS = {
    'package-lock.json': '1bfc093f427c4d090fb30810b15e0b6a2c2c0f80af4358aed595366c1b6637d2',
    'package.json': '5f71064840788fcaff991eb65af96918366cc4cd9a72a4313ec741ffc3a7d471',
}
IMAGE_LEAF = ('docker.io/library/node:24.22.3-alpine@'
              'sha256:d8d97e479cdc64f052f81f129362168717c59783ade8dcc1abd22e1cca8dbd7c')
IMAGE_ID = 'b791832e17c3a8a5897bdb5087381ffbc07b77bc634d204bf603b5f63c1ffe57'
LIB = 'apps/dashboard/src/lib'
CODE_ROOTS = (f'{LIB}/contract', f'{LIB}/fixtures')
SOURCE_ROOTS = (*CODE_ROOTS, 'docs/prds/spikes/m/ui-contract/WALKTHROUGH.md', f'{HARNESS}/broad-fixture',
                'docs/prds/spikes/m/dashboard-design/brief/fixtures', 'docs/prds/spikes/m/web-ui/fixtures')
EXCLUDED_CODE = (f'{LIB}/contract/generated/', f'{LIB}/fixtures/generate/')
BRANCHLESS = {f'{LIB}/contract/{path}' for path in
              ('broad-fixture.cli.ts', 'codegen.cli.ts', 'schema-index.cli.ts', 'ucs2length.ts')}
SKIP_SPEC = f'{LIB}/fixtures/load.spec.ts'
SKIP_TITLE = b"it('names the scenario or file when a frame is missing', () => {"
SKIP_BLOB = 'ac50647c0dcab6b56404eccc262e747919f62c0a'
SKIP_BEFORE = 'f4919ad5eecdd9b43154779c7bbdb6832bfa4a1f7e016a82dc24568c7fc500e7'
SKIP_AFTER = '6416074c86625c59bfe9b0ee9c50f826ae6a117bd959f669150e9919652d0692'
INVENTORY_SHA = 'd8a537959da29ff9ca9efa6b377c7db073a61dca06154b3e8fc1ced990b2b889'
REVIEWED_SOURCES_SHA = 'd65874caf022ea0a1593eb7ea04704521d3e2f76bad436f8424bbb8d4bf23ad3'
MAIN_SNAPSHOT = ('651ae33db758feafb19b68fd664350c4637f14718124230474fb9e75c83a6948',
                 '1f9deb36a29df6565263d29c84407a94518a030ba7d844fa939ea18fe5822022')
JS_SNAPSHOT = ('31d08cada87b20c9b4f36d1819746e1a0273382f96de1c598be182a2bfb069ab',
               'e904c51877a275f5b9d655034c2ba7c35a271eb75a979210d91dd128b39453bd')
JS_OVERLAY = {f'{LIB}/fixtures/generate/{name}.mjs' for name in ('commands', 'crew', 'negative')}
SOURCE_MODE = '100644'
SKIP_REPLACEMENT = b'it.skip' + SKIP_TITLE[2:]
SHA = re.compile(r'[0-9a-f]{40}', re.ASCII)
COMPONENT = re.compile(r'[A-Za-z0-9_@+-][A-Za-z0-9_.@+-]*', re.ASCII)
PACKAGE = re.compile(r'(?:@[a-z0-9_][a-z0-9_.-]*/)?[a-z0-9_][a-z0-9_.-]*', re.ASCII)
VERSION = re.compile(r'[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.-]+)?', re.ASCII)
SPEC_FILENAME = re.compile(r'\.spec(?:\.|$)', re.IGNORECASE | re.ASCII)
PRAGMA = re.compile(r'\b(?:v8|c8|istanbul)[ \t\r\n*]+ignore\b|\bnode[ \t]*:[ \t]*coverage\b', re.IGNORECASE | re.ASCII)
GIT_ENV = {'PATH': '/usr/bin:/bin', 'HOME': '/nonexistent', 'LANG': 'C', 'GIT_CONFIG_NOSYSTEM': '1',
           'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_NO_REPLACE_OBJECTS': '1', 'GIT_TERMINAL_PROMPT': '0'}
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
SOURCE_LIMIT = 2 * 1024**2
SOURCE_TOTAL = 12 * 1024**2
TARBALL_LIMIT = 16 * 1024**2
TARBALL_TOTAL = 64 * 1024**2
LCOV_LIMIT = 128 * 1024
MAX_NUMBER = 2**32 - 1
MAX_HITS = 2**63 - 1
FRAME = b'OC-TS-COVERAGE-LCOV v1 '


class ProofError(ValueError):
    """Missing, untrusted, or malformed proof input."""


def require(valid, reason):
    if not valid:
        raise ProofError(reason)


def items_unique(pairs):
    items = {}
    for key, value in pairs:
        require(key not in items, 'Duplicate proof JSON key')
        items[key] = value
    return items


def invalid_constant(_value):
    raise ProofError('Non-finite proof JSON value')


def read_json(raw):
    return json.loads(raw.decode('utf-8'), object_pairs_hook=items_unique, parse_constant=invalid_constant)


@contextmanager
def open_directory(path):
    """Open every directory component without following symlinks."""
    parts = Path(os.path.abspath(path)).parts
    with ExitStack() as stack:
        parent = None
        for part in parts:
            parent = os.open(part, DIR_FLAGS, dir_fd=parent)
            stack.callback(os.close, parent)
        yield parent


def read_file(directory, name, limit):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= limit,
                'Proof input is not a bounded single-link regular file')
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    require(len(data) == info.st_size <= limit and (info.st_mtime_ns, info.st_ctime_ns) ==
            (after.st_mtime_ns, after.st_ctime_ns), 'Proof input changed while being read')
    return data


def bytes_at(path, limit):
    with open_directory(path.parent) as directory:
        return read_file(directory, path.name, limit)


def write_file(path, data):
    with path.open('xb') as stream:
        stream.write(data)


def lock_data(root=ROOT):
    data = {name: bytes_at(root / HARNESS / name, 64 * 1024) for name in LOCK_PINS}
    require(all(sha256(data[name]).hexdigest() == pin for name, pin in LOCK_PINS.items()),
            'TypeScript package lock or manifest differs from the reviewed pin')
    return data


def package_pins(data):
    lock = read_json(data['package-lock.json'])
    manifest = read_json(data['package.json'])
    packages = lock['packages']
    require(lock['lockfileVersion'] == 3 and len(packages) == 111 and
            packages['']['devDependencies'] == manifest['devDependencies'], 'Unexpected npm lock structure')
    urls, chosen = set(), {}
    for path, record in packages.items():
        if not path:
            continue
        prefix, separator, name = path.rpartition('node_modules/')
        version, integrity = record['version'], record['integrity']
        require(separator and not prefix and PACKAGE.fullmatch(name) and VERSION.fullmatch(version) and
                'link' not in record, 'Unexpected npm package identity')
        url = f'{ORIGIN}/{name}/-/{name.rsplit("/", 1)[-1]}-{version}.tgz'
        require(record['resolved'] == url and url not in urls, 'Unexpected or duplicate npm tarball URL')
        urls.add(url)
        digest = b64decode(integrity.removeprefix('sha512-'), validate=True)
        require(len(digest) == 64 and integrity == 'sha512-' + b64encode(digest).decode('ascii'),
                'Unexpected npm tarball integrity')
        selected = all(key not in record or value in record[key]
                       for key, value in (('os', 'linux'), ('cpu', 'x64'), ('libc', 'musl')))
        if selected:
            chosen[url] = digest
    require(len(urls) == 110 and len(chosen) == len(set(chosen.values())) == 58,
            'Unexpected Linux x64 musl package coverage inventory')
    return dict(sorted(chosen.items()))


def pin_manifest(pins):
    return {url: 'sha512-' + b64encode(digest).decode('ascii') for url, digest in pins.items()}


def stage_tarballs(original, target, pins):
    names = {digest.hex() + '.tgz': digest for digest in pins.values()}
    target.mkdir(mode=0o700)
    with open_directory(original) as directory, os.scandir(directory) as entries:
        seen = set()
        for entry in entries:
            require(entry.name in names or entry.name == 'selected.json', 'Unexpected staged tarball name')
            seen.add(entry.name)
        require(seen - {'selected.json'} == names.keys(), 'Missing reviewed npm package tarball')
        if 'selected.json' in seen:
            selected = read_json(read_file(directory, 'selected.json', 16 * 1024))
            require(selected == pin_manifest(pins), 'Staged manifest differs from the reviewed pins')
        total = 0
        for name, digest in names.items():
            value = read_file(directory, name, min(TARBALL_LIMIT, TARBALL_TOTAL - total))
            require(value and sha512(value).digest() == digest, 'Staged tarball integrity mismatch')
            total += len(value)
            write_file(target / name, value)


def git(root, *args, limit):
    status, output, _ = capture(['/usr/bin/git', '--literal-pathspecs', '-c', 'core.hooksPath=/dev/null',
                                 '-c', 'core.fsmonitor=false', *args], cwd=root, env=GIT_ENV,
                                timeout=15, limit=limit)
    require(status == 0, 'Unable to read the selected Git tree')
    return output


def belongs(path, root):
    return path == root or path.startswith(root + '/')


def safe_source_path(path):
    components = path.split('/')
    return len(path) <= 512 and len(components) <= 16 and all(
        COMPONENT.fullmatch(part) and part not in {'node_modules', 'package.json', 'package-lock.json'} and
        not re.fullmatch(r'(?:[tj]sconfig.*\.json|.*\.config\..*)', part) for part in components
    )


def measured_path(path):
    return any(belongs(path, root) for root in CODE_ROOTS) and path.endswith('.ts') and not (
        path.endswith('.d.ts') or SPEC_FILENAME.search(PurePosixPath(path).name) or path.startswith(EXCLUDED_CODE))


def source_entries(root, revision):
    require(SHA.fullmatch(revision) and git(root, 'cat-file', '-t', revision, limit=128) == b'commit\n',
            'Coverage tree must be an exact full Git commit')
    listing = git(root, 'ls-tree', '-lrz', revision, '--', *SOURCE_ROOTS, limit=256 * 1024)
    entries = {}
    total = 0
    for item in listing.decode('ascii').split('\0')[:-1]:
        fields, path = item.split('\t', 1)
        mode, entry_type, blob, size = fields.split()
        require(mode == SOURCE_MODE and entry_type == 'blob' and SHA.fullmatch(blob) and safe_source_path(path)
                and any(belongs(path, prefix) for prefix in SOURCE_ROOTS) and path not in entries,
                'Unexpected path or mode in the reviewed TypeScript source roots')
        length = int(size)
        total += length
        require(0 <= length <= SOURCE_LIMIT and total <= SOURCE_TOTAL and len(entries) < 320,
                'TypeScript source staging exceeded a reviewed bound')
        entries[path] = blob, length
    require(all(any(belongs(path, prefix) for path in entries) for prefix in SOURCE_ROOTS),
            'A reviewed TypeScript source root is missing')
    return entries


def manifest_digest(identities):
    rows = [[path, SOURCE_MODE, size, digest] for path, (size, digest) in sorted(identities.items())]
    document = json.dumps({'files': rows, 'schema': 1}, sort_keys=True, ensure_ascii=True, separators=(',', ':'))
    return sha256((document + '\n').encode('ascii')).hexdigest()


def manifest_identities(rows):
    require(isinstance(rows, list), 'Reviewed TypeScript source manifest needs file rows')
    identities = {}
    previous = ''
    total = 0
    for row in rows:
        require(isinstance(row, list) and len(row) == 4, 'Malformed reviewed TypeScript source row')
        path, mode, size, digest = row
        require(isinstance(path, str) and path > previous and safe_source_path(path) and mode == SOURCE_MODE
                and any(belongs(path, root) for root in SOURCE_ROOTS), 'Invalid reviewed TypeScript source path or mode')
        require(type(size) is int and 0 <= size <= SOURCE_LIMIT and isinstance(digest, str)
                and re.fullmatch(r'[0-9a-f]{64}', digest), 'Invalid reviewed TypeScript source length or digest')
        total += size
        require(len(identities) < 320 and total <= SOURCE_TOTAL, 'Reviewed TypeScript source manifest exceeds its bounds')
        identities[path] = size, digest
        previous = path
    return identities


def reviewed_source_digests():
    raw = bytes_at(TOOLING / 'reviewed-sources.json', 64 * 1024)
    require(sha256(raw).hexdigest() == REVIEWED_SOURCES_SHA, 'Unexpected reviewed TypeScript source manifest')
    document = read_json(raw)
    require(isinstance(document, dict) and set(document) == {'schema', 'base', 'js_overlay'}
            and type(document['schema']) is int and document['schema'] == 1, 'Malformed reviewed source manifest')
    base = manifest_identities(document['base'])
    overlay = manifest_identities(document['js_overlay'])
    require(set(overlay) == JS_OVERLAY and all(path in base and base[path] != identity and path != SKIP_SPEC
            and not measured_path(path) for path, identity in overlay.items()), 'Unexpected reviewed JavaScript overlay')
    require(SKIP_SPEC in base and base[SKIP_SPEC][1] == SKIP_BEFORE, 'Unexpected reviewed declining preimage')
    decline_size = base[SKIP_SPEC][0] + len(SKIP_REPLACEMENT) - len(SKIP_TITLE)
    pairs = {}
    for (positive, decline), snapshot in ((MAIN_SNAPSHOT, base), (JS_SNAPSHOT, base | overlay)):
        require(manifest_digest(snapshot) == positive, 'Reviewed positive source manifest digest differs')
        declining_snapshot = snapshot | {SKIP_SPEC: (decline_size, SKIP_AFTER)}
        require(manifest_digest(declining_snapshot) == decline, 'Reviewed declining source manifest digest differs')
        pairs[positive] = decline
    return pairs


def admit_source(root, revision, inventory, declining):
    reviewed = reviewed_source_digests()
    entries = source_entries(root, revision)
    require({path for path in entries if measured_path(path)} == inventory.keys(),
            'The selected tree changes the reviewed TypeScript file inventory')
    require(sum(path.endswith('.spec.ts') and any(belongs(path, prefix) for prefix in CODE_ROOTS)
                for path in entries) == 26, 'Unexpected TypeScript specification inventory')
    contents = {}
    identities = {}
    for path, (blob, size) in entries.items():
        data = git(root, 'cat-file', 'blob', blob, limit=size + 1)
        require(len(data) == size, 'Git source length changed while staging')
        contents[path] = data
        identities[path] = size, sha256(data).hexdigest()
    positive = manifest_digest(identities)
    require(positive in reviewed, 'Selected Git tree does not match a reviewed TypeScript source snapshot')
    if declining:
        data = contents[SKIP_SPEC]
        require(entries[SKIP_SPEC][0] == SKIP_BLOB and identities[SKIP_SPEC][1] == SKIP_BEFORE
                and data.count(SKIP_TITLE) == 1, 'The reviewed TypeScript declining control no longer matches its source')
        data = data.replace(SKIP_TITLE, SKIP_REPLACEMENT)
        digest = sha256(data).hexdigest()
        require(digest == SKIP_AFTER, 'The declining control changed unexpected source bytes')
        contents[SKIP_SPEC] = data
        identities[SKIP_SPEC] = len(data), digest
        require(manifest_digest(identities) == reviewed[positive], 'Declining source does not match its reviewed snapshot')

    manifest = {}
    for path, (size, digest) in identities.items():
        lines = None
        if path in inventory:
            text = contents[path].decode('utf-8')
            require(not PRAGMA.search(text), 'Coverage-ignore directive in measured TypeScript')
            parts = re.split(r'\r\n|[\r\n\u2028\u2029]', text)
            lines = len(parts) - (parts[-1] == '')
        manifest[path] = {'sha256': digest, 'bytes': size, 'lines': lines}
    return contents, manifest


def stage_source(target, contents, manifest):
    target.mkdir(mode=0o700)
    for path, data in contents.items():
        destination = target / path
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        write_file(destination, data)
    verify_stage(target, manifest)


def verify_stage(root, manifest):
    directories = {part.as_posix() for path in manifest for part in PurePosixPath(path).parents}
    seen = set()
    for folder, subfolders, files in os.walk(root, followlinks=False):
        for name in subfolders:
            path = Path(folder) / name
            require(path.relative_to(root).as_posix() in directories and stat.S_ISDIR(path.lstat().st_mode),
                    'Unexpected directory in staged TypeScript tree')
        for name in files:
            path = Path(folder) / name
            key = path.relative_to(root).as_posix()
            require(key in manifest, 'Unexpected file in staged TypeScript tree')
            info = manifest[key]
            data = bytes_at(path, info['bytes'])
            require(len(data) == info['bytes'] and sha256(data).hexdigest() == info['sha256'],
                    'Staged TypeScript source identity changed')
            seen.add(key)
    require(seen == manifest.keys(), 'Staged TypeScript source inventory changed')


def native_inventory(tooling=TOOLING):
    data = bytes_at(tooling / 'native-inventory.json', LCOV_LIMIT)
    require(sha256(data).hexdigest() == INVENTORY_SHA, 'Unexpected reviewed TypeScript native inventory')
    records = read_json(data)
    return {path: (set(row['lines']), {tuple(key) for key in row['branches']}) for path, row in records.items()}


def decimal(raw, maximum=MAX_HITS):
    require(len(raw) <= 19 and re.fullmatch(r'(?:0|[1-9][0-9]*)', raw, re.ASCII), 'Malformed LCOV number')
    value = int(raw)
    require(value <= maximum, 'LCOV number exceeds the reviewed limit')
    return value


class Record:
    """Consume the pinned lcovonly field order for a single source."""

    def __init__(self, rows, index, source_lines):
        self.rows = rows
        self.index = index
        self.source_lines = source_lines

    def take(self, tag):
        require(self.has(tag), f'Missing or incorrectly ordered LCOV {tag} record')
        row = self.rows[self.index]
        self.index += 1
        return row[len(tag):]

    def has(self, tag):
        return self.index < len(self.rows) and self.rows[self.index].startswith(tag)

    def line(self, value):
        number = decimal(value, MAX_NUMBER)
        require(1 <= number <= self.source_lines, 'LCOV line is outside its exact source')
        return number

    def fields(self, tag, splitter):
        values = {}
        while self.has(tag):
            key, value = splitter(self.take(tag))
            require(key not in values, f'Duplicate native LCOV {tag} identity')
            values[key] = value
        return values

    def fn(self, raw, *, position):
        count, name = raw.split(',', 1)
        require(re.fullmatch(r'[A-Za-z0-9_$()]+', name, re.ASCII), 'Malformed LCOV function name')
        return name, self.line(count) if position else decimal(count)

    def da(self, raw):
        line, hits = raw.split(',')
        return self.line(line), decimal(hits)

    def brda(self, raw):
        line, block, branch, hits = raw.split(',')
        return (self.line(line), decimal(block, MAX_NUMBER), decimal(branch, MAX_NUMBER)), (
            0 if hits == '-' else decimal(hits))

    def parse(self):
        functions = self.fields('FN:', lambda raw: self.fn(raw, position=True))
        fn_found, fn_hit = (decimal(self.take(tag)) for tag in ('FNF:', 'FNH:'))
        hits = self.fields('FNDA:', lambda raw: self.fn(raw, position=False))
        require(functions and functions.keys() == hits.keys() and (fn_found, fn_hit) == totals(hits),
                'LCOV function summary differs from native records')
        native = self.fields('DA:', self.da)
        require(native and self.summary('LF:', 'LH:') == totals(native),
                'LCOV line summary differs from native records')
        branches = self.fields('BRDA:', self.brda)
        require(self.summary('BRF:', 'BRH:') == totals(branches), 'LCOV branch summary differs from native records')
        require(self.take('end_of_record') == '', 'Malformed LCOV record terminator')
        return native, branches

    def summary(self, found, hit):
        return decimal(self.take(found)), decimal(self.take(hit))


def totals(counters):
    return len(counters), sum(count > 0 for count in counters.values())


def coverage_rows(native, branches):
    grouped = defaultdict(list)
    for (line, _block, _branch), hits in branches.items():
        grouped[line].append(hits)
    result = []
    for line in sorted(native.keys() | grouped.keys()):
        count, covered = len(grouped[line]), sum(hits > 0 for hits in grouped[line])
        require(not covered or native.get(line, 1) > 0, 'LCOV has positive branch hits with an uncovered DA line')
        result.append((line, native.get(line, covered) > 0, count, covered))
    return result


def parse_lcov(raw, inventory, source_lines, *, declining=False):
    require(len(raw) <= LCOV_LIMIT and raw.endswith(b'\n') and raw.count(b'\n') <= 8192,
            'Coverage output exceeds native LCOV framing bounds')
    rows = raw.decode('ascii').split('\n')[:-1]
    require(all(row and len(row) <= 512 and row.isprintable() for row in rows), 'Malformed native LCOV row')
    results = {}
    index = 0
    for path, (native_keys, branch_keys) in sorted(inventory.items()):
        require(rows[index:index + 2] == ['TN:', 'SF:repo/' + path], 'Unexpected native LCOV source or file order')
        record = Record(rows, index + 2, source_lines[path])
        native, branches = record.parse()
        require(native.keys() == native_keys and branches.keys() == branch_keys and
                bool(branches) == (path not in BRANCHLESS), 'LCOV inventory differs from the reviewed native identity')
        if declining:
            expected_missing = {(49, 3, 0), (54, 4, 0)} if path == f'{LIB}/fixtures/load.ts' else set()
            require({key for key, hits in branches.items() if hits == 0} == expected_missing,
                    'The declining control did not miss its exact reviewed native branch keys')
        results[path] = coverage_rows(native, branches)
        index = record.index
    require(index == len(rows) and results, 'Unexpected content after native LCOV records')
    return results


def framed_report(status, out, err):
    require(status == 0 and not err and out.startswith(FRAME), 'Offline TypeScript execution or report framing failed')
    label, separator, raw = out.partition(b'\n')
    require(separator and len(raw) == decimal(label[len(FRAME):].decode('ascii'), LCOV_LIMIT),
            'Unexpected TypeScript coverage frame length')
    return raw


MEASURE = r'''
set -eu
umask 077
[ "$(id -u):$(id -g)" = 1000:1000 ]
[ ! -s /etc/resolv.conf ]
awk 'BEGIN {
         needed["/etc/resolv.conf"]; needed["/inputs"]; needed["/tarballs"]; needed["/work/repo"]
     }
     $5 ~ /^\/(var\/)?run\/secrets(\/|$)/ { bad=1 }
     $5 in needed {
         if ($6 == "ro" || $6 ~ /^ro,/) seen[$5]=1
         else bad=1
     }
     END {
         for (point in needed) if (!(point in seen)) bad=1
         exit bad
     }' /proc/self/mountinfo
[ -x /lib/ld-musl-x86_64.so.1 ]
node -e 'if (process.version !== "v24.22.3" || process.platform !== "linux" || process.arch !== "x64" || process.report.getReport().header.glibcVersionRuntime) process.exit(1)'
[ "$(npm --version)" = 11.19.1 ]
: > "$NPM_CONFIG_USERCONFIG"
: > "$NPM_CONFIG_GLOBALCONFIG"
cp /inputs/package.json /inputs/package-lock.json .
node /inputs/seed.cjs
npm ci --offline --ignore-scripts --no-audit --no-fund --cache=/cache/npm
chmod -R a-w /work/node_modules
[ "$(node_modules/@esbuild/linux-x64/bin/esbuild --version)" = 0.28.2 ]
node -e 'for (const [name, version] of [["@rolldown/binding-linux-x64-musl", "1.3.4"], ["lightningcss-linux-x64-musl", "1.33.0"]]) { if (require(`./node_modules/${name}/package.json`).version !== version || !Object.keys(require(`./node_modules/${name}`)).length) process.exit(1) }'
check_lock() {
    writable=$(find node_modules ! -type l -perm /222 -print -quit)
    [ -z "$writable" ]
    [ ! -e node_modules/.vite-temp ]
}
check_lock
cp /inputs/vitest.config.ts /inputs/tsconfig.json .
chmod a-w /work/package.json /work/package-lock.json /work/vitest.config.ts /work/tsconfig.json
node /inputs/guard.cjs
node /work/node_modules/vitest/vitest.mjs run --config /work/vitest.config.ts --configLoader native \
    --coverage --coverage.reporter=lcovonly --no-color
check_lock
'''

LOG_CAPTURE = r'''
set -eu
set -o pipefail
capture_measurement() {
    log=$1
    shift
    "$@" 2>&1 | head -c 8388609 > "$log"
    [ "$(wc -c <"$log")" -le 8388608 ]
}
'''

ENTRY = LOG_CAPTURE + r'''
capture_measurement /tmp/run.log env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/h TMPDIR=/tmp LC_ALL=C \
    NPM_CONFIG_USERCONFIG=/h/npm-user NPM_CONFIG_GLOBALCONFIG=/h/npm-global \
    /bin/sh -e /inputs/measure.sh
grep -Eq 'Test Files.*26 passed' /tmp/run.log
if [ "$1" = positive ]; then
    grep -Eq 'Tests.*1596 passed' /tmp/run.log
else
    grep -Eq 'Tests.*1595 passed.*1 skipped' /tmp/run.log
fi
report=/reports/vitest/lcov.info
[ ! -L /reports/vitest ]
[ ! -L "$report" ]
[ -f "$report" ]
[ "$(stat -c %h "$report")" = 1 ]
size=$(wc -c <"$report")
[ "$size" -gt 0 ]
[ "$size" -le 131072 ]
printf 'OC-TS-COVERAGE-LCOV v1 %s\n' "$size"
cat "$report"
'''


def stage_inputs(inputs, data, pins, manifest):
    inputs.mkdir(mode=0o700)
    for name, content in data.items():
        write_file(inputs / name, content)
    for name in ('seed.cjs', 'guard.cjs', 'vitest.config.ts', 'tsconfig.json'):
        write_file(inputs / name, bytes_at(TOOLING / name, 16 * 1024))
    write_file(inputs / 'selected.json', json.dumps(pin_manifest(pins), ensure_ascii=True).encode('ascii'))
    written = {path: entry['sha256'] for path, entry in manifest.items() if entry['lines'] is not None}
    write_file(inputs / 'measured.json', json.dumps(written, ensure_ascii=True).encode('ascii'))
    write_file(inputs / 'measure.sh', MEASURE.encode('ascii'))


def stage_archive(original, target):
    with open_directory(original.parent) as directory:
        fd = os.open(original.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
        with os.fdopen(fd, 'rb') as source, target.open('xb') as dest:
            info = os.fstat(source.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= 512 * 1024**2,
                    'Invalid local TypeScript image archive')
            remaining = info.st_size
            while remaining:
                chunk = source.read(min(remaining, 1024**2))
                require(chunk, 'Truncated local TypeScript image archive')
                dest.write(chunk)
                remaining -= len(chunk)
            after = os.fstat(source.fileno())
            require(not source.read(1) and (info.st_mtime_ns, info.st_ctime_ns) ==
                    (after.st_mtime_ns, after.st_ctime_ns), 'Local TypeScript image archive changed during staging')


def run_container(scratch, archive, inputs, tarballs, source, declining):
    from sonar_sandbox import private_store

    resolver = scratch / 'resolv.conf'
    write_file(resolver, b'')
    with private_store(scratch / 'store') as store:
        directories = (Path(store.env['HOME']) / '.config/containers', Path(store.env['XDG_CONFIG_HOME']) / 'containers')
        for directory in dict.fromkeys(directories):
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            (directory / 'mounts.conf').touch(mode=0o600, exist_ok=False)
        store.require('load', '--input', str(archive), timeout=90, limit=128 * 1024)
        inventory = store.require('images', '--quiet', '--no-trunc', timeout=20, limit=8192).decode('ascii').splitlines()
        require(inventory in ([IMAGE_ID], [f'sha256:{IMAGE_ID}']), 'Unexpected image in the private TypeScript store')
        inspection = read_json(store.require('image', 'inspect', IMAGE_ID, timeout=20, limit=128 * 1024))
        require(len(inspection) == 1 and inspection[0]['Id'] == IMAGE_ID and
                inspection[0]['Architecture'] == 'amd64' and inspection[0]['Os'] == 'linux',
                'Offline TypeScript image does not match the reviewed Linux amd64 pin')
        require(inspection[0]['RepoTags'] in (None, []), 'Unexpected repository tag in the private TypeScript store')
        args = ['--network=none', '--http-proxy=false', '--no-hosts', '--userns=keep-id:uid=1000,gid=1000',
                '--cpus=2', '--pids-limit=128', '--memory=2g', '--memory-swap=2g', '--workdir=/work']
        mounts = (('/work', '512m', 'exec'), ('/tmp', '256m', 'noexec'), ('/h', '128m', 'noexec'),
                  ('/cache', '128m', 'noexec'), ('/reports', '16m', 'noexec'), ('/dev/shm', '16m', 'noexec'))
        for path, size, exec_mode in mounts:
            args.append(f'--tmpfs={path}:rw,{exec_mode},nosuid,nodev,size={size},mode=0700,U')
        for original, mount in ((inputs, '/inputs'), (tarballs, '/tarballs'), (source, '/work/repo'),
                                (resolver, '/etc/resolv.conf')):
            args.append(f'--volume={original}:{mount}:ro,Z')
        entry = ['-ec', ENTRY, 'ts-coverage', 'decline' if declining else 'positive']
        return framed_report(*store.run(IMAGE_ID, args, entry, timeout=300, limit=256 * 1024, user='1000:1000'))


def measure(revision, tarballs, image_archive, declining):
    inventory = native_inventory()
    data = lock_data()
    pins = package_pins(data)
    contents, manifest = admit_source(ROOT, revision, inventory, declining)
    with tempfile.TemporaryDirectory(prefix='oc-ts-coverage-', dir='/var/tmp') as temp:
        scratch = Path(temp)
        source = scratch / 'source'
        stage_source(source, contents, manifest)
        stage_inputs(scratch / 'inputs', data, pins, manifest)
        stage_tarballs(tarballs, scratch / 'tarballs', pins)
        archive = scratch / 'image.tar'
        stage_archive(image_archive, archive)
        raw = run_container(scratch, archive, scratch / 'inputs', scratch / 'tarballs', source, declining)
        verify_stage(source, manifest)
        bounds = {path: manifest[path]['lines'] for path in inventory}
        return parse_lcov(raw, inventory, bounds, declining=declining)


def summarize(reports, declining):
    rows = [row for report in reports.values() for row in report]
    missed_lines = {(path, line) for path, report in reports.items() for line, hit, _, _ in report if not hit}
    missed_branches = {(path, line): count - covered for path, report in reports.items()
                       for line, _, count, covered in report if count != covered}
    counts = len(rows), sum(row[2] for row in rows)
    require(counts == (2139, 1725), 'Unexpected normalized TypeScript coverage denominator')
    if declining:
        target = f'{LIB}/fixtures/load.ts'
        require(missed_lines == {(target, 50), (target, 55)} and
                missed_branches == {(target, 49): 1, (target, 54): 1},
                'The declining control did not produce its reviewed coverage changes')
    print(f'TypeScript: {len(reports)} files, {counts[0] - len(missed_lines)}/{counts[0]} lines, '
          f'{counts[1] - sum(missed_branches.values())}/{counts[1]} branches')
    return 3 if missed_lines or missed_branches else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tree', required=True, help='full Git commit matching a reviewed source snapshot')
    parser.add_argument('--tarballs', required=True, type=Path, help='canonical directory of the 58 verified tarballs')
    parser.add_argument('--image-archive', required=True, type=Path,
                        help=f'canonical path to a locally verified archive for {IMAGE_LEAF}')
    parser.add_argument('--declining-control', action='store_true')
    options = parser.parse_args(argv)
    try:
        require(os.environ.get('OC_TEST_NO_PODMAN') != '1', 'Real Podman is required for TypeScript coverage')
        return summarize(measure(options.tree, options.tarballs, options.image_archive, options.declining_control),
                         options.declining_control)
    except (KeyError, OSError, TypeError, ValueError, PublishError) as failure:
        print(f'TypeScript coverage proof refused: {failure}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
