"""Replay a compiler-verified Go coverage denominator for the archived TLS client."""

from contextlib import ExitStack
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
from tempfile import TemporaryDirectory

from core_coverage import open_directory
from sonar_exec import PublishError


SOURCE = 'docs/prds/spikes/e1/clients/go_tls.go'
SOURCE_LEAF = 'go_tls.go'
RESOLV_LEAF = 'resolv.conf'
FIXTURE = 'tests/go-tls-coverage/go_tls_test.go'
FIXTURE_LEAF = 'go_tls_test.go'
FIXTURE_SHA256 = 'ec0df94d078e3e4748c203c9f19f468f6ba11bd9e9dfec80e39e7b133c9097d4'
GO_VERSION = 'go1.27.4'
IMAGE_DIGEST = 'sha256:e65b9442d27a8cbb2fde9128832d75154664528d8ab6b5b6e951800d613cc12a'
IMAGE = f'docker.io/library/golang:1.27.4@{IMAGE_DIGEST}'
IMAGE_CONFIG = '7bbeef4f5aa5dc3193e87e61e6c27d2b13b8dc589fc9ff97958a4c5a0e429edb'
IMAGE_INSPECT = f'{IMAGE_DIGEST}|{IMAGE_CONFIG}|2026-11-24 06:15:21.879895269 +0000 UTC|amd64|linux'
MODULE = b'module coverage.invalid/oc-sandbox\n\ngo 1.27.0\n'
HEADER = b'OC-GO-COVERPROFILE 1\nmode: set\n'
PINS = (IMAGE, IMAGE_CONFIG, GO_VERSION, 'OC-GO-COVERPROFILE 1')
ASSETS = ((FIXTURE, FIXTURE_SHA256),)
SOURCE_LIMIT = 4096
FIXTURE_LIMIT = 32_768
PROFILE_LIMIT = 4096
BLOCK_LIMIT = 64
STATEMENT_LIMIT = 512
PULL_TIMEOUT = 360
INSPECT_TIMEOUT = 30
RUN_TIMEOUT = 130
FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC

ROW = re.compile(
    rb'coverage\.invalid/oc-sandbox/go_tls\.go:'
    rb'([1-9][0-9]{0,2})\.([1-9][0-9]{0,2}),'
    rb'([1-9][0-9]{0,2})\.([1-9][0-9]{0,2}) ([1-9][0-9]{0,2}) ([01])'
)
COMMENTS_AND_LITERALS = re.compile(
    rb"(?P<comment>//[^\n]*|/\*[\s\S]*?\*/)|"
    rb'"(?:\\[^\n]|[^"\\\n])*"|'
    rb"'(?:\\[^\n]|[^'\\\n])*'|"
    rb"`[^`]*`"
)
COMMENT_BYTE = re.compile(rb'[^\n]')
IGNORABLE = b' \t{}'
WORK_TMP = '/go-coverage-tmp'
ENVIRONMENT = {
    'GOTOOLCHAIN': 'local',
    'GOPROXY': 'off',
    'GOSUMDB': 'off',
    'GOWORK': 'off',
    'GOENV': 'off',
    'CGO_ENABLED': '0',
    'GOMAXPROCS': '2',
    'HOME': '/home/proof',
    'TMPDIR': WORK_TMP,
    'GOCACHE': f'{WORK_TMP}/go-build',
    'GOMODCACHE': f'{WORK_TMP}/go-mod',
    'GOPATH': f'{WORK_TMP}/go-path',
    'OC_GO_TLS_COVERAGE': 'isolated',
}
RUN = r'''
test "$(uname -m)" = x86_64
test "$(id -u)" != 0
test "$(id -g)" != 0
awk '
    $5 == "/run/secrets" || index($5, "/run/secrets/") == 1 ||
    $5 == "/var/run/secrets" || index($5, "/var/run/secrets/") == 1 {
        print "Unexpected inherited secret mount" > "/dev/stderr"
        exit 1
    }
' /proc/self/mountinfo
test "$(go version)" = 'go version go1.27.4 linux/amd64'
test "$(go list -m -mod=readonly)" = coverage.invalid/oc-sandbox
go test -mod=readonly -p=2 -parallel=1 -timeout=30s -count=1 \
    -covermode=set -coverprofile="$TMPDIR/coverage.out" -run "$1" >"$TMPDIR/test.log" 2>&1 || {
    cat "$TMPDIR/test.log" >&2
    exit 1
}
printf 'OC-GO-COVERPROFILE 1\n'
cat "$TMPDIR/coverage.out"
'''


def source_lines(source):
    """Use the compiler's byte columns and the renderer's LF line identity."""
    if len(source) > SOURCE_LIMIT:
        raise PublishError('Go coverage source exceeds the byte limit')
    if not source.endswith(b'\n') or b'\r' in source or b'\0' in source:
        raise PublishError('Go coverage source must be nonempty UTF-8 with LF line endings')
    try:
        source.decode('utf-8')
    except UnicodeDecodeError as error:
        raise PublishError('Go coverage source is not UTF-8') from error
    return source.split(b'\n')[:-1]


def parse_profile(output, lines):
    """Read the single native filename and validate the full weighted block inventory."""
    if (type(output) is not bytes or len(output) > PROFILE_LIMIT
            or not output.startswith(HEADER) or not output.endswith(b'\n')):
        raise PublishError('Invalid Go coverage framing')
    records = output[len(HEADER):-1].split(b'\n')
    if len(records) > BLOCK_LIMIT:
        raise PublishError('Too many Go coverage blocks')
    profile = {}
    for record in records:
        match = ROW.fullmatch(record)
        if match is None:
            raise PublishError('Malformed Go coverage record')
        first, start, last, end, statements, hit = map(int, match.groups())
        if not (first <= last <= len(lines)
                and start <= len(lines[first - 1]) + 1 and end <= len(lines[last - 1]) + 1
                and (first, start) < (last, end)):
            raise PublishError('Out-of-range Go coverage interval')
        interval = (first, start, last, end)
        if interval in profile:
            raise PublishError('Duplicate Go coverage block')
        profile[interval] = (statements, hit)
    blocks = sorted(profile)
    if any(left[2:] > right[:2] for left, right in zip(blocks, blocks[1:])):
        raise PublishError('Overlapping Go coverage blocks')
    if sum(statements for statements, _ in profile.values()) > STATEMENT_LIMIT:
        raise PublishError('Too many Go coverage statements')
    return profile


def line_bounds(interval, number, line_length):
    first, start, last, end = interval
    low = start - 1 if number == first else 0
    high = end - 1 if number == last else line_length
    return low, high


def project(lines, profile, code_lines):
    """Project half-open byte intervals, requiring all eligible blocks to hit each line."""
    covered = {}
    for interval, (_, hit) in profile.items():
        first, _, last, _ = interval
        for number in range(first, last + 1):
            line = lines[number - 1]
            low, high = line_bounds(interval, number, len(line))
            if not line[low:high].strip(IGNORABLE):
                continue
            if not code_lines[number - 1][low:high].strip(IGNORABLE):
                raise PublishError('Go coverage intersects a comment-only fragment')
            covered[number] = covered.get(number, True) and bool(hit)
    if not covered:
        raise PublishError('Go coverage has no eligible lines')
    return [(number, hit, 0, 0) for number, hit in sorted(covered.items())]


def compiler_inventory(output, lines):
    inventory = parse_profile(output, lines)
    if any(hit for _, hit in inventory.values()):
        raise PublishError('Go coverage compiler inventory contains a hit')
    return inventory


def measured_rows(source, lines, inventory, output):
    measured = parse_profile(output, lines)
    weights = {interval: statements for interval, (statements, _) in inventory.items()}
    if weights != {interval: statements for interval, (statements, _) in measured.items()}:
        raise PublishError('Go coverage does not match compiler inventory')
    # Mask comments without shifting byte columns. Quoted and raw string
    # tokens shield comment-like characters inside valid Go literals.
    code = bytearray(source)
    for token in COMMENTS_AND_LITERALS.finditer(source):
        if token['comment'] is not None:
            start, end = token.span()
            code[start:end] = COMMENT_BYTE.sub(b' ', token[0])
    return project(lines, measured, bytes(code).split(b'\n')[:-1])


def native_rows(source, inventory_output, measured_output):
    lines = source_lines(source)
    return measured_rows(source, lines, compiler_inventory(inventory_output, lines), measured_output)


def file_identity(info):
    return (info.st_mode, info.st_uid, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def read_regular(directory, name, limit):
    """Capture one stable, single-link leaf under a held directory."""
    descriptor = os.open(name, FILE_FLAGS, dir_fd=directory)
    with os.fdopen(descriptor, 'rb') as stream:
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or stat.S_IMODE(before.st_mode) != 0o600
                or before.st_uid != os.getuid() or before.st_nlink != 1 or before.st_size > limit):
            raise PublishError('Invalid or oversized Go coverage input')
        data = stream.read(limit + 1)
        after = os.fstat(descriptor)
        named = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if (len(data) != before.st_size or not os.path.samestat(before, after)
                or not os.path.samestat(before, named)
                or not file_identity(before) == file_identity(after) == file_identity(named)):
            raise PublishError('Go coverage input changed while reading')
    return data


def stage_input(directory, name, data):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    with os.fdopen(os.open(name, flags, 0o600, dir_fd=directory), 'wb') as stream:
        stream.write(data)


def check_directory(descriptor, named):
    held = os.fstat(descriptor)
    if not os.path.samestat(held, named):
        raise PublishError('Go coverage stage directory changed')
    if (stat.S_IMODE(held.st_mode) != 0o700 or held.st_uid != os.getuid()
            or held.st_mode != named.st_mode or held.st_uid != named.st_uid):
        raise PublishError('Go coverage stage directory mode or owner differs')


def directory_entries(directory):
    # Open a fresh description so enumeration sees entries added to the held
    # directory after it was opened, including on Btrfs.
    probe = open_directory('.', directory, 'Go coverage census')
    try:
        check_directory(directory, os.fstat(probe))
        entries = set(os.listdir(probe))
        check_directory(directory, os.fstat(probe))
        return entries
    finally:
        os.close(probe)


def check_inputs(scratch, parent, directory, inputs):
    check_directory(parent, os.stat(scratch, follow_symlinks=False))
    check_directory(directory, os.stat('src', dir_fd=parent, follow_symlinks=False))
    if directory_entries(parent) != {'src', RESOLV_LEAF}:
        raise PublishError('Go coverage scratch inventory differs')
    read_regular(parent, RESOLV_LEAF, 0)
    if directory_entries(directory) != inputs.keys():
        raise PublishError('Go coverage stage file inventory differs')
    for name, expected in inputs.items():
        if read_regular(directory, name, len(expected)) != expected:
            raise PublishError('Go coverage stage bytes differ')


def run_profiles(store, scratch, parent, stage, inputs, user):
    source = inputs[SOURCE_LEAF]
    lines = source_lines(source)
    check_inputs(scratch, parent, stage, inputs)
    store.check_pins()
    store.require('pull', '--quiet', '--platform=linux/amd64', f'--authfile={store.root}/auth.json',
                  IMAGE, timeout=PULL_TIMEOUT, limit=131_072, label='pull_go')
    store.check_pins()
    actual = store.require('image', 'inspect', IMAGE, '--format',
                           '{{.Digest}}|{{.Id}}|{{.Created}}|{{.Architecture}}|{{.Os}}',
                           timeout=INSPECT_TIMEOUT, limit=4096, label='inspect_go')
    if actual != (IMAGE_INSPECT + '\n').encode('ascii'):
        raise PublishError('Unexpected Go coverage image identity')
    options = [
        '--network=none', '--no-hosts', '--http-proxy=false', '--userns=keep-id',
        '--cpus=2', '--pids-limit=256', '--memory=2g', '--timeout=120',
        '--tmpfs=/w:rw,nosuid,nodev,noexec,size=1m,mode=0700,U',
        '--tmpfs=/home/proof:rw,nosuid,nodev,noexec,size=16m,mode=0700,U',
        f'--tmpfs={WORK_TMP}:rw,nosuid,nodev,size=1g,mode=0700,U',
        '--workdir=/src', '-v', f'{scratch / "src"}:/src:ro,Z',
        '-v', f'{scratch / RESOLV_LEAF}:/etc/resolv.conf:ro,Z',
        *(f'--env={key}={value}' for key, value in ENVIRONMENT.items()),
    ]

    def run_slot(pattern):
        check_inputs(scratch, parent, stage, inputs)
        store.check_pins()
        status, stdout, _ = store.run(IMAGE, options, ('-ec', RUN, 'go-coverage', pattern),
                                      timeout=RUN_TIMEOUT, limit=32_768, user=user, label='run_go')
        if status:
            raise PublishError(f'Go coverage test slot failed (exit {status})')
        return stdout

    inventory = compiler_inventory(run_slot('^$'), lines)
    output = run_slot('^TestBoth$')
    check_inputs(scratch, parent, stage, inputs)
    store.check_pins()
    return measured_rows(source, lines, inventory, output)


def measure(store, read_source, read_asset):
    """Measure captured bytes in the coordinator's prepared, pin-checked Go child."""
    if store.root.name != 'measure-go-store':
        raise PublishError('Go coverage requires the dedicated measurement store')
    uid, gid = os.getuid(), os.getgid()
    if not uid or not gid:
        raise PublishError('Go coverage requires non-root user and group')
    fixture = read_asset(FIXTURE)
    if (type(fixture) is not bytes or not 0 < len(fixture) <= FIXTURE_LIMIT
            or sha256(fixture).hexdigest() != FIXTURE_SHA256):
        raise PublishError('Go coverage companion differs from its reviewed asset')
    try:
        data = read_source(SOURCE, SOURCE_LIMIT)
        if type(data) is not bytes or not 0 < len(data) <= SOURCE_LIMIT:
            raise PublishError('Go coverage source reader returned invalid or oversized bytes')
        with ExitStack() as held, TemporaryDirectory(prefix='go-inputs-', dir=store.root.parent) as private:
            scratch = Path(private)
            parent = open_directory(scratch, None, 'Go coverage scratch')
            held.callback(os.close, parent)
            os.mkdir('src', mode=0o700, dir_fd=parent)
            stage = open_directory('src', parent, 'Go coverage stage')
            held.callback(os.close, stage)
            stage_input(parent, RESOLV_LEAF, b'')
            inputs = {'go.mod': MODULE, SOURCE_LEAF: data, FIXTURE_LEAF: fixture}
            for name, payload in inputs.items():
                stage_input(stage, name, payload)
            rows = run_profiles(store, scratch, parent, stage, inputs, f'{uid}:{gid}')
            return {SOURCE: rows}
    except (OSError, ValueError) as error:
        raise PublishError('Go coverage input custody or execution is invalid') from error
