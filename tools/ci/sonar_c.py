"""Collect and validate the fixed native C coverage source."""

from hashlib import sha256
import json

from sonar_exec import PublishError


SOURCE = 'oc_claude/native_namespace.c'
HEADER = b'OC-C-NATIVE-ROWS-V1\n'
LIMIT = 64 * 1024
SOURCE_LIMIT = 2_000_000
DRIVER = 'tests/coverage/c_native_namespace.py'
MODEL = 'tests/coverage/native_namespace_model.c'
ASSETS = (
    (DRIVER, 'c2513e714feef4f6913ad381b684d85c5a9d082bd2055cdd6f289b9b13d8c8de'),
    (MODEL, 'ec2b28f3293091a8652333620f72910e59f244bcf31ab0243a3df268ba29cd76'),
)
REPOSITORY = 'docker.io/library/python'
INDEX = 'sha256:5f0cc9bc924d72614831d2b1575de5d7c4114609a0d42ca60dfc2f0abca10dd6'
LEAF = 'sha256:5e965ab0300c6aed2ba5f7446df50334c6895177533418954f4ab5f72cefb9a7'
CONFIG = '238b27dd9ffcc8b9af6654ed3bb07b6dd304c619416b8429eb43de50306c2cd8'
IMAGE = f'{REPOSITORY}:3.12-bookworm@{INDEX}'
PINS = (IMAGE, LEAF, CONFIG, 'gcc/gcov 12.2.0', 'C-NATIVE-ROWS-V1')
PATHS = (SOURCE,)


def _fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise PublishError('C coverage frame has a duplicate field')
    return fields


def _frame_rows(output):
    if (not isinstance(output, bytes) or len(output) > LIMIT
            or not output.startswith(HEADER) or not output.endswith(b'\n')):
        raise PublishError('C coverage frame has invalid framing or size')
    raw = output[len(HEADER):-1]
    if b'\n' in raw or b'\r' in raw:
        raise PublishError('C coverage frame must contain one JSON line')
    try:
        record = json.loads(raw.decode('ascii'), object_pairs_hook=_fields)
    except (ValueError, RecursionError) as error:
        raise PublishError('C coverage frame has invalid JSON') from error
    if type(record) is not dict or set(record) != {'source', 'rows'} or record['source'] != SOURCE:
        raise PublishError('C coverage frame has the wrong source or fields')
    rows = record['rows']
    if type(rows) is not list or not rows:
        raise PublishError('C coverage frame has no line rows')
    return rows


def _line_counts(row, previous, source_lines):
    if type(row) is not list or len(row) != 4:
        raise PublishError('C coverage frame has an invalid line row')
    number, hit, branches, covered = row
    if type(number) is not int or not previous < number <= source_lines or type(hit) is not bool:
        raise PublishError('C coverage frame has invalid or duplicate line data')
    if type(branches) is not int or type(covered) is not int or not 0 <= covered <= branches <= 255:
        raise PublishError('C coverage frame has invalid branch data')
    if covered and not hit:
        raise PublishError('C coverage frame has inconsistent branch hits')
    return number, branches


def read_rows(status, output, source_lines):
    """Accept complete or partial measured rows after a successful collector exit."""
    if type(status) is not int or status != 0:
        raise PublishError('C coverage collector failed')
    rows = _frame_rows(output)
    previous = outcomes = 0
    for row in rows:
        previous, branches = _line_counts(row, previous, source_lines)
        outcomes += branches
    if not outcomes:
        raise PublishError('C coverage frame has no branch outcomes')
    return {SOURCE: rows}


def verify_image(store):
    fields = store.require('image', 'inspect', '--format',
                           '{{.Id}}|{{.Digest}}|{{.Architecture}}|{{.Os}}|{{json .RepoDigests}}',
                           IMAGE, timeout=20, limit=4096, label='inspect_c')
    try:
        config, digest, architecture, system, aliases = fields.decode('ascii').rstrip('\n').split('|', 4)
        names = json.loads(aliases)
    except (ValueError, RecursionError) as error:
        raise PublishError('Invalid coverage image identity') from error
    index_reference = f'{REPOSITORY}@{INDEX}'
    leaf_reference = f'{REPOSITORY}@{LEAF}'
    aliases = ([index_reference], [index_reference, leaf_reference], [leaf_reference, index_reference])
    if (config != CONFIG or architecture != 'amd64' or system != 'linux' or digest not in (INDEX, LEAF)
            or names not in aliases or (digest == LEAF and leaf_reference not in names)):
        raise PublishError('Unexpected Bookworm coverage image identity')


def measure(store, read_source, read_asset, stage):
    """Reuse the verified Python store and mount only the captured proof inputs."""
    source = read_source(SOURCE, SOURCE_LIMIT)
    if type(source) is not bytes or not 0 < len(source) <= SOURCE_LIMIT:
        raise PublishError('Invalid native C coverage source')
    data = {'target/' + SOURCE: source}
    for path, expected in ASSETS:
        value = read_asset(path)
        if type(value) is not bytes or not 0 < len(value) <= LIMIT or sha256(value).hexdigest() != expected:
            raise PublishError('Invalid reviewed native C coverage asset')
        name = 'tooling/c_native_namespace.py' if path == DRIVER else 'target/' + MODEL
        data[name] = value
    try:
        verify_image(store)
        with stage(data) as inputs:
            options = [
                '--network=none', '--http-proxy=false', '--cpus=1', '--memory=256m', '--pids-limit=32',
                '--userns=keep-id:uid=1000,gid=1000',
                '--tmpfs=/build:rw,exec,nosuid,nodev,size=32m,mode=0700,U',
                '--tmpfs=/proof-home:rw,noexec,nosuid,nodev,size=16m,mode=0700,U',
                '--volume', f'{inputs}:/inputs:ro,Z', '--env=HOME=/proof-home',
            ]
            entry = ['-ec', 'exec /usr/local/bin/python -IB /inputs/tooling/c_native_namespace.py --export-rows']
            status, output, _ = store.run(IMAGE, options, entry, timeout=75, limit=LIMIT, user='1000:1000',
                                          label='run_c')
        return read_rows(status, output, len(source.splitlines()))
    except OSError as error:
        raise PublishError('Native C coverage input custody or execution failed') from error
