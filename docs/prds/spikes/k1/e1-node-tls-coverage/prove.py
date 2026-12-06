#!/usr/bin/env python3
"""Replay the archived E1 Node TLS proof in four private offline containers."""

import base64
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import dataclass
import fcntl
from hashlib import file_digest, sha256
import json
import math
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time


SUFFIX = Path('docs/prds/spikes/k1/e1-node-tls-coverage/prove.py')
GIT = '/usr/bin/git'
ENGINE = '/usr/bin/podman'
SESSION_ROOT = Path('/run/user')
PINNED_RUNTIME = 'f2daf6fdcabe2bb07cee290311ecec8c1d788613'
ARCHIVE_NAME = 'exact-node.oci.tar'
EVIDENCE_NAME = 'e1-node-tls-evidence'
ARCHIVE_SIZE = 62_556_160
ARCHIVE_LIMIT = 256 * 1024 * 1024
ARCHIVE_HASH = '21b6cdbbc41a526cc7ea975390435819cb177b94b2b551c74083cea9e1670211'
LOAD_SPOOL_BUDGET = ARCHIVE_SIZE + 16 * 1024 * 1024
MANIFEST = 'sha256:d8d97e479cdc64f052f81f129362168717c59783ade8dcc1abd22e1cca8dbd7c'
CONFIG = 'sha256:b791832e17c3a8a5897bdb5087381ffbc07b77bc634d204bf603b5f63c1ffe57'
OCI_TYPE = 'application/vnd.oci.image.'
LINUX_AMD64 = ('linux', 'amd64')
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
NEW_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
INPUT_LIMIT = 32 * 1024
OUTPUT_LIMIT = 4 * 1024 * 1024
PROFILE_LIMIT = 1024 * 1024
GIT_TIMEOUT = 15
COMMAND_TIMEOUT = 30
LOAD_TIMEOUT = 90
INSPECT_TIMEOUT = 25
SLOT_TIMEOUT = 45
PATH_ENV = '/usr/bin:/bin'
DECLINE = 'decline'
BEHAVIOR = 'behavior'
DIGEST_KEY = 'digest'
LAYERS = 'layers'
VM_FUNCTION = 'functionName'
VM_FUNCTIONS = 'functions'
REV_PARSE = 'rev-parse'
VM_BLOCK = 'isBlockCoverage'
VM_START = 'startOffset'
VM_END = 'endOffset'
VM_TIMESTAMP = 'timestamp'
QUIET = '--quiet'
NO_PODMAN = 'OC_TEST_NO_PODMAN'
ROOTFS = 'RootFS'
INSPECT_LAYERS = 'Layers'

E1 = 'docs/prds/spikes/e1'
CLI = f'{E1}/clients/node_tls.mjs'
HELPER = f'{E1}/clients/node_tls_probe.mjs'
REGRESSION = f'{E1}/node-tls-regression.mjs'
MATRIX_SPEC = f'{E1}/node-tls-regression-matrix.test.mjs'
SUPPLEMENT = 'tests/e1-node-tls-coverage/coverage.test.mjs'
PACKER = 'pack.mjs'
SOURCE_STAGE = '/work/repo'
TRUSTED_STAGE = '/trusted'
ARCHIVED = {
    CLI: ('f7e277deb39ee9755b3954ffd747335bf95356dc', 'da7a36a3a0a6bba9f1129e08ac693985538c7c2375321f159f96c4bd4ca193aa', 203),
    HELPER: ('eb675ebb18e7b848bab2f75f2094b06074425304', '35008110f8167a5d5c07078f60145e5376d98f2a19fdb30ae83071e074be3890', 1875),
    REGRESSION: ('bdd1089f16b2b6c7667fa1fde3b3abf8773cd5b1', '2d685a93eaf9f742a3031db106fbec217dccb813fca37af490ea3b5e3b948679', 2823),
}
HISTORICAL = {
    'sonar_sandbox.py': ('96d9a5dc6dfe6447e5d612aabd89193cd45cc908', '307d06bf07b2848cf6202fcde3e70254c2a8bf8c58e9781583a27c1e6c73db0b', 16370),
    'sonar_coverage.py': ('7c0e619a8f6189566d6831c3b833669b5a530e25', '17042ec53a1578a62fc597ccf9d69ae7780e7649c21545ddaf3532d9d119e906', 6152),
    'sonar_exec.py': ('5a578dba82f7bf18957aa5dcabb24512a15b490f', '1e5c9bb017aeb8b6aa90ad2edb363c896ae93ebd79ac0ee9cde1837d411d0561', 2313),
    'sonar_state.py': ('d4240547e0c14005b0e6ab69f5dc80c7803b4565', '33f8758f5de81dad12e96b6886c79e15d905d5b779c4680e18dc7095a3e6e418', 3390),
}
FIXED_ASSETS = {
    'coverage.test.mjs': 'f6aff12f86b0e83bd76b712853d523700fdc51db1f28b0b2f8decb9575b8d6e8',
    PACKER: '42d0c7501e5bfbfe9e8248e02c15ae306718ecc3be562f63511510fdf7945831',
}
MATRIX_SPEC_HASH = '4a3396fef3eacf7beb9cdfb87602fa21124664b580b8560e1207a691787600b8'
COMBO = b'other\tunused\t0\tfixture.invalid\tip\n'
COMBO_HASH = '46a782d09d6ba04561f41f6d3992bed6a20048851842a958bf84e3c440ecf50d'
FULL_MATRIX = b'D\tdns-row\t0\tfixture.invalid\tdns\nD\tip-row\t0\tfixture.invalid\tip\n'
DECLINE_MATRIX = b'D\tdns-row\t0\tfixture.invalid\tip\nD\tip-row\t0\tfixture.invalid\tip\n'
MATRICES = {
    'full': (FULL_MATRIX, 62, '0299f0945c1025bbe1513d444b089f2c381a6806a9ceaba9fe394314653bf80f'),
    DECLINE: (DECLINE_MATRIX, 61, 'be69c4e6c6881cc83e2dccd191b832b19af3aaac7dfe36277c8ee54adff2eb7e'),
}
LCOV_HASHES = {
    'full': 'f1d29ad705f8e0043bb670fab415f2632c69a4f141fa479d39eb5af86e5d9b30',
    DECLINE: 'ae056dcba6807224189d3299ce889e2d80ebd50d20f26f1396cfab58e7c97b68',
}
SOURCE_SLOTS = {
    'cli': (CLI, HELPER),
    BEHAVIOR: (HELPER, REGRESSION),
    'full': (CLI, HELPER, MATRIX_SPEC, SUPPLEMENT),
    DECLINE: (CLI, HELPER, MATRIX_SPEC, SUPPLEMENT),
}


class Refusal(RuntimeError):
    """The local inputs or proof did not satisfy the reviewed contract."""


def require(condition, message):
    if not condition:
        raise Refusal(message)


def digest(data):
    return sha256(data).hexdigest()


def early_guard(argv):
    require(os.environ.get(NO_PODMAN) != '1', 'The E1 proof requires real local Podman')
    require(all(identity() != 0 for identity in (os.getuid, os.geteuid, os.getgid, os.getegid)),
            'Run the E1 proof with nonzero real and effective UID and GID')
    require(not argv, 'The E1 proof takes no arguments')


def check_engine():
    require(Path(ENGINE).is_file() and os.access(ENGINE, os.X_OK), 'Local Podman is missing at /usr/bin/podman')


def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


@dataclass(frozen=True)
class Directory:
    path: Path
    fd: int

    def check(self):
        current = os.fstat(self.fd)
        require(stat.S_ISDIR(current.st_mode) and current.st_uid == os.getuid()
                and stat.S_IMODE(current.st_mode) == 0o700, 'Expected an owner-private mode-0700 directory')
        require(os.path.samestat(current, self.path.lstat()), 'Private directory identity changed')

    @contextmanager
    def child(self, name):
        self.check()
        os.mkdir(name, mode=0o700, dir_fd=self.fd)
        with opened_child(self, name) as child:
            yield child

    def write(self, name, data):
        self.check()
        with os.fdopen(os.open(name, NEW_FLAGS, 0o600, dir_fd=self.fd), 'wb') as stream:
            stream.write(data)
        require(read_named(self.fd, name, len(data)) == data, 'Private output changed during read-back')
        self.check()


@contextmanager
def private_cwd():
    fd = os.open('.', DIR_FLAGS)
    try:
        path = Path.cwd()
        require(path == path.resolve(strict=True), 'Working directory is not canonical')
        require(not any(character in os.fspath(path) for character in ':\r\n'),
                'Working directory cannot be expressed as a local bind path')
        directory = Directory(path, fd)
        directory.check()
        yield directory
    finally:
        os.close(fd)


@contextmanager
def opened_child(parent, name):
    parent.check()
    fd = os.open(name, DIR_FLAGS, dir_fd=parent.fd)
    try:
        directory = Directory(parent.path / name, fd)
        directory.check()
        require(os.path.samestat(os.fstat(fd), os.stat(name, dir_fd=parent.fd, follow_symlinks=False)),
                'Private child name no longer refers to its directory')
        yield directory
    finally:
        os.close(fd)


@contextmanager
def named_input(directory_fd, name, limit):
    with os.fdopen(os.open(name, READ_FLAGS, dir_fd=directory_fd), 'rb') as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
                and before.st_nlink == 1 and 0 <= before.st_size <= limit,
                'Expected a bounded owner-owned single-link regular file')
        check_name(directory_fd, name, before)
        yield stream, before
        require(identity(before) == identity(os.fstat(stream.fileno())), 'File changed during capture')
        check_name(directory_fd, name, before)


def check_name(directory_fd, name, info):
    current = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
    require(os.path.samestat(info, current) and identity(info) == identity(current),
            'File name no longer refers to the captured inode')


def read_named(directory_fd, name, limit):
    with named_input(directory_fd, name, limit) as (stream, before):
        data = stream.read(before.st_size + 1)
        require(len(data) == before.st_size, 'File length changed during capture')
        return data


def stop_child(process):
    with suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGKILL)
    process.wait()


def read_git_output(process, deadline):
    output = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            require(remaining > 0 and selector.select(remaining), 'Git object read timed out')
            chunk = os.read(process.stdout.fileno(), INPUT_LIMIT - len(output) + 1)
            if not chunk:
                return bytes(output)
            output.extend(chunk)
            require(len(output) <= INPUT_LIMIT, 'Git object read exceeded its byte budget')


def git_capture(root, home, *args):
    args = (GIT, '--no-pager', '--literal-pathspecs', '-c', 'core.hooksPath=/dev/null', '-C', str(root), *args)
    env = {'HOME': str(home), 'PATH': PATH_ENV, 'LANG': 'C', 'GIT_CONFIG_NOSYSTEM': '1',
           'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_NO_LAZY_FETCH': '1', 'GIT_NO_REPLACE_OBJECTS': '1',
           'GIT_OPTIONAL_LOCKS': '0', 'GIT_TERMINAL_PROMPT': '0'}
    deadline = time.monotonic() + GIT_TIMEOUT
    with subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True) as process:
        try:
            output = read_git_output(process, deadline)
            status = process.wait(timeout=max(0, deadline - time.monotonic()))
        except BaseException:
            stop_child(process)
            raise
    require(status == 0, 'Required Git metadata or local objects are unavailable')
    return output


def checkout(cwd):
    script = Path(__file__).resolve(strict=True)
    root = script.parent.parents[4]
    require(script == root / SUFFIX and not cwd.path.is_relative_to(root),
            'Run the trusted checkout script from a private directory outside that checkout')
    require(git_capture(root, cwd.path, REV_PARSE, '--show-toplevel') == os.fsencode(root) + b'\n',
            'Git checkout root does not match the trusted script location')
    return root, script.parent


def git_blobs(root, home, revision, pins, prefix=''):
    files = {}
    for path, (oid, expected, size) in pins.items():
        name = prefix + path
        entry = git_capture(root, home, 'ls-tree', revision, '--', name)
        require(entry == f'100644 blob {oid}\t{name}\n'.encode('ascii'), f'Unexpected Git source binding: {name}')
        data = git_capture(root, home, 'cat-file', 'blob', oid)
        require(len(data) == size and digest(data) == expected, f'Git source content changed: {name}')
        files[path] = data
    return files


def historical_runtime(root, home):
    try:
        require(git_capture(root, home, REV_PARSE, PINNED_RUNTIME + '^{commit}').strip().decode('ascii')
                == PINNED_RUNTIME, 'Pinned historical Git commit differs')
        return git_blobs(root, home, PINNED_RUNTIME, HISTORICAL, prefix='tools/ci/')
    except Refusal as error:
        raise Refusal('Pinned local Git runtime objects are required. Use a trusted checkout that already has them') from error


@dataclass(frozen=True)
class Inputs:
    revision: str
    sources: dict
    runtime: dict
    packer: bytes


def fixed_assets(directory):
    fd = os.open(directory, DIR_FLAGS)
    try:
        files = {name: read_named(fd, name, INPUT_LIMIT) for name in FIXED_ASSETS}
        require(all(digest(data) == FIXED_ASSETS[name] for name, data in files.items()),
                'Tracked supplemental spec or report packer drifted')
        require(os.path.samestat(os.fstat(fd), directory.lstat()), 'Trusted tool directory identity changed')
        return files
    finally:
        os.close(fd)


def transform(source):
    insert = b"import { EventEmitter } from 'node:events';\n"
    original_fixture = (b"const fixture = 'D\\tdns-row\\t12345\\tlocalhost\\tdns\\n"
                        b"D\\tip-row\\t12346\\t127.0.0.1\\tip\\n';\n")
    original_asserts = (b"  assert.equal(result.attempts[0].options.servername, 'localhost');\n"
                        b"  assert.equal(result.attempts[1].options.servername, undefined);\n")
    new_asserts = (b"  const firstKind = fixture.split('\\n')[0].split('\\t')[4];\n"
                   b"  const baseOptions = { host: 'fixture.invalid', port: 0, timeout: 10000 };\n"
                   b"  const firstOptions = firstKind === 'dns'\n"
                   b"    ? { ...baseOptions, servername: 'fixture.invalid' }\n"
                   b"    : baseOptions;\n"
                   b"  assert.deepEqual(result.attempts.map(({ options }) => options), [firstOptions, baseOptions]);\n")
    edits = ((insert, insert + b"import { readFileSync } from 'node:fs';\n"),
             (original_fixture, b"const fixture = readFileSync('/w/proof-matrix.tsv', 'utf8');\n"),
             (original_asserts, new_asserts))
    new = source
    for before, after in edits:
        require(new.count(before) == 1, 'Unexpected transformed source anchor')
        new = new.replace(before, after, 1)
    inverse = new
    for before, after in reversed(edits):
        require(inverse.count(after) == 1, 'Unexpected inverse source anchor')
        inverse = inverse.replace(after, before, 1)
    require(inverse == source, 'Other archived spec bytes changed')
    return new


ENTRY = r'''
test "$1" -ne 0
test "$2" -ne 0
test "$(id -u)" = "$1"
test "$(id -g)" = "$2"
test "$(uname -m)" = x86_64
test -z "$NODE_OPTIONS"
test -z "$NODE_PATH"
test -z "$NODE_V8_COVERAGE"
awk '
    $5 == "/run/secrets" || index($5, "/run/secrets/") == 1 ||
    $5 == "/var/run/secrets" || index($5, "/var/run/secrets/") == 1 {
        print "Unexpected inherited secret mount" > "/dev/stderr"
        exit 1
    }
' /proc/self/mountinfo
test ! -s /etc/resolv.conf
test "$(node --version)" = v24.22.3
install -m 0400 /trusted/combo.fixture /w/combos.tsv
cmp /trusted/combo.fixture /w/combos.tsv
mode=$3
shift 3
if [ "$mode" = cli ]; then
    node "$@"
    exit
fi
if [ "$mode" = behavior ]; then
    node --test --test-isolation=process --test-concurrency=1 --test-timeout=15000 --test-reporter=spec "$@"
    exit
fi
install -m 0400 /trusted/matrix.fixture /w/proof-matrix.tsv
cmp /trusted/matrix.fixture /w/proof-matrix.tsv
test "$(stat -c %a /w/proof-matrix.tsv)" = 400
matrix=$(sha256sum /w/proof-matrix.tsv)
test "${matrix%% *}" = "$1"
shift
mkdir /reports/v8
NODE_V8_COVERAGE=/reports/v8 node --test --test-isolation=process \
    --test-concurrency=1 --test-timeout=15000 --experimental-test-coverage \
    --test-reporter=spec --test-reporter=lcov \
    --test-reporter-destination=/reports/test.log \
    --test-reporter-destination=/reports/coverage.lcov "$@" >/reports/runner.log 2>&1 || {
    head -c 32768 /reports/test.log >&2
    head -c 32768 /reports/runner.log >&2
    exit 21
}
for result in 'tests 7' 'pass 7' 'skipped 0' 'fail 0' 'cancelled 0' 'todo 0'; do
    grep -Fxq "ℹ $result" /reports/test.log || {
        grep -E '^ℹ (tests|pass|skipped|fail|cancelled|todo) [0-9]+$' /reports/test.log >&2
        exit 23
    }
done
unset NODE_V8_COVERAGE
node /trusted/pack.mjs
'''



IGNORE_DIRECTIVE = re.compile(rb'node:coverage|(?:v8|c8|istanbul)[ \t\r\n*]+ignore\b', re.I)


def preflight(root, tools, home):
    revision = git_capture(root, home, REV_PARSE, 'HEAD^{commit}').strip().decode('ascii')
    require(re.fullmatch(r'[a-f0-9]{40}', revision), 'Checkout HEAD is not a complete Git commit ID')
    sources = git_blobs(root, home, revision, ARCHIVED)
    runtime = historical_runtime(root, home)
    assets = fixed_assets(tools)
    sources[MATRIX_SPEC] = transform(sources[REGRESSION])
    require(digest(sources[MATRIX_SPEC]) == MATRIX_SPEC_HASH, 'Derived matrix spec differs from the reviewed bytes')
    sources[SUPPLEMENT] = assets['coverage.test.mjs']
    require(not any(IGNORE_DIRECTIVE.search(data) for data in sources.values()), 'Coverage directive in proof inputs')
    require(len(COMBO) == 34 and digest(COMBO) == COMBO_HASH, 'No-match combo bytes differ')
    require(FULL_MATRIX.replace(b'\tdns\n', b'\tip\n', 1) == DECLINE_MATRIX, 'Unexpected proof matrix difference')
    for matrix, size, expected in MATRICES.values():
        require(len(matrix) == size and digest(matrix) == expected, 'Proof matrix identity changed')
    return Inputs(revision, sources, runtime, assets[PACKER])


@contextmanager
def anonymous_ingress():
    try:
        fd = os.memfd_create('e1-node-oci', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    except (AttributeError, OSError) as error:
        raise Refusal('Linux memfd with sealing support is required') from error
    try:
        yield fd
    finally:
        os.close(fd)


def seal_bits():
    try:
        return fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
    except AttributeError as error:
        raise Refusal('Linux file seals are unavailable') from error


def verify_sealed(fd, size):
    require(fcntl.fcntl(fd, fcntl.F_GET_SEALS) == seal_bits(), 'Anonymous OCI ingress seals changed or are incomplete')
    info = os.fstat(fd)
    require(stat.S_ISREG(info.st_mode) and info.st_size == size and info.st_nlink == 0,
            'Sealed OCI ingress length or kind differs')
    require(os.get_inheritable(fd) is False, 'OCI ingress must be close-on-exec')


def rewind(fd):
    require(os.lseek(fd, 0, os.SEEK_SET) == 0, 'Could not reset the sealed OCI input offset')


def sealed_copy(directory, fd, size, expected):
    directory.check()
    require(0 < size <= ARCHIVE_LIMIT, 'Archive length exceeds the capture budget')
    with named_input(directory.fd, ARCHIVE_NAME, ARCHIVE_LIMIT) as (source, before):
        require(before.st_size == size, 'Unexpected OCI input size')
        with os.fdopen(os.dup(fd), 'wb') as target:
            remaining = size
            while remaining:
                data = source.read(min(remaining, PROFILE_LIMIT))
                require(data, 'Truncated OCI input during copy')
                target.write(data)
                remaining -= len(data)
            require(not source.read(1), 'Unexpected bytes after OCI input')
    directory.check()
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seal_bits())
    verify_sealed(fd, size)
    rewind(fd)
    with os.fdopen(os.dup(fd), 'rb') as sealed:
        require(file_digest(sealed, 'sha256').hexdigest() == expected, 'Sealed OCI archive SHA-256 differs')


OCI_DIGEST = re.compile(r'sha256:[a-f0-9]{64}')
OCI_MEMBER = re.compile(r'oci-layout|index\.json|blobs/sha256/[a-f0-9]{64}')


def archive_members(archive):
    entries = {}
    total = offset = 0
    for member in archive:
        require(member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and not member.pax_headers
                and member.offset == offset and member.offset_data == offset + 512,
                'Unexpected regular-member layout in OCI input')
        require(OCI_MEMBER.fullmatch(member.name) and member.name not in entries, 'Unknown or duplicate OCI member')
        total += member.size
        require(0 < member.size <= ARCHIVE_LIMIT and total <= ARCHIVE_LIMIT and len(entries) < 32,
                'OCI archive member budget exceeded')
        entries[member.name] = member
        offset = member.offset_data + (member.size + 511) // 512 * 512
    require(len(entries) == 8, 'Unexpected OCI archive member count')
    archive.fileobj.seek(offset)
    trailer = archive.fileobj.read(10241)
    require(1024 <= len(trailer) <= 10240 and len(trailer) % 512 == 0 and not any(trailer)
            and not archive.fileobj.read(1), 'Unexpected OCI tar end padding')
    return entries


def oci_json(archive, entries, name):
    member = entries.get(name)
    require(member is not None and member.size <= 65536, 'Missing or oversized OCI metadata')
    with archive.extractfile(member) as stream:
        value = strict_json(stream.read())
    require(isinstance(value, dict), 'OCI metadata must be an object')
    return value


def descriptor_blob(archive, entries, descriptor, media_type):
    require(isinstance(descriptor, dict) and descriptor.get('mediaType') == OCI_TYPE + media_type,
            'Unexpected OCI descriptor media type')
    identifier = descriptor.get(DIGEST_KEY)
    require(isinstance(identifier, str) and OCI_DIGEST.fullmatch(identifier), 'Invalid OCI descriptor digest')
    name = 'blobs/' + identifier.replace(':', '/')
    entry = entries.get(name)
    require(entry is not None and type(descriptor.get('size')) is int and entry.size == descriptor['size'],
            'Missing or wrong-sized OCI descriptor member')
    with archive.extractfile(entry) as stream:
        require(file_digest(stream, 'sha256').hexdigest() == identifier[7:], 'OCI descriptor content digest mismatch')
    return name


def checked_config(config):
    require((config.get('os'), config.get('architecture')) == LINUX_AMD64, 'Unexpected OCI image platform')
    rootfs = config.get('rootfs')
    require(isinstance(rootfs, dict) and rootfs.get('type') == LAYERS, 'Unexpected OCI config rootfs type')
    diff_ids = rootfs.get('diff_ids')
    require(isinstance(diff_ids, list) and len(diff_ids) == 4
            and all(isinstance(item, str) and OCI_DIGEST.fullmatch(item) for item in diff_ids)
            and len(set(diff_ids)) == 4, 'Unexpected OCI config diff IDs')
    return tuple(diff_ids)


def checked_oci(archive, manifest_pin=MANIFEST, config_pin=CONFIG):
    entries = archive_members(archive)
    require(oci_json(archive, entries, 'oci-layout') == {'imageLayoutVersion': '1.0.0'}, 'Unexpected OCI layout')
    index = oci_json(archive, entries, 'index.json')
    roots = index.get('manifests')
    require(index.get('schemaVersion') == 2 and isinstance(roots, list) and len(roots) == 1,
            'Expected only one OCI leaf descriptor')
    manifest_name = descriptor_blob(archive, entries, roots[0], 'manifest.v1+json')
    require(roots[0][DIGEST_KEY] == manifest_pin, 'Unexpected OCI leaf identity')
    manifest = oci_json(archive, entries, manifest_name)
    layers = manifest.get(LAYERS)
    require(manifest.get('schemaVersion') == 2 and isinstance(layers, list) and len(layers) == 4,
            'Unexpected ordered OCI layer inventory')
    layer_names = [descriptor_blob(archive, entries, layer, 'layer.v1.tar+gzip') for layer in layers]
    config = manifest.get('config')
    config_name = descriptor_blob(archive, entries, config, 'config.v1+json')
    require(config[DIGEST_KEY] == config_pin, 'Unexpected OCI config identity')
    require(len(set(layer_names)) == 4
            and entries.keys() == {*layer_names, config_name, manifest_name, 'oci-layout', 'index.json'},
            'Unexpected closure of OCI tar members')
    return checked_config(oci_json(archive, entries, config_name))


def admitted_config(fd):
    verify_sealed(fd, ARCHIVE_SIZE)
    rewind(fd)
    with os.fdopen(os.dup(fd), 'rb') as sealed, tarfile.open(fileobj=sealed, mode='r:') as archive:
        return checked_oci(archive)


FRAME = b'OC-E1-NODE-COVERAGE 1\n'
INTEGER = re.compile(r'0|[1-9][0-9]{0,9}')
FUNCTION = re.compile(r'[A-Za-z0-9_.$-]{1,128}')
PROFILE = re.compile(r'coverage-[1-9][0-9]{0,8}-[1-9][0-9]{12}-0\.json')
BUILTIN = re.compile(r'node:[A-Za-z0-9_./-]{1,120}')
FILE_URL = 'file:///work/repo/'
RAW_ROLES = {MATRIX_SPEC: {HELPER, MATRIX_SPEC}, SUPPLEMENT: {HELPER, CLI, SUPPLEMENT}}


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
        raise Refusal('Invalid JSON constant')

    return json.loads(data.decode('utf-8'), object_pairs_hook=pairs, parse_float=decimal, parse_constant=reject)


def keys(value, expected):
    return isinstance(value, dict) and value.keys() == set(expected)


def integer(value):
    require(INTEGER.fullmatch(value), 'Invalid native numeric report field')
    number = int(value)
    require(number <= 2**31 - 1, 'Native numeric report field is out of bounds')
    return number


def bounded_integer(value):
    return type(value) is int and 0 <= value <= 2**31 - 1


def decoded(value, maximum):
    require(isinstance(value, str) and 0 < len(value) <= 4 * ((maximum + 2) // 3), 'Invalid base64 length')
    result = base64.b64decode(value, validate=True)
    require(0 < len(result) <= maximum and base64.b64encode(result).decode('ascii') == value,
            'Invalid native report base64 payload')
    return result


def parse_frame(data):
    require(0 < len(data) <= OUTPUT_LIMIT and data.startswith(FRAME) and data.endswith(b'\n'),
            'Invalid native report frame')
    body = data[len(FRAME):-1]
    require(b'\n' not in body and b'\r' not in body and body.startswith(b'{') and body.endswith(b'}'),
            'Invalid native report frame body')
    value = strict_json(body)
    require(keys(value, ('lcov', 'coverage')), 'Unexpected native report frame keys')
    return value


def fields(row, tag, count):
    prefix, sep, body = row.partition(':')
    values = body.split(',')
    require(sep and prefix == tag and len(values) == count, 'Invalid LCOV report row')
    return values


def native_groups(rows, tag, width):
    values = []
    row = next(rows, '')
    while row.startswith(tag + ':'):
        values.append(fields(row, tag, width))
        row = next(rows, '')
    return values, row


def native_functions(rows, lines):
    declarations, row = native_groups(rows, 'FN', 2)
    names = [(integer(line), name) for line, name in declarations]
    require(all(1 <= number <= lines and FUNCTION.fullmatch(name) for number, name in names)
            and len(set(names)) == len(names), 'Invalid or duplicate LCOV function declaration')
    counts = []
    while row.startswith('FNDA:'):
        count, name = fields(row, 'FNDA', 2)
        counts.append((name, integer(count)))
        row = next(rows, '')
    total = integer(fields(row, 'FNF', 1)[0])
    hits = integer(fields(next(rows, ''), 'FNH', 1)[0])
    require([name for _, name in names] == [name for name, _ in counts]
            and total == len(names) and hits == sum(count > 0 for _, count in counts), 'Invalid LCOV function summary')
    return total, hits


def native_branches(rows, lines):
    values, row = native_groups(rows, 'BRDA', 4)
    branches = {}
    for number, block, branch, taken in values:
        key = (integer(number), integer(block), integer(branch))
        require(1 <= key[0] <= lines and key not in branches, 'Invalid or duplicate LCOV branch')
        branches[key] = 0 if taken == '-' else integer(taken)
    total = integer(fields(row, 'BRF', 1)[0])
    hits = integer(fields(next(rows, ''), 'BRH', 1)[0])
    require(total == len(branches) and hits == sum(count > 0 for count in branches.values()),
            'Invalid LCOV branch summary')
    return branches, total, hits


def native_lines(rows, lines, branches):
    values, row = native_groups(rows, 'DA', 2)
    hits_by_line = {}
    for number, hit in values:
        line = integer(number)
        require(1 <= line <= lines and line not in hits_by_line, 'Invalid or duplicate LCOV line')
        hits_by_line[line] = integer(hit)
    hits = integer(fields(row, 'LH', 1)[0])
    total = integer(fields(next(rows, ''), 'LF', 1)[0])
    require(total == len(hits_by_line) and hits == sum(count > 0 for count in hits_by_line.values()),
            'Invalid LCOV line summary')
    require(all(line in hits_by_line and (hits_by_line[line] > 0 or hit == 0)
                for (line, _, _), hit in branches.items()), 'LCOV line and branch hits disagree')
    require(next(rows, '') == 'end_of_record', 'Missing LCOV record boundary')
    return total, hits


def parse_lcov(data, sources):
    require(0 < len(data) <= INPUT_LIMIT and data.endswith(b'\n'), 'Invalid LCOV framing or size')
    rows = data.decode('ascii').split('\n')[:-1]
    require(0 < len(rows) <= 512 and rows[0] == 'TN:' and all(0 < len(row) <= 256 for row in rows),
            'Invalid LCOV header or row budget')
    records = {}
    rows = iter(rows[1:])
    for row in rows:
        name = fields(row, 'SF', 1)[0]
        require(name in sources and name not in records, 'Unexpected or duplicate LCOV source')
        lines = len(sources[name].splitlines())
        fn_total, fn_hit = native_functions(rows, lines)
        branches, br_total, br_hit = native_branches(rows, lines)
        line_total, line_hit = native_lines(rows, lines, branches)
        records[name] = ((line_total, br_total, fn_total), (line_hit, br_hit, fn_hit))
    require(records.keys() == sources.keys(), 'Incomplete LCOV source set')
    return records


def utf16_length(text):
    return len(text.encode('utf-16-le')) // 2


def source_coordinates(source):
    text = source.decode('ascii')
    assignment = 'options.servername = check;'
    outer_prefix = 'function probe(line, connect, log) {'
    require(text.count(assignment) == 1 and text.count(outer_prefix) == 1, 'Unexpected source-span anchors')
    start = utf16_length(text[:text.index(assignment)])
    end = start + utf16_length(assignment)
    sentinel = start + utf16_length('options.')
    outer = (text.index(outer_prefix), text.index('\n\nexport async function runProbe'))
    require((start, end, sentinel, outer) == (358, 385, 366, (172, 1294)), 'Raw V8 source coordinates differ')
    return start, end, sentinel, outer


def raw_function(function, maximum):
    require(keys(function, (VM_FUNCTION, VM_BLOCK, 'ranges')), 'Unexpected V8 function keys')
    name = function[VM_FUNCTION]
    require(isinstance(name, str) and len(name) <= 256 and type(function[VM_BLOCK]) is bool,
            'Unexpected V8 function metadata')
    ranges = function['ranges']
    require(isinstance(ranges, list) and 1 <= len(ranges) <= 256, 'Invalid V8 range list size')
    for value in ranges:
        require(keys(value, (VM_START, VM_END, 'count')), 'Unexpected V8 range keys')
        start, end, count = (value[key] for key in (VM_START, VM_END, 'count'))
        require(all(map(bounded_integer, (start, end, count))) and start < end <= maximum, 'Invalid V8 range bounds')
    return ranges


def dns_hits(function, ranges, coordinates):
    start, end, sentinel, outer = coordinates
    first = ranges[0]
    require((first[VM_START], first[VM_END]) == outer and function[VM_BLOCK],
            'probe is not the expected block-covered function')
    direct = []
    for item in ranges[1:]:
        if (item[VM_START], item[VM_END]) == (start, end):
            direct.append(item['count'])
        else:
            require(not item[VM_START] <= sentinel < item[VM_END], 'Unexpected overlapping DNS raw span')
    require(len(direct) == 1, 'Missing or duplicate explicit DNS raw span')
    return first['count'], direct[0]


def raw_script(script, urls, ids, sources):
    require(keys(script, ('scriptId', 'url', VM_FUNCTIONS)), 'Unexpected V8 script keys')
    url, script_id = script['url'], script['scriptId']
    require(isinstance(url, str) and len(url) <= 256 and url not in urls
            and isinstance(script_id, str) and integer(script_id) > 0 and script_id not in ids,
            'Invalid or duplicate V8 script identity')
    urls.add(url)
    ids.add(script_id)
    if BUILTIN.fullmatch(url):
        return None, 8_000_000
    path = url[len(FILE_URL):]
    require(url.startswith(FILE_URL) and path in sources, 'Unexpected V8 file URL')
    return path, utf16_length(sources[path].decode('utf-8'))


def raw_role(profile, sources, coordinates):
    require(keys(profile, ('result', VM_TIMESTAMP)) and type(profile[VM_TIMESTAMP]) in (int, float)
            and 0 < profile[VM_TIMESTAMP] < 10**15, 'Invalid V8 profile timestamp or keys')
    scripts = profile['result']
    require(isinstance(scripts, list) and 1 <= len(scripts) <= 256, 'Invalid V8 script inventory')
    urls, ids, files = set(), set(), set()
    matches = []
    function_total = range_total = 0
    for script in scripts:
        path, maximum = raw_script(script, urls, ids, sources)
        if path is not None:
            files.add(path)
        functions = script[VM_FUNCTIONS]
        require(isinstance(functions, list), 'Invalid V8 function inventory')
        function_total += len(functions)
        require(function_total <= 8000, 'V8 function budget exceeded')
        for function in functions:
            ranges = raw_function(function, maximum)
            range_total += len(ranges)
            require(range_total <= 32768, 'V8 range budget exceeded')
            if path == HELPER and function[VM_FUNCTION] == 'probe':
                matches.append(dns_hits(function, ranges, coordinates))
    roles = files & RAW_ROLES.keys()
    require(len(roles) == len(matches) == 1, 'Unexpected V8 worker role or probe occurrence')
    role, = roles
    require(files == RAW_ROLES[role], 'Unexpected V8 worker file labels')
    return role, matches[0]


def validate_profiles(rows, sources, outcome):
    require(isinstance(rows, list) and len(rows) == 2, 'Expected exactly two V8 worker profiles')
    names, workers = set(), {}
    coordinates = source_coordinates(sources[HELPER])
    executable = {path: sources[path] for path in (CLI, HELPER, MATRIX_SPEC, SUPPLEMENT)}
    for row in rows:
        require(keys(row, ('name', 'data')), 'Unexpected V8 worker envelope')
        name = row['name']
        require(isinstance(name, str) and PROFILE.fullmatch(name) and name not in names, 'Invalid V8 profile name')
        names.add(name)
        role, hits = raw_role(strict_json(decoded(row['data'], PROFILE_LIMIT)), executable, coordinates)
        require(role not in workers, 'Duplicate V8 worker role')
        workers[role] = hits
    require(workers == {MATRIX_SPEC: (5, outcome), SUPPLEMENT: (1, 0)}, 'DNS witness raw hits differ')
    return workers


def verify_native(slot, data, sources):
    expected = 4 if slot == 'full' else 0
    envelope = parse_frame(data)
    lcov = decoded(envelope['lcov'], INPUT_LIMIT)
    records = parse_lcov(lcov, {path: sources[path] for path in (CLI, HELPER)})
    helper_hits = (59, 21 if expected else 20, 15)
    require(records == {CLI: ((4, 1, 0), (4, 1, 0)), HELPER: ((59, 21, 15), helper_hits)},
            'Native line, branch or function denominators or hits changed')
    workers = validate_profiles(envelope['coverage'], sources, expected)
    require(len(lcov) == 1524 and digest(lcov) == LCOV_HASHES[slot], 'Native LCOV bytes differ from the qualified pair')
    return lcov, workers


def verify_pair(full, decline):
    restored, hit_changes = re.subn(rb'(?m)^BRDA:9,2,0,0$', b'BRDA:9,2,0,4', decline)
    restored, total_changes = re.subn(rb'(?m)^BRH:20$', b'BRH:21', restored)
    require(hit_changes == total_changes == 1 and restored == full, 'Unexpected native report change beyond the DNS miss')


@dataclass(frozen=True)
class Runtime:
    sandbox: object
    subprocesses: object


def staged_runtime(directory, files):
    historical_modules = {name.removesuffix('.py') for name in HISTORICAL}
    require(historical_modules.isdisjoint(sys.modules), 'Historical runtime module was already loaded')
    for name, data in files.items():
        directory.write(name, data)
    sys.path.insert(0, str(directory.path))
    try:
        import sonar_exec
        import sonar_sandbox
    finally:
        sys.path.pop(0)
    for name in HISTORICAL:
        module = sys.modules.get(name.removesuffix('.py'))
        require(module is not None and Path(module.__file__) == directory.path / name,
                'Historical runtime import did not come from the verified private stage')
    directory.check()
    require(sonar_sandbox.PODMAN == ENGINE, 'Historical store must use the local engine')
    return Runtime(sonar_sandbox, sonar_exec)


def guarded_store_class(store_class):
    class GuardedStore(store_class):
        """A failed pin stays failed throughout this store's cleanup."""
        pin_failed = False

        def check_pins(self):
            require(not self.pin_failed, 'Private store pin failed. Residual scratch was preserved')
            try:
                super().check_pins()
            except (OSError, RuntimeError):
                self.pin_failed = True
                raise

        def invoke(self, *args, **limits):
            self.check_pins()
            # The historical final unshare command intentionally removes the pinned graph.
            removes_graph = args == ('unshare', '/usr/bin/rm', '-rf', '--', str(self.root / 'graph'))
            if not removes_graph:
                limits.setdefault('monitor', self.check_pins)
            return super().invoke(*args, **limits)

    return GuardedStore


@contextmanager
def open_private_directory(path):
    fd = os.open(path, DIR_FLAGS)
    try:
        directory = Directory(path, fd)
        directory.check()
        yield directory
    finally:
        os.close(fd)


def check_owned_child(parent, child):
    try:
        parent.check()
        child.check()
        require(child.path.parent == parent.path and os.path.samestat(
            os.fstat(child.fd), os.stat(child.path.name, dir_fd=parent.fd, follow_symlinks=False)),
            'Private setup child identity changed')
    except OSError as error:
        raise Refusal('Could not verify private setup child identity') from error


def remove_setup_child(parent, child):
    # Walk the held directory, regardless of any later change to its pathname.
    for name in os.listdir(child.fd):
        info = os.stat(name, dir_fd=child.fd, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode):
            shutil.rmtree(name, dir_fd=child.fd)
        else:
            os.unlink(name, dir_fd=child.fd)
    check_owned_child(parent, child)
    os.rmdir(child.path.name, dir_fd=parent.fd)


def cleanup_failed_setup(failure, store, directories):
    try:
        if store is not None:
            store.check_pins()
        for parent, child in directories:
            check_owned_child(parent, child)
        require(shutil.rmtree.avoids_symlink_attacks, 'Descriptor-safe local setup cleanup is unavailable')
    except (OSError, RuntimeError) as error:
        failure.add_note(f'Preserved private setup scratch: {error}')
        return

    for parent, child in directories:
        try:
            check_owned_child(parent, child)
        except (OSError, RuntimeError) as error:
            failure.add_note(f'Preserved remaining private setup scratch: {error}')
            return
        try:
            remove_setup_child(parent, child)
        except Refusal as error:
            failure.add_note(f'Preserved remaining private setup scratch: {error}')
            return
        except OSError as error:
            failure.add_note(f'Could not remove private setup directory {child.path}: {error}')


@contextmanager
def initialized_store(guarded, root, runtime, directories):
    store = None
    try:
        store = guarded(root.path, runtime.path)
        store.verify()
    except BaseException as failure:
        # Initialization only runs local setup and engine info; no images or containers exist.
        cleanup_failed_setup(failure, store, directories)
        if store is not None:
            try:
                store.release()
            except (OSError, RuntimeError) as error:
                failure.add_note(f'Could not close private store pins: {error}')
        raise

    try:
        yield store
    finally:
        try:
            store.cleanup()
        finally:
            store.release()


def acquire_store_runtime(session, evidence, root, contexts):
    runtime = None
    try:
        session.check()
        runtime = Path(tempfile.mkdtemp(prefix='oc-e1-runtime-', dir=session.path))
        require(runtime.parent == session.path, 'Private runtime was not created below the held session directory')
        return contexts.enter_context(opened_child(session, runtime.name))
    except BaseException as failure:
        # No runtime descriptor has been accepted and no engine has been initialized.
        if runtime is not None:
            failure.add_note(f'Unverified session runtime left untouched: {runtime}')
        cleanup_failed_setup(failure, None, ((evidence, root),))
        raise


@contextmanager
def verified_store(evidence, slot, modules):
    session_path = SESSION_ROOT / str(os.getuid())
    modules.sandbox.owner_directory(session_path, private=True)
    with open_private_directory(session_path) as session, evidence.child('store-' + slot) as root:
        with ExitStack() as contexts:
            runtime = acquire_store_runtime(session, evidence, root, contexts)
            guarded = guarded_store_class(modules.sandbox.Store)
            directories = ((session, runtime), (evidence, root))
            with initialized_store(guarded, root, runtime, directories) as store:
                yield store
        require(not os.path.lexists(root.path) and not os.path.lexists(runtime.path),
                'Private OCI store or runtime survived cleanup')


def configure_mounts(store):
    store.check_pins()
    home = Path(store.env['HOME'])
    config = Path(store.env['XDG_CONFIG_HOME'])
    overrides = {home / '.config/containers', config / 'containers'}
    for path in sorted(overrides):
        store.check_pins()
        path.mkdir(mode=0o700, parents=True)
        with open_private_directory(path) as directory:
            directory.write('mounts.conf', b'')


def check_spool(store):
    info = os.statvfs(store.runtime / 'tmp')
    require(info.f_bavail * info.f_frsize >= LOAD_SPOOL_BUDGET, 'Insufficient private Podman load tmpfs headroom')


def load_stdin(store, fd, subprocesses, size):
    require(store.flags[0] == ENGINE, 'Expected the fixed local Podman engine')
    store.check_pins()
    check_spool(store)
    verify_sealed(fd, size)
    deadline = time.monotonic() + LOAD_TIMEOUT
    rewind(fd)
    with subprocess.Popen([*store.flags, 'load'], cwd=store.root, env=store.env, stdin=fd,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
                          close_fds=True) as process:
        try:
            output, errors = subprocesses.drain_output(process, deadline, 131072, store.check_pins)
            status = process.wait(timeout=max(0, deadline - time.monotonic()))
            store.check_pins()
        except BaseException:
            stop_child(process)
            raise
    verify_sealed(fd, size)
    return status, output, errors


def loaded_image(data, diff_ids):
    rows = strict_json(data)
    require(isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict), 'Expected one inspected image')
    image = rows[0]
    require(image.get('Id') in (CONFIG, CONFIG[7:]) and (image.get('Os'), image.get('Architecture')) == LINUX_AMD64
            and image.get('RepoTags') in (None, []), 'Unexpected loaded image identity, platform or tags')
    rootfs = image.get(ROOTFS)
    require(isinstance(rootfs, dict) and rootfs.get('Type') == LAYERS
            and rootfs.get(INSPECT_LAYERS) == list(diff_ids), 'Unexpected loaded image rootfs type or ordered layers')


def inspect_store(store, diff_ids):
    ids = store.require('images', QUIET, '--no-trunc', timeout=COMMAND_TIMEOUT).decode('ascii').splitlines()
    require(len(ids) == 1 and ids[0].removeprefix('sha256:') == CONFIG[7:], 'Unexpected private image inventory')
    loaded_image(store.require('image', 'inspect', CONFIG, timeout=INSPECT_TIMEOUT), diff_ids)


def setup_image(store, slot, ingress, modules, evidence):
    configure_mounts(store)
    require(not store.require('ps', '--all', QUIET, timeout=COMMAND_TIMEOUT).strip()
            and not store.require('images', QUIET, timeout=COMMAND_TIMEOUT).strip(), 'Expected an empty private OCI store')
    fd, diff_ids = ingress
    status, output, errors = load_stdin(store, fd, modules.subprocesses, ARCHIVE_SIZE)
    record_output(evidence, slot + '-load', status, output, errors)
    require(status == 0, 'Local Podman load rejected the sealed OCI input')
    inspect_store(store, diff_ids)


def stage_tree(directory, files):
    groups = {}
    for name, data in files.items():
        first, separator, suffix = name.partition('/')
        if separator:
            groups.setdefault(first, {})[suffix] = data
        else:
            directory.write(first, data)
    for name, group in groups.items():
        with directory.child(name) as child:
            stage_tree(child, group)


def stage_inputs(slot, inputs, stage, trusted):
    sources = {name: inputs.sources[name] for name in SOURCE_SLOTS[slot]}
    require(all(len(data) <= INPUT_LIMIT for data in sources.values())
            and sum(map(len, sources.values())) <= 128 * 1024, 'Private source stage exceeded its budget')
    stage_tree(stage, sources)
    trusted.write('combo.fixture', COMBO)
    trusted.write('resolv.conf', b'')
    if slot in MATRICES:
        trusted.write('matrix.fixture', MATRICES[slot][0])
        trusted.write(PACKER, inputs.packer)
    stage.check()
    trusted.check()


def slot_arguments(slot):
    if slot == 'cli':
        return [CLI, 'proof']
    if slot == BEHAVIOR:
        return [REGRESSION]
    return [MATRICES[slot][2], f'--test-coverage-include={CLI}', f'--test-coverage-include={HELPER}', MATRIX_SPEC, SUPPLEMENT]


def slot_options(stage, trusted):
    return [
        '--network=none', '--no-hosts', '--http-proxy=false', '--userns=keep-id',
        '--cpus=2', '--pids-limit=128', '--memory=1g', '--timeout=35',
        '--tmpfs=/home/proof:rw,nosuid,nodev,noexec,size=4m,mode=0700,U',
        '--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=8m,mode=0700,U',
        '--tmpfs=/reports:rw,nosuid,nodev,noexec,size=8m,mode=0700,U',
        '--tmpfs=/w:rw,nosuid,nodev,noexec,size=1m,mode=0700,U',
        f'-v={stage.path}:{SOURCE_STAGE}:ro,Z', f'-v={trusted.path}:{TRUSTED_STAGE}:ro,Z',
        f'-v={trusted.path / "resolv.conf"}:/etc/resolv.conf:ro,Z',
        f'--workdir={SOURCE_STAGE}', '--env=HOME=/home/proof', '--env=TMPDIR=/tmp',
        '--env=NODE_OPTIONS=', '--env=NODE_PATH=', '--env=NODE_V8_COVERAGE=', '--env=FORCE_COLOR=0',
    ]


def record_output(directory, slot, status, output, errors):
    directory.write(slot + '.out', output)
    directory.write(slot + '.stderr', errors)
    directory.write(slot + '.exit', f'{status}\n'.encode('ascii'))


def run_slot(slot, inputs, ingress, modules, evidence):
    with evidence.child('staged-' + slot) as stage, evidence.child('trusted-' + slot) as trusted:
        stage_inputs(slot, inputs, stage, trusted)
        with verified_store(evidence, slot, modules) as store:
            setup_image(store, slot, ingress, modules, evidence)
            stage.check()
            trusted.check()
            uid, gid = str(os.getuid()), str(os.getgid())
            entry = ('-ec', ENTRY, 'e1-proof', uid, gid, slot, *slot_arguments(slot))
            status, output, errors = store.run(CONFIG, slot_options(stage, trusted), entry,
                                               limit=OUTPUT_LIMIT, timeout=SLOT_TIMEOUT, user=f'{uid}:{gid}')
            record_output(evidence, slot, status, output, errors)
    require(status == 0 and not errors, f'Offline E1 slot failed: {slot}')
    return output


def verify_behavior(data):
    expected = {
        'normal rows settle once and keep their order and TLS result details',
        'timeout before a TLS result aborts without a matrix row',
        'close before a TLS result aborts without a matrix row',
        'readError is reported as a setup failure without a row',
        'connectError is reported as a setup failure without a row',
    }
    text = data.decode('utf-8')
    found = re.findall(r'(?m)^✔ ([^\n]{1,128}) \([0-9.]{1,32}ms\)$', text)
    require(len(found) == 5 and set(found) == expected, 'Unchanged behavior test names differ')
    rows = text.splitlines()
    for check in ('tests 5', 'pass 5', 'fail 0', 'cancelled 0', 'skipped 0', 'todo 0'):
        require(rows.count('ℹ ' + check) == 1, 'Unexpected archived behavior test summary')


def qualify(inputs, ingress, modules, evidence):
    run = lambda slot: run_slot(slot, inputs, ingress, modules, evidence)
    require(run('cli') == b'', 'Unmatched unchanged CLI emitted output')
    verify_behavior(run(BEHAVIOR))
    full, full_workers = verify_native('full', run('full'), inputs.sources)
    evidence.write('full.lcov', full)
    decline, decline_workers = verify_native(DECLINE, run(DECLINE), inputs.sources)
    evidence.write('decline.lcov', decline)
    verify_pair(full, decline)
    return {'full_raw': full_workers, 'decline_raw': decline_workers}


def write_success(evidence, revision, witness):
    receipt = {'head': revision, 'runtime': PINNED_RUNTIME, 'archive_sha256': ARCHIVE_HASH,
               'lines': [63, 63], VM_FUNCTIONS: [15, 15], 'full_branches': [22, 22], 'decline_branches': [21, 22],
               'branch': 'BRDA:9,2,0', 'raw_assignment_span': [358, 385], 'sentinel': 366,
               'lcov_sha256': LCOV_HASHES, **witness}
    evidence.write('qualified.json', (json.dumps(receipt, indent=2, sort_keys=True) + '\n').encode('ascii'))


def main(argv):
    early_guard(argv)
    check_engine()
    original_umask = os.umask(0o077)
    try:
        with private_cwd() as cwd:
            root, tools = checkout(cwd)
            inputs = preflight(root, tools, cwd.path)
            with ExitStack() as evidence_context:
                with anonymous_ingress() as fd:
                    sealed_copy(cwd, fd, ARCHIVE_SIZE, ARCHIVE_HASH)
                    diff_ids = admitted_config(fd)
                    evidence = evidence_context.enter_context(cwd.child(EVIDENCE_NAME))
                    with evidence.child('runtime') as stage:
                        modules = staged_runtime(stage, inputs.runtime)
                        witness = qualify(inputs, (fd, diff_ids), modules, evidence)
                write_success(evidence, inputs.revision, witness)
    finally:
        os.umask(original_umask)
    print('E1 qualified: 63/63 lines, 15/15 functions, 22/22 to 21/22 branches. Evidence in e1-node-tls-evidence.')


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError, tarfile.TarError) as failure:
        sys.exit('\n'.join((f'E1 proof refused: {failure}', *getattr(failure, '__notes__', ()))))
