#!/usr/bin/env python3
"""Measure the archived Go TLS client in a private rootless Podman store."""

from hashlib import sha256
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]
SOURCE = Path('docs/prds/spikes/e1/clients/go_tls.go')
FIXTURE = Path('tests/go-tls-coverage/go_tls_test.go')
SOURCE_SHA256 = '552b7feb7a28790267f6bba8a8b351349e018fb0372c8f41d82f585b8cbf3716'
MODULE = b'module coverage.invalid/oc-sandbox\n\ngo 1.27.0\n'

# The Linux amd64 leaf was created and pushed on 2026-11-24. The multi-arch
# index was repushed on 2026-12-01. This leaf clears the seven-day cooldown.
IMAGE_DIGEST = 'sha256:e65b9442d27a8cbb2fde9128832d75154664528d8ab6b5b6e951800d613cc12a'
IMAGE = f'docker.io/library/golang:1.27.4@{IMAGE_DIGEST}'
IMAGE_INSPECT = (
    f'{IMAGE_DIGEST}|7bbeef4f5aa5dc3193e87e61e6c27d2b13b8dc589fc9ff97958a4c5a0e429edb'
    '|2026-11-24 06:15:21.879895269 +0000 UTC|amd64|linux'
)
HEADER = b'OC-GO-COVERPROFILE 1\nmode: set\n'
ROW = re.compile(
    rb'coverage\.invalid/oc-sandbox/go_tls\.go:'
    rb'([1-9][0-9]{0,2})\.([1-9][0-9]{0,2}),'
    rb'([1-9][0-9]{0,2})\.([1-9][0-9]{0,2}) ([1-9][0-9]{0,2}) ([01])'
)
BLOCK_COUNT = 5
STATEMENT_COUNT = 15
OUTCOMES = (
    ('full', '^TestBoth$', set()),
    ('trusted only', '^TestTrusted$', {(27, 4, 28, 1)}),
    ('untrusted only', '^TestUntrusted$', {(29, 4, 30, 1)}),
)
ENVIRONMENT = {
    'GOTOOLCHAIN': 'local',
    'GOPROXY': 'off',
    'GOSUMDB': 'off',
    'GOWORK': 'off',
    'GOENV': 'off',
    'CGO_ENABLED': '0',
    'GOMAXPROCS': '2',
    'HOME': '/home/proof',
    'GOCACHE': '/tmp/go-build',
    'GOMODCACHE': '/tmp/go-mod',
    'GOPATH': '/tmp/go-path',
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
    -covermode=set -coverprofile=/tmp/coverage.out -run "$1" >/tmp/test.log 2>&1 || {
    cat /tmp/test.log >&2
    exit 1
}
printf 'OC-GO-COVERPROFILE 1\n'
cat /tmp/coverage.out
'''


def read_input(root, relative, limit):
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    directory = os.open(root, directory_flags)
    try:
        for part in relative.parts[:-1]:
            child = os.open(part, directory_flags, dir_fd=directory)
            os.close(directory)
            directory = child

        file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        with os.fdopen(os.open(relative.name, file_flags, dir_fd=directory), 'rb') as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or not 0 < before.st_size <= limit:
                raise ValueError(f'Invalid or oversized Go proof input {relative}')
            data = stream.read(before.st_size + 1)
            after = os.fstat(stream.fileno())
            if len(data) != before.st_size or before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns:
                raise ValueError(f'Go proof input changed while reading {relative}')
            return data
    finally:
        os.close(directory)


def parse_profile(output, lines):
    if len(output) > 4096 or not output.startswith(HEADER) or not output.endswith(b'\n'):
        raise ValueError('Invalid Go coverage framing')
    profile = {}
    for row in output[len(HEADER):-1].split(b'\n'):
        match = ROW.fullmatch(row) if len(row) <= 256 else None
        if match is None:
            raise ValueError('Malformed Go coverage record')
        first, start, last, end, statements, hit = map(int, match.groups())
        if not (1 <= first <= last <= len(lines)
                and start <= len(lines[first - 1]) + 1
                and end <= len(lines[last - 1]) + 1
                and (first, start) < (last, end)):
            raise ValueError('Out-of-range Go coverage interval')
        interval = (first, start, last, end)
        if interval in profile:
            raise ValueError('Duplicate Go coverage block')
        profile[interval] = (statements, hit)

    blocks = sorted(profile)
    if any(left[2:] > right[:2] for left, right in zip(blocks, blocks[1:])):
        raise ValueError('Overlapping Go coverage blocks')
    if len(profile) != BLOCK_COUNT or sum(statements for statements, _ in profile.values()) != STATEMENT_COUNT:
        raise ValueError('Unexpected archived Go denominator')
    return profile


def verify_outcome(inventory, profile, expected_missing):
    denominator = {key: statements for key, (statements, _) in inventory.items()}
    if {key: statements for key, (statements, _) in profile.items()} != denominator:
        raise ValueError('Go coverage does not match compiler inventory')
    missing = {key for key, (_, hit) in profile.items() if not hit}
    if missing != expected_missing:
        raise ValueError('Unexpected Go coverage gap')
    return sum(statements for statements, hit in profile.values() if hit)


def create_mount_overrides(store):
    # Rootless Podman can inherit the system mounts.conf even in a private
    # store. Give both user config locations a private empty file instead.
    paths = (Path(store.env['HOME']) / '.config', Path(store.env['XDG_CONFIG_HOME']))
    for path in dict.fromkeys(path / 'containers' for path in paths):
        path.mkdir(parents=True, mode=0o700)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        os.close(os.open(path / 'mounts.conf', flags, 0o600))


def measure(store, scratch, lines, user):
    create_mount_overrides(store)
    if store.require('images', '--quiet').strip():
        raise ValueError('Private Podman store contains an existing image')
    store.require('pull', '--quiet', '--platform=linux/amd64', f'--authfile={store.root}/auth.json',
                  IMAGE, timeout=360, limit=131_072)
    inspect = store.require('image', 'inspect', IMAGE, '--format',
                            '{{.Digest}}|{{.Id}}|{{.Created}}|{{.Architecture}}|{{.Os}}')
    if inspect.decode('ascii').strip() != IMAGE_INSPECT:
        raise ValueError('Unexpected Go image digest, config, creation time or platform')

    options = [
        '--network=none', '--no-hosts', '--http-proxy=false', '--userns=keep-id',
        '--cpus=2', '--pids-limit=256', '--memory=2g', '--timeout=120',
        '--tmpfs=/w:rw,nosuid,nodev,noexec,size=1m,mode=0700,U',
        '--tmpfs=/home/proof:rw,nosuid,nodev,noexec,size=16m,mode=0700,U',
        '--tmpfs=/tmp:rw,nosuid,nodev,size=1g,mode=0700,U',
        '--workdir=/src', '-v', f'{scratch / "src"}:/src:ro,Z',
        '-v', f'{scratch / "resolv.conf"}:/etc/resolv.conf:ro,Z',
        *(f'--env={key}={value}' for key, value in ENVIRONMENT.items()),
    ]

    def run(name, pattern):
        code, stdout, stderr = store.run(IMAGE, options, ('-ec', RUN, 'go-coverage', pattern),
                                        timeout=130, limit=32_768, user=user)
        if code:
            raise ValueError(f'{name} Go coverage run failed (exit {code}): {stderr!r}')
        return parse_profile(stdout, lines)

    inventory = run('zero-test inventory', '^$')
    if any(hit for _, hit in inventory.values()):
        raise ValueError('Go zero-test inventory contains a hit')
    results = []
    for name, pattern, missing in OUTCOMES:
        covered = verify_outcome(inventory, run(name, pattern), missing)
        expected = STATEMENT_COUNT - len(missing)
        if covered != expected:
            raise ValueError(f'{name} run covered {covered} statements, expected {expected}')
        results.append((name, covered))
    return results


def main():
    if os.getuid() == 0 or os.getgid() == 0:
        raise ValueError('Run the Go coverage proof as a non-root user')
    if os.environ.get('OC_TEST_NO_PODMAN') == '1':
        raise ValueError('Go coverage was not measured because Podman is disabled')

    sys.path.insert(0, str(ROOT / 'tools' / 'ci'))
    from sonar_sandbox import private_store

    archived = read_input(ROOT, SOURCE, 4096)
    if sha256(archived).hexdigest() != SOURCE_SHA256:
        raise ValueError('Archived Go source differs from the reviewed proof input')
    test = read_input(ROOT, FIXTURE, 32_768)

    with TemporaryDirectory(prefix='oc-go-tls-coverage-') as temporary:
        scratch = Path(temporary)
        source_dir = scratch / 'src'
        source_dir.mkdir(mode=0o700)
        for name, data in (('go.mod', MODULE), (SOURCE.name, archived), (FIXTURE.name, test)):
            (source_dir / name).write_bytes(data)
        (scratch / 'resolv.conf').write_bytes(b'')
        with private_store(scratch / 'store') as store:
            results = measure(store, scratch, archived.split(b'\n')[:-1], f'{os.getuid()}:{os.getgid()}')

    print(f'Zero-test inventory: 0/{STATEMENT_COUNT} statements hit in {BLOCK_COUNT} blocks')
    for name, covered in results:
        print(f'{name}: {covered}/{STATEMENT_COUNT} statements')
    print('Native Go statement coverage provides no branch metric.')


if __name__ == '__main__':
    try:
        main()
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as failure:
        sys.exit(str(failure))
