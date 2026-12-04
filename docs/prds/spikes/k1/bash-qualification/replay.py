#!/usr/bin/env python3
"""Replay the pinned Bash parse probe and synthetic stock parity in private storage."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import stat
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
MIB = 1024 * 1024
RO_BIND = '--ro-bind'
SETENV = '--setenv'
SYMLINK = '--symlink'
WORK_HOME = '/work/home'
BASH = '/usr/bin/bash'
FIXTURE_PATH = '/proof/fixture'
SANDBOX_TMP = '/tmp'  # NOSONAR(S5443) — a fresh private tmpfs inside the unshared mount namespace
ARCHIVE_NAME = Path('bash-5.3.tar.gz')
SIGNATURE_NAME = Path('bash-5.3.tar.gz.sig')
KEYRING_NAME = Path('gnu-keyring.gpg')


class ProofError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise ProofError(message)


def read_regular(path, limit, *, dir_fd=None):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags, dir_fd=dir_fd), 'rb') as source:
        info = os.fstat(source.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size <= limit,
                f'Expected a bounded regular file for {path.name}')
        data = source.read(limit + 1)
        require(len(data) == info.st_size, f'File changed during read for {path.name}')
        return data


def check_digest(data, expected, label):
    require(hashlib.sha256(data).hexdigest() == expected, f'Digest mismatch for {label}')


def stage(path, target, pin, limit, *, dir_fd=None):
    data = read_regular(path, limit, dir_fd=dir_fd)
    check_digest(data, pin, target.name)
    target.write_bytes(data)


def run(command, *, scratch, name, time_limit=30, output_limit=MIB // 4, write_limit=None):
    # Temporary files bound memory use. The child limit also caps writes to disk.
    def limits():
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        ceiling = write_limit or output_limit
        resource.setrlimit(resource.RLIMIT_FSIZE, (ceiling, ceiling))

    with tempfile.TemporaryFile(dir=scratch) as out, tempfile.TemporaryFile(dir=scratch) as err:
        result = subprocess.run(
            command, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
            env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}, preexec_fn=limits,
            timeout=time_limit, check=False,
        )
        for stream in (out, err):
            require(stream.tell() < output_limit, f'{name} exceeded its output limit')
            stream.seek(0)
        require(result.returncode == 0, f'{name} failed with status {result.returncode}')
        return out.read(output_limit), err.read(output_limit)


def namespace(home, extras=()):
    return [
        '/usr/bin/bwrap', '--unshare-all', '--die-with-parent', '--new-session', '--clearenv',
        SETENV, 'PATH', '/usr/bin:/bin', SETENV, 'HOME', WORK_HOME,
        SETENV, 'LC_ALL', 'C', SETENV, 'TZ', 'UTC',
        SETENV, 'SOURCE_DATE_EPOCH', '1751328000',
        RO_BIND, '/usr', '/usr', SYMLINK, 'usr/bin', '/bin',
        SYMLINK, 'usr/lib64', '/lib64', SYMLINK, 'usr/lib', '/lib',
        RO_BIND, '/etc/passwd', '/etc/passwd', RO_BIND, '/etc/group', '/etc/group',
        RO_BIND, '/etc/alternatives', '/etc/alternatives',
        '--proc', '/proc', '--dev', '/dev', '--tmpfs', SANDBOX_TMP,
        '--bind', str(home), WORK_HOME, *extras, '--',
    ]


def check_tools(pins):
    for filename, digest in pins.items():
        path = Path(filename).resolve(strict=True)
        check_digest(read_regular(path, 64 * MIB), digest, filename)


def stage_inputs(input_dir, scratch, pins):
    archive = scratch / ARCHIVE_NAME
    signature = scratch / SIGNATURE_NAME
    keyring = scratch / KEYRING_NAME
    patch = scratch / 'parse-probe.patch'
    fixture = scratch / 'fixture'
    stage(ARCHIVE_NAME, archive, pins['archive'], 24 * MIB, dir_fd=input_dir)
    stage(SIGNATURE_NAME, signature, pins['signature'], 16 * 1024, dir_fd=input_dir)
    stage(KEYRING_NAME, keyring, pins['keyring'], 8 * MIB, dir_fd=input_dir)
    stage(HERE / 'parse-probe.patch', patch, pins['patch'], 16 * 1024)
    stage(HERE / 'fixture.bash', fixture, pins['fixture'], 16 * 1024)
    fixture.chmod(0o500)
    status, _ = run(
        ['/usr/bin/gpgv', '--homedir', str(scratch), '--status-fd=1',
         '--keyring', str(keyring), str(signature), str(archive)],
        scratch=scratch, name='GNU archive signature',
    )
    signers = [line.split()[2].decode('ascii') for line in status.splitlines()
               if line.startswith(b'[GNUPG:] VALIDSIG ')]
    require(signers == [pins['signer']], 'Unexpected archive signer')
    return archive, patch, fixture


def build(scratch, archive, patch, role):
    source = scratch / role
    source.mkdir()
    home = scratch / f'{role}-home'
    home.mkdir()
    run(
        ['/usr/bin/tar', '-xzf', str(archive), '--strip-components=1',
         '--no-same-owner', '-C', str(source)],
        scratch=scratch, name=f'{role} archive extraction', write_limit=16 * MIB,
    )
    if role.startswith('probe'):
        run(
            ['/usr/bin/patch', '--batch', '--forward', '--fuzz=0', '--no-backup-if-mismatch',
             '-p1', '-d', str(source), '-i', str(patch)],
            scratch=scratch, name=f'{role} reviewed parse probe',
        )
    # Both copies use the release's generated parser with the same mtimes.
    os.utime(source / 'parse.y', (1751328000, 1751328000))
    os.utime(source / 'y.tab.c', (1751328001, 1751328001))
    command = (
        'umask 022; CC=gcc CFLAGS="-g -O2" CPPFLAGS="" LDFLAGS="" '
        './configure --without-bash-malloc --disable-nls && /usr/bin/make -j2 bash'
    )
    run(
        namespace(home, ('--bind', str(source), '/work/source', '--chdir', '/work/source'))
        + [BASH, '-c', command],
        scratch=scratch, name=f'{role} private build', time_limit=180, output_limit=4 * MIB, write_limit=16 * MIB,
    )
    return source


def admit_pair(sources, pins):
    stock = sources['stock']
    for role, source in sources.items():
        expected = pins['probe'] if role.startswith('probe') else pins['stock']
        check_digest(read_regular(source / 'bash', 8 * MIB), expected, role)
        for generated in ('config.h', 'version.h', 'Makefile'):
            data = read_regular(source / generated, MIB)
            require(data == read_regular(stock / generated, MIB),
                    f'Generated {generated} differs for {role}')
    version = read_regular(stock / 'version.h', MIB)
    require(b'#define BUILDVERSION 1\n' in version, 'Expected a fresh Bash build counter')


def probe_fixture(home, binary, expected, fixture, fixture_pin, args, *, scratch):
    check_digest(read_regular(binary, 8 * MIB), expected, 'fixture interpreter')
    check_digest(read_regular(fixture, 16 * 1024), fixture_pin, 'synthetic fixture')
    return run(
        namespace(home, (RO_BIND, str(binary), BASH,
                         RO_BIND, str(fixture), FIXTURE_PATH, '--chdir', WORK_HOME))
        + args, scratch=scratch, name='private fixture',
    )


def compare_inventory(actual, expected):
    require(actual.splitlines() == [row.encode('ascii') for row in expected],
            'Synthetic native AST inventory differs')


def refuse(action, error):
    try:
        action()
    except ProofError as failure:
        require(str(failure) == error, 'Refusal occurred for the wrong reason')
    else:
        raise ProofError(f'Expected refusal for {error}')


def replay(input_dir, pins, scratch):
    check_tools(pins['tools'])
    archive, patch, fixture = stage_inputs(input_dir, scratch, pins)
    sources = {role: build(scratch, archive, patch, role)
               for role in ('stock', 'probe', 'stock-repeat', 'probe-repeat')}
    check_tools(pins['tools'])
    admit_pair(sources, pins)
    home = scratch / 'fixture-home'
    home.mkdir()

    def execute(role, flags, digest=None):
        return probe_fixture(home, sources[role] / 'bash', digest or pins[role],
                             fixture, pins['fixture'], flags, scratch=scratch)

    no_exec = [BASH, '-pn', FIXTURE_PATH]
    refuse(lambda: execute('stock', no_exec, '0' * 64), 'Digest mismatch for fixture interpreter')
    require(execute('stock', no_exec) == (b'', b''), 'Unexpected stock no-exec output')
    ast, diagnostics = execute('probe', no_exec)
    require(not diagnostics, 'Unexpected native no-exec diagnostics')
    compare_inventory(ast, pins['ast'])
    wrong_ast = b'\n'.join(line for line in ast.splitlines() if line != b'simple else 5')
    refuse(lambda: compare_inventory(wrong_ast, pins['ast']), 'Synthetic native AST inventory differs')

    for answer in ('yes', 'no'):
        expected = f'privileged:p\nbranch:{answer}\nexit:0\n'.encode('ascii')
        flags = [FIXTURE_PATH, answer]
        require(execute('stock', flags) == execute('probe', flags) == (expected, b''),
                f'Synthetic stock parity mismatch for {answer}')
    # Recheck the bound pair after both parity cases.
    admit_pair(sources, pins)
    print('Reproduced both pinned Bash builds and reconciled the synthetic no-exec AST.')
    print('Matched stock fixture behavior and rejected the wrong digest and missing AST record.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    pins = json.loads((HERE / 'pins.json').read_text())
    try:
        require(os.geteuid() != 0, 'Replay requires an unprivileged user')
        input_dir = os.open('.', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(input_dir)
            require(info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0,
                    'Current directory must be owned by the caller and private')
            with tempfile.TemporaryDirectory(prefix='oc-bash-qualification-') as directory:
                replay(input_dir, pins, Path(directory))
        finally:
            os.close(input_dir)
    except (OSError, ProofError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f'Qualification refused: {error}\n')


if __name__ == '__main__':
    main()
