#!/usr/bin/env python3
"""Acquire only the existing TypeScript harness's audited npm tarballs."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from hashlib import sha512
from http.client import HTTPSConnection, HTTPException
import json
import os
from pathlib import Path
import stat
import sys
import tempfile


sys.path.insert(0, str(Path(__file__).resolve().parent))
from run import (  # noqa: E402
    DIR_FLAGS, HOST, ORIGIN, TARBALL_LIMIT, TARBALL_TOTAL, PublishError, capture, decimal, lock_data,
    open_directory, package_pins, pin_manifest, read_file, require, stage_tarballs, write_file,
)

CLEAN_ENV = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': '/nonexistent'}
TARBALL_TYPES = {'application/octet-stream', 'application/gzip', 'application/x-gzip', 'application/x-tar'}


def one_header(headers, name, *, default=None):
    values = headers.get_all(name, ())
    require(len(values) <= 1, 'Ambiguous npm tarball response header')
    return values[0] if values else default


def checked_body(response, digest):
    require(response.status == 200, 'Npm tarball GET failed or was redirected')
    require(one_header(response.headers, 'Content-Type') in TARBALL_TYPES and
            one_header(response.headers, 'Content-Encoding', default='identity') == 'identity' and
            one_header(response.headers, 'Transfer-Encoding') is None, 'Unexpected npm tarball response encoding')
    length = decimal(one_header(response.headers, 'Content-Length', default=''), TARBALL_LIMIT)
    require(length > 0, 'Npm tarball response was empty')
    # Connection: close supplies an EOF boundary after this single HTTP response. Reading the
    # underlying buffered stream detects trailing bytes that HTTPResponse.read() would discard.
    contents = response.fp.read(length + 1)
    require(len(contents) == length and sha512(contents).digest() == digest, 'Npm tarball length or digest mismatch')
    return contents


def fetch_pin(url, digest):
    # Validate the exact compiled lock before opening the caller-independent HTTPS destination.
    require(url.startswith(ORIGIN + '/') and package_pins(lock_data()).get(url) == digest, 'Unexpected npm tarball pin')
    connection = HTTPSConnection(HOST, port=443, timeout=12)
    try:
        connection.request('GET', url[len(ORIGIN):], headers={'Accept-Encoding': 'identity', 'Connection': 'close'})
        with connection.getresponse() as response:
            return checked_body(response, digest)
    finally:
        connection.close()


def download_pins(target, pins):
    require(os.environ == CLEAN_ENV, 'Npm acquisition needs its isolated token-free process')
    with open_directory(target) as directory:
        info = os.fstat(directory)
        require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700 and not os.listdir(directory),
                'Npm acquisition needs an empty owner-private staging directory')
        collect_pins(directory, pins)


def write_at(directory, name, content):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(name, flags, 0o600, dir_fd=directory)
    identity = os.fstat(fd)
    try:
        with os.fdopen(fd, 'wb') as staged:
            staged.write(content)
    except BaseException:
        with suppress(FileNotFoundError):
            if os.path.samestat(identity, os.stat(name, dir_fd=directory, follow_symlinks=False)):
                os.unlink(name, dir_fd=directory)
        raise


def collect_pins(directory, pins):
    total = 0
    ordered = list(pins.items())
    with ThreadPoolExecutor(max_workers=4) as workers:
        for start in range(0, len(ordered), 4):
            batch = ordered[start:start + 4]
            results = [workers.submit(fetch_pin, url, digest) for url, digest in batch]
            for (_, digest), result in zip(batch, results):
                data = result.result()
                total += len(data)
                require(total <= TARBALL_TOTAL, 'Npm aggregate tarball limit exceeded')
                write_at(directory, digest.hex() + '.tgz', data)
    write_at(directory, 'selected.json', json.dumps(pin_manifest(pins), ensure_ascii=True).encode('ascii'))


def publish_output(incoming, output, pins):
    # Refuse replacement and clean up only this freshly created leaf. Parent components are held
    # open without following symlinks, and the private download remains separate from the caller.
    with open_directory(incoming) as source, open_directory(output.parent) as parent:
        os.mkdir(output.name, mode=0o700, dir_fd=parent)
        directory = os.open(output.name, DIR_FLAGS, dir_fd=parent)
        written = []
        try:
            info = os.fstat(directory)
            require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700 and not os.listdir(directory),
                    'Npm output directory identity changed')
            for entry in [*(digest.hex() + '.tgz' for digest in pins.values()), 'selected.json']:
                content = read_file(source, entry, 16 * 1024 if entry == 'selected.json' else TARBALL_LIMIT)
                write_at(directory, entry, content)
                written.append(entry)
        except BaseException:
            with suppress(FileNotFoundError):
                if os.path.samestat(os.fstat(directory), os.stat(output.name, dir_fd=parent, follow_symlinks=False)):
                    for name in written:
                        os.unlink(name, dir_fd=directory)
                    os.rmdir(output.name, dir_fd=parent)
            raise
        finally:
            os.close(directory)


def acquire(output, pins):
    with tempfile.TemporaryDirectory(prefix='oc-ts-npm-', dir='/var/tmp') as work:
        scratch = Path(work)
        incoming = scratch / 'download'
        incoming.mkdir(mode=0o700)
        status, stdout, stderr = capture(['/usr/bin/python3', '-IB', str(Path(__file__).resolve()),
                                     '--isolated-download', str(incoming)], cwd=scratch, env=CLEAN_ENV,
                                    limit=8192, timeout=260)
        require(status == 0 and not stdout and not stderr, 'Isolated npm tarball acquisition failed')
        checked = scratch / 'checked'
        stage_tarballs(incoming, checked, pins)
        write_file(checked / 'selected.json', json.dumps(pin_manifest(pins), ensure_ascii=True).encode('ascii'))
        publish_output(checked, output, pins)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    route = parser.add_mutually_exclusive_group(required=True)
    route.add_argument('--output', type=Path)
    route.add_argument('--isolated-download', type=Path, help=argparse.SUPPRESS)
    options = parser.parse_args(argv)
    try:
        pins = package_pins(lock_data())
        if options.isolated_download:
            download_pins(options.isolated_download, pins)
        else:
            acquire(options.output, pins)
            print(f'Verified {len(pins)} exact npm tarballs')
        return 0
    except (HTTPException, OSError, ValueError, PublishError) as failure:
        print(f'TypeScript npm acquisition refused: {failure}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
